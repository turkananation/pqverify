//! Pure application state and reducer.
//!
//! Every input, including keyboard events, becomes a small value that
//! [`App::apply`] or [`App::handle_key`] folds into the state. Renderers read
//! the state and never mutate it, so the TUI and the headless output always
//! show the same model.

use pqverify_cosim::LengthMismatch;
use pqverify_trace::Digest;

use crate::event::Event;
use crate::model::{
    AcvpSummary, Counters, Filter, Latch, Row, RunState, SourceHealth, Tab, digest_text,
    length_label,
};
use crate::reader::SharedSnapshot;

/// Rows moved by one PageUp/PageDown press.
pub const PAGE_ROWS: usize = 10;

/// Terminal-independent key input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Key {
    /// A printable character.
    Char(char),
    /// Ctrl-C.
    CtrlC,
    /// Return.
    Enter,
    /// Escape.
    Escape,
    /// Backspace.
    Backspace,
    /// Tab.
    Tab,
    /// Arrow up.
    Up,
    /// Arrow down.
    Down,
    /// Page up.
    PageUp,
    /// Page down.
    PageDown,
    /// Home (top of the table).
    Home,
    /// End (bottom of the table).
    End,
    /// Anything else.
    Other,
}

/// Side effect requested by a key press.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    /// Nothing to do.
    None,
    /// Leave the console.
    Quit,
    /// Redraw without another event.
    Redraw,
    /// Apply exactly one queued event while paused.
    Step,
    /// Write the JSON export.
    Export,
}

/// Complete console state.
#[derive(Clone, Debug)]
pub struct App {
    state: RunState,
    rows: Vec<Row>,
    latch: Option<Latch>,
    length: Option<LengthMismatch>,
    sources: Vec<SourceHealth>,
    acvp: Vec<AcvpSummary>,
    counters: Counters,
    transcript: Option<Digest>,
    filter: Filter,
    filter_input: Option<String>,
    selected: Option<u64>,
    scroll: Option<usize>,
    acvp_scroll: usize,
    tab: Tab,
    help: bool,
    message: Option<String>,
    last_export: Option<String>,
    capacity: usize,
}

impl App {
    /// Creates an empty console state retaining at most `capacity` rows.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            state: RunState::Empty,
            rows: Vec::new(),
            latch: None,
            length: None,
            sources: Vec::new(),
            acvp: Vec::new(),
            counters: Counters::default(),
            transcript: None,
            filter: Filter::All,
            filter_input: None,
            selected: None,
            scroll: None,
            acvp_scroll: 0,
            tab: Tab::Acvp,
            help: false,
            message: None,
            last_export: None,
            capacity,
        }
    }

    /// Returns the run state.
    #[must_use]
    pub const fn state(&self) -> RunState {
        self.state
    }

    /// Returns the retained rows.
    #[must_use]
    pub fn rows(&self) -> &[Row] {
        &self.rows
    }

    /// Returns the latched first mismatch.
    #[must_use]
    pub const fn latch(&self) -> Option<Latch> {
        self.latch
    }

    /// Returns the length mismatch.
    #[must_use]
    pub const fn length(&self) -> Option<LengthMismatch> {
        self.length
    }

    /// Returns source health entries.
    #[must_use]
    pub fn sources(&self) -> &[SourceHealth] {
        &self.sources
    }

    /// Returns the ACVP summaries, one per vector file.
    #[must_use]
    pub fn acvp_reports(&self) -> &[AcvpSummary] {
        &self.acvp
    }

    /// Returns the run counters.
    #[must_use]
    pub const fn counters(&self) -> Counters {
        self.counters
    }

    /// Returns the observed transcript digest.
    #[must_use]
    pub const fn transcript(&self) -> Option<Digest> {
        self.transcript
    }

    /// Returns the active filter.
    #[must_use]
    pub const fn filter(&self) -> &Filter {
        &self.filter
    }

    /// Returns the filter prompt buffer while it is being edited.
    #[must_use]
    pub fn filter_input(&self) -> Option<&str> {
        self.filter_input.as_deref()
    }

    /// Returns the selected pair index.
    #[must_use]
    pub const fn selected(&self) -> Option<u64> {
        self.selected
    }

    /// Returns the explicit table scroll offset, when paging detached it from
    /// the selection.
    #[must_use]
    pub const fn scroll(&self) -> Option<usize> {
        self.scroll
    }

    /// Returns the ACVP tab scroll offset in lines.
    #[must_use]
    pub const fn acvp_scroll(&self) -> usize {
        self.acvp_scroll
    }

    /// Returns how many lines the ACVP tab renders for the current reports.
    #[must_use]
    pub fn acvp_line_count(&self) -> usize {
        if self.acvp.is_empty() {
            2
        } else {
            self.acvp
                .len()
                .saturating_mul(2)
                .saturating_add(usize::from(self.acvp.len() > 1))
        }
    }

    /// Returns the active bottom tab.
    #[must_use]
    pub const fn tab(&self) -> Tab {
        self.tab
    }

    /// Returns `true` while the help overlay is open.
    #[must_use]
    pub const fn help_open(&self) -> bool {
        self.help
    }

    /// Returns the latest status message.
    #[must_use]
    pub fn message(&self) -> Option<&str> {
        self.message.as_deref()
    }

    /// Returns the last export result.
    #[must_use]
    pub fn last_export(&self) -> Option<&str> {
        self.last_export.as_deref()
    }

    /// Records an export result for display.
    pub fn set_export_result(&mut self, result: String) {
        self.last_export = Some(result);
    }

    /// Returns `true` when paused.
    #[must_use]
    pub const fn is_paused(&self) -> bool {
        matches!(self.state, RunState::Paused)
    }

    /// Returns the overall status word.
    #[must_use]
    pub fn status_word(&self) -> &'static str {
        if matches!(self.state, RunState::Failed) {
            return "ERROR";
        }
        if self.latch.is_some() || self.length.is_some() {
            return "MISMATCH";
        }
        if self.has_error() {
            return "ERROR";
        }
        match self.state {
            RunState::Empty => "EMPTY",
            RunState::Finished => "MATCH",
            RunState::Running | RunState::Paused | RunState::Failed => "RUNNING",
        }
    }

    fn has_error(&self) -> bool {
        self.counters.malformed > 0
            || self.counters.seq_gaps > 0
            || self.counters.seq_regressions > 0
            || self.acvp.iter().any(AcvpSummary::is_failure)
    }

    /// Returns the run-state word.
    #[must_use]
    pub const fn run_word(&self) -> &'static str {
        self.state.label()
    }

    /// Returns the process exit code: nonzero on mismatch or error.
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        let clean_status = matches!(self.status_word(), "MATCH" | "RUNNING" | "EMPTY");
        if clean_status && !self.has_error() {
            return 0;
        }
        1
    }

    /// Returns rows passing the active filter with their visible position.
    #[must_use]
    pub fn visible_rows(&self) -> Vec<(usize, &Row)> {
        self.rows
            .iter()
            .filter(|row| self.filter.matches(row))
            .enumerate()
            .collect()
    }

    /// Folds one event into the state.
    pub fn apply(&mut self, event: Event) {
        match event {
            Event::Row(row) => {
                self.state = match self.state {
                    RunState::Empty => RunState::Running,
                    other => other,
                };
                self.push_row(row);
            }
            Event::FirstMismatch(latch) => {
                if self.latch.is_none() {
                    self.latch = Some(latch);
                    self.selected = Some(latch.index);
                }
            }
            Event::LengthMismatch(mismatch) => {
                if self.length.is_none() {
                    self.length = Some(mismatch);
                    self.message = Some(length_label(&mismatch));
                }
            }
            Event::Source(health) => self.upsert_source(health),
            Event::Acvp(summary) => self.upsert_acvp(summary),
            Event::SequenceGap {
                stream,
                expected,
                actual,
            } => {
                self.counters.seq_gaps = self.counters.seq_gaps.saturating_add(1);
                self.message = Some(format!(
                    "seq gap on {stream}: expected {expected}, got {actual}"
                ));
            }
            Event::SequenceRegression {
                stream,
                previous,
                actual,
            } => {
                self.counters.seq_regressions = self.counters.seq_regressions.saturating_add(1);
                self.message = Some(format!(
                    "seq regression on {stream}: {previous} then {actual}"
                ));
            }
            Event::Dropped(count) => self.counters.dropped_rows = count,
            Event::Finished => {
                if !matches!(self.state, RunState::Failed | RunState::Paused) {
                    self.state = RunState::Finished;
                }
            }
            Event::Failed(message) => {
                self.state = RunState::Failed;
                self.message = Some(message);
            }
        }
    }

    /// Merges authoritative shared counters and latches into the state.
    ///
    /// Counters and the first mismatch come from the reader's shared state so
    /// they survive channel backpressure.
    pub fn merge_snapshot(&mut self, snapshot: &SharedSnapshot) {
        self.counters = snapshot.counters;
        if self.latch.is_none()
            && let Some(latch) = snapshot.latch
        {
            self.latch = Some(latch);
            self.selected = Some(latch.index);
        }
        if self.length.is_none() {
            self.length = snapshot.length;
        }
        if !snapshot.acvp.is_empty() {
            self.acvp.clone_from(&snapshot.acvp);
        }
        self.sources = snapshot.sources.clone();
        self.transcript = snapshot.transcript;
        if let Some(error) = &snapshot.error {
            self.state = RunState::Failed;
            self.message = Some(error.clone());
        } else if snapshot.finished && matches!(self.state, RunState::Running | RunState::Empty) {
            self.state = RunState::Finished;
        }
    }

    /// Handles one key press and returns the requested side effect.
    pub fn handle_key(&mut self, key: Key) -> Action {
        if self.help {
            return match key {
                Key::Char('q') | Key::CtrlC => Action::Quit,
                Key::Char('?') | Key::Escape => {
                    self.help = false;
                    Action::Redraw
                }
                _ => Action::None,
            };
        }
        if self.filter_input.is_some() {
            return self.handle_filter_key(key);
        }
        match key {
            Key::Char('q') | Key::CtrlC => Action::Quit,
            Key::Char(' ') => self.toggle_pause(),
            Key::Char('s') => self.step(),
            Key::Char('f') => {
                self.filter_input = Some(String::new());
                Action::Redraw
            }
            Key::Char('m') => self.jump_to_mismatch(),
            Key::Char('e') => Action::Export,
            Key::Char('?') => {
                self.help = true;
                Action::Redraw
            }
            Key::Tab => {
                self.tab = self.tab.next();
                Action::Redraw
            }
            Key::Up => {
                self.move_selection(-1);
                Action::Redraw
            }
            Key::Down => {
                self.move_selection(1);
                Action::Redraw
            }
            Key::PageUp => self.page_up(),
            Key::PageDown => self.page_down(),
            Key::Char('[') => self.scroll_acvp(false),
            Key::Char(']') => self.scroll_acvp(true),
            Key::Home => self.scroll_to(0),
            Key::End => {
                let last = self.visible_rows().len().saturating_sub(1);
                self.scroll_to(last)
            }
            _ => Action::None,
        }
    }

    fn push_row(&mut self, row: Row) {
        if self.rows.len() >= self.capacity {
            let pinned = self.latch.map(|latch| latch.index);
            let position = self
                .rows
                .iter()
                .position(|candidate| Some(candidate.index) != pinned)
                .unwrap_or(0);
            self.rows.remove(position);
        }
        self.rows.push(row);
    }

    fn upsert_source(&mut self, health: SourceHealth) {
        if let Some(slot) = self
            .sources
            .iter_mut()
            .find(|source| source.name == health.name)
        {
            *slot = health;
        } else {
            self.sources.push(health);
        }
    }

    fn upsert_acvp(&mut self, summary: AcvpSummary) {
        if let Some(slot) = self
            .acvp
            .iter_mut()
            .find(|existing| existing.file == summary.file)
        {
            *slot = summary;
        } else {
            self.acvp.push(summary);
        }
    }

    fn toggle_pause(&mut self) -> Action {
        self.state = match self.state {
            RunState::Running => RunState::Paused,
            RunState::Paused => RunState::Running,
            other => {
                self.message = Some(format!("run is {}", other.label().to_lowercase()));
                return Action::None;
            }
        };
        Action::Redraw
    }

    fn step(&mut self) -> Action {
        if self.is_paused() {
            Action::Step
        } else {
            self.message = Some("step needs pause (space) first".to_owned());
            Action::Redraw
        }
    }

    fn jump_to_mismatch(&mut self) -> Action {
        let Some(latch) = self.latch else {
            self.message = Some("no mismatch latched".to_owned());
            return Action::Redraw;
        };
        if !self
            .rows
            .iter()
            .any(|row| row.index == latch.index && self.filter.matches(row))
        {
            self.filter = Filter::All;
        }
        self.selected = Some(latch.index);
        self.scroll = None;
        self.message = Some(format!("jumped to first mismatch at pair {}", latch.index));
        Action::Redraw
    }

    fn move_selection(&mut self, delta: i64) {
        self.scroll = None;
        let visible = self.visible_rows();
        if visible.is_empty() {
            return;
        }
        let current = self
            .selected
            .and_then(|selected| visible.iter().position(|(_, row)| row.index == selected))
            .unwrap_or(0);
        let next = if delta < 0 {
            current.saturating_sub(1)
        } else {
            current
                .saturating_add(1)
                .min(visible.len().saturating_sub(1))
        };
        self.selected = visible.get(next).map(|(_, row)| row.index);
    }

    /// Scrolls the table by `rows` relative to the explicit offset, starting
    /// from the selection when paging first detaches it.
    fn page_position(&self, visible: &[(usize, &Row)]) -> usize {
        self.scroll.unwrap_or_else(|| {
            self.selected
                .and_then(|selected| visible.iter().position(|(_, row)| row.index == selected))
                .unwrap_or(0)
        })
    }

    fn page_down(&mut self) -> Action {
        let visible = self.visible_rows();
        if visible.is_empty() {
            return Action::None;
        }
        let current = self.page_position(&visible);
        self.scroll = Some(
            current
                .saturating_add(PAGE_ROWS)
                .min(visible.len().saturating_sub(1)),
        );
        Action::Redraw
    }

    fn page_up(&mut self) -> Action {
        let visible = self.visible_rows();
        if visible.is_empty() {
            return Action::None;
        }
        let current = self.page_position(&visible);
        self.scroll = Some(current.saturating_sub(PAGE_ROWS));
        Action::Redraw
    }

    fn scroll_to(&mut self, offset: usize) -> Action {
        if self.visible_rows().is_empty() {
            return Action::None;
        }
        self.scroll = Some(offset);
        Action::Redraw
    }

    /// Pages the ACVP tab; the offset never passes the last rendered line.
    fn scroll_acvp(&mut self, down: bool) -> Action {
        let last = self.acvp_line_count().saturating_sub(1);
        self.acvp_scroll = if down {
            self.acvp_scroll.saturating_add(PAGE_ROWS).min(last)
        } else {
            self.acvp_scroll.saturating_sub(PAGE_ROWS)
        };
        Action::Redraw
    }

    fn handle_filter_key(&mut self, key: Key) -> Action {
        let Some(buffer) = self.filter_input.as_mut() else {
            return Action::None;
        };
        match key {
            Key::Char(ch) => {
                buffer.push(ch);
                Action::Redraw
            }
            Key::Backspace => {
                buffer.pop();
                Action::Redraw
            }
            Key::Escape => {
                self.filter_input = None;
                Action::Redraw
            }
            Key::Enter => {
                let text = buffer.clone();
                match Filter::parse(&text) {
                    Ok(filter) => {
                        self.filter = filter;
                        self.filter_input = None;
                        self.scroll = None;
                        self.message = Some(format!("filter: {}", self.filter.label()));
                    }
                    Err(message) => self.message = Some(message),
                }
                Action::Redraw
            }
            _ => Action::None,
        }
    }
}

/// Formats the transcript digest for display.
#[must_use]
pub fn transcript_word(transcript: Option<Digest>) -> String {
    transcript.map_or_else(|| "-".to_owned(), |digest| digest_text(&digest))
}
