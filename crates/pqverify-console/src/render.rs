//! Ratatui view over [`App`]. Rendering is read-only and adapts to 80x24 and
//! 120x40 terminals.
//!
//! At 80x24 only the status header and the lockstep table are drawn. The full
//! layout adds latch detail, source health, the ACVP/summary tabs, and the key
//! footer. Colour is optional (`NO_COLOR`) and ASCII borders/glyph words are
//! available through [`Theme`].

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::symbols::border::Set as BorderSet;
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Borders, Cell, Clear, Paragraph, Row as TableRow, Table, Tabs, Wrap,
};

use crate::app::{App, transcript_word};
use crate::model::{
    Filter, Row, SourceState, Tab, acvp_totals, digest_text, length_label, mismatch_label,
    record_text,
};

/// Colour and glyph preferences.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Theme {
    color: bool,
    ascii: bool,
}

/// ASCII box-drawing set used by `--ascii`.
const ASCII_BORDER: BorderSet<'static> = BorderSet {
    top_left: "+",
    top_right: "+",
    bottom_left: "+",
    bottom_right: "+",
    vertical_left: "|",
    vertical_right: "|",
    horizontal_top: "-",
    horizontal_bottom: "-",
};

impl Theme {
    /// Creates a theme from explicit switches.
    #[must_use]
    pub const fn new(color: bool, ascii: bool) -> Self {
        Self { color, ascii }
    }

    /// Detects the theme from flags and the `NO_COLOR` environment variable.
    #[must_use]
    pub fn detect(no_color_flag: bool, ascii_flag: bool) -> Self {
        let no_color_env = std::env::var_os("NO_COLOR").is_some_and(|value| !value.is_empty());
        Self::new(!no_color_flag && !no_color_env, ascii_flag)
    }

    /// Returns `true` when colour is enabled.
    #[must_use]
    pub const fn color(self) -> bool {
        self.color
    }

    /// Returns `true` when ASCII glyphs are selected.
    #[must_use]
    pub const fn ascii(self) -> bool {
        self.ascii
    }

    fn block(self, title: &str) -> Block<'_> {
        let block = Block::new().borders(Borders::ALL).title(title);
        if self.ascii {
            block.border_set(ASCII_BORDER)
        } else {
            block.border_type(BorderType::Rounded)
        }
    }

    fn accent(self) -> Style {
        if self.color {
            Style::new().fg(Color::Cyan)
        } else {
            Style::new().add_modifier(Modifier::BOLD)
        }
    }

    fn good(self) -> Style {
        if self.color {
            Style::new().fg(Color::Green)
        } else {
            Style::new()
        }
    }

    fn bad(self) -> Style {
        let style = Style::new().add_modifier(Modifier::BOLD);
        if self.color {
            style.fg(Color::Red)
        } else {
            style
        }
    }

    fn warning(self) -> Style {
        if self.color {
            Style::new().fg(Color::Yellow)
        } else {
            Style::new()
        }
    }

    fn muted(self) -> Style {
        if self.color {
            Style::new().fg(Color::DarkGray)
        } else {
            Style::new()
        }
    }
}

/// Renders the whole console into `frame`.
pub fn render(frame: &mut Frame<'_>, app: &App, theme: Theme) {
    let area = frame.area();
    render_main(frame, area, app, theme);
    if app.help_open() {
        render_help(frame, area, theme);
    }
}

fn render_main(frame: &mut Frame<'_>, area: Rect, app: &App, theme: Theme) {
    if area.width < 100 || area.height < 30 {
        let chunks = Layout::vertical([Constraint::Length(4), Constraint::Min(1)]).split(area);
        let [status, table] = chunks.as_ref() else {
            return;
        };
        render_status(frame, *status, app, theme);
        render_table(frame, *table, app, theme);
        return;
    }
    let chunks = Layout::vertical([
        Constraint::Length(4),
        Constraint::Min(8),
        Constraint::Length(9),
        Constraint::Length(1),
    ])
    .split(area);
    let [status, middle, bottom, footer] = chunks.as_ref() else {
        return;
    };
    render_status(frame, *status, app, theme);
    let columns =
        Layout::horizontal([Constraint::Percentage(62), Constraint::Percentage(38)]).split(*middle);
    let [table, right] = columns.as_ref() else {
        return;
    };
    render_table(frame, *table, app, theme);
    let panes =
        Layout::vertical([Constraint::Percentage(55), Constraint::Percentage(45)]).split(*right);
    let [latch, health] = panes.as_ref() else {
        return;
    };
    render_latch(frame, *latch, app, theme);
    render_health(frame, *health, app, theme);
    render_bottom(frame, *bottom, app, theme);
    render_footer(frame, *footer, app, theme);
}

fn status_style(app: &App, theme: Theme) -> Style {
    match app.status_word() {
        "MATCH" => theme.good(),
        "MISMATCH" | "ERROR" => theme.bad(),
        _ => theme.warning(),
    }
}

fn sources_word(app: &App) -> String {
    if app.sources().is_empty() {
        return "none".to_owned();
    }
    app.sources()
        .iter()
        .map(|source| format!("{}={}", source.name, source.state.label()))
        .collect::<Vec<_>>()
        .join(" ")
}

fn render_status(frame: &mut Frame<'_>, area: Rect, app: &App, theme: Theme) {
    let counters = app.counters();
    let lines = vec![
        Line::from(vec![
            Span::raw("status: "),
            Span::styled(app.status_word(), status_style(app, theme)),
            Span::raw(format!("  run: {}", app.run_word())),
        ]),
        Line::from(format!(
            "sources: {}  pairs: {}  matches: {}  mismatches: {}  dropped: {}",
            sources_word(app),
            counters.pairs,
            counters.matches,
            counters.mismatches,
            counters.dropped_rows
        )),
        Line::from(format!(
            "transcript: {}  filter: {}  tab: {}",
            transcript_word(app.transcript()),
            app.filter().label(),
            app.tab().label()
        )),
    ];
    let paragraph = Paragraph::new(lines).block(theme.block("STATUS"));
    frame.render_widget(paragraph, area);
}

fn table_row(row: &Row, app: &App, theme: Theme) -> TableRow<'static> {
    let first = app
        .latch()
        .is_some_and(|latch| latch.index == row.index && row.is_mismatch());
    let selected = app.selected() == Some(row.index);
    let index = if selected {
        format!(">{}", row.index)
    } else {
        row.index.to_string()
    };
    let kind = row
        .label
        .clone()
        .or_else(|| row.record_kind().map(|kind| kind.to_string()))
        .unwrap_or_else(|| "-".to_owned());
    let golden = row.golden.map_or_else(|| "-".to_owned(), short_digest);
    let observed = row.observed.map_or_else(|| "-".to_owned(), short_digest);
    let note = if first {
        "FIRST"
    } else if row.is_mismatch() {
        "later"
    } else {
        ""
    };
    let style = if first {
        theme.bad()
    } else if row.is_mismatch() {
        theme.muted()
    } else {
        Style::new()
    };
    TableRow::new(vec![
        Cell::from(index),
        Cell::from(
            row.stage()
                .map_or_else(|| "-".to_owned(), |value| value.to_string()),
        ),
        Cell::from(
            row.sequence()
                .map_or_else(|| "-".to_owned(), |value| value.to_string()),
        ),
        Cell::from(kind),
        Cell::from(golden),
        Cell::from(observed),
        Cell::from(row.outcome.label()),
        Cell::from(note),
    ])
    .style(style)
}

fn short_digest(record: pqverify_trace::TraceRecord) -> String {
    let text = digest_text(&record.digest());
    let prefix: String = text.chars().take(8).collect();
    format!("{prefix}..")
}

fn table_offset(app: &App, visible: &[(usize, &Row)], height: usize) -> usize {
    if height == 0 || visible.is_empty() {
        return 0;
    }
    if let Some(scroll) = app.scroll() {
        return scroll.min(visible.len().saturating_sub(1));
    }
    let position = app
        .selected()
        .and_then(|selected| visible.iter().position(|(_, row)| row.index == selected))
        .or_else(|| {
            app.latch()
                .and_then(|latch| visible.iter().position(|(_, row)| row.index == latch.index))
        });
    match position {
        Some(position) => position.saturating_sub(height / 2),
        None => visible.len().saturating_sub(height),
    }
}

fn render_table(frame: &mut Frame<'_>, area: Rect, app: &App, theme: Theme) {
    let visible = app.visible_rows();
    let header = TableRow::new([
        "#", "stage", "seq", "kind", "golden", "observed", "outcome", "note",
    ]);
    let rows: Vec<TableRow<'_>> = visible
        .iter()
        .map(|(_, row)| table_row(row, app, theme))
        .collect();
    let height = usize::from(area.height.saturating_sub(3));
    let offset = table_offset(app, &visible, height);
    let widths = [
        Constraint::Length(4),
        Constraint::Length(5),
        Constraint::Length(9),
        Constraint::Length(8),
        Constraint::Length(9),
        Constraint::Length(9),
        Constraint::Length(13),
        Constraint::Min(5),
    ];
    let table = Table::new(rows, widths)
        .header(header)
        .block(theme.block("LOCKSTEP"))
        .column_spacing(1);
    let mut state = ratatui::widgets::TableState::new().with_offset(offset);
    frame.render_stateful_widget(table, area, &mut state);
}

fn render_latch(frame: &mut Frame<'_>, area: Rect, app: &App, theme: Theme) {
    let mut lines = Vec::new();
    match app.latch() {
        Some(latch) => {
            lines.push(Line::from(format!(
                "pair {}  kind {}",
                latch.index,
                mismatch_label(latch.kind)
            )));
            lines.push(Line::from(format!(
                "golden   {}",
                record_text(&latch.expected)
            )));
            lines.push(Line::from(format!(
                "observed {}",
                record_text(&latch.observed)
            )));
        }
        None => lines.push(Line::from("no mismatch latched")),
    }
    if let Some(length) = app.length() {
        lines.push(Line::from(format!("length: {}", length_label(&length))));
    }
    if let Some(message) = app.message() {
        lines.push(Line::from(format!("message: {message}")));
    }
    let paragraph = Paragraph::new(lines)
        .block(theme.block("LATCH"))
        .wrap(Wrap { trim: true });
    frame.render_widget(paragraph, area);
}

fn source_line(source: &crate::model::SourceHealth) -> Line<'static> {
    let state = match &source.state {
        SourceState::Error(message) => format!("error: {message}"),
        other => other.label().to_owned(),
    };
    Line::from(format!(
        "{} records={} malformed={} state={}",
        source.name, source.records, source.malformed, state
    ))
}

fn render_health(frame: &mut Frame<'_>, area: Rect, app: &App, theme: Theme) {
    let mut lines: Vec<Line<'_>> = app.sources().iter().map(source_line).collect();
    if lines.is_empty() {
        lines.push(Line::from("no sources configured"));
    }
    let paragraph = Paragraph::new(lines)
        .block(theme.block("SOURCE HEALTH"))
        .wrap(Wrap { trim: true });
    frame.render_widget(paragraph, area);
}

fn render_bottom(frame: &mut Frame<'_>, area: Rect, app: &App, theme: Theme) {
    let chunks = Layout::vertical([Constraint::Length(1), Constraint::Min(1)]).split(area);
    let [tabs_area, content] = chunks.as_ref() else {
        return;
    };
    let selected = match app.tab() {
        Tab::Acvp => 0,
        Tab::Summary => 1,
    };
    let titles = [Tab::Acvp.label(), Tab::Summary.label()];
    let tabs = Tabs::new(titles)
        .select(selected)
        .highlight_style(theme.accent());
    frame.render_widget(tabs, *tabs_area);
    match app.tab() {
        Tab::Acvp => render_acvp(frame, *content, app, theme),
        Tab::Summary => render_summary(frame, *content, app, theme),
    }
}

fn render_acvp(frame: &mut Frame<'_>, area: Rect, app: &App, theme: Theme) {
    let reports = app.acvp_reports();
    let mut lines: Vec<Line<'_>> = Vec::new();
    if reports.is_empty() {
        lines.push(Line::from("no ACVP input (pass --acvp FILE)"));
        lines.push(Line::from(
            "the tab stays empty rather than guessing a result",
        ));
    }
    for summary in reports {
        lines.push(Line::from(format!("file: {}", summary.file)));
        lines.push(Line::from(format!(
            "  algorithm: {}  groups: {}  cases: {}  pass: {}  fail: {}  unsupported: {}  errors: {}",
            summary.algorithm,
            summary.groups,
            summary.cases,
            summary.passed,
            summary.failed,
            summary.unsupported,
            summary.errors
        )));
    }
    if reports.len() > 1 {
        let totals = acvp_totals(reports);
        lines.push(Line::from(format!(
            "TOTAL files: {}  groups: {}  cases: {}  pass: {}  fail: {}  unsupported: {}  errors: {}",
            totals.files,
            totals.groups,
            totals.cases,
            totals.passed,
            totals.failed,
            totals.unsupported,
            totals.errors
        )));
    }
    let offset = u16::try_from(app.acvp_scroll()).unwrap_or(u16::MAX);
    frame.render_widget(
        Paragraph::new(lines)
            .block(theme.block("ACVP SUMMARY"))
            .scroll((offset, 0)),
        area,
    );
}

fn render_summary(frame: &mut Frame<'_>, area: Rect, app: &App, theme: Theme) {
    let counters = app.counters();
    let lines = vec![
        Line::from(format!(
            "run: {}  status: {}",
            app.run_word(),
            app.status_word()
        )),
        Line::from(format!(
            "pairs: {}  matches: {}  mismatches: {}  dropped rows: {}",
            counters.pairs, counters.matches, counters.mismatches, counters.dropped_rows
        )),
        Line::from(format!(
            "records: {}  malformed: {}  seq gaps: {}  regressions: {}  unknown kinds: {}",
            counters.records,
            counters.malformed,
            counters.seq_gaps,
            counters.seq_regressions,
            counters.unknown_kinds
        )),
        Line::from(format!(
            "transcript: {}  filter: {}  selected: {}",
            transcript_word(app.transcript()),
            app.filter().label(),
            app.selected()
                .map_or_else(|| "-".to_owned(), |value| value.to_string())
        )),
        Line::from("export: press e to write pqverify-console-export.json".to_owned()),
        Line::from(format!(
            "last export: {}",
            app.last_export().unwrap_or("none")
        )),
        Line::from(format!("message: {}", app.message().unwrap_or("none"))),
    ];
    frame.render_widget(
        Paragraph::new(lines).block(theme.block("SUMMARY / EXPORT")),
        area,
    );
}

fn render_footer(frame: &mut Frame<'_>, area: Rect, app: &App, theme: Theme) {
    let filter = match app.filter() {
        Filter::All => String::new(),
        filter => format!(" [{}]", filter.label()),
    };
    let hint = match app.filter_input() {
        Some(buffer) => format!("filter> {buffer}_  (enter apply, esc cancel)"),
        None => {
            let acvp = match app.tab() {
                Tab::Acvp => "  [/] acvp",
                Tab::Summary => "",
            };
            format!(
                "q quit  space pause  s step  f filter  m mismatch  e export  ? help  pgup/pgdn scroll{acvp}{filter}"
            )
        }
    };
    frame.render_widget(Paragraph::new(hint).style(theme.muted()), area);
}

fn render_help(frame: &mut Frame<'_>, area: Rect, theme: Theme) {
    let width = area.width.saturating_sub(2).min(62);
    let height = area.height.saturating_sub(2).min(14);
    let horizontal = Layout::horizontal([
        Constraint::Fill(1),
        Constraint::Length(width),
        Constraint::Fill(1),
    ])
    .split(area);
    let Some(middle) = horizontal.get(1).copied() else {
        return;
    };
    let vertical = Layout::vertical([
        Constraint::Fill(1),
        Constraint::Length(height),
        Constraint::Fill(1),
    ])
    .split(middle);
    let Some(popup) = vertical.get(1).copied() else {
        return;
    };
    frame.render_widget(Clear, popup);
    let lines = vec![
        Line::from("q          quit"),
        Line::from("space      pause / resume"),
        Line::from("s          step one queued pair while paused"),
        Line::from("f          filter prompt: all | stage:N | kind:NAME"),
        Line::from("m          jump to the first mismatch"),
        Line::from("e          export JSON (pqverify-console-export.json)"),
        Line::from("tab        switch ACVP / summary"),
        Line::from("up / down  move selection"),
        Line::from("pgup/pgdn  scroll the lockstep table"),
        Line::from("[ / ]      scroll the ACVP tab"),
        Line::from("home / end scroll to the first / last row"),
        Line::from("?          close this help"),
    ];
    let paragraph = Paragraph::new(lines)
        .block(theme.block("HELP"))
        .wrap(Wrap { trim: true });
    frame.render_widget(paragraph, popup);
}
