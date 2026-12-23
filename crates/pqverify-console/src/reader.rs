//! Reader threads, the bounded ring channel, and authoritative shared state.
//!
//! The producer never waits for space: when the ring is full it drops the
//! oldest unpinned entry and keeps going. Rows carrying the first mismatch are
//! pinned, and counters plus the latch live in [`Shared`] rather than in the
//! channel, so backpressure can never lose them.

use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};

use pqverify_acvp::corpus::load_vector_set;
use pqverify_acvp::run_vector_set;
use pqverify_cosim::{
    LengthMismatch, PqTraceEvent, PqTraceFileError, PqTraceReader, TraceFileError,
    TraceSource as _, VerilatorTraceReader,
};
use pqverify_trace::{Digest, TraceComparator, TraceRecord};

use crate::cli::stdin_path;
use crate::event::Event;
use crate::model::{AcvpSummary, Counters, Latch, Row, RowOutcome, SourceHealth, SourceState};

/// Input files for one console run.
#[derive(Clone, Debug, Default)]
pub struct ReaderConfig {
    /// Golden-side Verilator trace file.
    pub golden: Option<PathBuf>,
    /// Observed-side Verilator trace file.
    pub observed: Option<PathBuf>,
    /// `pqtrace` v1 JSONL file.
    pub trace: Option<PathBuf>,
    /// ACVP/KAT vector-set JSON files.
    pub acvp: Vec<PathBuf>,
}

/// Point-in-time view of authoritative shared state.
#[derive(Clone, Debug, Default)]
pub struct SharedSnapshot {
    /// Whole-run counters.
    pub counters: Counters,
    /// First mismatch, never overwritten.
    pub latch: Option<Latch>,
    /// Length mismatch.
    pub length: Option<LengthMismatch>,
    /// Observed transcript digest.
    pub transcript: Option<Digest>,
    /// ACVP summaries, one per vector file.
    pub acvp: Vec<AcvpSummary>,
    /// Source health.
    pub sources: Vec<SourceHealth>,
    /// Every source reached end of input.
    pub finished: bool,
    /// Fatal error message.
    pub error: Option<String>,
}

#[derive(Debug, Default)]
struct SharedState {
    counters: Counters,
    latch: Option<Latch>,
    length: Option<LengthMismatch>,
    transcript: Option<Digest>,
    acvp: Vec<AcvpSummary>,
    sources: Vec<SourceHealth>,
    finished: bool,
    error: Option<String>,
}

/// State the reader updates and the UI reads without going through the ring.
#[derive(Debug, Default)]
pub struct Shared {
    state: Mutex<SharedState>,
}

impl Shared {
    /// Creates empty shared state.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a consistent snapshot.
    #[must_use]
    pub fn snapshot(&self) -> SharedSnapshot {
        self.with(|state| SharedSnapshot {
            counters: state.counters,
            latch: state.latch,
            length: state.length,
            transcript: state.transcript,
            acvp: state.acvp.clone(),
            sources: state.sources.clone(),
            finished: state.finished,
            error: state.error.clone(),
        })
    }

    fn with<R>(&self, update: impl FnOnce(&mut SharedState) -> R) -> R {
        let mut state = lock_or_recover(&self.state);
        update(&mut state)
    }
}

#[derive(Debug)]
struct Entry<T> {
    value: T,
    pinned: bool,
}

#[derive(Debug)]
struct RingInner<T> {
    queue: VecDeque<Entry<T>>,
    closed: bool,
}

/// Bounded multi-producer/single-consumer ring that drops the oldest
/// unpinned entry instead of blocking the producer.
#[derive(Debug)]
pub struct RingChannel<T> {
    inner: Mutex<RingInner<T>>,
    ready: Condvar,
    capacity: usize,
}

impl<T> RingChannel<T> {
    /// Creates a ring holding at most `capacity` entries (minimum one).
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: Mutex::new(RingInner {
                queue: VecDeque::new(),
                closed: false,
            }),
            ready: Condvar::new(),
            capacity: capacity.max(1),
        }
    }

    /// Pushes an entry without waiting for space.
    ///
    /// Returns `true` when an older entry was dropped. Pinned entries are
    /// never dropped: if every queued entry is pinned the new value is refused
    /// (authoritative latch and counters live in [`Shared`], not the ring).
    pub fn push(&self, value: T, pinned: bool) -> bool {
        let mut inner = lock_or_recover(&self.inner);
        if inner.closed {
            return false;
        }
        let mut dropped = false;
        if inner.queue.len() >= self.capacity {
            let Some(position) = inner.queue.iter().position(|entry| !entry.pinned) else {
                return false;
            };
            inner.queue.remove(position);
            dropped = true;
        }
        inner.queue.push_back(Entry { value, pinned });
        self.ready.notify_one();
        dropped
    }

    /// Blocks until an entry is available or the channel is closed and empty.
    pub fn pop(&self) -> Option<T> {
        let mut inner = lock_or_recover(&self.inner);
        loop {
            if let Some(entry) = inner.queue.pop_front() {
                return Some(entry.value);
            }
            if inner.closed {
                return None;
            }
            inner = self
                .ready
                .wait(inner)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Returns the next entry if one is queued.
    pub fn try_pop(&self) -> Option<T> {
        let mut inner = lock_or_recover(&self.inner);
        inner.queue.pop_front().map(|entry| entry.value)
    }

    /// Marks the channel closed and wakes every consumer.
    pub fn close(&self) {
        let mut inner = lock_or_recover(&self.inner);
        inner.closed = true;
        self.ready.notify_all();
    }

    /// Returns the configured capacity.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }
}

/// Running reader thread and its outputs.
#[derive(Debug)]
pub struct ReaderHandle {
    /// Row/event channel (shared with the reader thread).
    pub channel: Arc<RingChannel<Event>>,
    /// Authoritative shared state.
    pub shared: Arc<Shared>,
    /// Reader thread handle.
    pub thread: JoinHandle<()>,
}

/// Starts the reader thread for `config`.
#[must_use]
pub fn spawn_reader(config: ReaderConfig, capacity: usize) -> ReaderHandle {
    let channel = Arc::new(RingChannel::new(capacity));
    let shared = Arc::new(Shared::new());
    let thread_channel = Arc::clone(&channel);
    let thread_shared = Arc::clone(&shared);
    let thread = thread::spawn(move || run(&config, &thread_channel, &thread_shared));
    ReaderHandle {
        channel,
        shared,
        thread,
    }
}

fn run(config: &ReaderConfig, channel: &RingChannel<Event>, shared: &Shared) {
    match (&config.golden, &config.observed) {
        (Some(golden), Some(observed)) => compare_files(golden, observed, channel, shared),
        (Some(_), None) | (None, Some(_)) => {
            shared.with(|state| {
                state.error = Some("golden and observed must be supplied together".to_owned());
            });
        }
        (None, None) => {}
    }
    if let Some(trace) = &config.trace {
        read_trace(trace, channel, shared);
    }
    if !config.acvp.is_empty() {
        run_acvp(&config.acvp, channel, shared);
    }
    shared.with(|state| state.finished = true);
    push_event(channel, shared, Event::Finished, false);
    channel.close();
}

fn push_event(channel: &RingChannel<Event>, shared: &Shared, event: Event, pinned: bool) {
    if channel.push(event, pinned) {
        shared.with(|state| {
            state.counters.dropped_rows = state.counters.dropped_rows.saturating_add(1);
        });
    }
}

fn set_fatal(shared: &Shared, message: String) {
    shared.with(|state| state.error = Some(message));
}

fn source(name: &str) -> SourceHealth {
    SourceHealth {
        name: name.to_owned(),
        records: 0,
        malformed: 0,
        state: SourceState::Idle,
    }
}

fn update_source(shared: &Shared, name: &str, update: impl FnOnce(&mut SourceHealth)) {
    shared.with(|state| {
        if let Some(slot) = state.sources.iter_mut().find(|source| source.name == name) {
            update(slot);
        } else {
            let mut health = source(name);
            update(&mut health);
            state.sources.push(health);
        }
    });
}

fn bump_counters(shared: &Shared, update: impl FnOnce(&mut Counters)) {
    shared.with(|state| update(&mut state.counters));
}

enum SourceRead {
    Record(TraceRecord),
    End,
    Fatal,
}

fn next_source<R: BufRead>(
    reader: &mut VerilatorTraceReader<R>,
    name: &str,
    shared: &Shared,
) -> SourceRead {
    loop {
        match reader.next_record() {
            Ok(Some(record)) => {
                update_source(shared, name, |health| {
                    health.records = health.records.saturating_add(1);
                    health.state = SourceState::Open;
                });
                return SourceRead::Record(record);
            }
            Ok(None) => {
                update_source(shared, name, |health| health.state = SourceState::Eof);
                return SourceRead::End;
            }
            Err(TraceFileError::Malformed { .. }) => {
                update_source(shared, name, |health| {
                    health.malformed = health.malformed.saturating_add(1);
                });
                bump_counters(shared, |counters| {
                    counters.malformed = counters.malformed.saturating_add(1);
                });
            }
            Err(TraceFileError::Io(error)) => {
                let message = format!("{name} trace I/O error: {error}");
                update_source(shared, name, |health| {
                    health.state = SourceState::Error(message.clone());
                });
                set_fatal(shared, message);
                return SourceRead::Fatal;
            }
        }
    }
}

fn compare_files(
    golden_path: &Path,
    observed_path: &Path,
    channel: &RingChannel<Event>,
    shared: &Shared,
) {
    shared.with(|state| {
        state.sources.push(source("golden"));
        state.sources.push(source("observed"));
    });
    let golden_file = match open_source(golden_path) {
        Ok(file) => file,
        Err(error) => {
            let message = format!("cannot open {}: {error}", source_name(golden_path));
            update_source(shared, "golden", |health| {
                health.state = SourceState::Error(message.clone());
            });
            set_fatal(shared, message);
            return;
        }
    };
    let observed_file = match open_source(observed_path) {
        Ok(file) => file,
        Err(error) => {
            let message = format!("cannot open {}: {error}", source_name(observed_path));
            update_source(shared, "observed", |health| {
                health.state = SourceState::Error(message.clone());
            });
            set_fatal(shared, message);
            return;
        }
    };
    let mut golden = VerilatorTraceReader::new(golden_file);
    let mut observed = VerilatorTraceReader::new(observed_file);
    let mut comparator = TraceComparator::new();
    let mut index = 0_u64;
    loop {
        let expected = next_source(&mut golden, "golden", shared);
        let actual = next_source(&mut observed, "observed", shared);
        let (record, peer) = match (expected, actual) {
            (SourceRead::Record(expected), SourceRead::Record(actual)) => (expected, actual),
            (SourceRead::Fatal, _) | (_, SourceRead::Fatal) => return,
            (SourceRead::Record(record), SourceRead::End) => {
                record_length(
                    shared,
                    channel,
                    LengthMismatch::GoldenExtra { index, record },
                );
                break;
            }
            (SourceRead::End, SourceRead::Record(record)) => {
                record_length(
                    shared,
                    channel,
                    LengthMismatch::ObservedExtra { index, record },
                );
                break;
            }
            (SourceRead::End, SourceRead::End) => break,
        };
        let outcome = match comparator.observe(record, peer) {
            Ok(outcome) => outcome,
            Err(error) => {
                set_fatal(shared, format!("trace comparison failed: {error}"));
                return;
            }
        };
        let row = Row::pair(index, record, peer, RowOutcome::from(outcome));
        latch_row(shared, channel, &comparator, index, &row);
        bump_counters(shared, |counters| {
            counters.pairs = counters.pairs.saturating_add(1);
            if outcome.is_match() {
                counters.matches = counters.matches.saturating_add(1);
            } else {
                counters.mismatches = counters.mismatches.saturating_add(1);
            }
        });
        index = index.saturating_add(1);
    }
    shared.with(|state| state.transcript = Some(comparator.transcript_digest()));
}

fn latch_row(
    shared: &Shared,
    channel: &RingChannel<Event>,
    comparator: &TraceComparator,
    index: u64,
    row: &Row,
) {
    let Some(first) = comparator.first_mismatch() else {
        push_event(channel, shared, Event::Row(row.clone()), false);
        return;
    };
    if first.index() != index {
        push_event(channel, shared, Event::Row(row.clone()), false);
        return;
    }
    let latch = Latch::from_mismatch(first);
    let pinned = shared.with(|state| {
        if state.latch.is_none() {
            state.latch = Some(latch);
            true
        } else {
            false
        }
    });
    push_event(channel, shared, Event::Row(row.clone()), pinned);
    if pinned {
        push_event(channel, shared, Event::FirstMismatch(latch), true);
    }
}

fn record_length(shared: &Shared, channel: &RingChannel<Event>, mismatch: LengthMismatch) {
    shared.with(|state| state.length = Some(mismatch));
    push_event(channel, shared, Event::LengthMismatch(mismatch), true);
}

fn read_trace(path: &Path, channel: &RingChannel<Event>, shared: &Shared) {
    update_source(shared, "trace", |health| health.state = SourceState::Idle);
    let file = match open_source(path) {
        Ok(file) => file,
        Err(error) => {
            let message = format!("cannot open {}: {error}", source_name(path));
            update_source(shared, "trace", |health| {
                health.state = SourceState::Error(message.clone());
            });
            set_fatal(shared, message);
            return;
        }
    };
    let mut reader = PqTraceReader::new(file);
    let mut index = 0_u64;
    loop {
        match reader.next_event() {
            Ok(Some(PqTraceEvent::Envelope(envelope))) => {
                trace_envelope(&envelope, index, channel, shared);
                index = index.saturating_add(1);
            }
            Ok(Some(PqTraceEvent::SequenceGap {
                stream,
                expected,
                actual,
            })) => {
                bump_counters(shared, |counters| {
                    counters.seq_gaps = counters.seq_gaps.saturating_add(1);
                });
                push_event(
                    channel,
                    shared,
                    Event::SequenceGap {
                        stream,
                        expected,
                        actual,
                    },
                    false,
                );
            }
            Ok(Some(PqTraceEvent::SequenceRegression {
                stream,
                previous,
                actual,
            })) => {
                bump_counters(shared, |counters| {
                    counters.seq_regressions = counters.seq_regressions.saturating_add(1);
                });
                push_event(
                    channel,
                    shared,
                    Event::SequenceRegression {
                        stream,
                        previous,
                        actual,
                    },
                    false,
                );
            }
            Ok(None) => {
                update_source(shared, "trace", |health| health.state = SourceState::Eof);
                break;
            }
            Err(PqTraceFileError::Io(error)) => {
                let message = format!("trace I/O error: {error}");
                update_source(shared, "trace", |health| {
                    health.state = SourceState::Error(message.clone());
                });
                set_fatal(shared, message);
                break;
            }
            Err(_) => {
                update_source(shared, "trace", |health| {
                    health.malformed = health.malformed.saturating_add(1);
                });
                bump_counters(shared, |counters| {
                    counters.malformed = counters.malformed.saturating_add(1);
                });
            }
        }
    }
}

fn trace_envelope(
    envelope: &pqverify_cosim::Envelope,
    index: u64,
    channel: &RingChannel<Event>,
    shared: &Shared,
) {
    update_source(shared, "trace", |health| {
        health.records = health.records.saturating_add(1);
        health.state = SourceState::Open;
    });
    bump_counters(shared, |counters| {
        counters.records = counters.records.saturating_add(1);
        if !envelope.is_checkpoint() {
            counters.unknown_kinds = counters.unknown_kinds.saturating_add(1);
        }
    });
    let row = match envelope.checkpoint() {
        Some(record) => Row::trace(index, Some(record), RowOutcome::Recorded, envelope.kind()),
        None => Row::trace(index, None, RowOutcome::UnknownKind, envelope.kind()),
    };
    push_event(channel, shared, Event::Row(row), false);
}

fn run_acvp(paths: &[PathBuf], channel: &RingChannel<Event>, shared: &Shared) {
    update_source(shared, "acvp", |health| health.state = SourceState::Idle);
    let mut records = 0_u64;
    let mut last_error: Option<String> = None;
    for path in paths {
        let file = path.display().to_string();
        match load_vector_set(path) {
            Ok(set) => {
                let report = run_vector_set(&set);
                let summary = AcvpSummary {
                    file,
                    algorithm: set.algorithm().as_str().to_owned(),
                    groups: report.groups().len(),
                    cases: report.total(),
                    passed: report.passed(),
                    failed: report.failed(),
                    unsupported: report.unsupported(),
                    errors: report.errors(),
                };
                records = records.saturating_add(u64::try_from(summary.cases).unwrap_or(u64::MAX));
                update_source(shared, "acvp", |health| {
                    health.records = records;
                    health.state = SourceState::Open;
                });
                shared.with(|state| state.acvp.push(summary.clone()));
                push_event(channel, shared, Event::Acvp(summary), false);
            }
            Err(error) => {
                let message = format!("ACVP error in {file}: {error}");
                last_error = Some(message.clone());
                set_fatal(shared, message);
            }
        }
    }
    let state = match last_error {
        Some(message) => SourceState::Error(message),
        None => SourceState::Eof,
    };
    update_source(shared, "acvp", |health| {
        health.records = records;
        health.state = state;
    });
}

/// Opens a file path, or standard input when the path is `-`.
///
/// Named pipes work through the file path: opening blocks until a writer
/// connects and the reader then consumes lines incrementally.
fn open_source(path: &Path) -> io::Result<Box<dyn BufRead + Send>> {
    if path == stdin_path() {
        return Ok(Box::new(BufReader::new(io::stdin())));
    }
    File::open(path).map(|file| Box::new(BufReader::new(file)) as Box<dyn BufRead + Send>)
}

fn source_name(path: &Path) -> String {
    if path == stdin_path() {
        "<stdin>".to_owned()
    } else {
        path.display().to_string()
    }
}

fn lock_or_recover<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
