//! Data model shared by the reducer, renderers, and readers.

use std::fmt::Write as _;

use pqverify_cosim::LengthMismatch;
use pqverify_trace::{Digest, FirstMismatch, MismatchKind, PairOutcome, TraceRecord};

/// Outcome of one lockstep row.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RowOutcome {
    /// Golden and observed records agree on every field.
    Match,
    /// The first differing field is reported.
    Mismatch(MismatchKind),
    /// A single-source trace record was recorded without a peer.
    Recorded,
    /// A trace envelope carried a kind this console does not interpret.
    UnknownKind,
}

impl RowOutcome {
    /// Returns the short lowercase label used in tables and exports.
    #[must_use]
    pub fn label(self) -> String {
        match self {
            Self::Match => "match".to_owned(),
            Self::Mismatch(kind) => format!("mismatch:{}", mismatch_label(kind)),
            Self::Recorded => "recorded".to_owned(),
            Self::UnknownKind => "unknown".to_owned(),
        }
    }

    /// Returns `true` for both mismatch variants.
    #[must_use]
    pub const fn is_mismatch(self) -> bool {
        matches!(self, Self::Mismatch(_))
    }
}

impl From<PairOutcome> for RowOutcome {
    fn from(outcome: PairOutcome) -> Self {
        match outcome {
            PairOutcome::Match => Self::Match,
            PairOutcome::Mismatch(kind) => Self::Mismatch(kind),
        }
    }
}

/// One row of the lockstep table.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Row {
    /// Zero-based pair or record index.
    pub index: u64,
    /// Golden-side record when present.
    pub golden: Option<TraceRecord>,
    /// Observed-side record when present.
    pub observed: Option<TraceRecord>,
    /// Comparison outcome.
    pub outcome: RowOutcome,
    /// Optional `pqtrace` kind label for non-checkpoint envelopes.
    pub label: Option<String>,
}

impl Row {
    /// Creates a lockstep pair row.
    #[must_use]
    pub fn pair(
        index: u64,
        golden: TraceRecord,
        observed: TraceRecord,
        outcome: RowOutcome,
    ) -> Self {
        Self {
            index,
            golden: Some(golden),
            observed: Some(observed),
            outcome,
            label: None,
        }
    }

    /// Creates a single-source trace row.
    #[must_use]
    pub fn trace(
        index: u64,
        record: Option<TraceRecord>,
        outcome: RowOutcome,
        label: &str,
    ) -> Self {
        Self {
            index,
            golden: record,
            observed: None,
            outcome,
            label: Some(label.to_owned()),
        }
    }

    /// Returns the stage from whichever side is present.
    #[must_use]
    pub fn stage(&self) -> Option<u16> {
        self.golden.or(self.observed).map(|record| record.stage())
    }

    /// Returns the sequence from whichever side is present.
    #[must_use]
    pub fn sequence(&self) -> Option<u32> {
        self.golden
            .or(self.observed)
            .map(|record| record.sequence())
    }

    /// Returns the record kind from whichever side is present.
    #[must_use]
    pub fn record_kind(&self) -> Option<u8> {
        self.golden.or(self.observed).map(|record| record.kind())
    }

    /// Returns `true` when the row is a mismatch.
    #[must_use]
    pub const fn is_mismatch(&self) -> bool {
        self.outcome.is_mismatch()
    }
}

/// The latched first mismatch, kept forever once set.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Latch {
    /// Zero-based pair index.
    pub index: u64,
    /// First differing field.
    pub kind: MismatchKind,
    /// Golden record.
    pub expected: TraceRecord,
    /// Observed record.
    pub observed: TraceRecord,
}

impl Latch {
    /// Creates a latch from a comparator mismatch.
    #[must_use]
    pub const fn from_mismatch(mismatch: FirstMismatch) -> Self {
        Self {
            index: mismatch.index(),
            kind: mismatch.kind(),
            expected: mismatch.expected(),
            observed: mismatch.observed(),
        }
    }
}

/// Health of one input source.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceHealth {
    /// Short source name (`golden`, `observed`, `trace`, `acvp`).
    pub name: String,
    /// Records accepted.
    pub records: u64,
    /// Malformed lines or envelopes rejected.
    pub malformed: u64,
    /// Current lifecycle state.
    pub state: SourceState,
}

/// Lifecycle of one input source.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SourceState {
    /// Still reading.
    Open,
    /// End of input reached.
    Eof,
    /// The source failed with this message.
    Error(String),
    /// Configured but not started.
    Idle,
}

impl SourceState {
    /// Returns the lowercase state word.
    #[must_use]
    pub fn label(&self) -> &str {
        match self {
            Self::Open => "open",
            Self::Eof => "eof",
            Self::Error(_) => "error",
            Self::Idle => "idle",
        }
    }
}

/// ACVP run summary shown in the ACVP tab.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AcvpSummary {
    /// Vector file path.
    pub file: String,
    /// Algorithm family label.
    pub algorithm: String,
    /// Number of test groups.
    pub groups: usize,
    /// Number of test cases.
    pub cases: usize,
    /// Passing cases.
    pub passed: usize,
    /// Failing cases.
    pub failed: usize,
    /// Cases with no supported adapter.
    pub unsupported: usize,
    /// Cases with typed errors.
    pub errors: usize,
}

impl AcvpSummary {
    /// Returns `true` when any case failed or errored.
    #[must_use]
    pub const fn is_failure(&self) -> bool {
        self.failed > 0 || self.errors > 0
    }
}

/// Aggregate over every ACVP report in one run.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AcvpTotals {
    /// Number of vector files.
    pub files: usize,
    /// Number of test groups.
    pub groups: usize,
    /// Number of test cases.
    pub cases: usize,
    /// Passing cases.
    pub passed: usize,
    /// Failing cases.
    pub failed: usize,
    /// Cases with no supported adapter.
    pub unsupported: usize,
    /// Cases with typed errors.
    pub errors: usize,
}

impl AcvpTotals {
    /// Returns `true` when any case failed or errored.
    #[must_use]
    pub const fn is_failure(&self) -> bool {
        self.failed > 0 || self.errors > 0
    }
}

/// Sums per-file ACVP reports.
#[must_use]
pub fn acvp_totals(reports: &[AcvpSummary]) -> AcvpTotals {
    let mut totals = AcvpTotals {
        files: reports.len(),
        ..AcvpTotals::default()
    };
    for report in reports {
        totals.groups = totals.groups.saturating_add(report.groups);
        totals.cases = totals.cases.saturating_add(report.cases);
        totals.passed = totals.passed.saturating_add(report.passed);
        totals.failed = totals.failed.saturating_add(report.failed);
        totals.unsupported = totals.unsupported.saturating_add(report.unsupported);
        totals.errors = totals.errors.saturating_add(report.errors);
    }
    totals
}

/// Whole-run counters. These are never dropped under backpressure.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Counters {
    /// Lockstep pairs compared.
    pub pairs: u64,
    /// Matching pairs.
    pub matches: u64,
    /// Mismatching pairs.
    pub mismatches: u64,
    /// Single-source records read.
    pub records: u64,
    /// Malformed lines or envelopes.
    pub malformed: u64,
    /// Rows dropped by the bounded channel.
    pub dropped_rows: u64,
    /// Sequence gaps surfaced.
    pub seq_gaps: u64,
    /// Sequence regressions surfaced.
    pub seq_regressions: u64,
    /// Unknown `pqtrace` kinds surfaced.
    pub unknown_kinds: u64,
}

/// Run lifecycle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RunState {
    /// No source configured.
    Empty,
    /// Sources are being read.
    Running,
    /// The operator paused display updates.
    Paused,
    /// Every source reached end of input.
    Finished,
    /// A source or the run failed.
    Failed,
}

impl RunState {
    /// Returns the uppercase state word.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Empty => "EMPTY",
            Self::Running => "RUNNING",
            Self::Paused => "PAUSED",
            Self::Finished => "FINISHED",
            Self::Failed => "FAILED",
        }
    }
}

/// Bottom tab selection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Tab {
    /// ACVP summary.
    Acvp,
    /// Run summary and export.
    Summary,
}

impl Tab {
    /// Returns the next tab in cycle order.
    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::Acvp => Self::Summary,
            Self::Summary => Self::Acvp,
        }
    }

    /// Returns the tab title.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Acvp => "ACVP",
            Self::Summary => "SUMMARY",
        }
    }
}

/// Display filter over lockstep rows.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum Filter {
    /// Every row.
    #[default]
    All,
    /// Rows whose stage equals the value.
    Stage(u16),
    /// Rows whose record kind or trace label equals the value.
    Kind(String),
}

impl Filter {
    /// Returns a human-readable label.
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::All => "all".to_owned(),
            Self::Stage(stage) => format!("stage:{stage}"),
            Self::Kind(kind) => format!("kind:{kind}"),
        }
    }

    /// Returns `true` when `row` passes the filter.
    #[must_use]
    pub fn matches(&self, row: &Row) -> bool {
        match self {
            Self::All => true,
            Self::Stage(stage) => row.stage() == Some(*stage),
            Self::Kind(kind) => {
                row.record_kind()
                    .is_some_and(|value| value.to_string() == *kind)
                    || row.label.as_deref() == Some(kind.as_str())
            }
        }
    }

    /// Parses `all`, `stage:N`, or `kind:NAME`.
    ///
    /// # Errors
    ///
    /// Returns a message describing the accepted forms.
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        if text.is_empty() || text.eq_ignore_ascii_case("all") {
            return Ok(Self::All);
        }
        if let Some(value) = text
            .strip_prefix("stage:")
            .or_else(|| text.strip_prefix("stage="))
        {
            let stage = value
                .parse::<u16>()
                .map_err(|_| format!("filter: stage must be 0..=65535, got {value}"))?;
            return Ok(Self::Stage(stage));
        }
        if let Some(value) = text
            .strip_prefix("kind:")
            .or_else(|| text.strip_prefix("kind="))
        {
            if value.is_empty() {
                return Err("filter: kind needs a value".to_owned());
            }
            return Ok(Self::Kind(value.to_owned()));
        }
        Err("filter: expected all, stage:N, or kind:NAME".to_owned())
    }
}

/// Returns the lowercase label for a mismatch kind.
#[must_use]
pub const fn mismatch_label(kind: MismatchKind) -> &'static str {
    match kind {
        MismatchKind::Stage => "stage",
        MismatchKind::Sequence => "sequence",
        MismatchKind::Kind => "kind",
        MismatchKind::Digest => "digest",
    }
}

/// Returns the direction and index of a length mismatch.
#[must_use]
pub fn length_label(mismatch: &LengthMismatch) -> String {
    match mismatch {
        LengthMismatch::GoldenExtra { index, .. } => {
            format!("golden has an extra record at pair {index}")
        }
        LengthMismatch::ObservedExtra { index, .. } => {
            format!("observed has an extra record at pair {index}")
        }
    }
}

/// Formats a record as `stage=.. seq=.. kind=.. digest=..`.
#[must_use]
pub fn record_text(record: &TraceRecord) -> String {
    format!(
        "stage={} seq={} kind={} digest={}",
        record.stage(),
        record.sequence(),
        record.kind(),
        hex_bytes(record.digest().as_bytes())
    )
}

/// Formats bytes as lowercase hex.
#[must_use]
pub fn hex_bytes(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// Formats a digest as lowercase hex.
#[must_use]
pub fn digest_text(digest: &Digest) -> String {
    hex_bytes(digest.as_bytes())
}
