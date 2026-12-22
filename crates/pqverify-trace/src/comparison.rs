//! Golden-vs-observed record comparison with first-mismatch latching.
//!
//! A [`TraceComparator`] consumes lockstep `(expected, observed)` record pairs.
//! Metadata fields are compared directly and digest fields through
//! [`subtle::ConstantTimeEq`] via [`pqverify_core::Digest`]. The first mismatch
//! is latched with its pair index and never overwritten, while every observed
//! record is absorbed into the comparator transcript.

use pqverify_core::Digest;

use crate::error::TraceError;
use crate::record::TraceRecord;
use crate::transcript::TraceTranscript;

/// First differing field between a golden and an observed record.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MismatchKind {
    /// The stage identifiers differ.
    Stage = 1,
    /// The sequence numbers differ.
    Sequence = 2,
    /// The record kinds differ.
    Kind = 3,
    /// The checkpoint digests differ.
    Digest = 4,
}

/// Result of comparing one golden/observed record pair.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PairOutcome {
    /// Stage, sequence, kind, and digest all agree.
    Match,
    /// The first differing field is reported.
    Mismatch(MismatchKind),
}

impl PairOutcome {
    /// Returns `true` when the pair matched.
    #[must_use]
    pub const fn is_match(self) -> bool {
        matches!(self, Self::Match)
    }
}

/// First mismatching record pair in a comparison.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FirstMismatch {
    index: u64,
    kind: MismatchKind,
    expected: TraceRecord,
    observed: TraceRecord,
}

impl FirstMismatch {
    /// Returns the zero-based pair index of the first mismatch.
    #[must_use]
    pub const fn index(&self) -> u64 {
        self.index
    }

    /// Returns the first differing field.
    #[must_use]
    pub const fn kind(&self) -> MismatchKind {
        self.kind
    }

    /// Returns the expected golden record.
    #[must_use]
    pub const fn expected(&self) -> TraceRecord {
        self.expected
    }

    /// Returns the observed record.
    #[must_use]
    pub const fn observed(&self) -> TraceRecord {
        self.observed
    }
}

/// Final summary produced by [`TraceComparator::finish`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TraceSummary {
    compared: u64,
    first_mismatch: Option<FirstMismatch>,
    transcript_digest: Digest,
}

impl TraceSummary {
    /// Returns the number of record pairs consumed.
    #[must_use]
    pub const fn compared(&self) -> u64 {
        self.compared
    }

    /// Returns the first mismatch, or `None` when every pair matched.
    #[must_use]
    pub const fn first_mismatch(&self) -> Option<FirstMismatch> {
        self.first_mismatch
    }

    /// Returns `true` when every consumed pair matched.
    #[must_use]
    pub const fn is_match(&self) -> bool {
        self.first_mismatch.is_none()
    }

    /// Returns the transcript digest over all observed records.
    #[must_use]
    pub const fn transcript_digest(&self) -> Digest {
        self.transcript_digest
    }
}

/// Compares two records, returning the first differing field.
///
/// Digest equality is evaluated unconditionally through
/// [`pqverify_core::Digest`]'s constant-time comparison before metadata is
/// tested.
#[must_use]
pub fn compare_records(expected: &TraceRecord, observed: &TraceRecord) -> Option<MismatchKind> {
    let digests_match = expected.digest().ct_eq(&observed.digest());
    if expected.stage() != observed.stage() {
        return Some(MismatchKind::Stage);
    }
    if expected.sequence() != observed.sequence() {
        return Some(MismatchKind::Sequence);
    }
    if expected.kind() != observed.kind() {
        return Some(MismatchKind::Kind);
    }
    if bool::from(digests_match) {
        None
    } else {
        Some(MismatchKind::Digest)
    }
}

/// Lockstep golden-vs-observed record comparator.
#[derive(Clone, Debug)]
pub struct TraceComparator {
    compared: u64,
    first_mismatch: Option<FirstMismatch>,
    transcript: TraceTranscript,
}

impl TraceComparator {
    /// Creates an empty comparator.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            compared: 0,
            first_mismatch: None,
            transcript: TraceTranscript::new(),
        }
    }

    /// Returns the number of record pairs consumed so far.
    #[must_use]
    pub const fn compared(&self) -> u64 {
        self.compared
    }

    /// Returns the first mismatch observed so far.
    #[must_use]
    pub const fn first_mismatch(&self) -> Option<FirstMismatch> {
        self.first_mismatch
    }

    /// Returns the transcript digest over all observed records so far.
    #[must_use]
    pub const fn transcript_digest(&self) -> Digest {
        self.transcript.digest()
    }

    /// Consumes one golden/observed record pair.
    ///
    /// The observed record is absorbed into the transcript. A mismatch is
    /// latched only when no earlier mismatch exists.
    ///
    /// # Errors
    ///
    /// Returns [`TraceError::RecordCountOverflow`] when a counter would
    /// overflow.
    pub fn observe(
        &mut self,
        expected: TraceRecord,
        observed: TraceRecord,
    ) -> Result<PairOutcome, TraceError> {
        let index = self.compared;
        let next_compared = index
            .checked_add(1)
            .ok_or(TraceError::RecordCountOverflow)?;
        let mismatch = compare_records(&expected, &observed);
        self.transcript.absorb(&observed)?;
        self.compared = next_compared;
        match mismatch {
            Some(kind) => {
                if self.first_mismatch.is_none() {
                    self.first_mismatch = Some(FirstMismatch {
                        index,
                        kind,
                        expected,
                        observed,
                    });
                }
                Ok(PairOutcome::Mismatch(kind))
            }
            None => Ok(PairOutcome::Match),
        }
    }

    /// Finalizes the comparator and returns its summary.
    #[must_use]
    pub fn finish(self) -> TraceSummary {
        TraceSummary {
            compared: self.compared,
            first_mismatch: self.first_mismatch,
            transcript_digest: self.transcript.digest(),
        }
    }
}

impl Default for TraceComparator {
    fn default() -> Self {
        Self::new()
    }
}
