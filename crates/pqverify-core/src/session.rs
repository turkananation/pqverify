//! Golden-trace checkpoint comparison and first-mismatch capture.
//!
//! A [`TraceSession`] consumes lockstep `(expected, observed)` checkpoint pairs.
//! Metadata fields are compared directly and digest fields are compared through
//! [`subtle::ConstantTimeEq`]. The first mismatch is latched with its pair index
//! and never overwritten; every accepted pair frames and absorbs the observed
//! checkpoint into the session transcript.

use pqverify_primitives::{Error, ErrorCode, Result};

use crate::digest::Digest;
use crate::transcript::Transcript;

const DETAIL_SESSION_FINISHED: u32 = 0x0301;
const DETAIL_PAIR_COUNT_OVERFLOW: u32 = 0x0302;

/// First differing field between a golden and an observed checkpoint.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MismatchKind {
    /// The stage identifiers differ.
    Stage = 1,
    /// The sequence numbers differ.
    Sequence = 2,
    /// The checkpoint digests differ.
    Digest = 3,
}

/// A checkpoint emitted by the golden model or captured from RTL.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Checkpoint {
    stage: u16,
    sequence: u32,
    digest: Digest,
}

impl Checkpoint {
    /// Creates a checkpoint from its stage, sequence, and digest.
    #[must_use]
    pub const fn new(stage: u16, sequence: u32, digest: Digest) -> Self {
        Self {
            stage,
            sequence,
            digest,
        }
    }

    /// Returns the checkpoint stage identifier.
    #[must_use]
    pub const fn stage(&self) -> u16 {
        self.stage
    }

    /// Returns the checkpoint sequence number.
    #[must_use]
    pub const fn sequence(&self) -> u32 {
        self.sequence
    }

    /// Returns the checkpoint digest.
    #[must_use]
    pub const fn digest(&self) -> Digest {
        self.digest
    }
}

/// Result of comparing one golden/observed checkpoint pair.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PairOutcome {
    /// Stage, sequence, and digest all agree.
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

/// First mismatching checkpoint pair in a session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FirstMismatch {
    index: u32,
    kind: MismatchKind,
    expected: Checkpoint,
    observed: Checkpoint,
}

impl FirstMismatch {
    /// Returns the zero-based pair index of the first mismatch.
    #[must_use]
    pub const fn index(&self) -> u32 {
        self.index
    }

    /// Returns the first differing field.
    #[must_use]
    pub const fn kind(&self) -> MismatchKind {
        self.kind
    }

    /// Returns the expected golden checkpoint.
    #[must_use]
    pub const fn expected(&self) -> Checkpoint {
        self.expected
    }

    /// Returns the observed checkpoint.
    #[must_use]
    pub const fn observed(&self) -> Checkpoint {
        self.observed
    }
}

/// Final session summary produced by [`TraceSession::finish`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SessionSummary {
    pairs: u32,
    first_mismatch: Option<FirstMismatch>,
    transcript_digest: Digest,
}

impl SessionSummary {
    /// Returns the number of checkpoint pairs consumed.
    #[must_use]
    pub const fn pair_count(&self) -> u32 {
        self.pairs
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

    /// Returns the transcript digest over all observed checkpoints.
    #[must_use]
    pub const fn transcript_digest(&self) -> Digest {
        self.transcript_digest
    }
}

/// Compares two checkpoints, returning the first differing field.
///
/// Digest equality is evaluated unconditionally through
/// [`subtle::ConstantTimeEq`] before metadata is tested.
#[must_use]
pub fn compare_checkpoints(expected: &Checkpoint, observed: &Checkpoint) -> Option<MismatchKind> {
    let digests_match = expected.digest.ct_eq(&observed.digest);
    if expected.stage != observed.stage {
        return Some(MismatchKind::Stage);
    }
    if expected.sequence != observed.sequence {
        return Some(MismatchKind::Sequence);
    }
    if bool::from(digests_match) {
        None
    } else {
        Some(MismatchKind::Digest)
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) struct MismatchLatch {
    first: Option<FirstMismatch>,
}

impl MismatchLatch {
    pub(crate) const fn new() -> Self {
        Self { first: None }
    }

    pub(crate) const fn first(&self) -> Option<FirstMismatch> {
        self.first
    }

    pub(crate) fn observe(
        &mut self,
        index: u32,
        kind: MismatchKind,
        expected: Checkpoint,
        observed: Checkpoint,
    ) {
        if self.first.is_none() {
            self.first = Some(FirstMismatch {
                index,
                kind,
                expected,
                observed,
            });
        }
    }
}

/// Lockstep golden-vs-observed trace session.
pub struct TraceSession {
    pairs: u32,
    finished: bool,
    latch: MismatchLatch,
    transcript: Transcript,
}

impl TraceSession {
    /// Creates an empty running session.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            pairs: 0,
            finished: false,
            latch: MismatchLatch::new(),
            transcript: Transcript::new(),
        }
    }

    /// Returns the number of checkpoint pairs consumed so far.
    #[must_use]
    pub const fn pair_count(&self) -> u32 {
        self.pairs
    }

    /// Returns `true` after [`Self::finish`] has been called.
    #[must_use]
    pub const fn is_finished(&self) -> bool {
        self.finished
    }

    /// Returns the first mismatch observed so far.
    #[must_use]
    pub const fn first_mismatch(&self) -> Option<FirstMismatch> {
        self.latch.first()
    }

    /// Returns the transcript digest over all observed checkpoints so far.
    #[must_use]
    pub const fn transcript_digest(&self) -> Digest {
        self.transcript.digest()
    }

    /// Consumes one golden/observed checkpoint pair.
    ///
    /// The observed checkpoint is framed into the transcript using its stage,
    /// sequence, and 32-byte digest as payload. Pushing after [`Self::finish`]
    /// returns [`ErrorCode::InvalidState`].
    pub fn push(&mut self, expected: Checkpoint, observed: Checkpoint) -> Result<PairOutcome> {
        if self.finished {
            return Err(Error::invalid_state(DETAIL_SESSION_FINISHED));
        }
        let index = self.pairs;
        let next_pairs = index
            .checked_add(1)
            .ok_or_else(|| Error::new(ErrorCode::Overflow, DETAIL_PAIR_COUNT_OVERFLOW))?;
        let mismatch = compare_checkpoints(&expected, &observed);
        self.transcript.append(
            observed.stage(),
            observed.sequence(),
            observed.digest().as_bytes(),
        )?;
        self.pairs = next_pairs;
        match mismatch {
            Some(kind) => {
                self.latch.observe(index, kind, expected, observed);
                Ok(PairOutcome::Mismatch(kind))
            }
            None => Ok(PairOutcome::Match),
        }
    }

    /// Finalizes the session and returns its summary.
    pub fn finish(&mut self) -> Result<SessionSummary> {
        if self.finished {
            return Err(Error::invalid_state(DETAIL_SESSION_FINISHED));
        }
        self.finished = true;
        Ok(SessionSummary {
            pairs: self.pairs,
            first_mismatch: self.latch.first(),
            transcript_digest: self.transcript.digest(),
        })
    }
}

impl Default for TraceSession {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Checkpoint, FirstMismatch, MismatchKind, PairOutcome, TraceSession, compare_checkpoints,
    };
    use crate::digest::{DIGEST_BYTES, Digest};
    use crate::transcript::Transcript;
    use pqverify_primitives::{ErrorCode, Result};

    fn checkpoint(stage: u16, sequence: u32, byte: u8) -> Checkpoint {
        Checkpoint::new(stage, sequence, Digest::from_bytes([byte; DIGEST_BYTES]))
    }

    #[test]
    fn matching_pair_updates_transcript_and_summary() -> Result<()> {
        let pair = checkpoint(2, 5, 0x11);
        let mut session = TraceSession::new();
        assert!(session.push(pair, pair)?.is_match());
        assert_eq!(session.pair_count(), 1);

        let summary = session.finish()?;
        assert_eq!(summary.pair_count(), 1);
        assert!(summary.is_match());
        assert_eq!(summary.first_mismatch(), None);

        let mut reference = Transcript::new();
        let expected_digest =
            reference.append(pair.stage(), pair.sequence(), pair.digest().as_bytes())?;
        assert!(bool::from(
            summary.transcript_digest().ct_eq(&expected_digest)
        ));
        Ok(())
    }

    #[test]
    fn compare_reports_first_differing_field() {
        let base = checkpoint(1, 2, 0x22);

        let stage = checkpoint(9, 2, 0x22);
        assert_eq!(
            compare_checkpoints(&base, &stage),
            Some(MismatchKind::Stage)
        );

        let sequence = checkpoint(1, 9, 0x22);
        assert_eq!(
            compare_checkpoints(&base, &sequence),
            Some(MismatchKind::Sequence)
        );

        let digest = checkpoint(1, 2, 0x23);
        assert_eq!(
            compare_checkpoints(&base, &digest),
            Some(MismatchKind::Digest)
        );

        assert_eq!(compare_checkpoints(&base, &base), None);
    }

    #[test]
    fn first_mismatch_is_latched_and_transcript_covers_all_pairs() -> Result<()> {
        let first_expected = checkpoint(1, 1, 0x30);
        let first_observed = checkpoint(1, 1, 0x31);
        let matching = checkpoint(2, 2, 0x40);
        let later_observed = checkpoint(2, 2, 0x41);

        let mut session = TraceSession::new();
        assert_eq!(
            session.push(first_expected, first_observed)?,
            PairOutcome::Mismatch(MismatchKind::Digest)
        );
        assert!(session.push(matching, matching)?.is_match());
        assert_eq!(
            session.push(matching, later_observed)?,
            PairOutcome::Mismatch(MismatchKind::Digest)
        );

        let summary = session.finish()?;
        assert_eq!(summary.pair_count(), 3);
        assert!(!summary.is_match());
        assert_eq!(
            summary.first_mismatch(),
            Some(FirstMismatch {
                index: 0,
                kind: MismatchKind::Digest,
                expected: first_expected,
                observed: first_observed,
            })
        );

        let mut reference = Transcript::new();
        for observed in [first_observed, matching, later_observed] {
            let _ = reference.append(
                observed.stage(),
                observed.sequence(),
                observed.digest().as_bytes(),
            )?;
        }
        assert!(bool::from(
            summary.transcript_digest().ct_eq(&reference.digest())
        ));
        Ok(())
    }

    #[test]
    fn finish_is_guarded_and_blocks_further_pushes() -> Result<()> {
        let mut session = TraceSession::new();
        let pair = checkpoint(1, 1, 0x55);
        let _ = session.push(pair, pair)?;
        let _ = session.finish()?;
        assert!(session.is_finished());

        assert!(matches!(
            session.push(pair, pair),
            Err(error) if error.code() == ErrorCode::InvalidState
        ));
        assert!(matches!(
            session.finish(),
            Err(error) if error.code() == ErrorCode::InvalidState
        ));
        Ok(())
    }
}
