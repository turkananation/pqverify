//! C ABI value types, fixed constants, and compile-time layout assertions.

use pqverify_core::{Checkpoint, Digest, MismatchKind, PairOutcome, SessionSummary};
use pqverify_primitives::{Error, Result};

use crate::engine::Engine;

/// Number of bytes in a checkpoint digest.
pub const PQVERIFY_CHECKPOINT_DIGEST_BYTES: usize = 32;

/// Push outcome: golden and observed checkpoints match.
pub const PQVERIFY_OUTCOME_MATCH: u32 = 0;
/// Push outcome: stage differs.
pub const PQVERIFY_OUTCOME_STAGE: u32 = 1;
/// Push outcome: sequence differs.
pub const PQVERIFY_OUTCOME_SEQUENCE: u32 = 2;
/// Push outcome: digest differs.
pub const PQVERIFY_OUTCOME_DIGEST: u32 = 3;

/// Summary mismatch kind: no mismatch occurred.
pub const PQVERIFY_MISMATCH_NONE: u8 = 0;
/// Summary mismatch kind: stage differs.
pub const PQVERIFY_MISMATCH_STAGE: u8 = 1;
/// Summary mismatch kind: sequence differs.
pub const PQVERIFY_MISMATCH_SEQUENCE: u8 = 2;
/// Summary mismatch kind: digest differs.
pub const PQVERIFY_MISMATCH_DIGEST: u8 = 3;

const DETAIL_RESERVED_NONZERO: u32 = 0x0701;

/// C ABI checkpoint value.
///
/// `reserved0` must be zero. It is explicit padding in the wire contract so
/// offsets remain identical across C and Rust compilers.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PqverifyCheckpoint {
    /// Checkpoint stage identifier.
    pub stage: u16,
    /// Reserved explicit padding; must be zero.
    pub reserved0: u16,
    /// Checkpoint sequence number.
    pub sequence: u32,
    /// Checkpoint digest bytes.
    pub digest: [u8; PQVERIFY_CHECKPOINT_DIGEST_BYTES],
}

impl PqverifyCheckpoint {
    /// Converts a core checkpoint into its C ABI representation.
    #[must_use]
    pub fn from_core(checkpoint: Checkpoint) -> Self {
        Self {
            stage: checkpoint.stage(),
            reserved0: 0,
            sequence: checkpoint.sequence(),
            digest: *checkpoint.digest().as_bytes(),
        }
    }

    pub(crate) fn to_core(self) -> Result<Checkpoint> {
        if self.reserved0 != 0 {
            return Err(Error::invalid_argument(DETAIL_RESERVED_NONZERO));
        }
        Ok(Checkpoint::new(
            self.stage,
            self.sequence,
            Digest::from_bytes(self.digest),
        ))
    }
}

/// C ABI trace record accepted by `pqverify_engine_push_trace_record`.
///
/// It is the same record `pqverify-trace` encodes: stage, sequence, kind, and
/// a 32-byte digest. The core session compares stage, sequence, and digest;
/// `kind` is carried for the host and does not affect the comparison.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PqverifyTraceRecord {
    /// Record stage identifier.
    pub stage: u16,
    /// Reserved explicit padding; must be zero.
    pub reserved0: u16,
    /// Record sequence number.
    pub sequence: u32,
    /// Record kind.
    pub kind: u8,
    /// Reserved explicit padding; must be zero.
    pub reserved1: [u8; 3],
    /// Record digest bytes.
    pub digest: [u8; PQVERIFY_CHECKPOINT_DIGEST_BYTES],
}

impl PqverifyTraceRecord {
    pub(crate) fn to_core(self) -> Result<Checkpoint> {
        if self.reserved0 != 0 || self.reserved1 != [0_u8; 3] {
            return Err(Error::invalid_argument(DETAIL_RESERVED_NONZERO));
        }
        Ok(Checkpoint::new(
            self.stage,
            self.sequence,
            Digest::from_bytes(self.digest),
        ))
    }
}

/// Current first-mismatch state returned after a trace push.
///
/// This is a live view, not a final summary: it can be read after every
/// record and reflects the latch exactly as `pqverify_engine_finish` would
/// report it at that point.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PqverifyTraceState {
    /// Checkpoint pairs consumed so far.
    pub pair_count: u32,
    /// Non-zero when a mismatch was latched.
    pub has_mismatch: u8,
    /// One of the `PQVERIFY_MISMATCH_*` kind values.
    pub mismatch_kind: u8,
    /// Reserved explicit padding; always zero.
    pub reserved0: u16,
    /// Zero-based index of the first mismatch.
    pub mismatch_index: u32,
    /// Non-zero when one trace record is buffered awaiting its lockstep peer.
    pub pending: u8,
    /// Reserved explicit padding; always zero.
    pub reserved1: [u8; 3],
    /// Transcript digest over the observed side so far.
    pub transcript_digest: [u8; PQVERIFY_CHECKPOINT_DIGEST_BYTES],
}

impl PqverifyTraceState {
    pub(crate) fn from_engine(engine: &Engine) -> Self {
        let mut state = Self {
            pair_count: engine.pair_count(),
            has_mismatch: 0,
            mismatch_kind: PQVERIFY_MISMATCH_NONE,
            reserved0: 0,
            mismatch_index: 0,
            pending: u8::from(engine.pending()),
            reserved1: [0_u8; 3],
            transcript_digest: engine.digest().into_bytes(),
        };
        if let Some(first) = engine.first_mismatch() {
            state.has_mismatch = 1;
            state.mismatch_kind = mismatch_kind_code(first.kind());
            state.mismatch_index = first.index();
        }
        state
    }
}

/// C ABI session summary returned by `pqverify_engine_finish`.
///
/// When `has_mismatch` is zero, the mismatch fields are zeroed. Explicit
/// `reserved0` padding completes the four-byte boundary after the status bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PqverifySummary {
    /// Number of checkpoint pairs consumed.
    pub pair_count: u32,
    /// Non-zero when a mismatch was latched.
    pub has_mismatch: u8,
    /// One of the `PQVERIFY_MISMATCH_*` kind values.
    pub mismatch_kind: u8,
    /// Reserved explicit padding; always zero.
    pub reserved0: u16,
    /// Zero-based index of the first mismatch.
    pub mismatch_index: u32,
    /// Expected checkpoint stage of the first mismatch.
    pub expected_stage: u16,
    /// Observed checkpoint stage of the first mismatch.
    pub observed_stage: u16,
    /// Expected checkpoint sequence of the first mismatch.
    pub expected_sequence: u32,
    /// Observed checkpoint sequence of the first mismatch.
    pub observed_sequence: u32,
    /// Expected checkpoint digest of the first mismatch.
    pub expected_digest: [u8; PQVERIFY_CHECKPOINT_DIGEST_BYTES],
    /// Observed checkpoint digest of the first mismatch.
    pub observed_digest: [u8; PQVERIFY_CHECKPOINT_DIGEST_BYTES],
    /// Chained transcript digest over all observed checkpoints.
    pub transcript_digest: [u8; PQVERIFY_CHECKPOINT_DIGEST_BYTES],
}

impl PqverifySummary {
    pub(crate) fn from_summary(summary: &SessionSummary) -> Self {
        let mut output = Self {
            pair_count: summary.pair_count(),
            has_mismatch: 0,
            mismatch_kind: PQVERIFY_MISMATCH_NONE,
            reserved0: 0,
            mismatch_index: 0,
            expected_stage: 0,
            observed_stage: 0,
            expected_sequence: 0,
            observed_sequence: 0,
            expected_digest: [0_u8; PQVERIFY_CHECKPOINT_DIGEST_BYTES],
            observed_digest: [0_u8; PQVERIFY_CHECKPOINT_DIGEST_BYTES],
            transcript_digest: summary.transcript_digest().into_bytes(),
        };
        if let Some(first) = summary.first_mismatch() {
            output.has_mismatch = 1;
            output.mismatch_kind = mismatch_kind_code(first.kind());
            output.mismatch_index = first.index();
            output.expected_stage = first.expected().stage();
            output.observed_stage = first.observed().stage();
            output.expected_sequence = first.expected().sequence();
            output.observed_sequence = first.observed().sequence();
            output.expected_digest = *first.expected().digest().as_bytes();
            output.observed_digest = *first.observed().digest().as_bytes();
        }
        output
    }
}

pub(crate) const fn outcome_code(outcome: PairOutcome) -> u32 {
    match outcome {
        PairOutcome::Match => PQVERIFY_OUTCOME_MATCH,
        PairOutcome::Mismatch(MismatchKind::Stage) => PQVERIFY_OUTCOME_STAGE,
        PairOutcome::Mismatch(MismatchKind::Sequence) => PQVERIFY_OUTCOME_SEQUENCE,
        PairOutcome::Mismatch(MismatchKind::Digest) => PQVERIFY_OUTCOME_DIGEST,
    }
}

const fn mismatch_kind_code(kind: MismatchKind) -> u8 {
    match kind {
        MismatchKind::Stage => PQVERIFY_MISMATCH_STAGE,
        MismatchKind::Sequence => PQVERIFY_MISMATCH_SEQUENCE,
        MismatchKind::Digest => PQVERIFY_MISMATCH_DIGEST,
    }
}

const _: () = {
    assert!(core::mem::size_of::<PqverifyCheckpoint>() == 40);
    assert!(core::mem::align_of::<PqverifyCheckpoint>() == 4);
    assert!(core::mem::offset_of!(PqverifyCheckpoint, stage) == 0);
    assert!(core::mem::offset_of!(PqverifyCheckpoint, reserved0) == 2);
    assert!(core::mem::offset_of!(PqverifyCheckpoint, sequence) == 4);
    assert!(core::mem::offset_of!(PqverifyCheckpoint, digest) == 8);

    assert!(core::mem::size_of::<PqverifySummary>() == 120);
    assert!(core::mem::align_of::<PqverifySummary>() == 4);
    assert!(core::mem::offset_of!(PqverifySummary, pair_count) == 0);
    assert!(core::mem::offset_of!(PqverifySummary, has_mismatch) == 4);
    assert!(core::mem::offset_of!(PqverifySummary, mismatch_kind) == 5);
    assert!(core::mem::offset_of!(PqverifySummary, reserved0) == 6);
    assert!(core::mem::offset_of!(PqverifySummary, mismatch_index) == 8);
    assert!(core::mem::offset_of!(PqverifySummary, expected_stage) == 12);
    assert!(core::mem::offset_of!(PqverifySummary, observed_stage) == 14);
    assert!(core::mem::offset_of!(PqverifySummary, expected_sequence) == 16);
    assert!(core::mem::offset_of!(PqverifySummary, observed_sequence) == 20);
    assert!(core::mem::offset_of!(PqverifySummary, expected_digest) == 24);
    assert!(core::mem::offset_of!(PqverifySummary, observed_digest) == 56);
    assert!(core::mem::offset_of!(PqverifySummary, transcript_digest) == 88);

    assert!(core::mem::size_of::<PqverifyTraceRecord>() == 44);
    assert!(core::mem::align_of::<PqverifyTraceRecord>() == 4);
    assert!(core::mem::offset_of!(PqverifyTraceRecord, stage) == 0);
    assert!(core::mem::offset_of!(PqverifyTraceRecord, reserved0) == 2);
    assert!(core::mem::offset_of!(PqverifyTraceRecord, sequence) == 4);
    assert!(core::mem::offset_of!(PqverifyTraceRecord, kind) == 8);
    assert!(core::mem::offset_of!(PqverifyTraceRecord, reserved1) == 9);
    assert!(core::mem::offset_of!(PqverifyTraceRecord, digest) == 12);

    assert!(core::mem::size_of::<PqverifyTraceState>() == 48);
    assert!(core::mem::align_of::<PqverifyTraceState>() == 4);
    assert!(core::mem::offset_of!(PqverifyTraceState, pair_count) == 0);
    assert!(core::mem::offset_of!(PqverifyTraceState, has_mismatch) == 4);
    assert!(core::mem::offset_of!(PqverifyTraceState, mismatch_kind) == 5);
    assert!(core::mem::offset_of!(PqverifyTraceState, reserved0) == 6);
    assert!(core::mem::offset_of!(PqverifyTraceState, mismatch_index) == 8);
    assert!(core::mem::offset_of!(PqverifyTraceState, pending) == 12);
    assert!(core::mem::offset_of!(PqverifyTraceState, reserved1) == 13);
    assert!(core::mem::offset_of!(PqverifyTraceState, transcript_digest) == 16);
};

const _: () = {
    assert!(PQVERIFY_CHECKPOINT_DIGEST_BYTES == pqverify_core::DIGEST_BYTES);
    assert!(PQVERIFY_OUTCOME_MATCH == 0);
    assert!(PQVERIFY_OUTCOME_STAGE == 1);
    assert!(PQVERIFY_OUTCOME_SEQUENCE == 2);
    assert!(PQVERIFY_OUTCOME_DIGEST == 3);
    assert!(PQVERIFY_MISMATCH_NONE == 0);
    assert!(PQVERIFY_MISMATCH_STAGE == 1);
    assert!(PQVERIFY_MISMATCH_SEQUENCE == 2);
    assert!(PQVERIFY_MISMATCH_DIGEST == 3);
};
