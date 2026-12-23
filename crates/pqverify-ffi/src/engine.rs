//! Safe opaque engine wrapper around the core trace session.

use pqverify_core::{
    Checkpoint, Digest, Error, FirstMismatch, PairOutcome, Result, SessionSummary, TraceSession,
};

/// An odd trace record is buffered and `finish` rejects the incomplete pair.
const DETAIL_PENDING_TRACE: u32 = 0x0303;

pub(crate) struct Engine {
    session: TraceSession,
    pending: Option<Checkpoint>,
}

impl Engine {
    pub(crate) fn new() -> Self {
        Self {
            session: TraceSession::new(),
            pending: None,
        }
    }

    pub(crate) fn reset(&mut self) {
        self.session = TraceSession::new();
        self.pending = None;
    }

    pub(crate) fn push(
        &mut self,
        expected: Checkpoint,
        observed: Checkpoint,
    ) -> Result<PairOutcome> {
        self.session.push(expected, observed)
    }

    /// Consumes one record in lockstep order.
    ///
    /// The first record of a pair is held as the golden side, the second is
    /// compared against it. Returns the pair outcome once a pair completes.
    pub(crate) fn push_trace(&mut self, record: Checkpoint) -> Result<Option<PairOutcome>> {
        match self.pending.take() {
            Some(expected) => self.session.push(expected, record).map(Some),
            None => {
                self.pending = Some(record);
                Ok(None)
            }
        }
    }

    pub(crate) fn finish(&mut self) -> Result<SessionSummary> {
        if self.pending.is_some() {
            return Err(Error::invalid_state(DETAIL_PENDING_TRACE));
        }
        self.session.finish()
    }

    pub(crate) fn digest(&self) -> Digest {
        self.session.transcript_digest()
    }

    pub(crate) fn pair_count(&self) -> u32 {
        self.session.pair_count()
    }

    pub(crate) fn first_mismatch(&self) -> Option<FirstMismatch> {
        self.session.first_mismatch()
    }

    pub(crate) fn pending(&self) -> bool {
        self.pending.is_some()
    }
}

/// Opaque C handle for a live verification session.
///
/// The handle must only be created and destroyed through
/// [`pqverify_engine_create`](crate::pqverify_engine_create) and
/// [`pqverify_engine_destroy`](crate::pqverify_engine_destroy).
pub struct PqverifyEngine {
    pub(crate) inner: Engine,
}

impl PqverifyEngine {
    pub(crate) fn new() -> Self {
        Self {
            inner: Engine::new(),
        }
    }
}
