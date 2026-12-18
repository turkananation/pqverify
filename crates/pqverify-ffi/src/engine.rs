//! Safe opaque engine wrapper around the core trace session.

use pqverify_core::{Checkpoint, Digest, PairOutcome, Result, SessionSummary, TraceSession};

pub(crate) struct Engine {
    session: TraceSession,
}

impl Engine {
    pub(crate) fn new() -> Self {
        Self {
            session: TraceSession::new(),
        }
    }

    pub(crate) fn reset(&mut self) {
        self.session = TraceSession::new();
    }

    pub(crate) fn push(
        &mut self,
        expected: Checkpoint,
        observed: Checkpoint,
    ) -> Result<PairOutcome> {
        self.session.push(expected, observed)
    }

    pub(crate) fn finish(&mut self) -> Result<SessionSummary> {
        self.session.finish()
    }

    pub(crate) fn digest(&self) -> Digest {
        self.session.transcript_digest()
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
