//! Fixed-buffer verification orchestration for the PQVerify golden model.
//!
//! `pqverify-core` sits above `pqverify-primitives` and provides the bounded
//! evidence layer used to compare golden checkpoints against observed RTL
//! checkpoints: canonical frame headers, chained SHA3-256 transcripts,
//! constant-time digest comparison, and first-mismatch trace sessions.
//!
//! The crate contains no allocation, no unsafe code, and no panics on
//! validated inputs.

#![no_std]
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing
)]

#[cfg(test)]
extern crate std;

pub mod digest;
pub mod frame;
pub mod session;
pub mod transcript;

#[cfg(kani)]
#[path = "../kani/proofs.rs"]
mod kani_proofs;

pub use digest::{DIGEST_BYTES, Digest};
pub use frame::{FRAME_HEADER_BYTES, FrameHeader, MAX_PAYLOAD_BYTES, PROTOCOL_VERSION};
pub use pqverify_primitives::{Error, ErrorCode, Result};
pub use session::{
    Checkpoint, FirstMismatch, MismatchKind, PairOutcome, SessionSummary, TraceSession,
    compare_checkpoints,
};
pub use transcript::Transcript;
