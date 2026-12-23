//! Fixed-width trace records for the PQVerify golden model.
//!
//! This crate owns the transport-neutral trace contract shared by the golden
//! model, firmware, RTL testbenches, and co-simulation harnesses:
//!
//! - [`TraceRecord`]: a 39-byte record of stage, sequence, kind, and digest
//!   with canonical big-endian encoding and strict decoding.
//! - [`TraceTranscript`]: a chained SHA3-256 transcript over records.
//! - [`TraceComparator`]: lockstep golden-vs-observed comparison that latches
//!   the first mismatch and never overwrites it.
//! - [`TraceSink`]: the small trait a transport or capture implements.
//!
//! The crate is `no_std`, allocation-free, contains no unsafe code, and does
//! not panic on validated inputs.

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

pub mod comparison;
pub mod error;
pub mod pqtrace;
pub mod record;
pub mod sink;
pub mod transcript;

pub use comparison::{
    FirstMismatch, MismatchKind, PairOutcome, TraceComparator, TraceSummary, compare_records,
};
pub use error::TraceError;
pub use pqtrace::{
    CHECKPOINT_KIND, CheckpointEvent, Envelope, Level, MAX_LINE_BYTES, PTRACE_VERSION,
    PqTraceError, SECRET_FIELD_NAMES, decode_checkpoint, decode_checkpoint_fields, decode_envelope,
    fields_contain_secret_names, is_secret_field_name,
};
pub use pqverify_core::Digest;
pub use record::{TRACE_DIGEST_BYTES, TRACE_RECORD_BYTES, TraceRecord};
pub use sink::TraceSink;
pub use transcript::TraceTranscript;
