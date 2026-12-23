//! Host-side co-simulation support for PQVerify.
//!
//! This crate connects transport-specific record streams to the golden trace
//! contract in `pqverify-trace`:
//!
//! - [`TraceSource`]: the transport-agnostic record stream.
//! - [`VerilatorTraceReader`]: a reader for line-oriented Verilator trace
//!   files (`stage sequence kind digest`, all hexadecimal).
//! - [`compare_sources`]: lockstep golden-vs-observed comparison returning a
//!   [`Report`] with the first field mismatch and any length mismatch.
//! - [`PqTraceReader`]: a host-side reader for `pqtrace` v1 JSONL envelopes
//!   with sequence-gap surfacing, secret-field-name rejection, and checkpoint
//!   mapping.
//!
//! This crate is host-only (`std` is allowed); the trace contract itself
//! lives in the `no_std` `pqverify-trace` crate.

#![forbid(unsafe_code)]

pub mod live;
pub mod pqtrace;
pub mod session;
pub mod source;
pub mod verilator;

pub use live::{SharedMemoryReader, SharedMemoryWriter, open_live_input};
pub use pqtrace::{Envelope, PqTraceEvent, PqTraceFileError, PqTraceReader};
pub use session::{LengthMismatch, Report, RunError, compare_sources};
pub use source::{SliceTrace, TraceSource};
pub use verilator::{MalformedReason, TraceFileError, VerilatorTraceReader};
