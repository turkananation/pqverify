//! C ABI and opaque engine handles for PQVerify co-simulation hosts.
//!
//! This is the only PQVerify crate that permits `unsafe` code. Unsafe
//! operations are confined to [`ffi`], where raw C pointers are validated and
//! immediately converted into safe core values. All other modules are safe
//! Rust over `pqverify-core` and `pqverify-primitives`.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing
)]

mod engine;

pub mod error;
pub mod ffi;
pub mod types;

pub use engine::PqverifyEngine;
pub use error::{
    PQVERIFY_STATUS_INTERNAL, PQVERIFY_STATUS_INVALID_ARGUMENT, PQVERIFY_STATUS_INVALID_STATE,
    PQVERIFY_STATUS_LENGTH_MISMATCH, PQVERIFY_STATUS_OK, PQVERIFY_STATUS_OUT_OF_RANGE,
    PQVERIFY_STATUS_OVERFLOW, PQVERIFY_STATUS_SAMPLING_EXHAUSTED, PQVERIFY_STATUS_UNSUPPORTED,
    PqverifyError,
};
pub use ffi::{
    pqverify_abi_version, pqverify_engine_create, pqverify_engine_destroy, pqverify_engine_digest,
    pqverify_engine_finish, pqverify_engine_push, pqverify_engine_push_trace_line,
    pqverify_engine_push_trace_line_n, pqverify_engine_push_trace_record, pqverify_engine_reset,
    pqverify_sha3_256,
};
pub use types::{
    PQVERIFY_CHECKPOINT_DIGEST_BYTES, PQVERIFY_MISMATCH_DIGEST, PQVERIFY_MISMATCH_NONE,
    PQVERIFY_MISMATCH_SEQUENCE, PQVERIFY_MISMATCH_STAGE, PQVERIFY_OUTCOME_DIGEST,
    PQVERIFY_OUTCOME_MATCH, PQVERIFY_OUTCOME_SEQUENCE, PQVERIFY_OUTCOME_STAGE, PqverifyCheckpoint,
    PqverifySummary, PqverifyTraceRecord, PqverifyTraceState,
};
