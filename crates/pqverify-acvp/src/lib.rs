//! Host-side ACVP/KAT JSON parsing, validation, dispatch, and reporting.
//!
//! This crate is the `std` host-side companion to the allocation-free
//! `pqverify-core` and `pqverify-primitives` crates. It parses bounded ACVP
//! vector files, validates their structure, dispatches supported reference
//! operations to the deterministic primitive layer, and renders a machine-
//! readable report. Logic in this crate remains free of unsafe code and
//! panicking constructs.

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

mod adapters;
#[cfg(any(feature = "ml-kem-adapter", feature = "ml-dsa-adapter"))]
mod hex;

pub mod corpus;
pub mod error;
pub mod report;
pub mod runner;
pub mod schema;

pub use error::{Error, ErrorCode, Result};
pub use report::{CaseReport, CaseStatus, GroupReport, RunReport};
pub use runner::run_vector_set;
pub use schema::{AlgorithmFamily, TestCase, TestGroup, VectorSet, parse_vector_set};
