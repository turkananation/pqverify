//! Deterministic `no_std` reference primitives for the PQVerify harness.
//!
//! This crate contains no allocation, no unsafe code, and no panics on
//! validated inputs. It implements the arithmetic and sponge layers needed
//! to compare RTL intermediate states against a golden model.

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

pub mod error;
pub mod keccak;
pub mod ntt;
pub mod sampling;
pub mod secret;
pub mod sha2;

#[cfg(kani)]
#[path = "../kani/proofs.rs"]
mod kani_proofs;

pub use error::{Error, ErrorCode, Result};
