//! Allocation-free `no_std` ML-KEM golden model (FIPS 203).
//!
//! This crate is PQVerify's own reference implementation of ML-KEM-512,
//! ML-KEM-768, and ML-KEM-1024. It is built only on `pqverify-primitives`
//! (Keccak/SHA-3/SHAKE, the ML-KEM NTT, and `SampleNTT`) and contains no
//! allocation, no unsafe code, and no panicking constructs on validated
//! inputs.
//!
//! The model exposes the deterministic FIPS 203 entry points so a harness can
//! replay a known-answer vector exactly:
//!
//! - [`keygen_from_seed`] is `ML-KEM.KeyGen_internal(d, z)`.
//! - [`encapsulate_deterministic`] is `ML-KEM.Encaps_internal(ek, m)`.
//! - [`decapsulate`] is `ML-KEM.Decaps(dk, c)`, including constant-time
//!   implicit rejection.
//! - [`validate_encapsulation_key`] and [`validate_decapsulation_key`] are the
//!   FIPS 203 Section 7 input checks.
//!
//! Parameter sets are selected with [`Parameters`]. Keys, ciphertexts, and
//! shared secrets are written into caller-provided buffers, so the model
//! never allocates.
//!
//! This is a golden model for verification harnesses. It is not a hardened
//! deployment library, and it makes no side-channel claim beyond the
//! constant-time implicit-rejection selection it documents.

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

mod encoding;
mod hash;
mod kem;
mod kpke;
mod params;
mod poly;

pub use kem::{
    decapsulate, encapsulate_deterministic, keygen_from_seed, validate_decapsulation_key,
    validate_encapsulation_key,
};
pub use params::Parameters;
