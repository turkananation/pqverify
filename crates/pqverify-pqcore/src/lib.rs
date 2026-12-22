//! Cross-implementation checks of PQVerify's golden model against PQCore.
//!
//! This crate links the sibling PQCore checkout by path and compares
//! stage-by-stage outputs with the corresponding `pqverify-primitives`
//! kernels. It is cross-implementation evidence only: not ACVP evidence, not
//! FIPS 203 or FIPS 204 validation, and not a side-channel claim.
//!
//! # Coverage
//!
//! - [`hash`]: SHA3-256, SHAKE128, and SHAKE256 against `pqcore-hash`.
//! - [`ntt`]: ML-KEM NTT/INTT against `pqcore-math`, and ML-DSA NTT/INTT
//!   against `pqcore-mldsa`.
//! - [`sampling`]: ML-DSA `RejNTTPoly` against `pqcore-mldsa`.
//! - [`mlkem`]: ML-KEM deterministic keygen layout, encapsulation KDF,
//!   decapsulation, and implicit rejection against `pqcore-mlkem`.
//! - [`slhdsa`]: SLH-DSA address encoding against `pqcore-slhdsa`.
//! - [`xmss`]: XMSS domain hashing, `base_w`, WOTS+ message digits, and
//!   WOTS+ chain steps against `pqcore-xmss`.
//! - [`lms`]: LMS hash over concatenated parts against `pqcore-lms`.
//!
//! # Representation notes and limitations
//!
//! ML-KEM coefficients are canonical `[0, q)` `u16` values on both sides, so
//! NTT outputs are compared directly. ML-DSA coefficients are `i32` in PQCore
//! and `u32` in PQVerify; the ML-DSA NTT kernels keep coefficients canonical
//! `[0, q)` through `add_mod_q`/`sub_mod_q`, so comparisons convert with
//! checked `try_from` and reject any negative or out-of-range representative
//! instead of silently normalizing it.
//!
//! PQCore keeps its ML-KEM `SampleNTT` rejection sampler private inside the
//! `pqcore-mlkem` engine, so no ML-KEM sampler comparison is possible from
//! public APIs. Only the public ML-DSA `rej_ntt_poly` sampler is compared.
//!
//! PQVerify has no complete ML-KEM KEM, SLH-DSA, LMS, or XMSS implementation.
//! The comparisons above therefore target the public KDF, encoding, and hash
//! boundaries of those algorithms instead of full signature or KEM outputs.
//! SHA-256-based LMS/XMSS paths are not comparable because PQVerify has only
//! Keccak primitives.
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

pub mod hash;
pub mod lms;
pub mod mlkem;
pub mod ntt;
pub mod sampling;
pub mod slhdsa;
pub mod xmss;

pub use pqverify_primitives::{Error, ErrorCode, Result};
