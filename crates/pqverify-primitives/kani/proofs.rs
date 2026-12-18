//! Mandatory Kani harnesses for the primitive layer.

use crate::keccak::keccak_round;
use crate::ntt::ml_dsa::{MODULUS as MLDSA_MODULUS, butterfly as mldsa_butterfly};
use crate::ntt::ml_kem::{MODULUS as MLKEM_MODULUS, butterfly as mlkem_butterfly};
use crate::sampling::ml_dsa::parse_candidate as mldsa_parse_candidate;
use crate::sampling::ml_kem::parse_candidates as mlkem_parse_candidates;

#[kani::proof]
#[kani::unwind(30)]
fn keccak_round_never_panics() {
    let mut state: [u64; 25] = kani::any();
    let round: usize = kani::any();
    kani::assume(round < 24);
    keccak_round(&mut state, round);
}

#[kani::proof]
fn mlkem_butterfly_stays_canonical() {
    let a: u16 = kani::any();
    let b: u16 = kani::any();
    let zeta: u16 = kani::any();
    kani::assume(a < MLKEM_MODULUS);
    kani::assume(b < MLKEM_MODULUS);
    kani::assume(zeta < MLKEM_MODULUS);
    let (left, right) = mlkem_butterfly(a, b, zeta);
    assert!(left < MLKEM_MODULUS);
    assert!(right < MLKEM_MODULUS);
}

#[kani::proof]
fn mldsa_butterfly_stays_canonical() {
    let a: u32 = kani::any();
    let b: u32 = kani::any();
    let zeta: u32 = kani::any();
    kani::assume(a < MLDSA_MODULUS);
    kani::assume(b < MLDSA_MODULUS);
    kani::assume(zeta < MLDSA_MODULUS);
    let (left, right) = mldsa_butterfly(a, b, zeta);
    assert!(left < MLDSA_MODULUS);
    assert!(right < MLDSA_MODULUS);
}

#[kani::proof]
fn mlkem_sampler_accepts_only_reduced_candidates() {
    let b0: u8 = kani::any();
    let b1: u8 = kani::any();
    let b2: u8 = kani::any();
    let (first, second) = mlkem_parse_candidates(b0, b1, b2);
    if let Some(value) = first {
        assert!(value < MLKEM_MODULUS);
    }
    if let Some(value) = second {
        assert!(value < MLKEM_MODULUS);
    }
}

#[kani::proof]
fn mldsa_sampler_accepts_only_reduced_candidates() {
    let b0: u8 = kani::any();
    let b1: u8 = kani::any();
    let b2: u8 = kani::any();
    if let Some(value) = mldsa_parse_candidate(b0, b1, b2) {
        assert!(value < MLDSA_MODULUS);
    }
}
