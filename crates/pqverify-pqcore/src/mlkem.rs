//! ML-KEM behavioral checks against `pqcore-mlkem`.
//!
//! These checks compare the FIPS 203 KDF boundaries defined over PQVerify's
//! Keccak golden model:
//!
//! - `H(ek) = SHA3-256(ek)` and `K = SHA3-512(m || H(ek))[0..32]` for
//!   deterministic encapsulation.
//! - The decapsulation key layout `dkPKE || ek || H(ek) || z` produced by
//!   deterministic key generation.
//! - Honest decapsulation returning the encapsulation shared secret.
//! - Implicit rejection returning `J(z || c) = SHAKE256(z || c, 32)`.
//!
//! The complete KEM is now PQVerify's own golden model in `pqverify-mlkem`,
//! validated against PQCore's KAT and ACVP corpora in
//! `tests/mlkem_corpus.rs`.
//!
//! Every value is computed through `pqverify-primitives` and compared with
//! what PQCore returns from its public API; no PQCore internal is copied.

use pqcore_mlkem::{Ciphertext, EncapsulationKey, MlKem512, MlKem768, MlKem1024};
use pqcore_secret::SecretBytes;
use pqverify_primitives::keccak::{KeccakSponge, Shake256, sha3_256};
use pqverify_primitives::{Error, Result};

const DETAIL_PQCORE_MLKEM: u32 = 0x4001;
const DETAIL_KEYPAIR_LAYOUT: u32 = 0x4002;
const DETAIL_KEYPAIR_HASH: u32 = 0x4003;
const DETAIL_KEYPAIR_Z: u32 = 0x4004;
const DETAIL_ENCAPS_SECRET: u32 = 0x4005;
const DETAIL_DECAPS_SECRET: u32 = 0x4006;
const DETAIL_IMPLICIT_REJECTION: u32 = 0x4007;
const DETAIL_REJECTION_ACCEPTED: u32 = 0x4008;
const DETAIL_SECRET_KEY_LENGTH: u32 = 0x4009;

/// SHA3-512 byte rate (FIPS 202).
const SHA3_512_RATE_BYTES: usize = 72;
/// SHA3 domain-separation suffix.
const SHA3_DOMAIN_BYTE: u8 = 0x06;
/// ML-KEM shared-secret bytes.
const SHARED_SECRET_BYTES: usize = 32;

fn pqcore_error() -> Error {
    Error::internal(DETAIL_PQCORE_MLKEM)
}

/// Runs deterministic keygen, encapsulation, decapsulation, and implicit
/// rejection for ML-KEM-512 and requires every step to agree with the
/// PQVerify Keccak golden model.
///
/// # Errors
///
/// Returns an error when PQCore rejects an input, a layout or KDF value
/// disagrees, or honest and rejected decapsulation are indistinguishable.
pub fn compare_ml_kem_512(d: &[u8; 32], z: &[u8; 32], message: &[u8; 32]) -> Result<()> {
    let (ek, dk) = MlKem512::keygen_derand(d, z).map_err(|_| pqcore_error())?;
    check_key_pair(&ek, &dk, z)?;
    let (ciphertext, shared) = MlKem512::encaps_derand(&ek, message).map_err(|_| pqcore_error())?;
    check_encapsulated_secret(&ek, &shared, message)?;
    let recovered = MlKem512::decaps(&dk, &ciphertext).map_err(|_| pqcore_error())?;
    if !recovered.ct_eq(&shared) {
        return Err(Error::internal(DETAIL_DECAPS_SECRET));
    }
    check_implicit_rejection(&dk, &ciphertext, |dk, ciphertext| {
        MlKem512::decaps(dk, ciphertext).map_err(|_| pqcore_error())
    })?;
    Ok(())
}

/// Runs deterministic keygen, encapsulation, decapsulation, and implicit
/// rejection for ML-KEM-768 and requires every step to agree with the
/// PQVerify Keccak golden model.
///
/// # Errors
///
/// Returns an error when PQCore rejects an input, a layout or KDF value
/// disagrees, or honest and rejected decapsulation are indistinguishable.
pub fn compare_ml_kem_768(d: &[u8; 32], z: &[u8; 32], message: &[u8; 32]) -> Result<()> {
    let (ek, dk) = MlKem768::keygen_derand(d, z).map_err(|_| pqcore_error())?;
    check_key_pair(&ek, &dk, z)?;
    let (ciphertext, shared) = MlKem768::encaps_derand(&ek, message).map_err(|_| pqcore_error())?;
    check_encapsulated_secret(&ek, &shared, message)?;
    let recovered = MlKem768::decaps(&dk, &ciphertext).map_err(|_| pqcore_error())?;
    if !recovered.ct_eq(&shared) {
        return Err(Error::internal(DETAIL_DECAPS_SECRET));
    }
    check_implicit_rejection(&dk, &ciphertext, |dk, ciphertext| {
        MlKem768::decaps(dk, ciphertext).map_err(|_| pqcore_error())
    })?;
    Ok(())
}

/// Runs deterministic keygen, encapsulation, decapsulation, and implicit
/// rejection for ML-KEM-1024 and requires every step to agree with the
/// PQVerify Keccak golden model.
///
/// # Errors
///
/// Returns an error when PQCore rejects an input, a layout or KDF value
/// disagrees, or honest and rejected decapsulation are indistinguishable.
pub fn compare_ml_kem_1024(d: &[u8; 32], z: &[u8; 32], message: &[u8; 32]) -> Result<()> {
    let (ek, dk) = MlKem1024::keygen_derand(d, z).map_err(|_| pqcore_error())?;
    check_key_pair(&ek, &dk, z)?;
    let (ciphertext, shared) =
        MlKem1024::encaps_derand(&ek, message).map_err(|_| pqcore_error())?;
    check_encapsulated_secret(&ek, &shared, message)?;
    let recovered = MlKem1024::decaps(&dk, &ciphertext).map_err(|_| pqcore_error())?;
    if !recovered.ct_eq(&shared) {
        return Err(Error::internal(DETAIL_DECAPS_SECRET));
    }
    check_implicit_rejection(&dk, &ciphertext, |dk, ciphertext| {
        MlKem1024::decaps(dk, ciphertext).map_err(|_| pqcore_error())
    })?;
    Ok(())
}

fn check_key_pair<const PK: usize, const SK: usize>(
    ek: &EncapsulationKey<PK>,
    dk: &SecretBytes<SK>,
    z: &[u8; 32],
) -> Result<()> {
    let bytes = dk.as_secret_slice();
    let z_start = SK
        .checked_sub(32)
        .ok_or(Error::internal(DETAIL_SECRET_KEY_LENGTH))?;
    let hash_start = z_start
        .checked_sub(32)
        .ok_or(Error::internal(DETAIL_SECRET_KEY_LENGTH))?;
    let ek_start = hash_start
        .checked_sub(PK)
        .ok_or(Error::internal(DETAIL_SECRET_KEY_LENGTH))?;
    let embedded_ek = bytes
        .get(ek_start..hash_start)
        .ok_or(Error::internal(DETAIL_SECRET_KEY_LENGTH))?;
    if embedded_ek != ek.as_bytes() {
        return Err(Error::internal(DETAIL_KEYPAIR_LAYOUT));
    }
    let embedded_hash = bytes
        .get(hash_start..z_start)
        .ok_or(Error::internal(DETAIL_SECRET_KEY_LENGTH))?;
    let mut expected_hash = [0_u8; 32];
    sha3_256(ek.as_bytes(), &mut expected_hash)?;
    if embedded_hash != expected_hash.as_slice() {
        return Err(Error::internal(DETAIL_KEYPAIR_HASH));
    }
    let embedded_z = bytes
        .get(z_start..)
        .ok_or(Error::internal(DETAIL_SECRET_KEY_LENGTH))?;
    if embedded_z != z.as_slice() {
        return Err(Error::internal(DETAIL_KEYPAIR_Z));
    }
    Ok(())
}

fn check_encapsulated_secret<const PK: usize>(
    ek: &EncapsulationKey<PK>,
    shared: &SecretBytes<SHARED_SECRET_BYTES>,
    message: &[u8; 32],
) -> Result<()> {
    let mut h_ek = [0_u8; 32];
    sha3_256(ek.as_bytes(), &mut h_ek)?;
    let mut expected = [0_u8; SHARED_SECRET_BYTES];
    sha3_512_prefix(&[message, &h_ek], &mut expected)?;
    if !SecretBytes::from_array(expected).ct_eq(shared) {
        return Err(Error::internal(DETAIL_ENCAPS_SECRET));
    }
    Ok(())
}

fn check_implicit_rejection<const SK: usize, const CT: usize>(
    dk: &SecretBytes<SK>,
    ciphertext: &Ciphertext<CT>,
    mut decaps: impl FnMut(
        &SecretBytes<SK>,
        &Ciphertext<CT>,
    ) -> Result<SecretBytes<SHARED_SECRET_BYTES>>,
) -> Result<()> {
    let mut corrupted = [0_u8; CT];
    for (slot, byte) in corrupted.iter_mut().zip(ciphertext.as_bytes()) {
        *slot = *byte;
    }
    let first = corrupted
        .first_mut()
        .ok_or(Error::internal(DETAIL_PQCORE_MLKEM))?;
    *first ^= 0x01;
    let corrupted = Ciphertext::from_bytes(&corrupted).map_err(|_| pqcore_error())?;

    let rejected = decaps(dk, &corrupted)?;
    let expected = implicit_rejection_secret(dk.as_secret_slice(), corrupted.as_bytes())?;
    if !SecretBytes::from_array(expected).ct_eq(&rejected) {
        return Err(Error::internal(DETAIL_IMPLICIT_REJECTION));
    }
    let honest = decaps(dk, ciphertext)?;
    if rejected.ct_eq(&honest) {
        return Err(Error::internal(DETAIL_REJECTION_ACCEPTED));
    }
    Ok(())
}

fn implicit_rejection_secret(dk: &[u8], ciphertext: &[u8]) -> Result<[u8; SHARED_SECRET_BYTES]> {
    let z_start = dk
        .len()
        .checked_sub(32)
        .ok_or(Error::internal(DETAIL_SECRET_KEY_LENGTH))?;
    let z = dk
        .get(z_start..)
        .ok_or(Error::internal(DETAIL_SECRET_KEY_LENGTH))?;
    let mut shake = Shake256::new()?;
    shake.absorb(z)?;
    shake.absorb(ciphertext)?;
    shake.finalize()?;
    let mut secret = [0_u8; SHARED_SECRET_BYTES];
    shake.squeeze(&mut secret)?;
    Ok(secret)
}

fn sha3_512_prefix(parts: &[&[u8]], out: &mut [u8; SHARED_SECRET_BYTES]) -> Result<()> {
    let mut sponge = KeccakSponge::new(SHA3_512_RATE_BYTES, SHA3_DOMAIN_BYTE)?;
    for part in parts {
        sponge.absorb(part)?;
    }
    sponge.finalize()?;
    sponge.squeeze(out)
}

#[cfg(test)]
mod tests {
    use super::{compare_ml_kem_512, compare_ml_kem_768, compare_ml_kem_1024};
    use pqverify_primitives::Result;

    fn pattern(seed: u8) -> [u8; 32] {
        core::array::from_fn(|index| {
            let mixed = index
                .wrapping_mul(37)
                .wrapping_add(usize::from(seed))
                .wrapping_mul(13);
            u8::try_from(mixed % 256).unwrap_or(0)
        })
    }

    #[test]
    fn ml_kem_512_matches_the_golden_model() -> Result<()> {
        for seed in [0_u8, 1, 0x5A, 0xFF] {
            compare_ml_kem_512(&pattern(seed), &pattern(seed ^ 0x3C), &pattern(seed ^ 0x81))?;
        }
        Ok(())
    }

    #[test]
    fn ml_kem_768_matches_the_golden_model() -> Result<()> {
        for seed in [0_u8, 1, 0x5A, 0xFF] {
            compare_ml_kem_768(&pattern(seed), &pattern(seed ^ 0x3C), &pattern(seed ^ 0x81))?;
        }
        Ok(())
    }

    #[test]
    fn ml_kem_1024_matches_the_golden_model() -> Result<()> {
        for seed in [0_u8, 1, 0x5A, 0xFF] {
            compare_ml_kem_1024(&pattern(seed), &pattern(seed ^ 0x3C), &pattern(seed ^ 0x81))?;
        }
        Ok(())
    }
}
