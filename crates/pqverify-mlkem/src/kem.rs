//! ML-KEM key generation, encapsulation, decapsulation, and key checks
//! (FIPS 203 Algorithms 16, 17, 18, and Section 7).

use pqverify_primitives::ntt::ml_kem::MODULUS;
use pqverify_primitives::{Error, Result};
use subtle::{ConditionallySelectable, ConstantTimeEq};

use crate::encoding::decode;
use crate::hash::{sha3_256_parts, sha3_512_parts, shake256_parts};
use crate::kpke;
use crate::params::{MAX_CIPHERTEXT_BYTES, Parameters};

const SHARED_SECRET_BYTES: usize = 32;

fn invalid() -> Error {
    Error::invalid_argument(0x0501)
}

fn internal() -> Error {
    Error::internal(0x0502)
}

fn copy_into(source: &[u8], destination: &mut [u8]) -> Result<()> {
    if source.len() != destination.len() {
        return Err(invalid());
    }
    for (destination, source) in destination.iter_mut().zip(source.iter()) {
        *destination = *source;
    }
    Ok(())
}

/// FIPS 203 `ML-KEM.KeyGen_internal(d, z)`.
///
/// Writes the encapsulation key into `ek` and the decapsulation key into
/// `dk`; both buffers must have the exact lengths reported by
/// [`Parameters::encapsulation_key_bytes`] and
/// [`Parameters::decapsulation_key_bytes`].
///
/// # Errors
///
/// Returns an error for a length mismatch or a primitive failure.
pub fn keygen_from_seed(
    params: Parameters,
    d: &[u8; 32],
    z: &[u8; 32],
    ek: &mut [u8],
    dk: &mut [u8],
) -> Result<()> {
    let ek_len = params.encapsulation_key_bytes();
    let dk_len = params.decapsulation_key_bytes();
    if ek.len() != ek_len || dk.len() != dk_len {
        return Err(invalid());
    }

    let dk_pke_len = params.kpke_secret_key_bytes();
    let (dk_pke, rest) = dk.split_at_mut_checked(dk_pke_len).ok_or_else(internal)?;
    kpke::keygen(params, d, ek, dk_pke)?;

    let (ek_slot, rest) = rest.split_at_mut_checked(ek_len).ok_or_else(internal)?;
    copy_into(ek, ek_slot)?;

    let (hash_slot, z_slot) = rest
        .split_at_mut_checked(SHARED_SECRET_BYTES)
        .ok_or_else(internal)?;
    let mut digest = [0_u8; 32];
    sha3_256_parts(&[ek], &mut digest)?;
    copy_into(&digest, hash_slot)?;
    copy_into(z, z_slot)
}

/// FIPS 203 `ML-KEM.Encaps_internal(ek, m)`.
///
/// Writes the ciphertext into `ciphertext` and the shared secret into
/// `shared_secret`. The encapsulation key is modulus-checked first, as FIPS
/// 203 requires.
///
/// # Errors
///
/// Returns an error for a length mismatch, an invalid encapsulation key, or a
/// primitive failure.
pub fn encapsulate_deterministic(
    params: Parameters,
    ek: &[u8],
    message: &[u8; 32],
    ciphertext: &mut [u8],
    shared_secret: &mut [u8; 32],
) -> Result<()> {
    if ciphertext.len() != params.ciphertext_bytes() {
        return Err(invalid());
    }
    validate_encapsulation_key(params, ek)?;

    let mut h_ek = [0_u8; 32];
    sha3_256_parts(&[ek], &mut h_ek)?;
    let mut expanded = [0_u8; 64];
    sha3_512_parts(&[message, &h_ek], &mut expanded)?;
    let (k, r) = expanded.split_at_checked(32).ok_or_else(internal)?;
    let r: &[u8; 32] = r.try_into().map_err(|_| internal())?;

    kpke::encrypt(params, ek, message, r, ciphertext)?;
    copy_into(k, shared_secret)
}

/// FIPS 203 `ML-KEM.Decaps(dk, c)` with constant-time implicit rejection.
///
/// Writes the shared secret into `shared_secret`. When the re-encrypted
/// ciphertext differs from `ciphertext` the result is `J(z || c)`, selected
/// without a data-dependent branch.
///
/// # Errors
///
/// Returns an error for a length mismatch or a primitive failure.
pub fn decapsulate(
    params: Parameters,
    dk: &[u8],
    ciphertext: &[u8],
    shared_secret: &mut [u8; 32],
) -> Result<()> {
    if dk.len() != params.decapsulation_key_bytes() || ciphertext.len() != params.ciphertext_bytes()
    {
        return Err(invalid());
    }

    let dk_pke_len = params.kpke_secret_key_bytes();
    let ek_len = params.encapsulation_key_bytes();
    let dk_pke = dk.get(..dk_pke_len).ok_or_else(internal)?;
    let ek_end = dk_pke_len.checked_add(ek_len).ok_or_else(internal)?;
    let ek = dk.get(dk_pke_len..ek_end).ok_or_else(internal)?;
    let hash_end = ek_end.checked_add(32).ok_or_else(internal)?;
    let h_ek = dk.get(ek_end..hash_end).ok_or_else(internal)?;
    let z = dk.get(hash_end..).ok_or_else(internal)?;

    let mut message = [0_u8; 32];
    kpke::decrypt(params, dk_pke, ciphertext, &mut message)?;

    let mut expanded = [0_u8; 64];
    sha3_512_parts(&[&message, h_ek], &mut expanded)?;
    let (k_prime, r) = expanded.split_at_checked(32).ok_or_else(internal)?;
    let r: &[u8; 32] = r.try_into().map_err(|_| internal())?;

    let mut reencrypted = [0_u8; MAX_CIPHERTEXT_BYTES];
    let target = reencrypted
        .get_mut(..ciphertext.len())
        .ok_or_else(internal)?;
    kpke::encrypt(params, ek, &message, r, target)?;

    let mut rejection = [0_u8; 32];
    shake256_parts(&[z, ciphertext], &mut rejection)?;

    let equal = ciphertext.ct_eq(target);
    for (slot, (valid, fallback)) in shared_secret
        .iter_mut()
        .zip(k_prime.iter().zip(rejection.iter()))
    {
        *slot = u8::conditional_select(fallback, valid, equal);
    }
    Ok(())
}

/// FIPS 203 Section 7.2 encapsulation-key check: length and modulus.
///
/// Every 12-bit coefficient of the encoded `t` vector must be below `q`.
///
/// # Errors
///
/// Returns an error when `ek` has the wrong length or a coefficient is not
/// canonical.
pub fn validate_encapsulation_key(params: Parameters, ek: &[u8]) -> Result<()> {
    if ek.len() != params.encapsulation_key_bytes() {
        return Err(invalid());
    }
    for chunk in ek.chunks(384).take(params.rank()) {
        let poly = decode(chunk, 12)?;
        if poly.iter().any(|coefficient| *coefficient >= MODULUS) {
            return Err(Error::out_of_range(0x0503));
        }
    }
    Ok(())
}

/// FIPS 203 Section 7.3 decapsulation-key check: length and hash.
///
/// Recomputes `H(ek)` from the embedded encapsulation key and compares it
/// with the stored hash in constant time.
///
/// # Errors
///
/// Returns an error when `dk` has the wrong length or the stored hash does
/// not match.
pub fn validate_decapsulation_key(params: Parameters, dk: &[u8]) -> Result<()> {
    if dk.len() != params.decapsulation_key_bytes() {
        return Err(invalid());
    }
    let dk_pke_len = params.kpke_secret_key_bytes();
    let ek_len = params.encapsulation_key_bytes();
    let ek_end = dk_pke_len.checked_add(ek_len).ok_or_else(internal)?;
    let ek = dk.get(dk_pke_len..ek_end).ok_or_else(internal)?;
    let hash_end = ek_end.checked_add(32).ok_or_else(internal)?;
    let stored = dk.get(ek_end..hash_end).ok_or_else(internal)?;

    let mut digest = [0_u8; 32];
    sha3_256_parts(&[ek], &mut digest)?;
    if !bool::from(digest.ct_eq(stored)) {
        return Err(invalid());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        decapsulate, encapsulate_deterministic, keygen_from_seed, validate_decapsulation_key,
        validate_encapsulation_key,
    };
    use crate::hash::shake256_parts;
    use crate::params::Parameters;
    use pqverify_primitives::ntt::ml_kem::MODULUS;
    use pqverify_primitives::{ErrorCode, Result};

    fn pattern(seed: u8) -> [u8; 32] {
        core::array::from_fn(|index| {
            let mixed = index
                .wrapping_mul(37)
                .wrapping_add(usize::from(seed))
                .wrapping_mul(13);
            u8::try_from(mixed % 256).unwrap_or(0)
        })
    }

    fn exercise(params: Parameters, seed: u8) -> Result<()> {
        let mut ek = [0_u8; 1568];
        let mut dk = [0_u8; 3168];
        let mut ciphertext = [0_u8; 1568];
        let ek = ek
            .get_mut(..params.encapsulation_key_bytes())
            .unwrap_or(&mut []);
        let dk = dk
            .get_mut(..params.decapsulation_key_bytes())
            .unwrap_or(&mut []);
        let ciphertext = ciphertext
            .get_mut(..params.ciphertext_bytes())
            .unwrap_or(&mut []);

        let d = pattern(seed);
        let z = pattern(seed ^ 0x3C);
        let message = pattern(seed ^ 0x81);
        keygen_from_seed(params, &d, &z, ek, dk)?;
        validate_encapsulation_key(params, ek)?;
        validate_decapsulation_key(params, dk)?;

        let mut shared = [0_u8; 32];
        encapsulate_deterministic(params, ek, &message, ciphertext, &mut shared)?;

        let mut recovered = [0_u8; 32];
        decapsulate(params, dk, ciphertext, &mut recovered)?;
        assert_eq!(recovered, shared);

        let mut corrupted = [0_u8; 1568];
        let corrupted = corrupted
            .get_mut(..params.ciphertext_bytes())
            .unwrap_or(&mut []);
        for (destination, source) in corrupted.iter_mut().zip(ciphertext.iter()) {
            *destination = *source;
        }
        if let Some(first) = corrupted.first_mut() {
            *first ^= 0x01;
        }
        let mut rejected = [0_u8; 32];
        decapsulate(params, dk, corrupted, &mut rejected)?;
        assert_ne!(rejected, shared);
        let z_start = params.decapsulation_key_bytes().saturating_sub(32);
        let z = dk.get(z_start..).unwrap_or(&[]);
        let mut expected = [0_u8; 32];
        shake256_parts(&[z, corrupted], &mut expected)?;
        assert_eq!(rejected, expected);
        Ok(())
    }

    #[test]
    fn kem_round_trips_for_all_parameter_sets() -> Result<()> {
        for (params, seed) in [
            (Parameters::ML_KEM_512, 1_u8),
            (Parameters::ML_KEM_768, 2),
            (Parameters::ML_KEM_1024, 3),
        ] {
            exercise(params, seed)?;
        }
        Ok(())
    }

    #[test]
    fn key_validation_rejects_tampering() -> Result<()> {
        let params = Parameters::ML_KEM_512;
        let mut ek = [0_u8; 800];
        let mut dk = [0_u8; 1632];
        keygen_from_seed(params, &[7_u8; 32], &[9_u8; 32], &mut ek, &mut dk)?;

        let mut bad_ek = [0_u8; 800];
        for (destination, source) in bad_ek.iter_mut().zip(ek.iter()) {
            *destination = *source;
        }
        if let Some(first) = bad_ek.first_mut() {
            *first = 0xFF;
            if let Some(second) = bad_ek.get_mut(1) {
                *second = 0xFF;
            }
        }
        let rejected_ek = validate_encapsulation_key(params, &bad_ek);
        assert!(matches!(
            rejected_ek,
            Err(error) if error.code() == ErrorCode::OutOfRange
        ));

        let mut bad_dk = [0_u8; 1632];
        for (destination, source) in bad_dk.iter_mut().zip(dk.iter()) {
            *destination = *source;
        }
        if let Some(slot) = bad_dk.get_mut(1580) {
            *slot ^= 0xFF;
        }
        assert!(matches!(
            validate_decapsulation_key(params, &bad_dk),
            Err(error) if error.code() == ErrorCode::InvalidArgument
        ));

        let short = [0_u8; 799];
        assert!(matches!(
            validate_encapsulation_key(params, &short),
            Err(error) if error.code() == ErrorCode::InvalidArgument
        ));
        Ok(())
    }

    #[test]
    fn canonical_key_is_accepted() -> Result<()> {
        let params = Parameters::ML_KEM_1024;
        let mut ek = [0_u8; 1568];
        let mut dk = [0_u8; 3168];
        keygen_from_seed(params, &[1_u8; 32], &[2_u8; 32], &mut ek, &mut dk)?;
        validate_encapsulation_key(params, &ek)?;
        validate_decapsulation_key(params, &dk)?;
        assert!(ek.iter().any(|byte| *byte != 0));
        assert!(dk.iter().any(|byte| *byte != 0));
        let _ = MODULUS;
        Ok(())
    }
}
