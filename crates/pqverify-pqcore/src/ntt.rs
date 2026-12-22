//! NTT and inverse NTT agreement with PQCore.
//!
//! ML-KEM is checked against `pqcore-math`'s FIPS 203 kernel; ML-DSA is
//! checked against `pqcore-mldsa`'s FIPS 204 kernel. Both sides use canonical
//! coefficient representations, so outputs are compared exactly.

use pqcore_math::mlkem::{Poly as MlKemPoly, inv_ntt as ml_kem_inv_ntt, ntt as ml_kem_ntt};
use pqcore_mldsa::ntt::{Poly as MlDsaPoly, inv_ntt as ml_dsa_inv_ntt, ntt as ml_dsa_ntt};
use pqverify_primitives::ntt::{ml_dsa, ml_kem};
use pqverify_primitives::{Error, Result};

const DETAIL_ML_KEM_NTT: u32 = 0x2001;
const DETAIL_ML_KEM_INTT: u32 = 0x2002;
const DETAIL_ML_DSA_NTT: u32 = 0x2003;
const DETAIL_ML_DSA_INTT: u32 = 0x2004;
const DETAIL_ML_DSA_REPRESENTATION: u32 = 0x2005;

/// Converts PQVerify's canonical `u32` ML-DSA polynomial to PQCore's `i32`.
///
/// PQCore stores ML-DSA coefficients as `i32`, but the NTT kernels keep them
/// canonical in `[0, q)` through `add_mod_q`/`sub_mod_q`. Any negative or
/// otherwise unrepresentable value is reported instead of normalized.
pub(crate) fn ml_dsa_to_pqcore(input: &[u32; ml_dsa::N]) -> Result<MlDsaPoly> {
    let mut output = [0_i32; ml_dsa::N];
    for (destination, source) in output.iter_mut().zip(input.iter()) {
        *destination = i32::try_from(*source)
            .map_err(|_| Error::out_of_range(DETAIL_ML_DSA_REPRESENTATION))?;
    }
    Ok(output)
}

/// Converts PQCore's ML-DSA polynomial to PQVerify's canonical `u32` form.
///
/// Rejects negative representatives rather than masking them, so a lazy-range
/// PQCore output becomes a finding instead of a silent match.
pub(crate) fn ml_dsa_from_pqcore(input: &MlDsaPoly) -> Result<[u32; ml_dsa::N]> {
    let mut output = [0_u32; ml_dsa::N];
    for (destination, source) in output.iter_mut().zip(input.iter()) {
        *destination = u32::try_from(*source)
            .map_err(|_| Error::out_of_range(DETAIL_ML_DSA_REPRESENTATION))?;
    }
    Ok(output)
}

/// Applies the ML-KEM forward NTT with both implementations and requires
/// identical canonical output.
///
/// Both sides require coefficients in `[0, q)` and return `[0, q)`, so no
/// representation change is needed.
///
/// # Errors
///
/// Returns an error when either implementation rejects the input or the
/// outputs differ.
pub fn compare_ml_kem_ntt(input: &[u16; ml_kem::N]) -> Result<[u16; ml_kem::N]> {
    let pqverify = ml_kem::ntt(input)?;
    let mut pqcore: MlKemPoly = *input;
    ml_kem_ntt(&mut pqcore);
    if pqcore != pqverify {
        return Err(Error::internal(DETAIL_ML_KEM_NTT));
    }
    Ok(pqverify)
}

/// Applies the ML-KEM inverse NTT with both implementations and requires
/// identical canonical output.
///
/// # Errors
///
/// Returns an error when either implementation rejects the input or the
/// outputs differ.
pub fn compare_ml_kem_intt(input: &[u16; ml_kem::N]) -> Result<[u16; ml_kem::N]> {
    let pqverify = ml_kem::intt(input)?;
    let mut pqcore: MlKemPoly = *input;
    ml_kem_inv_ntt(&mut pqcore);
    if pqcore != pqverify {
        return Err(Error::internal(DETAIL_ML_KEM_INTT));
    }
    Ok(pqverify)
}

/// Applies the ML-DSA forward NTT with both implementations and requires
/// identical canonical output.
///
/// # Errors
///
/// Returns an error when either implementation rejects the input, a
/// coefficient has no canonical `i32`/`u32` representative, or the outputs
/// differ.
pub fn compare_ml_dsa_ntt(input: &[u32; ml_dsa::N]) -> Result<[u32; ml_dsa::N]> {
    let pqverify = ml_dsa::ntt(input)?;
    let mut pqcore = ml_dsa_to_pqcore(input)?;
    ml_dsa_ntt(&mut pqcore);
    let pqcore = ml_dsa_from_pqcore(&pqcore)?;
    if pqcore != pqverify {
        return Err(Error::internal(DETAIL_ML_DSA_NTT));
    }
    Ok(pqverify)
}

/// Applies the ML-DSA inverse NTT with both implementations and requires
/// identical canonical output.
///
/// # Errors
///
/// Returns an error when either implementation rejects the input, a
/// coefficient has no canonical `i32`/`u32` representative, or the outputs
/// differ.
pub fn compare_ml_dsa_intt(input: &[u32; ml_dsa::N]) -> Result<[u32; ml_dsa::N]> {
    let pqverify = ml_dsa::intt(input)?;
    let mut pqcore = ml_dsa_to_pqcore(input)?;
    ml_dsa_inv_ntt(&mut pqcore);
    let pqcore = ml_dsa_from_pqcore(&pqcore)?;
    if pqcore != pqverify {
        return Err(Error::internal(DETAIL_ML_DSA_INTT));
    }
    Ok(pqverify)
}

#[cfg(test)]
mod tests {
    use super::{compare_ml_dsa_intt, compare_ml_dsa_ntt, compare_ml_kem_intt, compare_ml_kem_ntt};
    use pqverify_primitives::Result;
    use pqverify_primitives::ntt::{ml_dsa, ml_kem};

    fn ml_kem_input(seed: u32) -> [u16; ml_kem::N] {
        let mut state = seed;
        core::array::from_fn(|_| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            u16::try_from(state % u32::from(ml_kem::MODULUS)).unwrap_or(0)
        })
    }

    fn ml_dsa_input(seed: u32) -> [u32; ml_dsa::N] {
        let mut state = seed;
        core::array::from_fn(|_| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            state % ml_dsa::MODULUS
        })
    }

    #[test]
    fn ml_kem_ntt_matches_pqcore() -> Result<()> {
        compare_ml_kem_ntt(&[0_u16; ml_kem::N])?;
        compare_ml_kem_ntt(&[ml_kem::MODULUS - 1; ml_kem::N])?;
        for seed in [1_u32, 7, 0xDEAD_BEEF] {
            compare_ml_kem_ntt(&ml_kem_input(seed))?;
        }
        Ok(())
    }

    #[test]
    fn ml_kem_intt_matches_pqcore() -> Result<()> {
        compare_ml_kem_intt(&[0_u16; ml_kem::N])?;
        compare_ml_kem_intt(&[ml_kem::MODULUS - 1; ml_kem::N])?;
        for seed in [1_u32, 7, 0xDEAD_BEEF] {
            compare_ml_kem_intt(&ml_kem_input(seed))?;
        }
        Ok(())
    }

    #[test]
    fn ml_kem_ntt_intt_roundtrip_matches() -> Result<()> {
        for seed in [1_u32, 7, 0xDEAD_BEEF] {
            let input = ml_kem_input(seed);
            let transformed = compare_ml_kem_ntt(&input)?;
            let restored = compare_ml_kem_intt(&transformed)?;
            assert_eq!(restored, input);
        }
        Ok(())
    }

    #[test]
    fn ml_dsa_ntt_matches_pqcore() -> Result<()> {
        compare_ml_dsa_ntt(&[0_u32; ml_dsa::N])?;
        compare_ml_dsa_ntt(&[ml_dsa::MODULUS - 1; ml_dsa::N])?;
        for seed in [1_u32, 7, 0xDEAD_BEEF] {
            compare_ml_dsa_ntt(&ml_dsa_input(seed))?;
        }
        Ok(())
    }

    #[test]
    fn ml_dsa_intt_matches_pqcore() -> Result<()> {
        compare_ml_dsa_intt(&[0_u32; ml_dsa::N])?;
        compare_ml_dsa_intt(&[ml_dsa::MODULUS - 1; ml_dsa::N])?;
        for seed in [1_u32, 7, 0xDEAD_BEEF] {
            compare_ml_dsa_intt(&ml_dsa_input(seed))?;
        }
        Ok(())
    }

    #[test]
    fn ml_dsa_ntt_intt_roundtrip_matches() -> Result<()> {
        for seed in [1_u32, 7, 0xDEAD_BEEF] {
            let input = ml_dsa_input(seed);
            let transformed = compare_ml_dsa_ntt(&input)?;
            let restored = compare_ml_dsa_intt(&transformed)?;
            assert_eq!(restored, input);
        }
        Ok(())
    }
}
