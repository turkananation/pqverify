//! Sampling agreement with PQCore.
//!
//! PQCore's ML-DSA `RejNTTPoly` is public, so it is compared directly against
//! `pqverify-primitives`' sampler on identical seed streams. PQCore's ML-KEM
//! `SampleNTT` is private to the `pqcore-mlkem` engine and cannot be reached
//! from another crate, so no ML-KEM sampler comparison is claimed.

use pqverify_primitives::sampling::ml_dsa::rej_ntt_poly;
use pqverify_primitives::{Error, Result};

use crate::ntt::ml_dsa_from_pqcore;

const DETAIL_PQCORE_SAMPLING: u32 = 0x3001;
const DETAIL_ML_DSA_SAMPLING: u32 = 0x3002;

/// Samples one ML-DSA NTT-domain polynomial with both implementations from
/// the same `rho || s || r` seed stream and requires identical output.
///
/// PQCore parameterizes the two indices as `(column, row)` and PQVerify as
/// `(s, r)`; both append them to `rho` in that order, so the arguments are
/// passed through unchanged. PQCore returns canonical `i32` coefficients,
/// which are converted to PQVerify's `u32` representation by checked
/// conversion.
///
/// # Errors
///
/// Returns an error when either sampler fails, a coefficient has no
/// canonical `i32`/`u32` representative, or the outputs differ.
pub fn compare_ml_dsa_rej_ntt_poly(
    rho: &[u8; 32],
    s: u8,
    r: u8,
) -> Result<[u32; pqverify_primitives::ntt::ml_dsa::N]> {
    let pqverify = rej_ntt_poly(rho, s, r)?;
    let pqcore = pqcore_mldsa::sampling::rej_ntt_poly(rho, s, r)
        .map_err(|_| Error::internal(DETAIL_PQCORE_SAMPLING))?;
    let pqcore = ml_dsa_from_pqcore(&pqcore)?;
    if pqcore != pqverify {
        return Err(Error::internal(DETAIL_ML_DSA_SAMPLING));
    }
    Ok(pqverify)
}

#[cfg(test)]
mod tests {
    use super::compare_ml_dsa_rej_ntt_poly;
    use pqverify_primitives::Result;
    use pqverify_primitives::ntt::ml_dsa;

    fn rho(pattern: u8) -> [u8; 32] {
        core::array::from_fn(|index| {
            let mixed = index
                .wrapping_mul(73)
                .wrapping_add(usize::from(pattern))
                .wrapping_mul(11);
            u8::try_from(mixed % 256).unwrap_or(0)
        })
    }

    #[test]
    fn ml_dsa_rej_ntt_matches_pqcore() -> Result<()> {
        let index_pairs = [
            (0_u8, 0_u8),
            (0, 1),
            (1, 2),
            (3, 4),
            (9, 17),
            (127, 128),
            (255, 255),
        ];
        for pattern in [0_u8, 1, 0x5A, 0xA5, 0xFF] {
            let rho = rho(pattern);
            for (s, r) in index_pairs {
                compare_ml_dsa_rej_ntt_poly(&rho, s, r)?;
            }
        }
        Ok(())
    }

    #[test]
    fn ml_dsa_rej_ntt_is_canonical_and_deterministic() -> Result<()> {
        let rho = rho(0x3C);
        let first = compare_ml_dsa_rej_ntt_poly(&rho, 2, 5)?;
        let second = compare_ml_dsa_rej_ntt_poly(&rho, 2, 5)?;
        assert_eq!(first, second);
        assert!(
            first
                .iter()
                .all(|coefficient| *coefficient < ml_dsa::MODULUS)
        );
        Ok(())
    }
}
