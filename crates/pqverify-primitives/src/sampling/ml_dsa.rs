//! ML-DSA `RejNTTPoly` (FIPS 204 Algorithm 30).

use crate::error::{Error, ErrorCode, Result};
use crate::keccak::Shake128;
use crate::ntt::ml_dsa::{MODULUS, N};

const SEED_BYTES: usize = 34;
const MAX_ATTEMPTS: usize = 4096;

/// Parses one 23-bit candidate coefficient from a three-byte SHAKE128 chunk.
///
/// The high bit of the third byte is masked off. Candidates at or above the
/// modulus are rejected.
#[inline]
pub(crate) fn parse_candidate(b0: u8, b1: u8, b2: u8) -> Option<u32> {
    let value = u32::from(b0) + (u32::from(b1) << 8) + (u32::from(b2 & 0x7F) << 16);
    if value < MODULUS { Some(value) } else { None }
}

/// Samples one polynomial in the NTT domain from `rho || s || r`.
pub fn rej_ntt_poly(rho: &[u8; 32], s: u8, r: u8) -> Result<[u32; N]> {
    let mut seed = [0_u8; SEED_BYTES];
    if let Some(prefix) = seed.get_mut(..32) {
        for (destination, source) in prefix.iter_mut().zip(rho.iter()) {
            *destination = *source;
        }
    } else {
        return Err(Error::internal(42));
    }
    if let Some(slot) = seed.get_mut(32) {
        *slot = s;
    }
    if let Some(slot) = seed.get_mut(33) {
        *slot = r;
    }

    let mut xof = Shake128::new()?;
    xof.absorb(&seed)?;
    xof.finalize()?;

    let mut output = [0_u32; N];
    let mut accepted = 0_usize;
    let mut attempts = 0_usize;

    while accepted < N && attempts < MAX_ATTEMPTS {
        let mut chunk = [0_u8; 3];
        xof.squeeze(&mut chunk)?;
        let b0 = chunk.first().copied().unwrap_or(0);
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        if let Some(value) = parse_candidate(b0, b1, b2)
            && let Some(slot) = output.get_mut(accepted)
        {
            *slot = value;
            accepted += 1;
        }
        attempts += 1;
    }

    if accepted != N {
        return Err(Error::new(
            ErrorCode::SamplingExhausted,
            u32::try_from(accepted).unwrap_or(u32::MAX),
        ));
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::{parse_candidate, rej_ntt_poly};
    use crate::error::Result;
    use crate::ntt::ml_dsa::{MODULUS, N};

    const PREFIX: [u32; 8] = [
        6_552_510, 227_193, 335_514, 4_431_508, 7_255_857, 6_251_566, 7_038_328, 8_322_820,
    ];
    const SUFFIX: [u32; 4] = [3_643_541, 4_223_335, 8_188_023, 6_186_726];

    #[test]
    fn rej_ntt_poly_matches_reference_vector() -> Result<()> {
        let rho: [u8; 32] = core::array::from_fn(|index| u8::try_from(index).unwrap_or(0));
        let output = rej_ntt_poly(&rho, 3, 4)?;
        let prefix: [u32; 8] =
            core::array::from_fn(|index| output.get(index).copied().unwrap_or(u32::MAX));
        let suffix: [u32; 4] =
            core::array::from_fn(|index| output.get(252 + index).copied().unwrap_or(u32::MAX));
        assert_eq!(prefix, PREFIX);
        assert_eq!(suffix, SUFFIX);
        Ok(())
    }

    #[test]
    fn rej_ntt_poly_is_deterministic_and_reduced() -> Result<()> {
        let rho = [0xA5_u8; 32];
        let first = rej_ntt_poly(&rho, 1, 2)?;
        let second = rej_ntt_poly(&rho, 1, 2)?;
        assert_eq!(first, second);
        assert_eq!(first.len(), N);
        assert!(first.iter().all(|coefficient| *coefficient < MODULUS));
        Ok(())
    }

    #[test]
    fn parser_masks_top_bit_and_rejects_out_of_range() {
        // 0xFF_FFFF & 0x7F_FFFF = 0x7F_FFFF = 8_388_607, above q.
        assert_eq!(parse_candidate(0xFF, 0xFF, 0xFF), None);
        // Setting the top bit of b2 does not change the 23-bit value.
        assert_eq!(parse_candidate(0x01, 0x00, 0x80), Some(1));
    }
}
