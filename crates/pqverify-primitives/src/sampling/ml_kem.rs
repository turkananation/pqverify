//! ML-KEM `SampleNTT` (FIPS 203 Algorithm 7).

use crate::error::{Error, ErrorCode, Result};
use crate::keccak::Shake128;
use crate::ntt::ml_kem::{MODULUS, N};

const SEED_BYTES: usize = 34;
const MAX_ATTEMPTS: usize = 4096;

/// Parses two candidate coefficients from one three-byte SHAKE128 chunk.
///
/// Candidates at or above the modulus are rejected.
#[inline]
pub(crate) fn parse_candidates(b0: u8, b1: u8, b2: u8) -> (Option<u16>, Option<u16>) {
    let byte0 = u16::from(b0);
    let byte1 = u16::from(b1);
    let byte2 = u16::from(b2);
    let first = byte0 + ((byte1 & 0x0F) << 8);
    let second = (byte1 >> 4) + (byte2 << 4);
    let first_valid = if first < MODULUS { Some(first) } else { None };
    let second_valid = if second < MODULUS { Some(second) } else { None };
    (first_valid, second_valid)
}

/// Samples a polynomial in the NTT domain from `rho || j || i`.
pub fn sample_ntt(rho: &[u8; 32], j: u8, i: u8) -> Result<[u16; N]> {
    let mut seed = [0_u8; SEED_BYTES];
    if let Some(prefix) = seed.get_mut(..32) {
        for (destination, source) in prefix.iter_mut().zip(rho.iter()) {
            *destination = *source;
        }
    } else {
        return Err(Error::internal(41));
    }
    if let Some(slot) = seed.get_mut(32) {
        *slot = j;
    }
    if let Some(slot) = seed.get_mut(33) {
        *slot = i;
    }

    let mut xof = Shake128::new()?;
    xof.absorb(&seed)?;
    xof.finalize()?;

    let mut output = [0_u16; N];
    let mut accepted = 0_usize;
    let mut attempts = 0_usize;

    while accepted < N && attempts < MAX_ATTEMPTS {
        let mut chunk = [0_u8; 3];
        xof.squeeze(&mut chunk)?;
        let b0 = chunk.first().copied().unwrap_or(0);
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let (first, second) = parse_candidates(b0, b1, b2);

        if let Some(value) = first
            && let Some(slot) = output.get_mut(accepted)
        {
            *slot = value;
            accepted += 1;
        }
        if accepted < N
            && let Some(value) = second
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
    use super::{parse_candidates, sample_ntt};
    use crate::error::Result;
    use crate::ntt::ml_kem::{MODULUS, N};

    const PREFIX: [u16; 8] = [1642, 1316, 3309, 3204, 1436, 289, 1683, 2323];
    const SUFFIX: [u16; 4] = [1181, 1973, 2847, 1454];

    #[test]
    fn sample_ntt_matches_reference_vector() -> Result<()> {
        let rho: [u8; 32] = core::array::from_fn(|index| u8::try_from(index).unwrap_or(0));
        let output = sample_ntt(&rho, 1, 2)?;
        let prefix: [u16; 8] =
            core::array::from_fn(|index| output.get(index).copied().unwrap_or(u16::MAX));
        let suffix: [u16; 4] =
            core::array::from_fn(|index| output.get(252 + index).copied().unwrap_or(u16::MAX));
        assert_eq!(prefix, PREFIX);
        assert_eq!(suffix, SUFFIX);
        Ok(())
    }

    #[test]
    fn sample_ntt_is_deterministic_and_reduced() -> Result<()> {
        let rho = [0x5A_u8; 32];
        let first = sample_ntt(&rho, 4, 9)?;
        let second = sample_ntt(&rho, 4, 9)?;
        assert_eq!(first, second);
        assert_eq!(first.len(), N);
        assert!(first.iter().all(|coefficient| *coefficient < MODULUS));
        Ok(())
    }

    #[test]
    fn parser_rejects_both_candidates_when_out_of_range() {
        assert_eq!(parse_candidates(0xFF, 0xFF, 0xFF), (None, None));
    }
}
