//! Canonical ML-KEM NTT and inverse NTT (FIPS 203 Algorithms 9 and 10).
//!
//! Coefficients are represented in the canonical interval `[0, 3329)`. The
//! forward transform stops at length two; inverse NTT restores the canonical
//! coefficient representation, including multiplication by `128^-1 mod q`.

use crate::error::{Error, Result};
use crate::ntt::tables::ML_KEM_ZETAS as ZETAS;

/// ML-KEM coefficient modulus.
pub const MODULUS: u16 = 3329;

/// Polynomial degree.
pub const N: usize = 256;

const MODULUS_U32: u32 = 3329;
const MODULUS_U64: u64 = 3329;
const INVERSE_128: u16 = 3303;

#[inline]
fn add_mod(left: u16, right: u16) -> u16 {
    let sum = u32::from(left) + u32::from(right);
    let reduced = if sum >= MODULUS_U32 {
        sum - MODULUS_U32
    } else {
        sum
    };
    u16::try_from(reduced).unwrap_or(0)
}

#[inline]
fn sub_mod(left: u16, right: u16) -> u16 {
    let difference = u32::from(left) + MODULUS_U32 - u32::from(right);
    let reduced = if difference >= MODULUS_U32 {
        difference - MODULUS_U32
    } else {
        difference
    };
    u16::try_from(reduced).unwrap_or(0)
}

#[inline]
fn mul_mod(left: u16, right: u16) -> u16 {
    let product = (u64::from(left) * u64::from(right)) % MODULUS_U64;
    u16::try_from(product).unwrap_or(0)
}

/// Applies one forward butterfly and returns `(a + zeta*b, a - zeta*b)`.
#[inline]
pub(crate) fn butterfly(a: u16, b: u16, zeta: u16) -> (u16, u16) {
    let product = mul_mod(zeta, b);
    (add_mod(a, product), sub_mod(a, product))
}

fn validate(input: &[u16; N]) -> Result<()> {
    if input.iter().any(|coefficient| *coefficient >= MODULUS) {
        return Err(Error::out_of_range(1));
    }
    Ok(())
}

/// Computes the FIPS 203 forward NTT of a degree-256 polynomial.
pub fn ntt(input: &[u16; N]) -> Result<[u16; N]> {
    validate(input)?;
    let mut output = *input;
    let mut zeta_index = 1_usize;
    let mut length = 128_usize;

    while length >= 2 {
        let block_size = length.checked_mul(2).ok_or(Error::internal(1))?;
        for block in output.chunks_exact_mut(block_size) {
            let (low, high) = block
                .split_at_mut_checked(length)
                .ok_or(Error::internal(2))?;
            let zeta = ZETAS.get(zeta_index).copied().ok_or(Error::internal(3))?;
            zeta_index = zeta_index.checked_add(1).ok_or(Error::internal(4))?;
            for (left, right) in low.iter_mut().zip(high.iter_mut()) {
                let (new_left, new_right) = butterfly(*left, *right, zeta);
                *left = new_left;
                *right = new_right;
            }
        }
        length >>= 1;
    }

    if zeta_index != 128 {
        return Err(Error::internal(5));
    }
    Ok(output)
}

/// Computes the FIPS 203 inverse NTT, returning canonical coefficients.
pub fn intt(input: &[u16; N]) -> Result<[u16; N]> {
    validate(input)?;
    let mut output = *input;
    let mut zeta_index = 127_usize;
    let mut length = 2_usize;

    while length <= 128 {
        let block_size = length.checked_mul(2).ok_or(Error::internal(6))?;
        for block in output.chunks_exact_mut(block_size) {
            let (low, high) = block
                .split_at_mut_checked(length)
                .ok_or(Error::internal(7))?;
            let zeta = ZETAS.get(zeta_index).copied().ok_or(Error::internal(8))?;
            zeta_index = zeta_index.checked_sub(1).ok_or(Error::internal(9))?;
            for (left, right) in low.iter_mut().zip(high.iter_mut()) {
                let previous_left = *left;
                *left = add_mod(previous_left, *right);
                *right = mul_mod(zeta, sub_mod(*right, previous_left));
            }
        }
        length = length.checked_mul(2).ok_or(Error::internal(10))?;
    }

    if zeta_index != 0 {
        return Err(Error::internal(11));
    }
    for coefficient in &mut output {
        *coefficient = mul_mod(*coefficient, INVERSE_128);
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::{MODULUS, N, intt, ntt};
    use crate::error::{ErrorCode, Result};

    const NTT_PREFIX: [u16; 16] = [
        2429, 2845, 425, 795, 1865, 1356, 624, 31, 2483, 2197, 2725, 2668, 2707, 517, 1488, 2194,
    ];

    fn ascending_input() -> [u16; N] {
        core::array::from_fn(|index| u16::try_from(index % usize::from(MODULUS)).unwrap_or(0))
    }

    #[test]
    fn ntt_matches_published_reference_prefix() -> Result<()> {
        let output = ntt(&ascending_input())?;
        let prefix: [u16; 16] =
            core::array::from_fn(|index| output.get(index).copied().unwrap_or(u16::MAX));
        assert_eq!(prefix, NTT_PREFIX);
        Ok(())
    }

    #[test]
    fn ntt_round_trips_through_intt() -> Result<()> {
        let input = ascending_input();
        let transformed = ntt(&input)?;
        let restored = intt(&transformed)?;
        assert_eq!(restored, input);
        Ok(())
    }

    #[test]
    fn zero_polynomial_stays_zero() -> Result<()> {
        let zeros = [0_u16; N];
        let transformed = ntt(&zeros)?;
        assert!(transformed.iter().all(|coefficient| *coefficient == 0));
        let restored = intt(&transformed)?;
        assert!(restored.iter().all(|coefficient| *coefficient == 0));
        Ok(())
    }

    #[test]
    fn out_of_range_coefficient_is_rejected() {
        let mut input = [0_u16; N];
        if let Some(first) = input.first_mut() {
            *first = MODULUS;
        }
        assert!(matches!(ntt(&input), Err(error) if error.code() == ErrorCode::OutOfRange));
        assert!(matches!(intt(&input), Err(error) if error.code() == ErrorCode::OutOfRange));
    }

    #[test]
    fn ntt_is_deterministic() -> Result<()> {
        let input = ascending_input();
        assert_eq!(ntt(&input)?, ntt(&input)?);
        Ok(())
    }
}
