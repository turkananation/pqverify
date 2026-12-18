//! Canonical ML-DSA NTT and inverse NTT (FIPS 204 Algorithms 41 and 42).
//!
//! Coefficients are represented in `[0, 8380417)`. Unlike ML-KEM, the
//! transform has eight layers and is fully split over all 256 roots.

use crate::error::{Error, Result};
use crate::ntt::tables::ML_DSA_ZETAS as ZETAS;

/// ML-DSA coefficient modulus.
pub const MODULUS: u32 = 8_380_417;

/// Polynomial degree.
pub const N: usize = 256;

const MODULUS_U64: u64 = 8_380_417;
const INVERSE_256: u32 = 8_347_681;

#[inline]
fn add_mod(left: u32, right: u32) -> u32 {
    let sum = left + right;
    if sum >= MODULUS { sum - MODULUS } else { sum }
}

#[inline]
fn sub_mod(left: u32, right: u32) -> u32 {
    let difference = left + MODULUS - right;
    if difference >= MODULUS {
        difference - MODULUS
    } else {
        difference
    }
}

#[inline]
fn mul_mod(left: u32, right: u32) -> u32 {
    let product = (u64::from(left) * u64::from(right)) % MODULUS_U64;
    u32::try_from(product).unwrap_or(0)
}

/// Applies one forward butterfly and returns `(a + zeta*b, a - zeta*b)`.
#[inline]
pub(crate) fn butterfly(a: u32, b: u32, zeta: u32) -> (u32, u32) {
    let product = mul_mod(zeta, b);
    (add_mod(a, product), sub_mod(a, product))
}

fn validate(input: &[u32; N]) -> Result<()> {
    if input.iter().any(|coefficient| *coefficient >= MODULUS) {
        return Err(Error::out_of_range(2));
    }
    Ok(())
}

/// Computes the FIPS 204 forward NTT of a degree-256 polynomial.
pub fn ntt(input: &[u32; N]) -> Result<[u32; N]> {
    validate(input)?;
    let mut output = *input;
    let mut zeta_index = 1_usize;
    let mut length = 128_usize;

    while length > 0 {
        let block_size = length.checked_mul(2).ok_or(Error::internal(21))?;
        for block in output.chunks_exact_mut(block_size) {
            let (low, high) = block
                .split_at_mut_checked(length)
                .ok_or(Error::internal(22))?;
            let zeta = ZETAS.get(zeta_index).copied().ok_or(Error::internal(23))?;
            zeta_index = zeta_index.checked_add(1).ok_or(Error::internal(24))?;
            for (left, right) in low.iter_mut().zip(high.iter_mut()) {
                let (new_left, new_right) = butterfly(*left, *right, zeta);
                *left = new_left;
                *right = new_right;
            }
        }
        length >>= 1;
    }

    if zeta_index != 256 {
        return Err(Error::internal(25));
    }
    Ok(output)
}

/// Computes the FIPS 204 inverse NTT, returning canonical coefficients.
pub fn intt(input: &[u32; N]) -> Result<[u32; N]> {
    validate(input)?;
    let mut output = *input;
    let mut zeta_index = 255_usize;
    let mut length = 1_usize;

    while length <= 128 {
        let block_size = length.checked_mul(2).ok_or(Error::internal(26))?;
        for block in output.chunks_exact_mut(block_size) {
            let (low, high) = block
                .split_at_mut_checked(length)
                .ok_or(Error::internal(27))?;
            let zeta = ZETAS.get(zeta_index).copied().ok_or(Error::internal(28))?;
            zeta_index = zeta_index.checked_sub(1).ok_or(Error::internal(29))?;
            for (left, right) in low.iter_mut().zip(high.iter_mut()) {
                let previous_left = *left;
                *left = add_mod(previous_left, *right);
                *right = mul_mod(zeta, sub_mod(*right, previous_left));
            }
        }
        length = length.checked_mul(2).ok_or(Error::internal(30))?;
    }

    if zeta_index != 0 {
        return Err(Error::internal(31));
    }
    for coefficient in &mut output {
        *coefficient = mul_mod(*coefficient, INVERSE_256);
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::{MODULUS, N, add_mod, intt, mul_mod, ntt, sub_mod};
    use crate::error::{ErrorCode, Result};

    const NTT_PREFIX: [u32; 16] = [
        8_023_823, 4_949_942, 5_503_697, 7_227_518, 4_077_164, 903_461, 2_287_113, 3_389_395,
        1_447_936, 3_912_035, 3_833_152, 5_335_025, 7_966_085, 8_118_989, 7_144_945, 7_460_296,
    ];

    const NTT_SUFFIX: [u32; 8] = [
        2_425_536, 68_499, 3_777_265, 7_056_830, 6_555_455, 981_963, 8_074_937, 3_279_003,
    ];

    fn ascending_input() -> [u32; N] {
        core::array::from_fn(|index| u32::try_from(index).unwrap_or(0))
    }

    fn naive_negacyclic_mul(left: &[u32; N], right: &[u32; N]) -> [u32; N] {
        let mut output = [0_u32; N];
        for (left_index, left_value) in left.iter().enumerate() {
            for (right_index, right_value) in right.iter().enumerate() {
                let raw_index = left_index + right_index;
                let wrapped = raw_index >= N;
                let index = if wrapped { raw_index - N } else { raw_index };
                let product = mul_mod(*left_value, *right_value);
                let signed = if wrapped {
                    sub_mod(0, product)
                } else {
                    product
                };
                if let Some(slot) = output.get_mut(index) {
                    *slot = add_mod(*slot, signed);
                }
            }
        }
        output
    }

    #[test]
    fn ntt_matches_published_reference_prefix_and_suffix() -> Result<()> {
        let output = ntt(&ascending_input())?;
        let prefix: [u32; 16] =
            core::array::from_fn(|index| output.get(index).copied().unwrap_or(u32::MAX));
        let suffix: [u32; 8] =
            core::array::from_fn(|index| output.get(248 + index).copied().unwrap_or(u32::MAX));
        assert_eq!(prefix, NTT_PREFIX);
        assert_eq!(suffix, NTT_SUFFIX);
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
    fn ntt_is_a_ring_homomorphism() -> Result<()> {
        let left = ascending_input();
        let right: [u32; N] = core::array::from_fn(|index| {
            u32::try_from((7 * index + 11) % usize::try_from(MODULUS).unwrap_or(1)).unwrap_or(0)
        });
        let expected_product = naive_negacyclic_mul(&left, &right);

        let left_hat = ntt(&left)?;
        let right_hat = ntt(&right)?;
        let pointwise: [u32; N] = core::array::from_fn(|index| {
            let a = left_hat.get(index).copied().unwrap_or(0);
            let b = right_hat.get(index).copied().unwrap_or(0);
            mul_mod(a, b)
        });
        let actual_product = intt(&pointwise)?;
        assert_eq!(actual_product, expected_product);
        Ok(())
    }

    #[test]
    fn out_of_range_coefficient_is_rejected() {
        let mut input = [0_u32; N];
        if let Some(first) = input.first_mut() {
            *first = MODULUS;
        }
        assert!(matches!(ntt(&input), Err(error) if error.code() == ErrorCode::OutOfRange));
        assert!(matches!(intt(&input), Err(error) if error.code() == ErrorCode::OutOfRange));
    }
}
