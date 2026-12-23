//! Polynomial and polynomial-vector arithmetic for the ML-KEM golden model.
//!
//! Coefficients are canonical `[0, q)` `u16` values throughout. The NTT
//! itself comes from `pqverify-primitives`; the base-case multiply here uses
//! the FIPS 203 twiddle `gamma_i = zeta^(2 * BitRev7(i) + 1)`.

use pqverify_primitives::ntt::ml_kem::{MODULUS, N, intt, ntt};
use pqverify_primitives::sampling::ml_kem::sample_ntt;
use pqverify_primitives::{Error, Result};

use crate::hash::shake256_parts;
use crate::params::MAX_RANK;

/// One degree-256 polynomial with coefficients in `[0, q)`.
pub(crate) type Poly = [u16; N];

/// Maximum CBD byte stream length: `64 * eta` for `eta <= 3`.
const MAX_CBD_BYTES: usize = 192;
/// Number of coefficient pairs in the NTT domain.
const PAIRS: usize = N / 2;

fn internal() -> Error {
    Error::internal(0x0301)
}

fn invalid() -> Error {
    Error::invalid_argument(0x0302)
}

/// `gamma_i = zeta^(2 * BitRev7(i) + 1)`, the FIPS 203 base-case twiddle.
///
/// The values are the literal expansion of `17^(2 * BitRev7(i) + 1) mod q`;
/// the `gamma_table_matches_the_fips_203_definition` test re-derives every
/// entry from the definition.
const GAMMAS: [u16; PAIRS] = [
    17, 3312, 2761, 568, 583, 2746, 2649, 680, 1637, 1692, 723, 2606, 2288, 1041, 1100, 2229, 1409,
    1920, 2662, 667, 3281, 48, 233, 3096, 756, 2573, 2156, 1173, 3015, 314, 3050, 279, 1703, 1626,
    1651, 1678, 2789, 540, 1789, 1540, 1847, 1482, 952, 2377, 1461, 1868, 2687, 642, 939, 2390,
    2308, 1021, 2437, 892, 2388, 941, 733, 2596, 2337, 992, 268, 3061, 641, 2688, 1584, 1745, 2298,
    1031, 2037, 1292, 3220, 109, 375, 2954, 2549, 780, 2090, 1239, 1645, 1684, 1063, 2266, 319,
    3010, 2773, 556, 757, 2572, 2099, 1230, 561, 2768, 2466, 863, 2594, 735, 2804, 525, 1092, 2237,
    403, 2926, 1026, 2303, 1143, 2186, 2150, 1179, 2775, 554, 886, 2443, 1722, 1607, 1212, 2117,
    1874, 1455, 1029, 2300, 2110, 1219, 2935, 394, 885, 2444, 2154, 1175,
];

fn mul_mod(left: u16, right: u16) -> u16 {
    let product = u64::from(left) * u64::from(right);
    u16::try_from(product % u64::from(MODULUS)).unwrap_or(0)
}

fn add_mod(left: u16, right: u16) -> Result<u16> {
    let sum = u32::from(left) + u32::from(right);
    let modulus = u32::from(MODULUS);
    let reduced = if sum >= modulus { sum - modulus } else { sum };
    u16::try_from(reduced).map_err(|_| internal())
}

/// Returns the zero polynomial.
pub(crate) fn zero() -> Poly {
    [0_u16; N]
}

/// Adds `other` into `accumulator`, reducing modulo `q`.
pub(crate) fn add_assign(accumulator: &mut Poly, other: &Poly) -> Result<()> {
    for (left, right) in accumulator.iter_mut().zip(other.iter()) {
        *left = add_mod(*left, *right)?;
    }
    Ok(())
}

/// Subtracts `other` from `accumulator`, reducing modulo `q`.
pub(crate) fn sub_assign(accumulator: &mut Poly, other: &Poly) -> Result<()> {
    let modulus = u32::from(MODULUS);
    for (left, right) in accumulator.iter_mut().zip(other.iter()) {
        let difference = u32::from(*left) + modulus - u32::from(*right);
        let reduced = if difference >= modulus {
            difference - modulus
        } else {
            difference
        };
        *left = u16::try_from(reduced).map_err(|_| internal())?;
    }
    Ok(())
}

/// FIPS 203 `MultiplyNTTs`: base-case multiplication of two NTT-domain
/// polynomials, including the final inverse-NTT scaling elsewhere.
pub(crate) fn multiply_ntts(left: &Poly, right: &Poly) -> Result<Poly> {
    let mut output = [0_u16; N];
    let (left_pairs, _) = left.as_chunks::<2>();
    let (right_pairs, _) = right.as_chunks::<2>();
    let (output_pairs, _) = output.as_chunks_mut::<2>();
    let pairs = left_pairs
        .iter()
        .zip(right_pairs.iter())
        .zip(output_pairs.iter_mut());
    for (index, ((left_pair, right_pair), output_pair)) in pairs.enumerate() {
        let [a0, a1] = *left_pair;
        let [b0, b1] = *right_pair;
        let gamma = GAMMAS.get(index).copied().ok_or_else(internal)?;
        let c0 = add_mod(mul_mod(a0, b0), mul_mod(mul_mod(a1, b1), gamma))?;
        let c1 = add_mod(mul_mod(a0, b1), mul_mod(a1, b0))?;
        let [first, second] = output_pair;
        *first = c0;
        *second = c1;
    }
    Ok(output)
}

fn bit(bytes: &[u8], position: usize) -> Result<u8> {
    let byte = bytes.get(position / 8).copied().ok_or_else(internal)?;
    Ok((byte >> (position % 8)) & 1)
}

/// FIPS 203 `SamplePolyCBD_eta(PRF(seed, nonce))`.
pub(crate) fn sample_poly_cbd(eta: usize, seed: &[u8; 32], nonce: u8) -> Result<Poly> {
    if eta == 0 || eta > 3 {
        return Err(invalid());
    }
    let needed = 64 * eta;
    let mut buffer = [0_u8; MAX_CBD_BYTES];
    let stream = buffer.get_mut(..needed).ok_or_else(internal)?;
    let nonce_bytes = [nonce];
    shake256_parts(&[seed, &nonce_bytes], stream)?;

    let mut poly = [0_u16; N];
    for (index, coefficient) in poly.iter_mut().enumerate() {
        let base = 2 * eta * index;
        let mut x = 0_u32;
        let mut y = 0_u32;
        for offset in 0..eta {
            x = x.wrapping_add(u32::from(bit(&buffer, base + offset)?));
            y = y.wrapping_add(u32::from(bit(&buffer, base + eta + offset)?));
        }
        let difference = if x >= y {
            x - y
        } else {
            x + u32::from(MODULUS) - y
        };
        *coefficient = u16::try_from(difference).map_err(|_| internal())?;
    }
    Ok(poly)
}

/// Samples matrix entry `A[row][column] = SampleNTT(rho || column || row)`.
pub(crate) fn sample_matrix_entry(rho: &[u8; 32], row: usize, column: usize) -> Result<Poly> {
    let column_byte = u8::try_from(column).map_err(|_| invalid())?;
    let row_byte = u8::try_from(row).map_err(|_| invalid())?;
    sample_ntt(rho, column_byte, row_byte)
}

/// Computes `out[row] = sum_column A[row][column] * vector[column]` in the NTT
/// domain.
pub(crate) fn matrix_vector_mul(rho: &[u8; 32], vector: &[Poly], out: &mut [Poly]) -> Result<()> {
    matrix_vector_mul_inner(rho, vector, out, false)
}

/// Computes `out[row] = sum_column A[column][row] * vector[column]`, the
/// transpose used by K-PKE encryption.
pub(crate) fn matrix_transpose_vector_mul(
    rho: &[u8; 32],
    vector: &[Poly],
    out: &mut [Poly],
) -> Result<()> {
    matrix_vector_mul_inner(rho, vector, out, true)
}

fn matrix_vector_mul_inner(
    rho: &[u8; 32],
    vector: &[Poly],
    out: &mut [Poly],
    transposed: bool,
) -> Result<()> {
    let rank = vector.len();
    if rank == 0 || rank > MAX_RANK || out.len() != rank {
        return Err(invalid());
    }
    for (row, slot) in out.iter_mut().enumerate() {
        let mut accumulator = zero();
        for (column, operand) in vector.iter().enumerate() {
            let entry = if transposed {
                sample_matrix_entry(rho, column, row)?
            } else {
                sample_matrix_entry(rho, row, column)?
            };
            let product = multiply_ntts(&entry, operand)?;
            add_assign(&mut accumulator, &product)?;
        }
        *slot = accumulator;
    }
    Ok(())
}

/// Applies the forward NTT to every polynomial of a vector.
pub(crate) fn polyvec_ntt(vector: &mut [Poly]) -> Result<()> {
    for poly in vector.iter_mut() {
        *poly = ntt(poly)?;
    }
    Ok(())
}

/// Applies the inverse NTT to every polynomial of a vector.
pub(crate) fn polyvec_intt(vector: &mut [Poly]) -> Result<()> {
    for poly in vector.iter_mut() {
        *poly = intt(poly)?;
    }
    Ok(())
}

/// Adds `other` into `accumulator` polynomial by polynomial.
pub(crate) fn polyvec_add_assign(accumulator: &mut [Poly], other: &[Poly]) -> Result<()> {
    if accumulator.len() != other.len() {
        return Err(invalid());
    }
    for (left, right) in accumulator.iter_mut().zip(other.iter()) {
        add_assign(left, right)?;
    }
    Ok(())
}

/// Computes the NTT-domain dot product of two equally long vectors.
pub(crate) fn dot_product(left: &[Poly], right: &[Poly]) -> Result<Poly> {
    if left.len() != right.len() || left.is_empty() {
        return Err(invalid());
    }
    let mut accumulator = zero();
    for (left_poly, right_poly) in left.iter().zip(right.iter()) {
        let product = multiply_ntts(left_poly, right_poly)?;
        add_assign(&mut accumulator, &product)?;
    }
    Ok(accumulator)
}

#[cfg(test)]
mod tests {
    use super::{
        GAMMAS, Poly, add_assign, dot_product, matrix_transpose_vector_mul, matrix_vector_mul,
        multiply_ntts, polyvec_add_assign, polyvec_intt, polyvec_ntt, sample_poly_cbd, zero,
    };

    const PRIMITIVE_ROOT: u32 = 17;

    fn bit_reverse7(value: usize) -> usize {
        let mut result = 0_usize;
        let mut index = 0_usize;
        while index < 7 {
            result = (result << 1) | ((value >> index) & 1);
            index += 1;
        }
        result
    }

    fn pow_mod(mut base: u32, mut exponent: u32) -> u16 {
        let modulus = u32::from(MODULUS);
        let mut result = 1_u32;
        base %= modulus;
        while exponent > 0 {
            if exponent & 1 == 1 {
                result = (result * base) % modulus;
            }
            base = (base * base) % modulus;
            exponent >>= 1;
        }
        u16::try_from(result).unwrap_or(0)
    }
    use pqverify_primitives::ntt::ml_kem::{MODULUS, N, intt, ntt};
    use pqverify_primitives::{ErrorCode, Result};

    fn pattern(scale: u16) -> Poly {
        core::array::from_fn(|index| {
            let value = u16::try_from(index).unwrap_or(0);
            value.wrapping_mul(scale) % MODULUS
        })
    }

    #[test]
    fn gamma_table_matches_the_fips_203_definition() {
        assert_eq!(GAMMAS.len(), N / 2);
        for (index, gamma) in GAMMAS.iter().enumerate() {
            let exponent = u32::try_from(2 * bit_reverse7(index) + 1).unwrap_or(0);
            assert_eq!(*gamma, pow_mod(PRIMITIVE_ROOT, exponent));
        }
        assert_eq!(GAMMAS.first().copied(), Some(17));
    }

    #[test]
    fn ntt_multiplication_matches_schoolbook_negacyclic_product() -> Result<()> {
        let left = pattern(7);
        let right = pattern(11);
        let mut expected = [0_i64; N];
        for (left_index, left_value) in left.iter().enumerate() {
            for (right_index, right_value) in right.iter().enumerate() {
                let index = left_index + right_index;
                let value = i64::from(*left_value) * i64::from(*right_value);
                if index < N {
                    if let Some(slot) = expected.get_mut(index) {
                        *slot += value;
                    }
                } else if let Some(slot) = expected.get_mut(index - N) {
                    *slot -= value;
                }
            }
        }
        let expected: Poly = core::array::from_fn(|index| {
            let raw = expected.get(index).copied().unwrap_or(0);
            let modulus = i64::from(MODULUS);
            let reduced = ((raw % modulus) + modulus) % modulus;
            u16::try_from(reduced).unwrap_or(0)
        });

        let left_hat = ntt(&left)?;
        let right_hat = ntt(&right)?;
        let product = multiply_ntts(&left_hat, &right_hat)?;
        assert_eq!(intt(&product)?, expected);
        Ok(())
    }

    #[test]
    fn polyvec_ntt_round_trips() -> Result<()> {
        let mut vector = [pattern(3), pattern(5)];
        let original = vector;
        polyvec_ntt(&mut vector)?;
        polyvec_intt(&mut vector)?;
        assert_eq!(vector, original);
        Ok(())
    }

    #[test]
    fn cbd_is_deterministic_bounded_and_nonce_sensitive() -> Result<()> {
        let seed = [0x5A_u8; 32];
        for eta in [2_usize, 3] {
            let first = sample_poly_cbd(eta, &seed, 1)?;
            let second = sample_poly_cbd(eta, &seed, 1)?;
            let third = sample_poly_cbd(eta, &seed, 2)?;
            assert_eq!(first, second);
            assert_ne!(first, third);
            assert!(first.iter().all(|coefficient| *coefficient < MODULUS));
            let eta_u16 = u16::try_from(eta).unwrap_or(0);
            assert!(first.iter().all(|coefficient| *coefficient <= eta_u16
                || *coefficient >= MODULUS - eta_u16));
        }
        Ok(())
    }

    #[test]
    fn matrix_vector_multiplication_is_deterministic() -> Result<()> {
        let rho = [7_u8; 32];
        let vector = [pattern(1), pattern(2)];
        let mut first = [zero(), zero()];
        let mut second = [zero(), zero()];
        matrix_vector_mul(&rho, &vector, &mut first)?;
        matrix_vector_mul(&rho, &vector, &mut second)?;
        assert_eq!(first, second);
        let mut transposed = [zero(), zero()];
        matrix_transpose_vector_mul(&rho, &vector, &mut transposed)?;
        assert_ne!(first, transposed);
        Ok(())
    }

    #[test]
    fn vector_arithmetic_rejects_length_mismatches() -> Result<()> {
        let mut short = [zero()];
        let long = [zero(), zero()];
        assert!(matches!(
            polyvec_add_assign(&mut short, &long),
            Err(error) if error.code() == ErrorCode::InvalidArgument
        ));
        assert!(matches!(
            dot_product(&long, &short),
            Err(error) if error.code() == ErrorCode::InvalidArgument
        ));
        assert!(matches!(
            matrix_vector_mul(&[0_u8; 32], &long, &mut short),
            Err(error) if error.code() == ErrorCode::InvalidArgument
        ));
        let mut accumulator = zero();
        add_assign(&mut accumulator, &zero())?;
        assert_eq!(accumulator, zero());
        Ok(())
    }
}
