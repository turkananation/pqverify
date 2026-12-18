//! Const-evaluable helpers for NTT twiddle generation.

/// Reverses the low `bits` bits of `value`.
pub(crate) const fn bit_reverse(value: usize, bits: u32) -> usize {
    let mut result = 0_usize;
    let mut index = 0_u32;
    while index < bits {
        result = (result << 1) | ((value >> index) & 1);
        index += 1;
    }
    result
}

/// Computes `base^exponent mod modulus` by square-and-multiply.
pub(crate) const fn pow_mod(mut base: u64, mut exponent: u64, modulus: u64) -> u64 {
    let mut result = 1_u64;
    base %= modulus;
    while exponent > 0 {
        if exponent & 1 == 1 {
            result = (result * base) % modulus;
        }
        base = (base * base) % modulus;
        exponent >>= 1;
    }
    result
}
