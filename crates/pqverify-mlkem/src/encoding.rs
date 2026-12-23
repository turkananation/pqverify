//! FIPS 203 byte encoding, decoding, compression, and decompression.

use pqverify_primitives::ntt::ml_kem::{MODULUS, N};
use pqverify_primitives::{Error, Result};

/// Maximum encoded width in bits (`ByteEncode_12`).
const MAX_BITS: usize = 12;
/// `floor(q / 2)`, the rounding term of `Compress`.
const HALF_MODULUS: u32 = 1664;

fn invalid() -> Error {
    Error::invalid_argument(0x0201)
}

fn internal() -> Error {
    Error::internal(0x0202)
}

fn range() -> Error {
    Error::out_of_range(0x0203)
}

fn width(bits: usize) -> Result<u32> {
    if bits == 0 || bits > MAX_BITS {
        return Err(invalid());
    }
    u32::try_from(bits).map_err(|_| invalid())
}

fn encoded_len(bits: usize) -> Result<usize> {
    let total = N.checked_mul(bits).ok_or_else(invalid)?;
    Ok(total / 8)
}

/// Encodes 256 coefficients as `bits`-bit integers, least significant bit
/// first (FIPS 203 Algorithm 5).
///
/// Every coefficient must already fit in `bits` bits; a wider value is
/// rejected instead of being truncated.
pub(crate) fn encode(coefficients: &[u16; N], bits: usize, out: &mut [u8]) -> Result<()> {
    let width = width(bits)?;
    if out.len() != encoded_len(bits)? {
        return Err(invalid());
    }
    let limit = 1_u32 << width;
    let mut accumulator = 0_u32;
    let mut pending = 0_u32;
    let mut position = 0_usize;

    for coefficient in coefficients {
        let value = u32::from(*coefficient);
        if value >= limit {
            return Err(range());
        }
        accumulator |= value << pending;
        pending = pending.checked_add(width).ok_or_else(internal)?;
        while pending >= 8 {
            let slot = out.get_mut(position).ok_or_else(internal)?;
            *slot = u8::try_from(accumulator & 0xFF).map_err(|_| internal())?;
            position = position.checked_add(1).ok_or_else(internal)?;
            accumulator >>= 8;
            pending -= 8;
        }
    }

    if pending != 0 || position != out.len() {
        return Err(internal());
    }
    Ok(())
}

/// Decodes 256 `bits`-bit integers, least significant bit first (FIPS 203
/// Algorithm 6).
///
/// For `bits = 12` a coefficient can exceed the modulus; callers that need
/// canonical coefficients must check the range themselves.
pub(crate) fn decode(bytes: &[u8], bits: usize) -> Result<[u16; N]> {
    let width = width(bits)?;
    if bytes.len() != encoded_len(bits)? {
        return Err(invalid());
    }
    let mask = (1_u32 << width) - 1;
    let mut output = [0_u16; N];
    let mut accumulator = 0_u32;
    let mut available = 0_u32;
    let mut position = 0_usize;

    for coefficient in &mut output {
        while available < width {
            let byte = bytes.get(position).copied().ok_or_else(internal)?;
            accumulator |= u32::from(byte) << available;
            available = available.checked_add(8).ok_or_else(internal)?;
            position = position.checked_add(1).ok_or_else(internal)?;
        }
        *coefficient = u16::try_from(accumulator & mask).map_err(|_| internal())?;
        accumulator >>= width;
        available -= width;
    }
    Ok(output)
}

/// Computes `Compress_bits(x) = round(2^bits / q * x) mod 2^bits`.
///
/// The rounding matches FIPS 203: `floor((2^bits * x + q/2) / q)`, where the
/// division is exact integer division and `q/2` is `1664`.
pub(crate) fn compress(coefficient: u16, bits: usize) -> Result<u16> {
    let width = width(bits)?;
    if coefficient >= MODULUS {
        return Err(range());
    }
    let shifted = u32::from(coefficient)
        .checked_shl(width)
        .ok_or_else(internal)?;
    let numerator = shifted.checked_add(HALF_MODULUS).ok_or_else(internal)?;
    let value = numerator / u32::from(MODULUS);
    let mask = (1_u32 << width) - 1;
    u16::try_from(value & mask).map_err(|_| internal())
}

/// Computes `Decompress_bits(y) = round(q / 2^bits * y)`.
pub(crate) fn decompress(value: u16, bits: usize) -> Result<u16> {
    let width = width(bits)?;
    let raw = u32::from(value);
    if raw >= 1_u32 << width {
        return Err(range());
    }
    let product = u32::from(MODULUS).checked_mul(raw).ok_or_else(internal)?;
    let rounding = 1_u32 << (width - 1);
    let numerator = product.checked_add(rounding).ok_or_else(internal)?;
    u16::try_from(numerator >> width).map_err(|_| internal())
}

#[cfg(test)]
mod tests {
    use super::{compress, decode, decompress, encode};
    use pqverify_primitives::ntt::ml_kem::{MODULUS, N};
    use pqverify_primitives::{ErrorCode, Result};

    fn pattern() -> [u16; N] {
        core::array::from_fn(|index| u16::try_from(index % usize::from(MODULUS)).unwrap_or(0))
    }

    #[test]
    fn encode_decode_round_trips_every_width() -> Result<()> {
        let coefficients = pattern();
        for bits in [1_usize, 4, 5, 10, 11, 12] {
            let mask = (1_u16 << bits) - 1;
            let reduced: [u16; N] =
                core::array::from_fn(|index| coefficients.get(index).copied().unwrap_or(0) & mask);
            let mut buffer = [0_u8; 384];
            let encoded = buffer.get_mut(..N * bits / 8).unwrap_or(&mut []);
            encode(&reduced, bits, encoded)?;
            assert_eq!(decode(encoded, bits)?, reduced);
        }
        Ok(())
    }

    #[test]
    fn compression_matches_fips_203_formulas() -> Result<()> {
        assert_eq!(compress(0, 1)?, 0);
        assert_eq!(compress(1664, 1)?, 1);
        assert_eq!(compress(3328, 1)?, 0);
        assert_eq!(decompress(1, 1)?, 1665);
        assert_eq!(decompress(0, 1)?, 0);
        for coefficient in [0_u16, 1, 832, 1664, 1665, 2496, 3328] {
            for bits in [4_usize, 5, 10, 11] {
                let compressed = compress(coefficient, bits)?;
                assert!(usize::from(compressed) < 1 << bits);
                let restored = decompress(compressed, bits)?;
                assert!(restored < MODULUS);
                let distance = u32::from(restored.abs_diff(coefficient));
                let circular = distance.min(u32::from(MODULUS) - distance);
                let tolerance = (u32::from(MODULUS) >> (bits + 1)) + 1;
                assert!(circular <= tolerance);
            }
        }
        Ok(())
    }

    #[test]
    fn invalid_inputs_are_rejected() {
        let coefficients = [0_u16; N];
        let mut buffer = [0_u8; 384];
        assert!(matches!(
            encode(&coefficients, 0, &mut buffer),
            Err(error) if error.code() == ErrorCode::InvalidArgument
        ));
        assert!(matches!(
            encode(&coefficients, 12, &mut buffer[..383]),
            Err(error) if error.code() == ErrorCode::InvalidArgument
        ));
        assert!(matches!(
            compress(MODULUS, 10),
            Err(error) if error.code() == ErrorCode::OutOfRange
        ));
        assert!(matches!(
            decompress(1024, 10),
            Err(error) if error.code() == ErrorCode::OutOfRange
        ));
        let mut too_wide = [0_u16; N];
        if let Some(first) = too_wide.first_mut() {
            *first = 2;
        }
        assert!(matches!(
            encode(&too_wide, 1, &mut buffer[..32]),
            Err(error) if error.code() == ErrorCode::OutOfRange
        ));
    }
}
