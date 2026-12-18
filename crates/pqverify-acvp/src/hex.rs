//! Bounded hexadecimal decoding for vector payload fields.

use crate::error::{
    DETAIL_HEX_INVALID_DIGIT, DETAIL_HEX_LENGTH_MISMATCH, DETAIL_HEX_ODD_LENGTH, Result, invalid,
};

fn nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn decode_hex(text: &str) -> Result<Vec<u8>> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(invalid(DETAIL_HEX_ODD_LENGTH));
    }
    let mut output = Vec::with_capacity(bytes.len() / 2);
    let (pairs, remainder) = bytes.as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(invalid(DETAIL_HEX_ODD_LENGTH));
    }
    for pair in pairs {
        let [high_byte, low_byte] = *pair;
        let high = nibble(high_byte).ok_or_else(|| invalid(DETAIL_HEX_INVALID_DIGIT))?;
        let low = nibble(low_byte).ok_or_else(|| invalid(DETAIL_HEX_INVALID_DIGIT))?;
        output.push((high << 4) | low);
    }
    Ok(output)
}

pub(crate) fn decode_exact<const N: usize>(text: &str) -> Result<[u8; N]> {
    let bytes = decode_hex(text)?;
    bytes
        .try_into()
        .map_err(|_| invalid(DETAIL_HEX_LENGTH_MISMATCH))
}

#[cfg(feature = "ml-kem-adapter")]
pub(crate) fn decode_u16_le<const N: usize>(text: &str) -> Result<[u16; N]> {
    let bytes = decode_hex(text)?;
    let expected = N
        .checked_mul(2)
        .ok_or_else(|| invalid(DETAIL_HEX_LENGTH_MISMATCH))?;
    if bytes.len() != expected {
        return Err(invalid(DETAIL_HEX_LENGTH_MISMATCH));
    }
    let (pairs, remainder) = bytes.as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(invalid(DETAIL_HEX_LENGTH_MISMATCH));
    }
    let mut values = Vec::with_capacity(N);
    for pair in pairs {
        values.push(u16::from_le_bytes(*pair));
    }
    values
        .try_into()
        .map_err(|_| invalid(DETAIL_HEX_LENGTH_MISMATCH))
}

#[cfg(feature = "ml-dsa-adapter")]
pub(crate) fn decode_u32_le<const N: usize>(text: &str) -> Result<[u32; N]> {
    let bytes = decode_hex(text)?;
    let expected = N
        .checked_mul(4)
        .ok_or_else(|| invalid(DETAIL_HEX_LENGTH_MISMATCH))?;
    if bytes.len() != expected {
        return Err(invalid(DETAIL_HEX_LENGTH_MISMATCH));
    }
    let (quads, remainder) = bytes.as_chunks::<4>();
    if !remainder.is_empty() {
        return Err(invalid(DETAIL_HEX_LENGTH_MISMATCH));
    }
    let mut values = Vec::with_capacity(N);
    for quad in quads {
        values.push(u32::from_le_bytes(*quad));
    }
    values
        .try_into()
        .map_err(|_| invalid(DETAIL_HEX_LENGTH_MISMATCH))
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "ml-kem-adapter")]
    use super::decode_u16_le;
    #[cfg(feature = "ml-dsa-adapter")]
    use super::decode_u32_le;
    use super::{decode_exact, decode_hex};
    use crate::error::{ErrorCode, Result};

    #[test]
    fn decodes_hex_case_insensitively() -> Result<()> {
        assert_eq!(decode_hex("00aF10")?, vec![0x00, 0xAF, 0x10]);
        assert_eq!(decode_exact::<2>("BEEF")?, [0xBE, 0xEF]);
        Ok(())
    }

    #[test]
    fn rejects_malformed_hex() {
        for text in ["0", "zz", "0g"] {
            assert!(matches!(
                decode_hex(text),
                Err(error) if error.code() == ErrorCode::InvalidArgument
            ));
        }
        assert!(matches!(
            decode_exact::<2>("00"),
            Err(error) if error.code() == ErrorCode::InvalidArgument
        ));
        #[cfg(feature = "ml-kem-adapter")]
        assert!(matches!(
            decode_u16_le::<2>("0000"),
            Err(error) if error.code() == ErrorCode::InvalidArgument
        ));
        #[cfg(feature = "ml-dsa-adapter")]
        assert!(matches!(
            decode_u32_le::<2>("00000000"),
            Err(error) if error.code() == ErrorCode::InvalidArgument
        ));
    }
}
