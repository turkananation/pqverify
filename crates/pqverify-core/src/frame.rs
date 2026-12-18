//! Canonical 12-byte framing for transcript payloads.
//!
//! Wire layout (big-endian):
//!
//! | Offset | Size | Field                         |
//! | --- | --- | --- |
//! | 0 | 1 | protocol version (`1`)         |
//! | 1 | 1 | reserved (`0`)                 |
//! | 2 | 2 | stage identifier               |
//! | 4 | 4 | sequence number                |
//! | 8 | 2 | payload length in bytes        |
//! | 10 | 2 | reserved (`0`)                 |
//!
//! Decoding rejects every non-canonical encoding: wrong version, non-zero
//! reserved bytes, or payload lengths above [`MAX_PAYLOAD_BYTES`].

use pqverify_primitives::{Error, ErrorCode, Result};

/// Current frame protocol version.
pub const PROTOCOL_VERSION: u8 = 1;
/// Encoded size of a frame header in bytes.
pub const FRAME_HEADER_BYTES: usize = 12;
/// Maximum payload bytes allowed in a single framed transcript entry.
pub const MAX_PAYLOAD_BYTES: usize = 512;

const RESERVED_BYTE: u8 = 0;
const DETAIL_PAYLOAD_TOO_LONG: u32 = 0x0101;
const DETAIL_UNSUPPORTED_VERSION: u32 = 0x0102;
const DETAIL_NONZERO_RESERVED: u32 = 0x0103;
const DETAIL_INVALID_HEADER_LENGTH: u32 = 0x0104;

/// Validated frame header with a payload length bounded by [`MAX_PAYLOAD_BYTES`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrameHeader {
    stage: u16,
    sequence: u32,
    payload_len: u16,
}

impl FrameHeader {
    /// Creates a header for a payload slice, enforcing the payload budget.
    pub fn new(stage: u16, sequence: u32, payload: &[u8]) -> Result<Self> {
        if payload.len() > MAX_PAYLOAD_BYTES {
            return Err(Error::invalid_argument(DETAIL_PAYLOAD_TOO_LONG));
        }
        let payload_len = u16::try_from(payload.len())
            .map_err(|_| Error::invalid_argument(DETAIL_PAYLOAD_TOO_LONG))?;
        Self::from_parts(stage, sequence, payload_len)
    }

    /// Creates a header from its fields, enforcing the payload budget.
    pub fn from_parts(stage: u16, sequence: u32, payload_len: u16) -> Result<Self> {
        if usize::from(payload_len) > MAX_PAYLOAD_BYTES {
            return Err(Error::invalid_argument(DETAIL_PAYLOAD_TOO_LONG));
        }
        Ok(Self {
            stage,
            sequence,
            payload_len,
        })
    }

    /// Returns the checkpoint stage identifier.
    #[must_use]
    pub const fn stage(&self) -> u16 {
        self.stage
    }

    /// Returns the checkpoint sequence number.
    #[must_use]
    pub const fn sequence(&self) -> u32 {
        self.sequence
    }

    /// Returns the payload length in bytes.
    #[must_use]
    pub const fn payload_len(&self) -> usize {
        self.payload_len as usize
    }

    /// Encodes the header into its canonical 12-byte representation.
    #[must_use]
    pub const fn encode(&self) -> [u8; FRAME_HEADER_BYTES] {
        let [stage_hi, stage_lo] = self.stage.to_be_bytes();
        let [seq_0, seq_1, seq_2, seq_3] = self.sequence.to_be_bytes();
        let [len_hi, len_lo] = self.payload_len.to_be_bytes();
        [
            PROTOCOL_VERSION,
            RESERVED_BYTE,
            stage_hi,
            stage_lo,
            seq_0,
            seq_1,
            seq_2,
            seq_3,
            len_hi,
            len_lo,
            RESERVED_BYTE,
            RESERVED_BYTE,
        ]
    }

    /// Decodes a canonical header from exactly 12 bytes.
    pub fn decode(bytes: &[u8; FRAME_HEADER_BYTES]) -> Result<Self> {
        let [
            version,
            reserved_prefix,
            stage_hi,
            stage_lo,
            seq_0,
            seq_1,
            seq_2,
            seq_3,
            len_hi,
            len_lo,
            reserved_suffix_a,
            reserved_suffix_b,
        ] = *bytes;
        if version != PROTOCOL_VERSION {
            return Err(Error::invalid_argument(DETAIL_UNSUPPORTED_VERSION));
        }
        if (reserved_prefix | reserved_suffix_a | reserved_suffix_b) != 0 {
            return Err(Error::invalid_argument(DETAIL_NONZERO_RESERVED));
        }
        let stage = u16::from_be_bytes([stage_hi, stage_lo]);
        let sequence = u32::from_be_bytes([seq_0, seq_1, seq_2, seq_3]);
        let payload_len = u16::from_be_bytes([len_hi, len_lo]);
        Self::from_parts(stage, sequence, payload_len)
    }

    /// Parses a canonical header from a byte slice of length [`FRAME_HEADER_BYTES`].
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let array: [u8; FRAME_HEADER_BYTES] = bytes
            .try_into()
            .map_err(|_| Error::new(ErrorCode::LengthMismatch, DETAIL_INVALID_HEADER_LENGTH))?;
        Self::decode(&array)
    }
}

#[cfg(test)]
mod tests {
    use super::{FRAME_HEADER_BYTES, FrameHeader, MAX_PAYLOAD_BYTES, PROTOCOL_VERSION};
    use pqverify_primitives::{ErrorCode, Result};

    const VALID: [u8; FRAME_HEADER_BYTES] = [
        PROTOCOL_VERSION,
        0,
        0x01,
        0x02,
        0x03,
        0x04,
        0x05,
        0x06,
        0x00,
        0x03,
        0,
        0,
    ];

    #[test]
    fn encode_uses_canonical_big_endian_layout() -> Result<()> {
        let header = FrameHeader::new(0x0102, 0x0304_0506, b"abc")?;
        assert_eq!(header.stage(), 0x0102);
        assert_eq!(header.sequence(), 0x0304_0506);
        assert_eq!(header.payload_len(), 3);
        assert_eq!(header.encode(), VALID);
        Ok(())
    }

    #[test]
    fn decode_parses_canonical_header() -> Result<()> {
        let header = FrameHeader::decode(&VALID)?;
        assert_eq!(header.stage(), 0x0102);
        assert_eq!(header.sequence(), 0x0304_0506);
        assert_eq!(header.payload_len(), 3);
        assert_eq!(header.encode(), VALID);
        Ok(())
    }

    #[test]
    fn decode_rejects_non_canonical_inputs() {
        let wrong_version = [2, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0];
        let reserved_prefix = [1, 1, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0];
        let reserved_suffix_a = [1, 0, 0, 1, 0, 0, 0, 1, 0, 0, 1, 0];
        let reserved_suffix_b = [1, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1];
        let too_long = [1, 0, 0, 1, 0, 0, 0, 1, 0x02, 0x01, 0, 0];

        for bytes in [
            wrong_version,
            reserved_prefix,
            reserved_suffix_a,
            reserved_suffix_b,
            too_long,
        ] {
            assert!(matches!(
                FrameHeader::decode(&bytes),
                Err(error) if error.code() == ErrorCode::InvalidArgument
            ));
        }
    }

    #[test]
    fn payload_budget_is_enforced_at_both_boundaries() -> Result<()> {
        let oversized = [0_u8; MAX_PAYLOAD_BYTES + 1];
        assert!(matches!(
            FrameHeader::new(1, 2, &oversized),
            Err(error) if error.code() == ErrorCode::InvalidArgument
        ));
        assert!(matches!(
            FrameHeader::from_parts(1, 2, 513),
            Err(error) if error.code() == ErrorCode::InvalidArgument
        ));

        let at_limit = [0_u8; MAX_PAYLOAD_BYTES];
        let header = FrameHeader::new(1, 2, &at_limit)?;
        assert_eq!(header.payload_len(), MAX_PAYLOAD_BYTES);

        let at_limit_bytes = [1, 0, 0, 1, 0, 0, 0, 2, 0x02, 0x00, 0, 0];
        let decoded = FrameHeader::decode(&at_limit_bytes)?;
        assert_eq!(decoded.payload_len(), MAX_PAYLOAD_BYTES);
        Ok(())
    }

    #[test]
    fn parse_requires_exact_header_length() -> Result<()> {
        let parsed = FrameHeader::parse(&VALID)?;
        let decoded = FrameHeader::decode(&VALID)?;
        assert_eq!(parsed, decoded);
        assert!(matches!(
            FrameHeader::parse(&[]),
            Err(error) if error.code() == ErrorCode::LengthMismatch
        ));
        assert!(matches!(
            FrameHeader::parse(&[0_u8; FRAME_HEADER_BYTES - 1]),
            Err(error) if error.code() == ErrorCode::LengthMismatch
        ));
        assert!(matches!(
            FrameHeader::parse(&[0_u8; FRAME_HEADER_BYTES + 1]),
            Err(error) if error.code() == ErrorCode::LengthMismatch
        ));
        Ok(())
    }
}
