//! Chained, domain-separated SHA3-256 transcripts over framed payloads.
//!
//! The empty transcript digest is
//! `SHA3-256(DOMAIN_TAG || 0^32)`. Each [`Transcript::append`] replaces the
//! chain with
//! `SHA3-256(DOMAIN_TAG || previous_chain || canonical_header || payload)`.
//! The canonical header carries the stage, sequence, and payload length, so
//! re-framing or reordering frames changes the transcript digest.

use pqverify_primitives::keccak::KeccakSponge;
use pqverify_primitives::{Error, ErrorCode, Result};

use crate::digest::{DIGEST_BYTES, Digest};
use crate::frame::{FRAME_HEADER_BYTES, FrameHeader};

/// SHA3-256 byte rate (FIPS 202).
const SHA3_256_RATE_BYTES: usize = 136;
/// SHA3 domain-separation suffix (FIPS 202).
const SHA3_DOMAIN_BYTE: u8 = 0x06;
/// Transcript domain tag, including its terminating zero byte.
const DOMAIN_TAG: &[u8] = b"PQVERIFY/TRANSCRIPT/V1\0";
/// `SHA3-256(DOMAIN_TAG || 0^32)`, checked by a known-answer test.
const EMPTY_CHAIN: [u8; DIGEST_BYTES] = [
    0x13, 0xD9, 0xF4, 0x26, 0x53, 0x88, 0x6D, 0xEA, 0x01, 0xBB, 0x30, 0x0E, 0x1A, 0x9D, 0x5E, 0xD1,
    0x70, 0x64, 0x72, 0x6F, 0x57, 0x09, 0xC0, 0xEF, 0x9F, 0x7F, 0x89, 0x57, 0x35, 0x38, 0x9B, 0xF0,
];
const DETAIL_FRAME_COUNT_OVERFLOW: u32 = 0x0201;

/// Chained SHA3-256 transcript over framed payloads.
#[derive(Clone, Debug)]
pub struct Transcript {
    chain: Digest,
    frames: u64,
}

impl Transcript {
    /// Creates an empty transcript at the domain-separated empty-chain digest.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            chain: Digest::from_bytes(EMPTY_CHAIN),
            frames: 0,
        }
    }

    /// Returns the current chained digest.
    #[must_use]
    pub const fn digest(&self) -> Digest {
        self.chain
    }

    /// Returns the number of frames absorbed so far.
    #[must_use]
    pub const fn frame_count(&self) -> u64 {
        self.frames
    }

    /// Frames and absorbs `payload`, returning the updated chained digest.
    ///
    /// Oversized payloads are rejected before any transcript state changes.
    pub fn append(&mut self, stage: u16, sequence: u32, payload: &[u8]) -> Result<Digest> {
        let header = FrameHeader::new(stage, sequence, payload)?;
        let next_frames = self
            .frames
            .checked_add(1)
            .ok_or_else(|| Error::new(ErrorCode::Overflow, DETAIL_FRAME_COUNT_OVERFLOW))?;
        let header_bytes = header.encode();
        let next_digest = chain_digest(self.chain.as_bytes(), &header_bytes, payload)?;
        self.chain = next_digest;
        self.frames = next_frames;
        Ok(next_digest)
    }

    /// Resets the transcript to its empty state.
    pub fn reset(&mut self) {
        self.chain = Digest::from_bytes(EMPTY_CHAIN);
        self.frames = 0;
    }
}

impl Default for Transcript {
    fn default() -> Self {
        Self::new()
    }
}

fn chain_digest(
    previous: &[u8; DIGEST_BYTES],
    header: &[u8; FRAME_HEADER_BYTES],
    payload: &[u8],
) -> Result<Digest> {
    let mut sponge = KeccakSponge::new(SHA3_256_RATE_BYTES, SHA3_DOMAIN_BYTE)?;
    sponge.absorb(DOMAIN_TAG)?;
    sponge.absorb(previous)?;
    sponge.absorb(header)?;
    sponge.absorb(payload)?;
    sponge.finalize()?;
    let mut digest = [0_u8; DIGEST_BYTES];
    sponge.squeeze(&mut digest)?;
    Ok(Digest::from_bytes(digest))
}

#[cfg(test)]
mod tests {
    use super::{EMPTY_CHAIN, Transcript};
    use crate::digest::DIGEST_BYTES;
    use crate::frame::MAX_PAYLOAD_BYTES;
    use pqverify_primitives::{ErrorCode, Result};

    /// SHA3-256(DOMAIN_TAG || EMPTY_CHAIN || frame(0x0102, 0x03040506, "abc")).
    const KAT_FRAME_1: [u8; DIGEST_BYTES] = [
        0x82, 0xEA, 0x7B, 0x2B, 0x24, 0x73, 0xF2, 0x5E, 0xFA, 0x23, 0x35, 0x16, 0x6E, 0x9C, 0xA6,
        0xF2, 0x05, 0x6F, 0xEA, 0xDF, 0x3B, 0x32, 0xC0, 0x51, 0xE8, 0x82, 0x13, 0xD6, 0x03, 0x98,
        0x1A, 0x98,
    ];

    /// Next chain digest after appending frame(7, 8, "").
    const KAT_FRAME_2: [u8; DIGEST_BYTES] = [
        0xB0, 0x00, 0x70, 0x4B, 0x0B, 0xAF, 0x72, 0x1F, 0x12, 0xF5, 0x19, 0x76, 0xD3, 0x04, 0xE2,
        0x05, 0xED, 0x90, 0xCB, 0xC5, 0x0A, 0xCC, 0xA9, 0x72, 0xF3, 0xF3, 0x83, 0x15, 0x86, 0x40,
        0x8D, 0x30,
    ];

    #[test]
    fn empty_transcript_matches_known_answer() {
        let transcript = Transcript::new();
        assert_eq!(transcript.digest().into_bytes(), EMPTY_CHAIN);
        assert_eq!(transcript.frame_count(), 0);
    }

    #[test]
    fn frame_chain_matches_known_answers() -> Result<()> {
        let mut transcript = Transcript::new();
        let first = transcript.append(0x0102, 0x0304_0506, b"abc")?;
        assert_eq!(first.into_bytes(), KAT_FRAME_1);
        assert_eq!(transcript.frame_count(), 1);

        let second = transcript.append(7, 8, &[])?;
        assert_eq!(second.into_bytes(), KAT_FRAME_2);
        assert_eq!(transcript.frame_count(), 2);
        assert!(bool::from(second.ct_eq(&transcript.digest())));
        Ok(())
    }

    #[test]
    fn framing_distinguishes_stage_sequence_and_payload() -> Result<()> {
        let mut base = Transcript::new();
        let base_digest = base.append(1, 2, b"ab")?;

        let mut other_payload = Transcript::new();
        let payload_digest = other_payload.append(1, 2, b"ac")?;
        assert!(!bool::from(base_digest.ct_eq(&payload_digest)));

        let mut other_stage = Transcript::new();
        let stage_digest = other_stage.append(2, 2, b"ab")?;
        assert!(!bool::from(base_digest.ct_eq(&stage_digest)));

        let mut other_sequence = Transcript::new();
        let sequence_digest = other_sequence.append(1, 3, b"ab")?;
        assert!(!bool::from(base_digest.ct_eq(&sequence_digest)));
        Ok(())
    }

    #[test]
    fn oversize_payload_is_rejected_without_mutation() -> Result<()> {
        let mut transcript = Transcript::new();
        let initial = transcript.append(1, 2, b"ok")?;
        let oversized = [0_u8; MAX_PAYLOAD_BYTES + 1];

        assert!(matches!(
            transcript.append(3, 4, &oversized),
            Err(error) if error.code() == ErrorCode::InvalidArgument
        ));
        assert_eq!(transcript.frame_count(), 1);
        assert!(bool::from(initial.ct_eq(&transcript.digest())));
        Ok(())
    }

    #[test]
    fn max_payload_is_accepted() -> Result<()> {
        let payload = [0x5A_u8; MAX_PAYLOAD_BYTES];
        let mut transcript = Transcript::new();
        let digest = transcript.append(9, 10, &payload)?;
        assert_eq!(transcript.frame_count(), 1);
        assert!(!bool::from(digest.ct_eq(&Transcript::new().digest())));
        Ok(())
    }

    #[test]
    fn reset_restores_empty_state() -> Result<()> {
        let mut transcript = Transcript::new();
        let _ = transcript.append(1, 2, b"state")?;
        assert_eq!(transcript.frame_count(), 1);
        transcript.reset();
        assert_eq!(transcript.frame_count(), 0);
        assert_eq!(transcript.digest().into_bytes(), EMPTY_CHAIN);
        Ok(())
    }
}
