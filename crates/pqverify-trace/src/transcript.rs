//! Chained SHA3-256 transcript over canonical trace records.
//!
//! The empty transcript digest is `SHA3-256(DOMAIN_TAG || 0^32)`. Each
//! [`TraceTranscript::absorb`] replaces the chain with
//! `SHA3-256(DOMAIN_TAG || previous_chain || canonical_record)`, so reordering,
//! dropping, or mutating a record changes the transcript digest.

use pqverify_core::Digest;
use pqverify_primitives::keccak::KeccakSponge;

use crate::error::TraceError;
use crate::record::{TRACE_RECORD_BYTES, TraceRecord};

/// SHA3-256 byte rate (FIPS 202).
const SHA3_256_RATE_BYTES: usize = 136;
/// SHA3 domain-separation suffix (FIPS 202).
const SHA3_DOMAIN_BYTE: u8 = 0x06;
/// Trace transcript domain tag, including its terminating zero byte.
const DOMAIN_TAG: &[u8] = b"PQVERIFY/TRACE/V1\0";
/// `SHA3-256(DOMAIN_TAG || 0^32)`, checked by a known-answer test.
const EMPTY_CHAIN: [u8; 32] = [
    0x1E, 0x8F, 0x6E, 0x87, 0x00, 0x94, 0xE5, 0x1D, 0xC2, 0xE7, 0xD6, 0xF9, 0x5D, 0xBE, 0x6D, 0xFE,
    0x13, 0x42, 0x73, 0x68, 0x15, 0x71, 0xB7, 0x70, 0x76, 0xD1, 0x59, 0x64, 0xAC, 0xE3, 0xB4, 0x00,
];

/// Chained SHA3-256 transcript over trace records.
#[derive(Clone, Debug)]
pub struct TraceTranscript {
    chain: Digest,
    records: u64,
}

impl TraceTranscript {
    /// Creates an empty transcript at the domain-separated empty-chain digest.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            chain: Digest::from_bytes(EMPTY_CHAIN),
            records: 0,
        }
    }

    /// Returns the current chained digest.
    #[must_use]
    pub const fn digest(&self) -> Digest {
        self.chain
    }

    /// Returns the number of records absorbed so far.
    #[must_use]
    pub const fn record_count(&self) -> u64 {
        self.records
    }

    /// Absorbs one record and returns the updated chained digest.
    ///
    /// # Errors
    ///
    /// Returns [`TraceError::RecordCountOverflow`] when the record counter
    /// would overflow; the transcript is unchanged in that case.
    pub fn absorb(&mut self, record: &TraceRecord) -> Result<Digest, TraceError> {
        let next_records = self
            .records
            .checked_add(1)
            .ok_or(TraceError::RecordCountOverflow)?;
        let encoded = record.encode();
        let next_chain = chain_digest(self.chain.as_bytes(), &encoded)?;
        self.chain = next_chain;
        self.records = next_records;
        Ok(next_chain)
    }

    /// Resets the transcript to its empty state.
    pub fn reset(&mut self) {
        self.chain = Digest::from_bytes(EMPTY_CHAIN);
        self.records = 0;
    }
}

impl Default for TraceTranscript {
    fn default() -> Self {
        Self::new()
    }
}

fn chain_digest(
    previous: &[u8; 32],
    record: &[u8; TRACE_RECORD_BYTES],
) -> Result<Digest, TraceError> {
    let mut sponge = KeccakSponge::new(SHA3_256_RATE_BYTES, SHA3_DOMAIN_BYTE)?;
    sponge.absorb(DOMAIN_TAG)?;
    sponge.absorb(previous)?;
    sponge.absorb(record)?;
    sponge.finalize()?;
    let mut digest = [0_u8; 32];
    sponge.squeeze(&mut digest)?;
    Ok(Digest::from_bytes(digest))
}
