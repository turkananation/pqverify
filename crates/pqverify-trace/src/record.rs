//! Fixed-width trace records and their canonical big-endian encoding.
//!
//! A record is 39 bytes on the wire:
//!
//! | Offset | Size | Field      |
//! | --- | --- | --- |
//! | 0 | 2 | stage      |
//! | 2 | 4 | sequence   |
//! | 6 | 1 | kind       |
//! | 7 | 32 | digest     |
//!
//! Every multi-byte field is big-endian, and decoding rejects both truncated
//! and trailing input.

use pqverify_core::Digest;

use crate::error::TraceError;

/// Number of digest bytes carried by a trace record.
pub const TRACE_DIGEST_BYTES: usize = 32;
/// Encoded length of a trace record: stage (2) + sequence (4) + kind (1) + digest (32).
pub const TRACE_RECORD_BYTES: usize = 39;

/// A checkpoint record emitted by the golden model, RTL, or firmware.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TraceRecord {
    stage: u16,
    sequence: u32,
    kind: u8,
    digest: Digest,
}

impl TraceRecord {
    /// Creates a record from its fields.
    #[must_use]
    pub const fn new(stage: u16, sequence: u32, kind: u8, digest: Digest) -> Self {
        Self {
            stage,
            sequence,
            kind,
            digest,
        }
    }

    /// Returns the stage identifier.
    #[must_use]
    pub const fn stage(&self) -> u16 {
        self.stage
    }

    /// Returns the sequence number.
    #[must_use]
    pub const fn sequence(&self) -> u32 {
        self.sequence
    }

    /// Returns the record kind.
    #[must_use]
    pub const fn kind(&self) -> u8 {
        self.kind
    }

    /// Returns the checkpoint digest.
    #[must_use]
    pub const fn digest(&self) -> Digest {
        self.digest
    }

    /// Encodes the record into its canonical big-endian 39-byte form.
    #[must_use]
    pub fn encode(&self) -> [u8; TRACE_RECORD_BYTES] {
        let mut encoded = [0_u8; TRACE_RECORD_BYTES];
        let fields = self
            .stage
            .to_be_bytes()
            .into_iter()
            .chain(self.sequence.to_be_bytes())
            .chain([self.kind])
            .chain(self.digest.into_bytes());
        for (slot, byte) in encoded.iter_mut().zip(fields) {
            *slot = byte;
        }
        encoded
    }

    /// Decodes a canonical record from exactly 39 bytes.
    ///
    /// # Errors
    ///
    /// Returns [`TraceError::Truncated`] when fewer than 39 bytes are supplied
    /// and [`TraceError::Trailing`] when more are supplied.
    pub fn decode(bytes: &[u8]) -> Result<Self, TraceError> {
        if bytes.len() < TRACE_RECORD_BYTES {
            return Err(TraceError::Truncated {
                actual: bytes.len(),
            });
        }
        if bytes.len() > TRACE_RECORD_BYTES {
            return Err(TraceError::Trailing {
                extra: bytes.len() - TRACE_RECORD_BYTES,
            });
        }
        let (stage, rest) = take::<2>(bytes)?;
        let (sequence, rest) = take::<4>(rest)?;
        let (kind, rest) = take::<1>(rest)?;
        let (digest, rest) = take::<TRACE_DIGEST_BYTES>(rest)?;
        debug_assert!(rest.is_empty());
        Ok(Self {
            stage: u16::from_be_bytes(*stage),
            sequence: u32::from_be_bytes(*sequence),
            kind: u8::from_be_bytes(*kind),
            digest: Digest::from_bytes(*digest),
        })
    }
}

fn take<const N: usize>(input: &[u8]) -> Result<(&[u8; N], &[u8]), TraceError> {
    let (head, rest) = input.split_at_checked(N).ok_or(TraceError::Truncated {
        actual: input.len(),
    })?;
    let head = <&[u8; N]>::try_from(head).map_err(|_| TraceError::Truncated {
        actual: input.len(),
    })?;
    Ok((head, rest))
}
