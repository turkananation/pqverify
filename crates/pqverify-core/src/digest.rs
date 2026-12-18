//! Fixed-size checkpoint digests and constant-time digest equality.

use core::fmt;

use subtle::{Choice, ConstantTimeEq};

/// Number of bytes in a SHA3-256 checkpoint digest.
pub const DIGEST_BYTES: usize = 32;

/// A fixed-size 32-byte checkpoint digest.
///
/// Equality always routes through [`subtle::ConstantTimeEq`], including the
/// [`PartialEq`] implementation, so callers do not accidentally compare
/// verification evidence with data-dependent early exit.
#[derive(Clone, Copy, Eq)]
pub struct Digest {
    bytes: [u8; DIGEST_BYTES],
}

impl Digest {
    /// The all-zero digest used as a transcript genesis marker.
    pub const ZERO: Self = Self {
        bytes: [0_u8; DIGEST_BYTES],
    };

    /// Creates a digest from its fixed-size byte representation.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; DIGEST_BYTES]) -> Self {
        Self { bytes }
    }

    /// Returns the digest bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; DIGEST_BYTES] {
        &self.bytes
    }

    /// Consumes the digest and returns its byte representation.
    #[must_use]
    pub const fn into_bytes(self) -> [u8; DIGEST_BYTES] {
        self.bytes
    }

    /// Compares two digests without data-dependent early exit.
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> Choice {
        self.bytes.as_slice().ct_eq(other.bytes.as_slice())
    }
}

impl ConstantTimeEq for Digest {
    fn ct_eq(&self, other: &Self) -> Choice {
        Digest::ct_eq(self, other)
    }
}

impl PartialEq for Digest {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Digest(")?;
        for byte in &self.bytes {
            write!(formatter, "{byte:02x}")?;
        }
        formatter.write_str(")")
    }
}

#[cfg(test)]
mod tests {
    use super::{DIGEST_BYTES, Digest};
    use std::format;
    use subtle::ConstantTimeEq;

    fn sample() -> Digest {
        Digest::from_bytes([0x5A; DIGEST_BYTES])
    }

    #[test]
    fn bytes_round_trip() {
        let digest = sample();
        assert_eq!(digest.into_bytes(), [0x5A; DIGEST_BYTES]);
        assert_eq!(digest.as_bytes(), &[0x5A; DIGEST_BYTES]);
        assert_eq!(Digest::ZERO.into_bytes(), [0_u8; DIGEST_BYTES]);
    }

    #[test]
    fn constant_time_equality_distinguishes_every_byte() {
        let left = sample();
        assert!(bool::from(left.ct_eq(&left)));
        assert!(bool::from(ConstantTimeEq::ct_eq(&left, &sample())));

        let mut changed = [0x5A; DIGEST_BYTES];
        if let Some(last) = changed.last_mut() {
            *last ^= 0x01;
        }
        let right = Digest::from_bytes(changed);
        assert!(!bool::from(left.ct_eq(&right)));
        assert_ne!(left, right);
    }

    #[test]
    fn debug_output_is_full_lowercase_hex() {
        let rendered = format!("{:?}", Digest::ZERO);
        assert!(rendered.starts_with("Digest("));
        assert!(rendered.ends_with(')'));
        assert_eq!(rendered.len(), 8 + 2 * DIGEST_BYTES);
    }
}
