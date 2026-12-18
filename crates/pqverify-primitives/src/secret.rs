//! Fixed-capacity secret byte storage with mandatory zeroization.

use core::fmt;

use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Fixed-size byte buffer that wipes itself on drop.
///
/// The type deliberately does not implement `Clone` or `Copy`.
pub struct SecretBytes<const N: usize> {
    bytes: [u8; N],
}

impl<const N: usize> SecretBytes<N> {
    /// Creates a secret buffer from an owned array.
    #[must_use]
    pub const fn new(bytes: [u8; N]) -> Self {
        Self { bytes }
    }

    /// Creates an all-zero secret buffer.
    #[must_use]
    pub const fn zeroed() -> Self {
        Self { bytes: [0_u8; N] }
    }

    /// Returns the number of bytes in the buffer.
    #[must_use]
    pub const fn len(&self) -> usize {
        N
    }

    /// Returns `true` when the buffer has no bytes.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        N == 0
    }

    /// Borrows the secret bytes for a bounded operation.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    /// Mutably borrows the secret bytes for in-place initialization.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.bytes
    }

    /// Compares two secrets without data-dependent early exit.
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> Choice {
        self.bytes.as_slice().ct_eq(other.bytes.as_slice())
    }
}

impl<const N: usize> Zeroize for SecretBytes<N> {
    fn zeroize(&mut self) {
        for byte in &mut self.bytes {
            byte.zeroize();
        }
    }
}

impl<const N: usize> Drop for SecretBytes<N> {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl<const N: usize> ZeroizeOnDrop for SecretBytes<N> {}

impl<const N: usize> fmt::Debug for SecretBytes<N> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SecretBytes(<redacted>)")
    }
}

impl<const N: usize> ConstantTimeEq for SecretBytes<N> {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.bytes.as_slice().ct_eq(other.bytes.as_slice())
    }
}

#[cfg(test)]
mod tests {
    use super::SecretBytes;
    use std::format;
    use subtle::ConstantTimeEq;
    use zeroize::Zeroize;

    #[test]
    fn equal_secrets_compare_equal() {
        let left = SecretBytes::new([7_u8; 32]);
        let right = SecretBytes::new([7_u8; 32]);
        assert!(bool::from(left.ct_eq(&right)));
        assert!(bool::from(left.as_slice().ct_eq(right.as_slice())));
    }

    #[test]
    fn different_secrets_compare_unequal() {
        let left = SecretBytes::new([7_u8; 32]);
        let right = SecretBytes::new([8_u8; 32]);
        assert!(!bool::from(left.ct_eq(&right)));
    }

    #[test]
    fn zeroize_clears_every_byte() {
        let mut secret = SecretBytes::new([0xA5_u8; 16]);
        secret.zeroize();
        assert!(secret.as_slice().iter().all(|byte| *byte == 0));
    }

    #[test]
    fn debug_output_is_redacted() {
        let secret = SecretBytes::new([0x5A_u8; 4]);
        let rendered = format!("{secret:?}");
        assert_eq!(rendered, "SecretBytes(<redacted>)");
    }
}
