//! Fixed-capacity `n`-byte values.

use core::fmt;

use pqverify_primitives::{Error, Result};

/// Largest `n` across the FIPS 205 parameter sets.
pub(crate) const MAX_N: usize = 32;

/// An `n`-byte value stored in a fixed 32-byte buffer.
///
/// Only the first `len` bytes are meaningful and the tail is always zero, so
/// the type never allocates while still handling every parameter set.
#[derive(Clone, Copy)]
pub(crate) struct Node {
    bytes: [u8; MAX_N],
    len: usize,
}

impl Node {
    /// Creates a zeroed value of `len` bytes.
    pub(crate) const fn zeroed(len: usize) -> Self {
        Self {
            bytes: [0_u8; MAX_N],
            len,
        }
    }

    /// Copies `source` into a new value.
    pub(crate) fn from_slice(source: &[u8]) -> Result<Self> {
        if source.len() > MAX_N {
            return Err(Error::invalid_argument(0x0601));
        }
        let mut node = Self::zeroed(source.len());
        for (destination, byte) in node.as_mut_slice().iter_mut().zip(source.iter()) {
            *destination = *byte;
        }
        Ok(node)
    }

    /// Borrows the meaningful prefix.
    pub(crate) fn as_slice(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or(&[])
    }

    /// Mutably borrows the meaningful prefix.
    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        self.bytes.get_mut(..self.len).unwrap_or(&mut [])
    }

    /// Returns the number of meaningful bytes.
    pub(crate) const fn len(&self) -> usize {
        self.len
    }
}

impl PartialEq for Node {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl Eq for Node {}

impl fmt::Debug for Node {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Node(<redacted>)")
    }
}
