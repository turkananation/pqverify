//! FIPS 205 Section 4.2 hash addresses.
//!
//! An address is eight big-endian 32-bit words: layer, three tree words,
//! type, and three type-specific words. The 22-byte compressed form used by
//! the SHA-2 instantiations is provided for completeness even though this
//! crate only models the SHAKE sets (SHAKE always hashes the full address).

/// Encoded address length in bytes.
pub const ADDRESS_BYTES: usize = 32;
/// Compressed address length in bytes.
pub const COMPRESSED_ADDRESS_BYTES: usize = 22;

/// Address type discriminants (FIPS 205 Table 4).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum AddressType {
    /// WOTS+ hash chain.
    WotsHash = 0,
    /// WOTS+ public key.
    WotsPk = 1,
    /// Merkle tree hash.
    Tree = 2,
    /// FORS tree.
    ForsTree = 3,
    /// FORS roots.
    ForsRoots = 4,
    /// WOTS+ chain key derivation.
    WotsPrf = 5,
    /// FORS key derivation.
    ForsPrf = 6,
}

impl AddressType {
    /// Returns the numeric discriminant.
    #[must_use]
    pub const fn value(self) -> u32 {
        self as u32
    }
}

/// A 32-byte FIPS 205 address.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Address {
    words: [u32; 8],
}

impl Address {
    /// Creates the all-zero address.
    #[must_use]
    pub const fn new() -> Self {
        Self { words: [0_u32; 8] }
    }

    fn word(&self, index: usize) -> u32 {
        self.words.get(index).copied().unwrap_or(0)
    }

    fn set_word(&mut self, index: usize, value: u32) {
        if let Some(slot) = self.words.get_mut(index) {
            *slot = value;
        }
    }

    /// Sets the layer address (word 0).
    pub fn set_layer(&mut self, layer: u32) {
        self.set_word(0, layer);
    }

    /// Returns the layer address.
    #[must_use]
    pub fn layer(&self) -> u32 {
        self.word(0)
    }

    /// Sets the 8-byte tree address inside the 12-byte tree field.
    pub fn set_tree(&mut self, tree: u64) {
        self.set_word(1, 0);
        self.set_word(2, u32::try_from(tree >> 32).unwrap_or(0));
        self.set_word(3, tree as u32);
    }

    /// Returns the 8-byte tree address.
    #[must_use]
    pub fn tree(&self) -> u64 {
        (u64::from(self.word(2)) << 32) | u64::from(self.word(3))
    }

    /// Sets the address type and clears the twelve type-specific bytes.
    pub fn set_type(&mut self, kind: AddressType) {
        self.set_word(4, kind.value());
        if let Some(tail) = self.words.get_mut(5..) {
            for word in tail {
                *word = 0;
            }
        }
    }

    /// Returns the address type discriminant.
    #[must_use]
    pub fn kind(&self) -> u32 {
        self.word(4)
    }

    /// Sets the key-pair word (word 5).
    pub fn set_key_pair(&mut self, key_pair: u32) {
        self.set_word(5, key_pair);
    }

    /// Returns the key-pair word.
    #[must_use]
    pub fn key_pair(&self) -> u32 {
        self.word(5)
    }

    /// Sets the chain word (word 6).
    pub fn set_chain(&mut self, chain: u32) {
        self.set_word(6, chain);
    }

    /// Returns the chain word.
    #[must_use]
    pub fn chain(&self) -> u32 {
        self.word(6)
    }

    /// Sets the hash word (word 7).
    pub fn set_hash(&mut self, hash: u32) {
        self.set_word(7, hash);
    }

    /// Returns the hash word.
    #[must_use]
    pub fn hash(&self) -> u32 {
        self.word(7)
    }

    /// Sets the tree-height word (word 6).
    pub fn set_tree_height(&mut self, height: u32) {
        self.set_word(6, height);
    }

    /// Returns the tree-height word.
    #[must_use]
    pub fn tree_height(&self) -> u32 {
        self.word(6)
    }

    /// Sets the tree-index word (word 7).
    pub fn set_tree_index(&mut self, index: u32) {
        self.set_word(7, index);
    }

    /// Returns the tree-index word.
    #[must_use]
    pub fn tree_index(&self) -> u32 {
        self.word(7)
    }

    /// Encodes the address as 32 big-endian bytes.
    #[must_use]
    pub fn encode(&self) -> [u8; ADDRESS_BYTES] {
        let mut encoded = [0_u8; ADDRESS_BYTES];
        let (chunks, _) = encoded.as_chunks_mut::<4>();
        for (chunk, word) in chunks.iter_mut().zip(self.words.iter()) {
            for (slot, byte) in chunk.iter_mut().zip(word.to_be_bytes().iter()) {
                *slot = *byte;
            }
        }
        encoded
    }

    /// Returns the 22-byte compressed form
    /// `ADRS[3] || ADRS[8..16] || ADRS[19] || ADRS[20..32]` (FIPS 205
    /// Figure 18).
    #[must_use]
    pub fn compressed(&self) -> [u8; COMPRESSED_ADDRESS_BYTES] {
        let encoded = self.encode();
        let mut compressed = [0_u8; COMPRESSED_ADDRESS_BYTES];
        let head = [encoded.get(3).copied().unwrap_or(0)];
        let tree = encoded.get(8..16).unwrap_or(&[]);
        let middle = [encoded.get(19).copied().unwrap_or(0)];
        let tail = encoded.get(20..).unwrap_or(&[]);
        let bytes = head
            .iter()
            .chain(tree.iter())
            .chain(middle.iter())
            .chain(tail.iter());
        for (slot, byte) in compressed.iter_mut().zip(bytes) {
            *slot = *byte;
        }
        compressed
    }
}

#[cfg(test)]
mod tests {
    use super::{Address, AddressType, COMPRESSED_ADDRESS_BYTES};

    #[test]
    fn fields_round_trip_through_their_words() {
        let mut address = Address::new();
        address.set_layer(3);
        address.set_tree(0x0102_0304_0506_0708);
        address.set_type(AddressType::Tree);
        address.set_tree_height(5);
        address.set_tree_index(9);
        assert_eq!(address.layer(), 3);
        assert_eq!(address.tree(), 0x0102_0304_0506_0708);
        assert_eq!(address.kind(), AddressType::Tree.value());
        assert_eq!(address.tree_height(), 5);
        assert_eq!(address.tree_index(), 9);

        address.set_type(AddressType::WotsHash);
        address.set_key_pair(11);
        address.set_chain(12);
        address.set_hash(13);
        assert_eq!(address.key_pair(), 11);
        assert_eq!(address.chain(), 12);
        assert_eq!(address.hash(), 13);
    }

    #[test]
    fn set_type_clears_the_type_specific_words() {
        let mut address = Address::new();
        address.set_key_pair(1);
        address.set_chain(2);
        address.set_hash(3);
        address.set_type(AddressType::ForsRoots);
        assert_eq!(address.key_pair(), 0);
        assert_eq!(address.chain(), 0);
        assert_eq!(address.hash(), 0);
    }

    #[test]
    fn encodings_match_the_fips_205_layout() {
        let mut address = Address::new();
        address.set_layer(1);
        address.set_tree(0x1122_3344_5566_7788);
        address.set_type(AddressType::ForsTree);
        address.set_key_pair(0xAABB_CCDD);
        address.set_tree_height(7);
        address.set_tree_index(8);

        let encoded = address.encode();
        assert_eq!(encoded.get(0..4), Some([0, 0, 0, 1].as_slice()));
        assert_eq!(
            encoded.get(8..16),
            Some([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88].as_slice())
        );
        assert_eq!(encoded.get(16..20), Some([0, 0, 0, 3].as_slice()));
        assert_eq!(
            encoded.get(20..24),
            Some([0xAA, 0xBB, 0xCC, 0xDD].as_slice())
        );

        let compressed = address.compressed();
        assert_eq!(compressed.len(), COMPRESSED_ADDRESS_BYTES);
        assert_eq!(compressed.first().copied(), Some(1));
        assert_eq!(compressed.get(1..9), encoded.get(8..16));
        assert_eq!(compressed.get(9).copied(), encoded.get(19).copied());
        assert_eq!(compressed.get(10..), encoded.get(20..));
    }
}
