//! SLH-DSA address-encoding agreement with `pqcore-slhdsa`.
//!
//! FIPS 205 Section 4.2 defines a 32-byte address and the 22-byte compressed
//! form used by the SHA-2 hash functions. PQCore's `Address` type and its
//! setters are public, so both encodings are compared against an independent
//! encoder written here from the specification.
//!
//! PQCore's WOTS+ module is private, so WOTS message digits cannot be reached
//! from another crate and are not compared.

use pqcore_slhdsa::address::{Address, AddressType};
use pqverify_primitives::{Error, Result};

const DETAIL_ADDRESS: u32 = 0x5001;
const DETAIL_COMPRESSED_ADDRESS: u32 = 0x5002;

/// Compares PQCore's 32-byte and compressed address encodings against an
/// independent FIPS 205 encoder.
///
/// `word_a`, `word_b`, and `word_c` fill the twelve type-specific bytes in
/// order; for `Tree` addresses they are tree height, tree index, and zero.
///
/// # Errors
///
/// Returns an error when either encoding differs.
pub fn compare_slh_dsa_address(
    layer: u32,
    tree: u64,
    kind: AddressType,
    word_a: u32,
    word_b: u32,
    word_c: u32,
) -> Result<()> {
    let mut address = Address::new();
    address.set_layer(layer);
    address.set_tree(tree);
    address.set_type_and_clear(kind);
    address.set_key_pair(word_a);
    address.set_chain(word_b);
    address.set_hash(word_c);

    let expected = golden_address(layer, tree, kind.value(), word_a, word_b, word_c);
    if address.as_bytes() != expected.as_slice() {
        return Err(Error::internal(DETAIL_ADDRESS));
    }

    let expected = golden_compressed(layer, tree, kind.value(), word_a, word_b, word_c);
    if address.compressed() != expected {
        return Err(Error::internal(DETAIL_COMPRESSED_ADDRESS));
    }
    Ok(())
}

/// Independent encoding: layer (4) || tree (12) || type (4) || fields (12).
fn golden_address(
    layer: u32,
    tree: u64,
    kind: u32,
    word_a: u32,
    word_b: u32,
    word_c: u32,
) -> [u8; 32] {
    let mut encoded = [0_u8; 32];
    let fields = layer
        .to_be_bytes()
        .into_iter()
        .chain([0_u8; 4])
        .chain(tree.to_be_bytes())
        .chain(kind.to_be_bytes())
        .chain(word_a.to_be_bytes())
        .chain(word_b.to_be_bytes())
        .chain(word_c.to_be_bytes());
    for (slot, byte) in encoded.iter_mut().zip(fields) {
        *slot = byte;
    }
    encoded
}

/// Independent encoding: layer low byte || tree low 8 bytes || type low byte
/// || fields (12), per FIPS 205 Figure 18.
fn golden_compressed(
    layer: u32,
    tree: u64,
    kind: u32,
    word_a: u32,
    word_b: u32,
    word_c: u32,
) -> [u8; 22] {
    let layer_low = layer.to_be_bytes().last().copied().unwrap_or(0);
    let kind_low = kind.to_be_bytes().last().copied().unwrap_or(0);
    let mut encoded = [0_u8; 22];
    let fields = [layer_low]
        .into_iter()
        .chain(tree.to_be_bytes())
        .chain([kind_low])
        .chain(word_a.to_be_bytes())
        .chain(word_b.to_be_bytes())
        .chain(word_c.to_be_bytes());
    for (slot, byte) in encoded.iter_mut().zip(fields) {
        *slot = byte;
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::compare_slh_dsa_address;
    use pqcore_slhdsa::address::AddressType;
    use pqverify_primitives::Result;

    const TYPES: [AddressType; 7] = [
        AddressType::WotsHash,
        AddressType::WotsPk,
        AddressType::Tree,
        AddressType::ForsTree,
        AddressType::ForsRoots,
        AddressType::WotsPrf,
        AddressType::ForsPrf,
    ];

    #[test]
    fn addresses_match_for_every_type_and_field_pattern() -> Result<()> {
        let patterns = [
            (0_u32, 0_u64, 0_u32, 0_u32, 0_u32),
            (
                1,
                0x0102_0304_0506_0708,
                0x1122_3344,
                0x5566_7788,
                0x99AA_BBCC,
            ),
            (u32::MAX, u64::MAX, u32::MAX, u32::MAX, u32::MAX),
        ];
        for kind in TYPES {
            for (layer, tree, word_a, word_b, word_c) in patterns {
                compare_slh_dsa_address(layer, tree, kind, word_a, word_b, word_c)?;
            }
        }
        Ok(())
    }
}
