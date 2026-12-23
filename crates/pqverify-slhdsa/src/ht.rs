//! FIPS 205 hypertree (Algorithms 12 and 13).

use pqverify_primitives::{Error, Result};

use crate::address::Address;
use crate::hash::Hashes;
use crate::node::Node;
use crate::xmss;

fn internal() -> Error {
    Error::internal(0x0A01)
}

fn invalid() -> Error {
    Error::invalid_argument(0x0A02)
}

fn tree_layer_mask(hashes: &Hashes) -> u64 {
    let height = u32::try_from(hashes.params().h_prime()).unwrap_or(u32::MAX);
    1_u64.checked_shl(height).unwrap_or(0).wrapping_sub(1)
}

/// FIPS 205 Algorithm 12 `ht_sign`.
pub(crate) fn sign(
    hashes: &Hashes,
    message: &Node,
    sk_seed: &Node,
    mut index_tree: u64,
    mut index_leaf: u32,
    signature: &mut [u8],
) -> Result<()> {
    let params = hashes.params();
    let xmss_len = params.xmss_signature_bytes();
    if signature.len() != params.hypertree_signature_bytes() {
        return Err(invalid());
    }
    let mask = tree_layer_mask(hashes);
    let mut address = Address::new();
    address.set_tree(index_tree);
    let mut current = *message;

    for (layer, chunk) in signature.chunks_mut(xmss_len).take(params.d()).enumerate() {
        if layer > 0 {
            index_leaf = u32::try_from(index_tree & mask).unwrap_or(0);
            index_tree >>= params.h_prime();
            address.set_layer(u32::try_from(layer).map_err(|_| internal())?);
            address.set_tree(index_tree);
        }
        xmss::sign(hashes, &current, sk_seed, index_leaf, &address, chunk)?;
        if layer.saturating_add(1) < params.d() {
            current = xmss::pk_from_sig(hashes, index_leaf, chunk, &current, &address)?;
        }
    }
    Ok(())
}

/// FIPS 205 Algorithm 13 `ht_verify`.
pub(crate) fn verify(
    hashes: &Hashes,
    message: &Node,
    signature: &[u8],
    mut index_tree: u64,
    mut index_leaf: u32,
    public_root: &Node,
) -> Result<bool> {
    let params = hashes.params();
    let xmss_len = params.xmss_signature_bytes();
    if signature.len() != params.hypertree_signature_bytes() {
        return Err(invalid());
    }
    let mask = tree_layer_mask(hashes);
    let mut address = Address::new();
    address.set_tree(index_tree);
    let mut current = *message;

    for (layer, chunk) in signature.chunks(xmss_len).take(params.d()).enumerate() {
        if layer > 0 {
            index_leaf = u32::try_from(index_tree & mask).unwrap_or(0);
            index_tree >>= params.h_prime();
            address.set_layer(u32::try_from(layer).map_err(|_| internal())?);
            address.set_tree(index_tree);
        }
        current = xmss::pk_from_sig(hashes, index_leaf, chunk, &current, &address)?;
    }
    Ok(current == *public_root)
}

#[cfg(test)]
mod tests {
    use super::{sign, verify};
    use crate::address::Address;
    use crate::hash::Hashes;
    use crate::node::Node;
    use crate::params::Parameters;
    use crate::xmss;
    use pqverify_primitives::Result;

    fn node(bytes: &[u8]) -> Node {
        Node::from_slice(bytes).unwrap_or_else(|_| Node::zeroed(0))
    }

    #[test]
    fn hypertree_signature_verifies_and_rejects_tampering() -> Result<()> {
        let params = Parameters::SLH_DSA_SHAKE_128F;
        let sk_seed = node(&[1_u8; 16]);
        let hashes = Hashes::new(params, node(&[2_u8; 16]));
        let mut address = Address::new();
        address.set_layer(u32::try_from(params.d()).unwrap_or(0).saturating_sub(1));
        let root = xmss::node(
            &hashes,
            &sk_seed,
            0,
            u32::try_from(params.h_prime()).unwrap_or(0),
            &address,
        )?;

        let message = node(&[3_u8; 16]);
        let mut signature = [0_u8; 22 * 38 * 16];
        sign(&hashes, &message, &sk_seed, 0x0102, 5, &mut signature)?;
        assert!(verify(&hashes, &message, &signature, 0x0102, 5, &root)?);

        if let Some(byte) = signature.first_mut() {
            *byte ^= 0x01;
        }
        assert!(!verify(&hashes, &message, &signature, 0x0102, 5, &root)?);
        Ok(())
    }
}
