//! FIPS 205 FORS (Algorithms 13 and 14).

use pqverify_primitives::{Error, Result};

use crate::address::{Address, AddressType};
use crate::hash::Hashes;
use crate::node::Node;
use crate::wots::base_2b;

/// Largest FORS tree count (`k = 35`).
pub(crate) const MAX_FORS_TREES: usize = 35;

fn internal() -> Error {
    Error::internal(0x0801)
}

fn invalid() -> Error {
    Error::invalid_argument(0x0802)
}

fn secret(hashes: &Hashes, sk_seed: &Node, address: &Address, index: u32) -> Result<Node> {
    let mut prf_address = *address;
    prf_address.set_type(AddressType::ForsPrf);
    prf_address.set_key_pair(address.key_pair());
    prf_address.set_tree_index(index);
    hashes.prf(&prf_address, sk_seed)
}

/// FIPS 205 Algorithm 14 `fors_node`, recursive over the tree height.
fn node(
    hashes: &Hashes,
    sk_seed: &Node,
    index: u32,
    height: u32,
    address: &Address,
) -> Result<Node> {
    if height == 0 {
        let leaf = secret(hashes, sk_seed, address, index)?;
        let mut leaf_address = *address;
        leaf_address.set_tree_height(0);
        leaf_address.set_tree_index(index);
        return hashes.f(&leaf_address, &leaf);
    }
    let left_index = index.checked_mul(2).ok_or_else(internal)?;
    let right_index = left_index.checked_add(1).ok_or_else(internal)?;
    let left = node(hashes, sk_seed, left_index, height - 1, address)?;
    let right = node(hashes, sk_seed, right_index, height - 1, address)?;
    let mut inner_address = *address;
    inner_address.set_tree_height(height);
    inner_address.set_tree_index(index);
    hashes.h(&inner_address, &left, &right)
}

/// FIPS 205 Algorithm 13 `fors_sign`.
pub(crate) fn sign(
    hashes: &Hashes,
    message_digest: &[u8],
    sk_seed: &Node,
    address: &Address,
    signature: &mut [u8],
) -> Result<()> {
    let params = hashes.params();
    let (k, a, n) = (params.k(), params.a(), params.n());
    if message_digest.len() != params.fors_message_bytes()
        || signature.len() != params.fors_signature_bytes()
    {
        return Err(invalid());
    }
    let mut indices = [0_u16; MAX_FORS_TREES];
    base_2b(
        message_digest,
        indices.get_mut(..k).ok_or_else(internal)?,
        a,
    )?;

    let per_tree = (a + 1) * n;
    for (tree, chunk) in signature.chunks_mut(per_tree).take(k).enumerate() {
        let tree = u32::try_from(tree).map_err(|_| internal())?;
        let index = u32::from(indices.get(tree as usize).copied().unwrap_or(0));
        let leaf_index = (tree << a) | index;
        let secret = secret(hashes, sk_seed, address, leaf_index)?;
        let (head, auth) = chunk.split_at_mut_checked(n).ok_or_else(internal)?;
        for (destination, source) in head.iter_mut().zip(secret.as_slice().iter()) {
            *destination = *source;
        }
        for (height, auth_chunk) in auth.chunks_mut(n).take(a).enumerate() {
            let sibling = (index >> height) ^ 1;
            let node_index = (tree << (a - height)) | sibling;
            let value = node(
                hashes,
                sk_seed,
                node_index,
                u32::try_from(height).map_err(|_| internal())?,
                address,
            )?;
            for (destination, source) in auth_chunk.iter_mut().zip(value.as_slice().iter()) {
                *destination = *source;
            }
        }
    }
    Ok(())
}

/// FIPS 205 Algorithm 14 `fors_pkFromSig`.
pub(crate) fn pk_from_sig(
    hashes: &Hashes,
    signature: &[u8],
    message_digest: &[u8],
    address: &Address,
) -> Result<Node> {
    let params = hashes.params();
    let (k, a, n) = (params.k(), params.a(), params.n());
    if message_digest.len() != params.fors_message_bytes()
        || signature.len() != params.fors_signature_bytes()
    {
        return Err(invalid());
    }
    let mut indices = [0_u16; MAX_FORS_TREES];
    base_2b(
        message_digest,
        indices.get_mut(..k).ok_or_else(internal)?,
        a,
    )?;

    let mut roots = [Node::zeroed(n); MAX_FORS_TREES];
    let per_tree = (a + 1) * n;
    for (tree, chunk) in signature.chunks(per_tree).take(k).enumerate() {
        let index = u32::from(indices.get(tree).copied().unwrap_or(0));
        let (sk_chunk, auth) = chunk.split_at_checked(n).ok_or_else(internal)?;
        let secret = Node::from_slice(sk_chunk)?;
        let mut tree_address = *address;
        let mut node_index = (u32::try_from(tree).map_err(|_| internal())? << a) | index;
        tree_address.set_tree_height(0);
        tree_address.set_tree_index(node_index);
        let mut value = hashes.f(&tree_address, &secret)?;
        for (height, auth_chunk) in auth.chunks(n).take(a).enumerate() {
            tree_address
                .set_tree_height(u32::try_from(height.saturating_add(1)).map_err(|_| internal())?);
            node_index >>= 1;
            tree_address.set_tree_index(node_index);
            let sibling = Node::from_slice(auth_chunk)?;
            value = if (index >> height) & 1 == 0 {
                hashes.h(&tree_address, &value, &sibling)?
            } else {
                hashes.h(&tree_address, &sibling, &value)?
            };
        }
        *roots.get_mut(tree).ok_or_else(internal)? = value;
    }

    let mut roots_address = *address;
    roots_address.set_type(AddressType::ForsRoots);
    roots_address.set_key_pair(address.key_pair());
    hashes.t(&roots_address, roots.get(..k).ok_or_else(internal)?)
}

#[cfg(test)]
mod tests {
    use super::{pk_from_sig, sign};
    use crate::address::{Address, AddressType};
    use crate::hash::Hashes;
    use crate::node::Node;
    use crate::params::Parameters;
    use pqverify_primitives::Result;

    fn node(bytes: &[u8]) -> Node {
        Node::from_slice(bytes).unwrap_or_else(|_| Node::zeroed(0))
    }

    #[test]
    fn forstree_round_trips() -> Result<()> {
        let params = Parameters::SLH_DSA_SHAKE_128F;
        let sk_seed = node(&[1_u8; 16]);
        let hashes = Hashes::new(params, node(&[2_u8; 16]));
        let mut address = Address::new();
        address.set_type(AddressType::ForsTree);
        address.set_tree(3);
        address.set_key_pair(5);

        let digest = [3_u8; 25];
        let mut signature = [0_u8; 33 * 7 * 16];
        sign(&hashes, &digest, &sk_seed, &address, &mut signature)?;
        let first = pk_from_sig(&hashes, &signature, &digest, &address)?;
        let second = pk_from_sig(&hashes, &signature, &digest, &address)?;
        assert_eq!(first, second);

        if let Some(byte) = signature.first_mut() {
            *byte ^= 0x01;
        }
        let tampered = pk_from_sig(&hashes, &signature, &digest, &address)?;
        assert_ne!(first, tampered);
        Ok(())
    }
}
