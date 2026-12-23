//! Allocation-free `no_std` SLH-DSA golden model over SHAKE (FIPS 205).
//!
//! This crate is PQVerify's own reference implementation of the six SHAKE
//! parameter sets (128s/f, 192s/f, 256s/f). It is built on
//! `pqverify-primitives` (Keccak/SHAKE) and implements the full FIPS 205
//! stack: hash addresses, the `F`/`H`/`T`/`PRF`/`PRF_msg`/`H_msg` functions,
//! WOTS+ message digits and chains, FORS, XMSS, and the hypertree. It contains
//! no allocation, no unsafe code, and no panicking constructs on validated
//! inputs.
//!
//! The deterministic entry points replay a known-answer vector exactly:
//!
//! - [`keygen`] is `SLH-DSA.KeyGen_internal(SK.seed, SK.prf, PK.seed)`.
//! - [`sign_deterministic`] is the pure interface with `opt_rand = PK.seed`.
//! - [`sign_internal_deterministic`] signs a pre-formatted message.
//! - [`sign_hash_deterministic`] is the pre-hash interface for the
//!   functions in [`PreHash`].
//! - [`verify`], [`verify_internal`], and [`verify_hash`] are the matching
//!   verification entry points.
//!
//! All twelve FIPS 205 parameter sets are supported: the six SHAKE sets over
//! Keccak and the six SHA-2 sets over `pqverify-primitives`' SHA-256/SHA-512,
//! HMAC, and MGF1.

#![no_std]
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing
)]

#[cfg(test)]
extern crate std;

pub mod address;
mod fors;
mod hash;
mod ht;
mod node;
mod params;
mod wots;
mod xmss;

pub use address::{ADDRESS_BYTES, Address, AddressType, COMPRESSED_ADDRESS_BYTES};
pub use params::{HashFamily, Parameters};
pub use wots::base_2b;

use pqverify_primitives::keccak::KeccakSponge;
use pqverify_primitives::sha2::{sha224, sha256, sha384, sha512, sha512_224, sha512_256};
use pqverify_primitives::{Error, Result};

use crate::hash::Hashes;
use crate::node::Node;
use crate::params::MAX_DIGEST;

/// Maximum context string length (FIPS 205).
pub const MAX_CONTEXT_BYTES: usize = 255;

fn internal() -> Error {
    Error::internal(0x0B01)
}

fn invalid() -> Error {
    Error::invalid_argument(0x0B02)
}

fn copy_into(destination: &mut [u8], source: &[u8]) -> Result<()> {
    if destination.len() != source.len() {
        return Err(internal());
    }
    for (destination, source) in destination.iter_mut().zip(source.iter()) {
        *destination = *source;
    }
    Ok(())
}

fn write_nodes(out: &mut [u8], nodes: &[&Node]) -> Result<()> {
    let n = nodes.first().map_or(0, |node| node.len());
    if n == 0 {
        return Err(internal());
    }
    if out.len() != n.checked_mul(nodes.len()).ok_or_else(internal)? {
        return Err(internal());
    }
    for (chunk, node) in out.chunks_mut(n).zip(nodes.iter()) {
        copy_into(chunk, node.as_slice())?;
    }
    Ok(())
}

/// Pre-hash functions supported by the SLH-DSA pre-hash interface.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PreHash {
    /// SHA-224.
    Sha224,
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
    /// SHA-512/224.
    Sha512_224,
    /// SHA-512/256.
    Sha512_256,
    /// SHA3-224.
    Sha3_224,
    /// SHA3-256.
    Sha3_256,
    /// SHA3-384.
    Sha3_384,
    /// SHA3-512.
    Sha3_512,
    /// SHAKE128 with a 32-byte digest.
    Shake128,
    /// SHAKE256 with a 64-byte digest.
    Shake256,
}

impl PreHash {
    /// Every supported pre-hash function.
    pub const ALL: [Self; 12] = [
        Self::Sha224,
        Self::Sha256,
        Self::Sha384,
        Self::Sha512,
        Self::Sha512_224,
        Self::Sha512_256,
        Self::Sha3_224,
        Self::Sha3_256,
        Self::Sha3_384,
        Self::Sha3_512,
        Self::Shake128,
        Self::Shake256,
    ];
}

impl PreHash {
    /// Returns the 11-byte NIST object identifier encoded into `M'`.
    #[must_use]
    pub const fn oid(self) -> [u8; 11] {
        let last = match self {
            Self::Sha256 => 0x01,
            Self::Sha384 => 0x02,
            Self::Sha512 => 0x03,
            Self::Sha224 => 0x04,
            Self::Sha512_224 => 0x05,
            Self::Sha512_256 => 0x06,
            Self::Sha3_224 => 0x07,
            Self::Sha3_256 => 0x08,
            Self::Sha3_384 => 0x09,
            Self::Sha3_512 => 0x0A,
            Self::Shake128 => 0x0B,
            Self::Shake256 => 0x0C,
        };
        [
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, last,
        ]
    }

    /// Returns the digest length in bytes.
    #[must_use]
    pub const fn digest_bytes(self) -> usize {
        match self {
            Self::Sha224 | Self::Sha512_224 | Self::Sha3_224 => 28,
            Self::Sha256 | Self::Sha512_256 | Self::Sha3_256 | Self::Shake128 => 32,
            Self::Sha384 | Self::Sha3_384 => 48,
            Self::Sha512 | Self::Sha3_512 | Self::Shake256 => 64,
        }
    }

    const fn sponge(self) -> Option<(usize, u8)> {
        match self {
            Self::Sha3_224 => Some((144, 0x06)),
            Self::Sha3_256 => Some((136, 0x06)),
            Self::Sha3_384 => Some((104, 0x06)),
            Self::Sha3_512 => Some((72, 0x06)),
            Self::Shake128 => Some((168, 0x1F)),
            Self::Shake256 => Some((136, 0x1F)),
            Self::Sha224
            | Self::Sha256
            | Self::Sha384
            | Self::Sha512
            | Self::Sha512_224
            | Self::Sha512_256 => None,
        }
    }

    /// Computes the digest of `message` into `out`.
    ///
    /// # Errors
    ///
    /// Returns an error when `out` is not [`Self::digest_bytes`] long or a
    /// primitive fails.
    pub fn digest(self, message: &[u8], out: &mut [u8]) -> Result<()> {
        if out.len() != self.digest_bytes() {
            return Err(invalid());
        }
        let Some((rate, domain)) = self.sponge() else {
            return match self {
                Self::Sha224 => copy_into(out, &sha224(&[message])),
                Self::Sha256 => copy_into(out, &sha256(&[message])),
                Self::Sha384 => copy_into(out, &sha384(&[message])),
                Self::Sha512 => copy_into(out, &sha512(&[message])),
                Self::Sha512_224 => copy_into(out, &sha512_224(&[message])),
                Self::Sha512_256 => copy_into(out, &sha512_256(&[message])),
                _ => Err(internal()),
            };
        };
        let mut sponge = KeccakSponge::new(rate, domain)?;
        sponge.absorb(message)?;
        sponge.finalize()?;
        sponge.squeeze(out)
    }
}

fn context_prefix(context: &[u8], domain: u8) -> Result<[u8; 2]> {
    if context.len() > MAX_CONTEXT_BYTES {
        return Err(invalid());
    }
    let length = u8::try_from(context.len()).map_err(|_| invalid())?;
    Ok([domain, length])
}

fn split_secret_key(sk: &[u8], params: Parameters) -> Result<(Node, Node, Node, Node)> {
    let n = params.n();
    if sk.len() != params.secret_key_bytes() {
        return Err(invalid());
    }
    let sk_seed = Node::from_slice(sk.get(..n).ok_or_else(internal)?)?;
    let prf_end = n.checked_mul(2).ok_or_else(internal)?;
    let sk_prf = Node::from_slice(sk.get(n..prf_end).ok_or_else(internal)?)?;
    let seed_end = n.checked_mul(3).ok_or_else(internal)?;
    let pk_seed = Node::from_slice(sk.get(prf_end..seed_end).ok_or_else(internal)?)?;
    let pk_root = Node::from_slice(sk.get(seed_end..).ok_or_else(internal)?)?;
    Ok((sk_seed, sk_prf, pk_seed, pk_root))
}

fn split_digest(params: Parameters, digest: &[u8]) -> Result<(&[u8], u64, u32)> {
    if digest.len() != params.m() {
        return Err(invalid());
    }
    let md_len = params.fors_message_bytes();
    let tree_bits = params.h().saturating_sub(params.h_prime());
    let tree_bytes = tree_bits.div_ceil(8);
    let leaf_bytes = params.h_prime().div_ceil(8);
    let md = digest.get(..md_len).ok_or_else(internal)?;
    let tree_end = md_len.checked_add(tree_bytes).ok_or_else(internal)?;
    let tree_slice = digest.get(md_len..tree_end).ok_or_else(internal)?;
    let leaf_slice = digest.get(tree_end..).ok_or_else(internal)?;
    if leaf_slice.len() != leaf_bytes {
        return Err(internal());
    }

    let mut tree_buffer = [0_u8; 8];
    let tree_start = tree_buffer
        .len()
        .checked_sub(tree_bytes)
        .ok_or_else(internal)?;
    for (destination, source) in tree_buffer
        .get_mut(tree_start..)
        .ok_or_else(internal)?
        .iter_mut()
        .zip(tree_slice.iter())
    {
        *destination = *source;
    }
    let tree_mask = 1_u64
        .checked_shl(u32::try_from(tree_bits).unwrap_or(u32::MAX))
        .unwrap_or(0)
        .wrapping_sub(1);
    let index_tree = u64::from_be_bytes(tree_buffer) & tree_mask;

    let mut leaf_buffer = [0_u8; 4];
    let leaf_start = leaf_buffer
        .len()
        .checked_sub(leaf_bytes)
        .ok_or_else(internal)?;
    for (destination, source) in leaf_buffer
        .get_mut(leaf_start..)
        .ok_or_else(internal)?
        .iter_mut()
        .zip(leaf_slice.iter())
    {
        *destination = *source;
    }
    let leaf_mask = 1_u32
        .checked_shl(u32::try_from(params.h_prime()).unwrap_or(u32::MAX))
        .unwrap_or(0)
        .wrapping_sub(1);
    let index_leaf = u32::from_be_bytes(leaf_buffer) & leaf_mask;
    Ok((md, index_tree, index_leaf))
}

fn fors_address(index_tree: u64, index_leaf: u32) -> Address {
    let mut address = Address::new();
    address.set_type(AddressType::ForsTree);
    address.set_tree(index_tree);
    address.set_key_pair(index_leaf);
    address
}

/// FIPS 205 `SLH-DSA.KeyGen_internal`.
///
/// Writes the `4n`-byte secret key and the `2n`-byte public key.
///
/// # Errors
///
/// Returns an error for a length mismatch or a primitive failure.
pub fn keygen(
    params: Parameters,
    sk_seed: &[u8],
    sk_prf: &[u8],
    pk_seed: &[u8],
    sk: &mut [u8],
    pk: &mut [u8],
) -> Result<()> {
    let n = params.n();
    if sk_seed.len() != n
        || sk_prf.len() != n
        || pk_seed.len() != n
        || sk.len() != params.secret_key_bytes()
        || pk.len() != params.public_key_bytes()
    {
        return Err(invalid());
    }
    let sk_seed = Node::from_slice(sk_seed)?;
    let sk_prf = Node::from_slice(sk_prf)?;
    let pk_seed = Node::from_slice(pk_seed)?;

    let hashes = Hashes::new(params, pk_seed);
    let mut address = Address::new();
    address.set_layer(u32::try_from(params.d()).unwrap_or(0).saturating_sub(1));
    let root = xmss::node(
        &hashes,
        &sk_seed,
        0,
        u32::try_from(params.h_prime()).unwrap_or(0),
        &address,
    )?;

    let (pk_seed_slot, pk_root_slot) = pk.split_at_mut_checked(n).ok_or_else(internal)?;
    copy_into(pk_seed_slot, pk_seed.as_slice())?;
    copy_into(pk_root_slot, root.as_slice())?;
    write_nodes(sk, &[&sk_seed, &sk_prf, &pk_seed, &root])
}

fn sign_internal(
    params: Parameters,
    sk: &[u8],
    message_parts: &[&[u8]],
    signature: &mut [u8],
) -> Result<()> {
    if signature.len() != params.signature_bytes() {
        return Err(invalid());
    }
    let (sk_seed, sk_prf, pk_seed, pk_root) = split_secret_key(sk, params)?;
    let hashes = Hashes::new(params, pk_seed);
    let randomizer = hashes.prf_msg(&sk_prf, &pk_seed, message_parts)?;

    let mut digest = [0_u8; MAX_DIGEST];
    let digest_slice = digest.get_mut(..params.m()).ok_or_else(internal)?;
    hashes.h_msg(&randomizer, &pk_root, message_parts, digest_slice)?;
    let (md, index_tree, index_leaf) = split_digest(params, digest_slice)?;

    let n = params.n();
    let fors_len = params.fors_signature_bytes();
    let (randomizer_slot, rest) = signature.split_at_mut_checked(n).ok_or_else(internal)?;
    let (fors_slot, ht_slot) = rest.split_at_mut_checked(fors_len).ok_or_else(internal)?;
    copy_into(randomizer_slot, randomizer.as_slice())?;

    let address = fors_address(index_tree, index_leaf);
    fors::sign(&hashes, md, &sk_seed, &address, fors_slot)?;
    let fors_root = fors::pk_from_sig(&hashes, fors_slot, md, &address)?;
    ht::sign(
        &hashes, &fors_root, &sk_seed, index_tree, index_leaf, ht_slot,
    )
}

fn verify_message_internal(
    params: Parameters,
    pk: &[u8],
    message_parts: &[&[u8]],
    signature: &[u8],
) -> Result<bool> {
    if pk.len() != params.public_key_bytes() || signature.len() != params.signature_bytes() {
        return Err(invalid());
    }
    let n = params.n();
    let pk_seed = Node::from_slice(pk.get(..n).ok_or_else(internal)?)?;
    let pk_root = Node::from_slice(pk.get(n..).ok_or_else(internal)?)?;
    let hashes = Hashes::new(params, pk_seed);
    let randomizer = Node::from_slice(signature.get(..n).ok_or_else(internal)?)?;
    let fors_len = params.fors_signature_bytes();
    let (fors_signature, ht_signature) = signature
        .get(n..)
        .ok_or_else(internal)?
        .split_at_checked(fors_len)
        .ok_or_else(internal)?;

    let mut digest = [0_u8; MAX_DIGEST];
    let digest_slice = digest.get_mut(..params.m()).ok_or_else(internal)?;
    hashes.h_msg(&randomizer, &pk_root, message_parts, digest_slice)?;
    let (md, index_tree, index_leaf) = split_digest(params, digest_slice)?;

    let address = fors_address(index_tree, index_leaf);
    let fors_root = fors::pk_from_sig(&hashes, fors_signature, md, &address)?;
    ht::verify(
        &hashes,
        &fors_root,
        ht_signature,
        index_tree,
        index_leaf,
        &pk_root,
    )
}

/// Signs a message through the pure SLH-DSA interface, deterministically.
///
/// `opt_rand` is `PK.seed`, as FIPS 205 specifies for deterministic signing.
/// Context strings longer than [`MAX_CONTEXT_BYTES`] are rejected.
///
/// # Errors
///
/// Returns an error for a length mismatch, an over-long context, or a
/// primitive failure.
pub fn sign_deterministic(
    params: Parameters,
    sk: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &mut [u8],
) -> Result<()> {
    let prefix = context_prefix(context, 0)?;
    sign_internal(params, sk, &[&prefix, context, message], signature)
}

/// Signs a pre-formatted message through the internal interface.
///
/// # Errors
///
/// Returns an error for a length mismatch or a primitive failure.
pub fn sign_internal_deterministic(
    params: Parameters,
    sk: &[u8],
    message: &[u8],
    signature: &mut [u8],
) -> Result<()> {
    sign_internal(params, sk, &[message], signature)
}

/// Signs a message through the pre-hash interface, deterministically.
///
/// # Errors
///
/// Returns an error for a length mismatch, an over-long context, a pre-hash
/// failure, or a primitive failure.
pub fn sign_hash_deterministic(
    params: Parameters,
    sk: &[u8],
    message: &[u8],
    context: &[u8],
    prehash: PreHash,
    signature: &mut [u8],
) -> Result<()> {
    let prefix = context_prefix(context, 1)?;
    let oid = prehash.oid();
    let mut digest = [0_u8; 64];
    let digest_slice = digest
        .get_mut(..prehash.digest_bytes())
        .ok_or_else(internal)?;
    prehash.digest(message, digest_slice)?;
    sign_internal(
        params,
        sk,
        &[&prefix, context, &oid, digest_slice],
        signature,
    )
}

/// Verifies a pure-interface SLH-DSA signature.
///
/// # Errors
///
/// Returns an error for a length mismatch, an over-long context, or a
/// primitive failure; a well-formed but invalid signature returns `Ok(false)`.
pub fn verify(
    params: Parameters,
    pk: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> Result<bool> {
    let prefix = context_prefix(context, 0)?;
    verify_message_internal(params, pk, &[&prefix, context, message], signature)
}

/// Verifies an internal-interface SLH-DSA signature.
///
/// # Errors
///
/// Returns an error for a length mismatch or a primitive failure; a
/// well-formed but invalid signature returns `Ok(false)`.
pub fn verify_internal(
    params: Parameters,
    pk: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool> {
    verify_message_internal(params, pk, &[message], signature)
}

/// Verifies a pre-hash-interface SLH-DSA signature.
///
/// # Errors
///
/// Returns an error for a length mismatch, an over-long context, a pre-hash
/// failure, or a primitive failure; a well-formed but invalid signature
/// returns `Ok(false)`.
pub fn verify_hash(
    params: Parameters,
    pk: &[u8],
    message: &[u8],
    context: &[u8],
    prehash: PreHash,
    signature: &[u8],
) -> Result<bool> {
    let prefix = context_prefix(context, 1)?;
    let oid = prehash.oid();
    let mut digest = [0_u8; 64];
    let digest_slice = digest
        .get_mut(..prehash.digest_bytes())
        .ok_or_else(internal)?;
    prehash.digest(message, digest_slice)?;
    verify_message_internal(
        params,
        pk,
        &[&prefix, context, &oid, digest_slice],
        signature,
    )
}

/// Computes the WOTS+ message digits (message chunks plus checksum) for a
/// message of `n` bytes.
///
/// # Errors
///
/// Returns an error when `message` is not `n` bytes or `digits` is not
/// `len` entries long.
pub fn wots_message_digits(params: Parameters, message: &[u8], digits: &mut [u16]) -> Result<()> {
    let node = Node::from_slice(message)?;
    wots::message_digits(params, &node, digits)
}

#[cfg(test)]
mod tests {
    use super::{
        Parameters, PreHash, keygen, sign_deterministic, sign_hash_deterministic,
        sign_internal_deterministic, verify, verify_hash, verify_internal,
    };
    use pqverify_primitives::Result;

    const CONTEXT: &[u8] = b"pqverify";

    fn seeds(seed: u8, n: usize) -> [u8; 32] {
        let mut out = [0_u8; 32];
        for (index, slot) in out.iter_mut().take(n).enumerate() {
            let mixed = index.wrapping_mul(37).wrapping_add(usize::from(seed));
            *slot = u8::try_from(mixed % 251).unwrap_or(0);
        }
        out
    }

    #[test]
    fn keygen_sign_verify_round_trip() -> Result<()> {
        for params in [
            Parameters::SLH_DSA_SHAKE_128F,
            Parameters::SLH_DSA_SHA2_128F,
        ] {
            let n = params.n();
            let seed_bytes = seeds(1, n);
            let prf_bytes = seeds(2, n);
            let pk_bytes = seeds(3, n);
            let mut sk = [0_u8; 64];
            let mut pk = [0_u8; 32];
            keygen(
                params,
                seed_bytes.get(..n).unwrap_or(&[]),
                prf_bytes.get(..n).unwrap_or(&[]),
                pk_bytes.get(..n).unwrap_or(&[]),
                &mut sk,
                &mut pk,
            )?;

            let message = b"pqverify slhdsa golden model";
            let mut signature = [0_u8; 17088];
            sign_deterministic(params, &sk, message, CONTEXT, &mut signature)?;
            assert!(verify(params, &pk, message, CONTEXT, &signature)?);
            assert!(!verify(params, &pk, b"other message", CONTEXT, &signature)?);

            let mut tampered = signature;
            if let Some(byte) = tampered.last_mut() {
                *byte ^= 0x01;
            }
            assert!(!verify(params, &pk, message, CONTEXT, &tampered)?);
        }
        Ok(())
    }

    #[test]
    fn internal_and_prehash_interfaces_round_trip() -> Result<()> {
        let params = Parameters::SLH_DSA_SHAKE_128F;
        let n = params.n();
        let mut sk = [0_u8; 64];
        let mut pk = [0_u8; 32];
        keygen(
            params,
            seeds(4, n).get(..n).unwrap_or(&[]),
            seeds(5, n).get(..n).unwrap_or(&[]),
            seeds(6, n).get(..n).unwrap_or(&[]),
            &mut sk,
            &mut pk,
        )?;

        let mut signature = [0_u8; 17088];
        sign_internal_deterministic(params, &sk, b"internal", &mut signature)?;
        assert!(verify_internal(params, &pk, b"internal", &signature)?);

        for prehash in PreHash::ALL {
            sign_hash_deterministic(
                params,
                &sk,
                b"prehash message",
                CONTEXT,
                prehash,
                &mut signature,
            )?;
            assert!(verify_hash(
                params,
                &pk,
                b"prehash message",
                CONTEXT,
                prehash,
                &signature
            )?);
            assert!(!verify_hash(
                params,
                &pk,
                b"prehash messagf",
                CONTEXT,
                prehash,
                &signature
            )?);
        }
        Ok(())
    }

    #[test]
    fn over_long_context_and_short_buffers_are_rejected() {
        let params = Parameters::SLH_DSA_SHAKE_128F;
        let sk = [0_u8; 64];
        let mut signature = [0_u8; 17088];
        let long_context = [0_u8; 256];
        assert!(sign_deterministic(params, &sk, b"m", &long_context, &mut signature).is_err());
        assert!(keygen(params, &[], &[], &[], &mut [], &mut []).is_err());
        assert!(verify(params, &[], b"m", &[], &[]).is_err());
    }

    #[test]
    fn wots_digits_are_checksummed() -> Result<()> {
        let params = Parameters::SLH_DSA_SHAKE_128F;
        let mut digits = [0_u16; 35];
        super::wots_message_digits(params, &[0_u8; 16], &mut digits)?;
        assert_eq!(digits.get(32..), Some([1_u16, 14, 0].as_slice()));
        Ok(())
    }
}
