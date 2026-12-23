//! FIPS 205 WOTS+ (Algorithms 4, 5, and 6).
//!
//! Chains are hashed with `F`, key material comes from `PRF`, and the public
//! key is the `T_len` compression of all chain endpoints.

use pqverify_primitives::{Error, Result};

use crate::address::{Address, AddressType};
use crate::hash::Hashes;
use crate::node::Node;
use crate::params::Parameters;

/// Largest WOTS+ chain count (`len = 67` for `n = 32`).
pub(crate) const MAX_WOTS_LEN: usize = 67;

fn internal() -> Error {
    Error::internal(0x0701)
}

fn invalid() -> Error {
    Error::invalid_argument(0x0702)
}

/// FIPS 205 Algorithm 3 `base_2b`: extracts `bits`-wide big-endian digits.
///
/// `input` must hold at least `ceil(out.len() * bits / 8)` bytes.
pub fn base_2b(input: &[u8], out: &mut [u16], bits: usize) -> Result<()> {
    if bits == 0 || bits > 16 {
        return Err(invalid());
    }
    let width = u32::try_from(bits).map_err(|_| internal())?;
    let mask = (1_u32 << bits) - 1;
    let mut total = 0_u32;
    let mut available = 0_u32;
    let mut position = 0_usize;
    for slot in out.iter_mut() {
        while available < width {
            let byte = input.get(position).copied().ok_or_else(internal)?;
            total = (total << 8) | u32::from(byte);
            available = available.checked_add(8).ok_or_else(internal)?;
            position = position.checked_add(1).ok_or_else(internal)?;
        }
        available -= width;
        *slot = u16::try_from((total >> available) & mask).map_err(|_| internal())?;
        total &= 1_u32.checked_shl(available).unwrap_or(0).wrapping_sub(1);
    }
    Ok(())
}

/// FIPS 205 Algorithm 6 lines 5-10: message digits followed by checksum
/// digits.
pub(crate) fn message_digits(params: Parameters, message: &Node, digits: &mut [u16]) -> Result<()> {
    if message.len() != params.n() || digits.len() != params.wots_len() {
        return Err(invalid());
    }
    let len1 = params.wots_message_len1();
    let (first, rest) = digits.split_at_mut_checked(len1).ok_or_else(internal)?;
    base_2b(message.as_slice(), first, params.lg_w())?;

    let maximum = params.w().saturating_sub(1);
    let mut checksum = 0_u32;
    for digit in first.iter() {
        checksum = checksum.saturating_add(maximum.saturating_sub(u32::from(*digit)));
    }
    let shift = (8_usize - ((rest.len() * params.lg_w()) % 8)) % 8;
    let shifted = checksum
        .checked_shl(u32::try_from(shift).unwrap_or(0))
        .ok_or_else(internal)?;
    let packed = u16::try_from(shifted).map_err(|_| internal())?;
    base_2b(&packed.to_be_bytes(), rest, params.lg_w())
}

/// FIPS 205 Algorithm 4 `chain(X, i, s, PK.seed, ADRS)`.
pub(crate) fn chain(
    hashes: &Hashes,
    address: &Address,
    start: u32,
    steps: u32,
    value: &Node,
) -> Result<Node> {
    let mut current = *value;
    let mut chain_address = *address;
    for offset in 0..steps {
        let index = start.checked_add(offset).ok_or_else(internal)?;
        chain_address.set_hash(index);
        current = hashes.f(&chain_address, &current)?;
    }
    Ok(current)
}

fn chain_address(address: &Address, chain: u32) -> Address {
    let mut chain_address = *address;
    chain_address.set_chain(chain);
    chain_address
}

fn prf_address(address: &Address, chain: u32) -> Address {
    let mut prf_address = *address;
    prf_address.set_type(AddressType::WotsPrf);
    prf_address.set_key_pair(address.key_pair());
    prf_address.set_chain(chain);
    prf_address
}

/// FIPS 205 Algorithm 5 `wots_pkGen`.
pub(crate) fn pk_gen(hashes: &Hashes, sk_seed: &Node, address: &Address) -> Result<Node> {
    let params = hashes.params();
    let mut nodes = [Node::zeroed(params.n()); MAX_WOTS_LEN];
    for (index, slot) in nodes.iter_mut().take(params.wots_len()).enumerate() {
        let chain_index = u32::try_from(index).map_err(|_| internal())?;
        let secret = hashes.prf(&prf_address(address, chain_index), sk_seed)?;
        *slot = chain(
            hashes,
            &chain_address(address, chain_index),
            0,
            params.w().saturating_sub(1),
            &secret,
        )?;
    }
    let mut pk_address = *address;
    pk_address.set_type(AddressType::WotsPk);
    pk_address.set_key_pair(address.key_pair());
    hashes.t(
        &pk_address,
        nodes.get(..params.wots_len()).ok_or_else(internal)?,
    )
}

/// FIPS 205 Algorithm 6 `wots_sign`.
pub(crate) fn sign(
    hashes: &Hashes,
    message: &Node,
    sk_seed: &Node,
    address: &Address,
    signature: &mut [u8],
) -> Result<()> {
    let params = hashes.params();
    if signature.len() != params.wots_signature_bytes() {
        return Err(invalid());
    }
    let mut digits = [0_u16; MAX_WOTS_LEN];
    message_digits(
        params,
        message,
        digits.get_mut(..params.wots_len()).ok_or_else(internal)?,
    )?;
    for (index, chunk) in signature
        .chunks_mut(params.n())
        .take(params.wots_len())
        .enumerate()
    {
        let chain_index = u32::try_from(index).map_err(|_| internal())?;
        let secret = hashes.prf(&prf_address(address, chain_index), sk_seed)?;
        let digit = u32::from(digits.get(index).copied().unwrap_or(0));
        let value = chain(
            hashes,
            &chain_address(address, chain_index),
            0,
            digit,
            &secret,
        )?;
        for (destination, source) in chunk.iter_mut().zip(value.as_slice().iter()) {
            *destination = *source;
        }
    }
    Ok(())
}

/// FIPS 205 `wots_pkFromSig` (Algorithm 6 with the chain completed).
pub(crate) fn pk_from_sig(
    hashes: &Hashes,
    signature: &[u8],
    message: &Node,
    address: &Address,
) -> Result<Node> {
    let params = hashes.params();
    if signature.len() != params.wots_signature_bytes() {
        return Err(invalid());
    }
    let mut digits = [0_u16; MAX_WOTS_LEN];
    message_digits(
        params,
        message,
        digits.get_mut(..params.wots_len()).ok_or_else(internal)?,
    )?;
    let mut nodes = [Node::zeroed(params.n()); MAX_WOTS_LEN];
    let maximum = params.w().saturating_sub(1);
    for (index, slot) in nodes.iter_mut().take(params.wots_len()).enumerate() {
        let chain_index = u32::try_from(index).map_err(|_| internal())?;
        let start = chain_index as usize;
        let offset = start.checked_mul(params.n()).ok_or_else(internal)?;
        let end = offset.checked_add(params.n()).ok_or_else(internal)?;
        let value = Node::from_slice(signature.get(offset..end).ok_or_else(internal)?)?;
        let digit = u32::from(digits.get(index).copied().unwrap_or(0));
        *slot = chain(
            hashes,
            &chain_address(address, chain_index),
            digit,
            maximum.saturating_sub(digit),
            &value,
        )?;
    }
    let mut pk_address = *address;
    pk_address.set_type(AddressType::WotsPk);
    pk_address.set_key_pair(address.key_pair());
    hashes.t(
        &pk_address,
        nodes.get(..params.wots_len()).ok_or_else(internal)?,
    )
}

#[cfg(test)]
mod tests {
    use super::{MAX_WOTS_LEN, base_2b, message_digits, pk_from_sig, pk_gen, sign};
    use crate::address::{Address, AddressType};
    use crate::hash::Hashes;
    use crate::node::Node;
    use crate::params::Parameters;
    use pqverify_primitives::{ErrorCode, Result};

    fn node(bytes: &[u8]) -> Node {
        Node::from_slice(bytes).unwrap_or_else(|_| Node::zeroed(0))
    }

    #[test]
    fn base_2b_extracts_big_endian_digits() -> Result<()> {
        let input = [0x12_u8, 0x34];
        let mut digits = [0_u16; 4];
        base_2b(&input, &mut digits, 4)?;
        assert_eq!(digits, [1, 2, 3, 4]);

        let mut wide = [0_u16; 2];
        base_2b(&[0x12, 0x34, 0x56], &mut wide, 12)?;
        assert_eq!(wide, [0x123, 0x456]);

        let mut too_many = [0_u16; 5];
        assert!(matches!(
            base_2b(&[0_u8; 2], &mut too_many, 4),
            Err(error) if error.code() == ErrorCode::Internal
        ));
        assert!(matches!(
            base_2b(&input, &mut digits, 0),
            Err(error) if error.code() == ErrorCode::InvalidArgument
        ));
        Ok(())
    }

    #[test]
    fn message_digits_include_the_checksum() -> Result<()> {
        let params = Parameters::SLH_DSA_SHAKE_128F;
        let message = node(&[0_u8; 16]);
        let mut digits = [0_u16; MAX_WOTS_LEN];
        message_digits(
            params,
            &message,
            digits.get_mut(..params.wots_len()).unwrap_or(&mut []),
        )?;
        let len1 = params.wots_message_len1();
        assert!(
            digits
                .get(..len1)
                .is_some_and(|first| first.iter().all(|digit| *digit == 0))
        );
        assert_eq!(
            digits.get(len1..params.wots_len()),
            Some([1_u16, 14, 0].as_slice())
        );
        Ok(())
    }

    #[test]
    fn chains_round_trip_through_sign_and_pk_from_sig() -> Result<()> {
        let params = Parameters::SLH_DSA_SHAKE_128F;
        let sk_seed = node(&[1_u8; 16]);
        let hashes = Hashes::new(params, node(&[2_u8; 16]));
        let mut address = Address::new();
        address.set_type(AddressType::WotsHash);
        address.set_key_pair(7);

        let message = node(&[3_u8; 16]);
        let pk = pk_gen(&hashes, &sk_seed, &address)?;
        let mut signature = [0_u8; 35 * 16];
        sign(&hashes, &message, &sk_seed, &address, &mut signature)?;
        let recovered = pk_from_sig(&hashes, &signature, &message, &address)?;
        assert_eq!(pk, recovered);
        Ok(())
    }
}
