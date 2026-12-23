//! XMSS hash-function and WOTS+ digit agreement with `pqcore-xmss`.
//!
//! Only the SHAKE256 parameter sets are compared: this cross-check implements
//! the SP 800-208 SHAKE tweaked hash, while the SHA-256 sets would need the
//! SHA-2 tweaked-hash wiring (PQVerify now has SHA-256, but this comparison
//! does not use it). For the SHAKE sets the domain prefix, hash function, and
//! one WOTS+ chain are recomputed with `pqverify-primitives`' SHAKE256 and
//! compared against PQCore's public `hash` and `wots` functions.
//!
//! WOTS+ message digits and `base_w` are pure integer logic, so every hash
//! variant is compared there.

use pqcore_xmss::address::Address;
use pqcore_xmss::params::{WotspParams, XmssHash};
use pqcore_xmss::wots::{self, MAX_LEN};
use pqverify_primitives::keccak::Shake256;
use pqverify_primitives::{Error, ErrorCode, Result};

const DETAIL_PQCORE_XMSS: u32 = 0x6001;
const DETAIL_HASH: u32 = 0x6002;
const DETAIL_BASE_W: u32 = 0x6003;
const DETAIL_MESSAGE_DIGITS: u32 = 0x6004;
const DETAIL_CHAIN: u32 = 0x6005;
const DETAIL_LENGTH: u32 = 0x6006;

/// Compares PQCore's XMSS domain hash against PQVerify's SHAKE256 for a
/// SHAKE256 parameter set.
///
/// # Errors
///
/// Returns [`ErrorCode::Unsupported`] for the SHA-2 sets and an error when the
/// outputs differ.
pub fn compare_xmss_domain_hash(hash: XmssHash, domain: u32, parts: &[&[u8]]) -> Result<()> {
    if !hash.is_shake() {
        return Err(Error::new(ErrorCode::Unsupported, DETAIL_HASH));
    }
    let n = hash.n();
    let mut pqcore = [0_u8; 32];
    let pqcore_out = pqcore.get_mut(..n).ok_or(Error::internal(DETAIL_LENGTH))?;
    pqcore_xmss::hash::domain_hash(hash, domain, parts, pqcore_out)
        .map_err(|_| Error::internal(DETAIL_PQCORE_XMSS))?;

    let mut golden = [0_u8; 32];
    let golden_out = golden.get_mut(..n).ok_or(Error::internal(DETAIL_LENGTH))?;
    shake_parts(hash, domain, parts, golden_out)?;
    if pqcore != golden {
        return Err(Error::internal(DETAIL_HASH));
    }
    Ok(())
}

/// Compares PQCore's `base_w` against an independent RFC 8391 Algorithm 1
/// implementation for every hash variant.
///
/// # Errors
///
/// Rejects input longer than half of the maximum WOTS+ length.
pub fn compare_xmss_base_w(input: &[u8]) -> Result<()> {
    if input.len() > MAX_LEN / 2 {
        return Err(Error::invalid_argument(DETAIL_LENGTH));
    }
    let mut pqcore = [0_u8; MAX_LEN];
    wots::base_w(input, &mut pqcore);
    let mut golden = [0_u8; MAX_LEN];
    golden_base_w(input, &mut golden);
    if pqcore != golden {
        return Err(Error::internal(DETAIL_BASE_W));
    }
    Ok(())
}

/// Compares PQCore's WOTS+ message digits against an independent RFC 8391
/// Algorithm 2 implementation for every hash variant.
///
/// # Errors
///
/// Rejects a message that is not `n` bytes or a parameter set without an
/// approved WOTS+ length.
pub fn compare_xmss_message_digits(hash: XmssHash, message: &[u8]) -> Result<()> {
    let wots = WotspParams::new(hash);
    let len = wots.len();
    if wots.is_empty() || message.len() != hash.n() {
        return Err(Error::invalid_argument(DETAIL_LENGTH));
    }
    let mut pqcore = [0_u8; MAX_LEN];
    let pqcore_out = pqcore
        .get_mut(..len)
        .ok_or(Error::internal(DETAIL_LENGTH))?;
    wots::message_digits(wots, message, pqcore_out)
        .map_err(|_| Error::internal(DETAIL_PQCORE_XMSS))?;

    let mut golden = [0_u8; MAX_LEN];
    let golden_out = golden
        .get_mut(..len)
        .ok_or(Error::internal(DETAIL_LENGTH))?;
    golden_message_digits(wots, message, golden_out)?;
    if pqcore != golden {
        return Err(Error::internal(DETAIL_MESSAGE_DIGITS));
    }
    Ok(())
}

/// Compares one PQCore WOTS+ chain batch against an independent SP 800-208
/// tweaked-hash chain computed with PQVerify's SHAKE256.
///
/// # Errors
///
/// Returns [`ErrorCode::Unsupported`] for the SHA-2 sets, and an error for
/// wrong lengths or differing chain outputs.
pub fn compare_xmss_chain(
    hash: XmssHash,
    address: Address,
    value: &[u8],
    start: u32,
    steps: u32,
    seed: &[u8],
) -> Result<()> {
    if !hash.is_shake() {
        return Err(Error::new(ErrorCode::Unsupported, DETAIL_HASH));
    }
    let n = hash.n();
    if value.len() != n || seed.len() != n {
        return Err(Error::invalid_argument(DETAIL_LENGTH));
    }
    let mut pqcore = [0_u8; 32];
    copy_prefix(value, &mut pqcore)?;
    let mut golden = [0_u8; 32];
    copy_prefix(value, &mut golden)?;

    let pqcore_value = pqcore.get_mut(..n).ok_or(Error::internal(DETAIL_LENGTH))?;
    wots::chain(
        &pqcore_xmss::kernel::PortableXmssKernel::new(),
        hash,
        address,
        pqcore_value,
        start,
        steps,
        seed,
    )
    .map_err(|_| Error::internal(DETAIL_PQCORE_XMSS))?;

    let golden_value = golden.get_mut(..n).ok_or(Error::internal(DETAIL_LENGTH))?;
    golden_chain(hash, address, golden_value, start, steps, seed)?;

    if pqcore != golden {
        return Err(Error::internal(DETAIL_CHAIN));
    }
    Ok(())
}

fn copy_prefix(source: &[u8], target: &mut [u8; 32]) -> Result<()> {
    if source.len() > target.len() {
        return Err(Error::invalid_argument(DETAIL_LENGTH));
    }
    for (slot, byte) in target.iter_mut().zip(source) {
        *slot = *byte;
    }
    Ok(())
}

fn golden_base_w(input: &[u8], out: &mut [u8]) {
    let mut index = 0_usize;
    for byte in input {
        for digit in [byte >> 4, byte & 0x0F] {
            if let Some(slot) = out.get_mut(index) {
                *slot = digit;
            }
            index = index.wrapping_add(1);
        }
    }
}

fn golden_message_digits(wots: WotspParams, message: &[u8], out: &mut [u8]) -> Result<()> {
    let len1 = wots.len1();
    let len2 = wots.len2();
    if wots.is_empty() || message.len() != wots.n() || out.len() != wots.len() {
        return Err(Error::invalid_argument(DETAIL_LENGTH));
    }
    let head = out.get_mut(..len1).ok_or(Error::internal(DETAIL_LENGTH))?;
    golden_base_w(message, head);
    let base = wots.w().wrapping_sub(1);
    let mut checksum = 0_u32;
    for digit in head.iter() {
        checksum = checksum.wrapping_add(base.wrapping_sub(u32::from(*digit)));
    }
    let shift = 8_u32.wrapping_sub(u32::try_from(len2.wrapping_mul(4) % 8).unwrap_or(0));
    let checksum_bytes = checksum.wrapping_shl(shift).to_be_bytes();
    let len2_bytes = len2.wrapping_mul(4).saturating_add(7) / 8;
    let start = checksum_bytes.len().saturating_sub(len2_bytes);
    let checksum_digits = checksum_bytes
        .get(start..)
        .ok_or(Error::internal(DETAIL_LENGTH))?;
    let tail = out.get_mut(len1..).ok_or(Error::internal(DETAIL_LENGTH))?;
    golden_base_w(checksum_digits, tail);
    Ok(())
}

fn golden_chain(
    hash: XmssHash,
    mut address: Address,
    value: &mut [u8],
    start: u32,
    steps: u32,
    seed: &[u8],
) -> Result<()> {
    let n = hash.n();
    let end = start
        .checked_add(steps)
        .ok_or(Error::out_of_range(DETAIL_LENGTH))?;
    let mut key = [0_u8; 32];
    let mut mask = [0_u8; 32];
    for position in start..end {
        address.set_hash_address(position);
        address.set_key_and_mask(0);
        let encoded = address.to_bytes();
        let key_out = key.get_mut(..n).ok_or(Error::internal(DETAIL_LENGTH))?;
        shake_parts(hash, 3, &[seed, &encoded], key_out)?;

        address.set_key_and_mask(1);
        let encoded = address.to_bytes();
        let mask_out = mask.get_mut(..n).ok_or(Error::internal(DETAIL_LENGTH))?;
        shake_parts(hash, 3, &[seed, &encoded], mask_out)?;

        let mut masked = [0_u8; 32];
        for ((slot, input), mask) in masked.iter_mut().zip(value.iter()).zip(mask.iter()) {
            *slot = input ^ mask;
        }
        let key_slice = key.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?;
        let masked_slice = masked.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?;
        shake_parts(hash, 0, &[key_slice, masked_slice], value)?;
    }
    Ok(())
}

fn shake_parts(hash: XmssHash, domain: u32, parts: &[&[u8]], out: &mut [u8]) -> Result<()> {
    let pad = hash.padding_len();
    let prefix = domain_prefix(domain, pad);
    let prefix = prefix.get(..pad).ok_or(Error::internal(DETAIL_LENGTH))?;
    let mut shake = Shake256::new()?;
    shake.absorb(prefix)?;
    for part in parts {
        shake.absorb(part)?;
    }
    shake.finalize()?;
    shake.squeeze(out)
}

/// `toByte(domain, pad)`: the domain as a big-endian integer in `pad` bytes.
fn domain_prefix(domain: u32, pad: usize) -> [u8; 32] {
    let mut prefix = [0_u8; 32];
    let start = pad.saturating_sub(4);
    for (slot, byte) in prefix.iter_mut().skip(start).zip(domain.to_be_bytes()) {
        *slot = byte;
    }
    prefix
}

#[cfg(test)]
mod tests {
    use super::{
        compare_xmss_base_w, compare_xmss_chain, compare_xmss_domain_hash,
        compare_xmss_message_digits,
    };
    use pqcore_xmss::address::{Address, AddressType};
    use pqcore_xmss::params::XmssHash;
    use pqverify_primitives::Result;

    const SHAKE_HASHES: [XmssHash; 2] = [XmssHash::Shake256_256, XmssHash::Shake256_192];
    const ALL_HASHES: [XmssHash; 4] = [
        XmssHash::Sha2_256,
        XmssHash::Sha2_192,
        XmssHash::Shake256_256,
        XmssHash::Shake256_192,
    ];

    fn pattern(length: usize, seed: u8) -> [u8; 32] {
        let mut out = [0_u8; 32];
        for (index, slot) in out.iter_mut().take(length).enumerate() {
            let mixed = index
                .wrapping_mul(29)
                .wrapping_add(usize::from(seed))
                .wrapping_mul(7);
            *slot = u8::try_from(mixed % 256).unwrap_or(0);
        }
        out
    }

    #[test]
    fn domain_hashes_match_for_shake_sets() -> Result<()> {
        let message = pattern(32, 0x11);
        for hash in SHAKE_HASHES {
            let n = hash.n();
            let key = message.get(..n).unwrap_or_default();
            let value = pattern(n, 0x22);
            let value = value.get(..n).unwrap_or_default();
            for domain in [0_u32, 1, 2, 3, 4, 7] {
                compare_xmss_domain_hash(hash, domain, &[key, value])?;
                compare_xmss_domain_hash(hash, domain, &[b"pqverify", b"-xmss"])?;
            }
        }
        Ok(())
    }

    #[test]
    fn base_w_matches_for_every_length() -> Result<()> {
        let input: [u8; MAX_INPUT] = core::array::from_fn(|index| {
            let mixed = index.wrapping_mul(53).wrapping_add(11).wrapping_mul(3);
            u8::try_from(mixed % 256).unwrap_or(0)
        });
        for length in 0..=MAX_INPUT {
            compare_xmss_base_w(input.get(..length).unwrap_or_default())?;
        }
        Ok(())
    }

    const MAX_INPUT: usize = 33;

    #[test]
    fn message_digits_match_for_every_hash() -> Result<()> {
        for hash in ALL_HASHES {
            for seed in [0_u8, 0x5A, 0xFF] {
                let message = pattern(hash.n(), seed);
                compare_xmss_message_digits(hash, message.get(..hash.n()).unwrap_or_default())?;
            }
        }
        Ok(())
    }

    #[test]
    fn wots_chain_steps_match_for_shake_sets() -> Result<()> {
        for hash in SHAKE_HASHES {
            let n = hash.n();
            let seed = pattern(n, 0x42);
            let seed = seed.get(..n).unwrap_or_default();
            let value = pattern(n, 0x17);
            let value = value.get(..n).unwrap_or_default();
            let mut address = Address::new();
            address.set_layer(0);
            address.set_tree(0x0102_0304_0506_0708);
            address.set_type(AddressType::Ots);
            address.set_ots_address(3);
            address.set_chain_address(5);
            for (start, steps) in [(0_u32, 0_u32), (0, 15), (2, 5), (14, 1)] {
                compare_xmss_chain(hash, address, value, start, steps, seed)?;
            }
        }
        Ok(())
    }
}
