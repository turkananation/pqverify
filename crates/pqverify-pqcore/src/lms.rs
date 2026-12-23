//! LMS hash-function agreement with `pqcore-lms`.
//!
//! The LMS hash `H` underlies every LM-OTS hash chain. For the SHAKE256
//! parameter sets PQCore's public `hash_parts` is compared against
//! `pqverify-primitives`' SHAKE256 over the same concatenated parts. The
//! SHA-256 sets are not compared here: this cross-check is wired to the
//! SHAKE tweaked hash only (PQVerify now has SHA-256, but this comparison
//! does not use it).

use pqcore_lms::params::LmsHash;
use pqverify_primitives::keccak::Shake256;
use pqverify_primitives::{Error, ErrorCode, Result};

const DETAIL_PQCORE_LMS: u32 = 0x7001;
const DETAIL_HASH: u32 = 0x7002;
const DETAIL_LENGTH: u32 = 0x7003;

/// Compares PQCore's LMS hash over concatenated parts with PQVerify's
/// SHAKE256 for a SHAKE256 parameter set.
///
/// # Errors
///
/// Returns [`ErrorCode::Unsupported`] for the SHA-256 sets and an error when
/// the outputs differ.
pub fn compare_lms_hash_parts(hash: LmsHash, parts: &[&[u8]]) -> Result<()> {
    if !hash.is_shake() {
        return Err(Error::new(ErrorCode::Unsupported, DETAIL_HASH));
    }
    let n = hash.n();
    let mut pqcore = [0_u8; 32];
    let pqcore_out = pqcore.get_mut(..n).ok_or(Error::internal(DETAIL_LENGTH))?;
    pqcore_lms::hash::hash_parts(hash, parts, pqcore_out)
        .map_err(|_| Error::internal(DETAIL_PQCORE_LMS))?;

    let mut golden = [0_u8; 32];
    let golden_out = golden.get_mut(..n).ok_or(Error::internal(DETAIL_LENGTH))?;
    let mut shake = Shake256::new()?;
    for part in parts {
        shake.absorb(part)?;
    }
    shake.finalize()?;
    shake.squeeze(golden_out)?;

    if pqcore != golden {
        return Err(Error::internal(DETAIL_HASH));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::compare_lms_hash_parts;
    use pqcore_lms::params::LmsHash;
    use pqverify_primitives::Result;

    const SHAKE_HASHES: [LmsHash; 2] = [LmsHash::Shake256, LmsHash::Shake256_192];

    #[test]
    fn lms_hash_matches_for_shake_sets() -> Result<()> {
        let cases: [&[&[u8]]; 5] = [
            &[],
            &[b""],
            &[b"pqverify"],
            &[b"pqverify", b"-lms", b"-cross-check"],
            &[&[0x00; 17], &[0xFF; 32], &[0x5A; 3]],
        ];
        for hash in SHAKE_HASHES {
            for parts in cases {
                compare_lms_hash_parts(hash, parts)?;
            }
        }
        Ok(())
    }
}
