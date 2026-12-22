//! SHA-3 and SHAKE agreement between `pqcore-hash` and `pqverify-primitives`.
//!
//! Every check runs both implementations on the same bytes and requires
//! bit-identical output. SHAKE output is squeezed from PQCore in fixed chunks
//! so long outputs are compared without allocation.

use pqcore_hash::{Sha3_256, Shake128, Shake256};
use pqverify_primitives::keccak::{
    Shake128 as VerifyShake128, Shake256 as VerifyShake256, sha3_256,
};
use pqverify_primitives::{Error, Result};

const DETAIL_PQCORE_HASH: u32 = 0x1001;
const DETAIL_SHA3_256_MISMATCH: u32 = 0x1002;
const DETAIL_SHAKE128_MISMATCH: u32 = 0x1003;
const DETAIL_SHAKE256_MISMATCH: u32 = 0x1004;

/// Chunk size used to stream PQCore XOF output during comparison.
pub const CHUNK_BYTES: usize = 64;

fn pqcore_error() -> Error {
    Error::internal(DETAIL_PQCORE_HASH)
}

fn compare_stream(
    mut squeeze: impl FnMut(&mut [u8]) -> Result<()>,
    expected: &[u8],
    detail: u32,
) -> Result<()> {
    let mut buffer = [0_u8; CHUNK_BYTES];
    for chunk in expected.chunks(CHUNK_BYTES) {
        let target = buffer
            .get_mut(..chunk.len())
            .ok_or(Error::internal(detail))?;
        squeeze(target)?;
        let target: &[u8] = target;
        if target != chunk {
            return Err(Error::internal(detail));
        }
    }
    Ok(())
}

/// Computes SHA3-256 with both implementations and requires identical output.
///
/// # Errors
///
/// Returns an error when either implementation rejects the input or the two
/// 32-byte digests differ.
pub fn compare_sha3_256(input: &[u8]) -> Result<[u8; 32]> {
    let mut pqverify = [0_u8; 32];
    sha3_256(input, &mut pqverify)?;

    let mut hasher = Sha3_256::new().map_err(|_| pqcore_error())?;
    hasher.update(input).map_err(|_| pqcore_error())?;
    let pqcore = hasher.digest().map_err(|_| pqcore_error())?;

    if pqcore != pqverify {
        return Err(Error::internal(DETAIL_SHA3_256_MISMATCH));
    }
    Ok(pqverify)
}

/// Computes `out.len()` bytes of SHAKE128 with both implementations and
/// requires identical output.
///
/// The PQVerify output is written to `out`; PQCore's stream is squeezed in
/// [`CHUNK_BYTES`]-sized chunks and compared against it.
///
/// # Errors
///
/// Returns an error when either implementation rejects the input or the
/// outputs differ.
pub fn compare_shake128(input: &[u8], out: &mut [u8]) -> Result<()> {
    let mut pqverify = VerifyShake128::new()?;
    pqverify.absorb(input)?;
    pqverify.finalize()?;
    pqverify.squeeze(out)?;

    let mut pqcore = Shake128::new().map_err(|_| pqcore_error())?;
    pqcore.update(input).map_err(|_| pqcore_error())?;
    let mut reader = pqcore.finalize().map_err(|_| pqcore_error())?;
    compare_stream(
        |chunk| reader.squeeze(chunk).map_err(|_| pqcore_error()),
        out,
        DETAIL_SHAKE128_MISMATCH,
    )
}

/// Computes `out.len()` bytes of SHAKE256 with both implementations and
/// requires identical output.
///
/// The PQVerify output is written to `out`; PQCore's stream is squeezed in
/// [`CHUNK_BYTES`]-sized chunks and compared against it.
///
/// # Errors
///
/// Returns an error when either implementation rejects the input or the
/// outputs differ.
pub fn compare_shake256(input: &[u8], out: &mut [u8]) -> Result<()> {
    let mut pqverify = VerifyShake256::new()?;
    pqverify.absorb(input)?;
    pqverify.finalize()?;
    pqverify.squeeze(out)?;

    let mut pqcore = Shake256::new().map_err(|_| pqcore_error())?;
    pqcore.update(input).map_err(|_| pqcore_error())?;
    let mut reader = pqcore.finalize().map_err(|_| pqcore_error())?;
    compare_stream(
        |chunk| reader.squeeze(chunk).map_err(|_| pqcore_error()),
        out,
        DETAIL_SHAKE256_MISMATCH,
    )
}

#[cfg(test)]
mod tests {
    use super::{compare_sha3_256, compare_shake128, compare_shake256};
    use pqverify_primitives::Result;
    use std::vec::Vec;

    const FIXED_INPUTS: [&[u8]; 4] = [
        b"",
        b"abc",
        b"the quick brown fox jumps over the lazy dog",
        b"pqverify-pqcore cross-check",
    ];

    const MAX_OUTPUT_BYTES: usize = 512;

    fn pattern(length: usize, seed: u8) -> Vec<u8> {
        (0..length)
            .map(|index| {
                let mixed = index
                    .wrapping_mul(31)
                    .wrapping_add(usize::from(seed))
                    .wrapping_mul(17);
                u8::try_from(mixed % 256).unwrap_or(0)
            })
            .collect()
    }

    #[test]
    fn sha3_256_matches_on_fixed_inputs() -> Result<()> {
        for input in FIXED_INPUTS {
            compare_sha3_256(input)?;
        }
        Ok(())
    }

    #[test]
    fn sha3_256_matches_for_every_length_through_two_blocks() -> Result<()> {
        // SHA3-256 uses a 136-byte rate; 0..=300 crosses two block boundaries.
        for length in 0..=300 {
            let input = pattern(length, 3);
            compare_sha3_256(&input)?;
        }
        Ok(())
    }

    #[test]
    fn shake128_matches_on_fixed_inputs() -> Result<()> {
        let mut output = [0_u8; MAX_OUTPUT_BYTES];
        for input in FIXED_INPUTS {
            compare_shake128(input, &mut output)?;
        }
        Ok(())
    }

    #[test]
    fn shake128_matches_at_rate_boundaries() -> Result<()> {
        // SHAKE128 uses a 168-byte rate.
        let input_lengths = [0_usize, 1, 167, 168, 169, 335, 336, 337, 400];
        let output_lengths = [1_usize, 16, 167, 168, 169, 336, MAX_OUTPUT_BYTES];
        let mut output = [0_u8; MAX_OUTPUT_BYTES];
        for input_length in input_lengths {
            let input = pattern(input_length, 5);
            for output_length in output_lengths {
                let target = output.get_mut(..output_length).unwrap_or_default();
                compare_shake128(&input, target)?;
            }
        }
        Ok(())
    }

    #[test]
    fn shake256_matches_on_fixed_inputs() -> Result<()> {
        let mut output = [0_u8; MAX_OUTPUT_BYTES];
        for input in FIXED_INPUTS {
            compare_shake256(input, &mut output)?;
        }
        Ok(())
    }

    #[test]
    fn shake256_matches_at_rate_boundaries() -> Result<()> {
        // SHAKE256 uses a 136-byte rate.
        let input_lengths = [0_usize, 1, 135, 136, 137, 271, 272, 273, 400];
        let output_lengths = [1_usize, 16, 135, 136, 137, 272, MAX_OUTPUT_BYTES];
        let mut output = [0_u8; MAX_OUTPUT_BYTES];
        for input_length in input_lengths {
            let input = pattern(input_length, 7);
            for output_length in output_lengths {
                let target = output.get_mut(..output_length).unwrap_or_default();
                compare_shake256(&input, target)?;
            }
        }
        Ok(())
    }
}
