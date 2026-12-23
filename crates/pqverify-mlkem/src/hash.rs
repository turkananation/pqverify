//! FIPS 202 hash helpers used by ML-KEM.

use pqverify_primitives::Result;
use pqverify_primitives::keccak::KeccakSponge;

const SHA3_DOMAIN: u8 = 0x06;
const SHA3_256_RATE: usize = 136;
const SHA3_512_RATE: usize = 72;
const SHAKE_DOMAIN: u8 = 0x1F;
const SHAKE256_RATE: usize = 136;

fn sponge(rate: usize, domain: u8, parts: &[&[u8]], out: &mut [u8]) -> Result<()> {
    let mut sponge = KeccakSponge::new(rate, domain)?;
    for part in parts {
        sponge.absorb(part)?;
    }
    sponge.finalize()?;
    sponge.squeeze(out)
}

/// Computes SHA3-256 over the concatenation of `parts`.
pub(crate) fn sha3_256_parts(parts: &[&[u8]], out: &mut [u8; 32]) -> Result<()> {
    sponge(SHA3_256_RATE, SHA3_DOMAIN, parts, out)
}

/// Computes SHA3-512 over the concatenation of `parts`.
pub(crate) fn sha3_512_parts(parts: &[&[u8]], out: &mut [u8; 64]) -> Result<()> {
    sponge(SHA3_512_RATE, SHA3_DOMAIN, parts, out)
}

/// Computes SHAKE256 over the concatenation of `parts`, squeezing `out`.
pub(crate) fn shake256_parts(parts: &[&[u8]], out: &mut [u8]) -> Result<()> {
    sponge(SHAKE256_RATE, SHAKE_DOMAIN, parts, out)
}

#[cfg(test)]
mod tests {
    use super::{sha3_256_parts, sha3_512_parts, shake256_parts};
    use pqverify_primitives::Result;

    const SHA3_256_ABC: [u8; 32] = [
        0x3A, 0x98, 0x5D, 0xA7, 0x4F, 0xE2, 0x25, 0xB2, 0x04, 0x5C, 0x17, 0x2D, 0x6B, 0xD3, 0x90,
        0xBD, 0x85, 0x5F, 0x08, 0x6E, 0x3E, 0x9D, 0x52, 0x5B, 0x46, 0xBF, 0xE2, 0x45, 0x11, 0x43,
        0x15, 0x32,
    ];

    #[test]
    fn sha3_256_matches_known_answer() -> Result<()> {
        let mut digest = [0_u8; 32];
        sha3_256_parts(&[b"a", b"bc"], &mut digest)?;
        assert_eq!(digest, SHA3_256_ABC);
        Ok(())
    }

    #[test]
    fn sha3_512_and_shake256_are_deterministic() -> Result<()> {
        let mut first = [0_u8; 64];
        let mut second = [0_u8; 64];
        sha3_512_parts(&[b"pqverify"], &mut first)?;
        sha3_512_parts(&[b"pq", b"verify"], &mut second)?;
        assert_eq!(first, second);

        let mut xof_first = [0_u8; 32];
        let mut xof_second = [0_u8; 32];
        shake256_parts(&[b"pq", b"verify"], &mut xof_first)?;
        shake256_parts(&[b"pqverify"], &mut xof_second)?;
        assert_eq!(xof_first, xof_second);
        let prefix = first.get(..32).unwrap_or(&[]);
        assert_ne!(prefix, xof_first.as_slice());
        Ok(())
    }
}
