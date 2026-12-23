//! FIPS 205 hash functions for both hash families.
//!
//! SHAKE instantiations use SHAKE256 throughout (Section 11.1). SHA-2
//! instantiations (Section 11.2) hash the compressed address with SHA-256 or
//! SHA-512, pad `PK.seed` to the block size, use HMAC for `PRF_msg`, and use
//! MGF1 for `T` and `H_msg`.

use pqverify_primitives::Result;
use pqverify_primitives::keccak::Shake256;
use pqverify_primitives::sha2::{Sha256, Sha512, hmac_sha256, hmac_sha512};

use crate::address::Address;
use crate::node::Node;
use crate::params::{HashFamily, Parameters};

const ZEROS: [u8; 128] = [0_u8; 128];

fn shake(parts: &[&[u8]], out: &mut [u8]) -> Result<()> {
    let mut xof = Shake256::new()?;
    for part in parts {
        xof.absorb(part)?;
    }
    xof.finalize()?;
    xof.squeeze(out)
}

fn copy_prefix(digest: &[u8], out: &mut [u8]) -> Result<()> {
    for (slot, byte) in out.iter_mut().zip(digest.iter()) {
        *slot = *byte;
    }
    Ok(())
}

fn mgf1_sha256(seed_parts: &[&[u8]], out: &mut [u8]) {
    for (counter, chunk) in out.chunks_mut(32).enumerate() {
        let counter = u32::try_from(counter).unwrap_or(u32::MAX);
        let mut hasher = Sha256::new();
        for part in seed_parts {
            hasher.update(part);
        }
        hasher.update(&counter.to_be_bytes());
        let digest = hasher.finalize();
        for (slot, byte) in chunk.iter_mut().zip(digest.iter()) {
            *slot = *byte;
        }
    }
}

fn mgf1_sha512(seed_parts: &[&[u8]], out: &mut [u8]) {
    for (counter, chunk) in out.chunks_mut(64).enumerate() {
        let counter = u32::try_from(counter).unwrap_or(u32::MAX);
        let mut hasher = Sha512::new();
        for part in seed_parts {
            hasher.update(part);
        }
        hasher.update(&counter.to_be_bytes());
        let digest = hasher.finalize();
        for (slot, byte) in chunk.iter_mut().zip(digest.iter()) {
            *slot = *byte;
        }
    }
}

/// Joins `first` and `rest` into a fixed-size part list for HMAC.
///
/// Returns `None` when there are more parts than `slots`.
fn joined<'a>(first: &'a [u8], rest: &[&'a [u8]], slots: &mut [&'a [u8]; 8]) -> Option<usize> {
    let mut count = 0_usize;
    for part in core::iter::once(first).chain(rest.iter().copied()) {
        let slot = slots.get_mut(count)?;
        *slot = part;
        count = count.saturating_add(1);
    }
    Some(count)
}

/// Hash context bound to one parameter set and public seed.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Hashes {
    params: Parameters,
    pk_seed: Node,
}

impl Hashes {
    /// Creates a context for `params` and `PK.seed`.
    pub(crate) const fn new(params: Parameters, pk_seed: Node) -> Self {
        Self { params, pk_seed }
    }

    /// Returns the parameter set.
    pub(crate) const fn params(&self) -> Parameters {
        self.params
    }

    fn output(&self) -> Node {
        Node::zeroed(self.params.n())
    }

    fn uses_sha256(&self) -> bool {
        self.params.n() == 16
    }

    /// `F(PK.seed, ADRS, M1)`.
    pub(crate) fn f(&self, address: &Address, message: &Node) -> Result<Node> {
        let n = self.params.n();
        let mut output = self.output();
        match self.params.family() {
            HashFamily::Shake => {
                let encoded = address.encode();
                shake(
                    &[self.pk_seed.as_slice(), &encoded, message.as_slice()],
                    output.as_mut_slice(),
                )?;
            }
            HashFamily::Sha2 => {
                let mut hasher = Sha256::new();
                hasher.update(self.pk_seed.as_slice());
                hasher.update(ZEROS.get(..64usize.saturating_sub(n)).unwrap_or(&[]));
                hasher.update(&address.compressed());
                hasher.update(message.as_slice());
                copy_prefix(&hasher.finalize(), output.as_mut_slice())?;
            }
        }
        Ok(output)
    }

    /// `H(PK.seed, ADRS, M2)`.
    pub(crate) fn h(&self, address: &Address, left: &Node, right: &Node) -> Result<Node> {
        let n = self.params.n();
        let mut output = self.output();
        match self.params.family() {
            HashFamily::Shake => {
                let encoded = address.encode();
                shake(
                    &[
                        self.pk_seed.as_slice(),
                        &encoded,
                        left.as_slice(),
                        right.as_slice(),
                    ],
                    output.as_mut_slice(),
                )?;
            }
            HashFamily::Sha2 if self.uses_sha256() => {
                let mut hasher = Sha256::new();
                hasher.update(self.pk_seed.as_slice());
                hasher.update(ZEROS.get(..64usize.saturating_sub(n)).unwrap_or(&[]));
                hasher.update(&address.compressed());
                hasher.update(left.as_slice());
                hasher.update(right.as_slice());
                copy_prefix(&hasher.finalize(), output.as_mut_slice())?;
            }
            HashFamily::Sha2 => {
                let mut hasher = Sha512::new();
                hasher.update(self.pk_seed.as_slice());
                hasher.update(ZEROS.get(..128usize.saturating_sub(n)).unwrap_or(&[]));
                hasher.update(&address.compressed());
                hasher.update(left.as_slice());
                hasher.update(right.as_slice());
                copy_prefix(&hasher.finalize(), output.as_mut_slice())?;
            }
        }
        Ok(output)
    }

    /// `T_l(PK.seed, ADRS, M)` over `nodes`; the output is always `n` bytes.
    pub(crate) fn t(&self, address: &Address, nodes: &[Node]) -> Result<Node> {
        let n = self.params.n();
        let mut output = self.output();
        match self.params.family() {
            HashFamily::Shake => {
                let encoded = address.encode();
                let mut xof = Shake256::new()?;
                xof.absorb(self.pk_seed.as_slice())?;
                xof.absorb(&encoded)?;
                for node in nodes {
                    xof.absorb(node.as_slice())?;
                }
                xof.finalize()?;
                xof.squeeze(output.as_mut_slice())?;
            }
            HashFamily::Sha2 if self.uses_sha256() => {
                let mut hasher = Sha256::new();
                hasher.update(self.pk_seed.as_slice());
                hasher.update(ZEROS.get(..64usize.saturating_sub(n)).unwrap_or(&[]));
                hasher.update(&address.compressed());
                for node in nodes {
                    hasher.update(node.as_slice());
                }
                copy_prefix(&hasher.finalize(), output.as_mut_slice())?;
            }
            HashFamily::Sha2 => {
                let mut hasher = Sha512::new();
                hasher.update(self.pk_seed.as_slice());
                hasher.update(ZEROS.get(..128usize.saturating_sub(n)).unwrap_or(&[]));
                hasher.update(&address.compressed());
                for node in nodes {
                    hasher.update(node.as_slice());
                }
                copy_prefix(&hasher.finalize(), output.as_mut_slice())?;
            }
        }
        Ok(output)
    }

    /// `PRF(PK.seed, SK.seed, ADRS)`.
    pub(crate) fn prf(&self, address: &Address, sk_seed: &Node) -> Result<Node> {
        let n = self.params.n();
        let mut output = self.output();
        match self.params.family() {
            HashFamily::Shake => {
                let encoded = address.encode();
                shake(
                    &[self.pk_seed.as_slice(), &encoded, sk_seed.as_slice()],
                    output.as_mut_slice(),
                )?;
            }
            HashFamily::Sha2 => {
                let mut hasher = Sha256::new();
                hasher.update(self.pk_seed.as_slice());
                hasher.update(ZEROS.get(..64usize.saturating_sub(n)).unwrap_or(&[]));
                hasher.update(&address.compressed());
                hasher.update(sk_seed.as_slice());
                copy_prefix(&hasher.finalize(), output.as_mut_slice())?;
            }
        }
        Ok(output)
    }

    /// `PRF_msg(SK.prf, opt_rand, M)`.
    pub(crate) fn prf_msg(
        &self,
        sk_prf: &Node,
        opt_rand: &Node,
        message_parts: &[&[u8]],
    ) -> Result<Node> {
        let mut output = self.output();
        match self.params.family() {
            HashFamily::Shake => {
                let mut xof = Shake256::new()?;
                xof.absorb(sk_prf.as_slice())?;
                xof.absorb(opt_rand.as_slice())?;
                for part in message_parts {
                    xof.absorb(part)?;
                }
                xof.finalize()?;
                xof.squeeze(output.as_mut_slice())?;
            }
            HashFamily::Sha2 => {
                let mut slots = [&[][..]; 8];
                let count = joined(opt_rand.as_slice(), message_parts, &mut slots)
                    .ok_or_else(|| pqverify_primitives::Error::internal(0x0C01))?;
                let selected = slots.get(..count).unwrap_or(&[]);
                if self.uses_sha256() {
                    let digest = hmac_sha256(sk_prf.as_slice(), selected);
                    copy_prefix(&digest, output.as_mut_slice())?;
                } else {
                    let digest = hmac_sha512(sk_prf.as_slice(), selected);
                    copy_prefix(&digest, output.as_mut_slice())?;
                }
            }
        }
        Ok(output)
    }

    /// `H_msg(R, PK.seed, PK.root, M)` squeezed into `out` (`m` bytes).
    pub(crate) fn h_msg(
        &self,
        randomizer: &Node,
        pk_root: &Node,
        message_parts: &[&[u8]],
        out: &mut [u8],
    ) -> Result<()> {
        match self.params.family() {
            HashFamily::Shake => {
                let mut xof = Shake256::new()?;
                xof.absorb(randomizer.as_slice())?;
                xof.absorb(self.pk_seed.as_slice())?;
                xof.absorb(pk_root.as_slice())?;
                for part in message_parts {
                    xof.absorb(part)?;
                }
                xof.finalize()?;
                xof.squeeze(out)
            }
            HashFamily::Sha2 if self.uses_sha256() => {
                let mut hasher = Sha256::new();
                hasher.update(randomizer.as_slice());
                hasher.update(self.pk_seed.as_slice());
                hasher.update(pk_root.as_slice());
                for part in message_parts {
                    hasher.update(part);
                }
                let digest = hasher.finalize();
                mgf1_sha256(
                    &[
                        randomizer.as_slice(),
                        self.pk_seed.as_slice(),
                        digest.as_slice(),
                    ],
                    out,
                );
                Ok(())
            }
            HashFamily::Sha2 => {
                let mut hasher = Sha512::new();
                hasher.update(randomizer.as_slice());
                hasher.update(self.pk_seed.as_slice());
                hasher.update(pk_root.as_slice());
                for part in message_parts {
                    hasher.update(part);
                }
                let digest = hasher.finalize();
                mgf1_sha512(
                    &[
                        randomizer.as_slice(),
                        self.pk_seed.as_slice(),
                        digest.as_slice(),
                    ],
                    out,
                );
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Hashes;
    use crate::address::Address;
    use crate::node::Node;
    use crate::params::{HashFamily, Parameters};
    use pqverify_primitives::Result;

    fn node(bytes: &[u8]) -> Node {
        Node::from_slice(bytes).unwrap_or_else(|_| Node::zeroed(0))
    }

    #[test]
    fn hash_functions_are_deterministic_and_domain_separated() -> Result<()> {
        let params = Parameters::SLH_DSA_SHAKE_128F;
        let hashes = Hashes::new(params, node(&[1_u8; 16]));
        let address = Address::new();
        let message = node(&[2_u8; 16]);
        let first = hashes.f(&address, &message)?;
        let second = hashes.f(&address, &message)?;
        assert_eq!(first, second);
        assert_eq!(first.len(), 16);

        let mut other_address = address;
        other_address.set_layer(1);
        assert_ne!(hashes.f(&other_address, &message)?, first);
        assert_ne!(hashes.h(&address, &message, &message)?, first);
        let secret = node(&[9_u8; 16]);
        assert_ne!(hashes.prf(&address, &secret)?, first);

        let mut digest = [0_u8; 34];
        hashes.h_msg(&first, &second, &[b"message"], &mut digest)?;
        let mut again = [0_u8; 34];
        hashes.h_msg(&first, &second, &[b"mes", b"sage"], &mut again)?;
        assert_eq!(digest, again);
        Ok(())
    }

    #[test]
    fn both_hash_families_are_deterministic_and_distinct() -> Result<()> {
        let address = Address::new();
        let message = node(&[3_u8; 16]);
        let secret = node(&[4_u8; 16]);
        let compute = |params: Parameters| -> Result<(Node, Node, Node, [u8; 34])> {
            let hashes = Hashes::new(params, node(&[1_u8; 16]));
            let f = hashes.f(&address, &message)?;
            let h = hashes.h(&address, &message, &message)?;
            let prf = hashes.prf(&address, &secret)?;
            let mut digest = [0_u8; 34];
            hashes.h_msg(&f, &h, &[b"message"], &mut digest)?;
            Ok((f, h, prf, digest))
        };
        let shake = compute(Parameters::SLH_DSA_SHAKE_128F)?;
        let sha2 = compute(Parameters::SLH_DSA_SHA2_128F)?;
        assert_eq!(shake, compute(Parameters::SLH_DSA_SHAKE_128F)?);
        assert_eq!(sha2, compute(Parameters::SLH_DSA_SHA2_128F)?);
        assert_ne!(shake, sha2);
        assert_eq!(Parameters::SLH_DSA_SHA2_128F.family(), HashFamily::Sha2);
        Ok(())
    }
}
