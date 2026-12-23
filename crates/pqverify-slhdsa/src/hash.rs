//! FIPS 205 Section 11.1 SHAKE hash functions.
//!
//! Every SHAKE instantiation (including the 128-bit sets) uses SHAKE256:
//! `F`, `H`, `T`, `PRF`, `PRF_msg`, and `H_msg` differ only in their inputs and
//! output lengths.

use pqverify_primitives::Result;
use pqverify_primitives::keccak::Shake256;

use crate::address::Address;
use crate::node::Node;
use crate::params::Parameters;

fn shake(parts: &[&[u8]], out: &mut [u8]) -> Result<()> {
    let mut xof = Shake256::new()?;
    for part in parts {
        xof.absorb(part)?;
    }
    xof.finalize()?;
    xof.squeeze(out)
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

    /// `F(PK.seed, ADRS, M1)`.
    pub(crate) fn f(&self, address: &Address, message: &Node) -> Result<Node> {
        let mut output = self.output();
        let encoded = address.encode();
        shake(
            &[self.pk_seed.as_slice(), &encoded, message.as_slice()],
            output.as_mut_slice(),
        )?;
        Ok(output)
    }

    /// `H(PK.seed, ADRS, M2)`.
    pub(crate) fn h(&self, address: &Address, left: &Node, right: &Node) -> Result<Node> {
        let mut output = self.output();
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
        Ok(output)
    }

    /// `T_l(PK.seed, ADRS, M)` over `nodes`; the output is always `n` bytes.
    pub(crate) fn t(&self, address: &Address, nodes: &[Node]) -> Result<Node> {
        let mut output = self.output();
        let encoded = address.encode();
        let mut xof = Shake256::new()?;
        xof.absorb(self.pk_seed.as_slice())?;
        xof.absorb(&encoded)?;
        for node in nodes {
            xof.absorb(node.as_slice())?;
        }
        xof.finalize()?;
        xof.squeeze(output.as_mut_slice())?;
        Ok(output)
    }

    /// `PRF(PK.seed, SK.seed, ADRS)`.
    pub(crate) fn prf(&self, address: &Address, sk_seed: &Node) -> Result<Node> {
        let mut output = self.output();
        let encoded = address.encode();
        shake(
            &[self.pk_seed.as_slice(), &encoded, sk_seed.as_slice()],
            output.as_mut_slice(),
        )?;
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
        let mut xof = Shake256::new()?;
        xof.absorb(sk_prf.as_slice())?;
        xof.absorb(opt_rand.as_slice())?;
        for part in message_parts {
            xof.absorb(part)?;
        }
        xof.finalize()?;
        xof.squeeze(output.as_mut_slice())?;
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
}

#[cfg(test)]
mod tests {
    use super::Hashes;
    use crate::address::Address;
    use crate::node::Node;
    use crate::params::Parameters;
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
}
