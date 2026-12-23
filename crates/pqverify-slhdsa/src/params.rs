//! SLH-DSA parameter sets (FIPS 205 Table 2).
//!
//! All twelve standardized parameter sets are defined: six SHAKE
//! instantiations over Keccak and six SHA-2 instantiations over the
//! `pqverify-primitives` SHA-256/SHA-512 implementation.

/// Hash family instantiated by a parameter set.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HashFamily {
    /// SHA-256/SHA-512 with MGF1 and HMAC.
    Sha2,
    /// SHAKE256.
    Shake,
}

/// Largest `m`, the `H_msg` digest length, across the parameter sets.
pub(crate) const MAX_DIGEST: usize = 49;

/// One SLH-DSA parameter set.
///
/// The fields are private: only the six standardized SHAKE constants exist,
/// so a `Parameters` value is always a valid FIPS 205 SHAKE parameter set.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Parameters {
    n: usize,
    h: usize,
    d: usize,
    h_prime: usize,
    a: usize,
    k: usize,
    lg_w: usize,
    m: usize,
    len: usize,
    family: HashFamily,
}

impl Parameters {
    const fn new(values: [usize; 9], family: HashFamily) -> Self {
        let [n, h, d, h_prime, a, k, lg_w, m, len] = values;
        Self {
            n,
            h,
            d,
            h_prime,
            a,
            k,
            lg_w,
            m,
            len,
            family,
        }
    }

    /// SLH-DSA-SHAKE-128s.
    pub const SLH_DSA_SHAKE_128S: Self =
        Self::new([16, 63, 7, 9, 12, 14, 4, 30, 35], HashFamily::Shake);
    /// SLH-DSA-SHAKE-128f.
    pub const SLH_DSA_SHAKE_128F: Self =
        Self::new([16, 66, 22, 3, 6, 33, 4, 34, 35], HashFamily::Shake);
    /// SLH-DSA-SHAKE-192s.
    pub const SLH_DSA_SHAKE_192S: Self =
        Self::new([24, 63, 7, 9, 14, 17, 4, 39, 51], HashFamily::Shake);
    /// SLH-DSA-SHAKE-192f.
    pub const SLH_DSA_SHAKE_192F: Self =
        Self::new([24, 66, 22, 3, 8, 33, 4, 42, 51], HashFamily::Shake);
    /// SLH-DSA-SHAKE-256s.
    pub const SLH_DSA_SHAKE_256S: Self =
        Self::new([32, 64, 8, 8, 14, 22, 4, 47, 67], HashFamily::Shake);
    /// SLH-DSA-SHAKE-256f.
    pub const SLH_DSA_SHAKE_256F: Self =
        Self::new([32, 68, 17, 4, 9, 35, 4, 49, 67], HashFamily::Shake);

    /// SLH-DSA-SHA2-128s.
    pub const SLH_DSA_SHA2_128S: Self =
        Self::new([16, 63, 7, 9, 12, 14, 4, 30, 35], HashFamily::Sha2);
    /// SLH-DSA-SHA2-128f.
    pub const SLH_DSA_SHA2_128F: Self =
        Self::new([16, 66, 22, 3, 6, 33, 4, 34, 35], HashFamily::Sha2);
    /// SLH-DSA-SHA2-192s.
    pub const SLH_DSA_SHA2_192S: Self =
        Self::new([24, 63, 7, 9, 14, 17, 4, 39, 51], HashFamily::Sha2);
    /// SLH-DSA-SHA2-192f.
    pub const SLH_DSA_SHA2_192F: Self =
        Self::new([24, 66, 22, 3, 8, 33, 4, 42, 51], HashFamily::Sha2);
    /// SLH-DSA-SHA2-256s.
    pub const SLH_DSA_SHA2_256S: Self =
        Self::new([32, 64, 8, 8, 14, 22, 4, 47, 67], HashFamily::Sha2);
    /// SLH-DSA-SHA2-256f.
    pub const SLH_DSA_SHA2_256F: Self =
        Self::new([32, 68, 17, 4, 9, 35, 4, 49, 67], HashFamily::Sha2);

    /// All six standardized SHA-2 parameter sets.
    pub const ALL_SHA2: [Self; 6] = [
        Self::SLH_DSA_SHA2_128S,
        Self::SLH_DSA_SHA2_128F,
        Self::SLH_DSA_SHA2_192S,
        Self::SLH_DSA_SHA2_192F,
        Self::SLH_DSA_SHA2_256S,
        Self::SLH_DSA_SHA2_256F,
    ];

    /// All six standardized SHAKE parameter sets.
    pub const ALL_SHAKE: [Self; 6] = [
        Self::SLH_DSA_SHAKE_128S,
        Self::SLH_DSA_SHAKE_128F,
        Self::SLH_DSA_SHAKE_192S,
        Self::SLH_DSA_SHAKE_192F,
        Self::SLH_DSA_SHAKE_256S,
        Self::SLH_DSA_SHAKE_256F,
    ];

    /// Returns the security parameter `n` in bytes.
    #[must_use]
    pub const fn n(&self) -> usize {
        self.n
    }

    /// Returns the total hypertree height `h`.
    #[must_use]
    pub const fn h(&self) -> usize {
        self.h
    }

    /// Returns the number of XMSS layers `d`.
    #[must_use]
    pub const fn d(&self) -> usize {
        self.d
    }

    /// Returns the per-layer tree height `h' = h / d`.
    #[must_use]
    pub const fn h_prime(&self) -> usize {
        self.h_prime
    }

    /// Returns the FORS tree height `a`.
    #[must_use]
    pub const fn a(&self) -> usize {
        self.a
    }

    /// Returns the number of FORS trees `k`.
    #[must_use]
    pub const fn k(&self) -> usize {
        self.k
    }

    /// Returns `lg(w)`, the Winternitz parameter in bits.
    #[must_use]
    pub const fn lg_w(&self) -> usize {
        self.lg_w
    }

    /// Returns the message digest length `m`.
    #[must_use]
    pub const fn m(&self) -> usize {
        self.m
    }

    /// Returns the hash family.
    #[must_use]
    pub const fn family(&self) -> HashFamily {
        self.family
    }

    /// Returns the WOTS+ chain count `len`.
    #[must_use]
    pub const fn wots_len(&self) -> usize {
        self.len
    }

    /// Returns the Winternitz base `w = 2^lg_w`.
    #[must_use]
    pub const fn w(&self) -> u32 {
        1 << self.lg_w
    }

    /// Returns `len1`, the number of message chains, `ceil(8n / lg_w)`.
    #[must_use]
    pub const fn wots_message_len1(&self) -> usize {
        8 * self.n / self.lg_w
    }

    /// Returns `len2`, the number of checksum chains.
    #[must_use]
    pub const fn wots_checksum_len(&self) -> usize {
        self.wots_len() - self.wots_message_len1()
    }

    /// Returns the FORS message length `ceil(k * a / 8)`.
    #[must_use]
    pub const fn fors_message_bytes(&self) -> usize {
        (self.k * self.a).div_ceil(8)
    }

    /// Returns the encoded public-key length `2n`.
    #[must_use]
    pub const fn public_key_bytes(&self) -> usize {
        2 * self.n
    }

    /// Returns the encoded secret-key length `4n`.
    #[must_use]
    pub const fn secret_key_bytes(&self) -> usize {
        4 * self.n
    }

    /// Returns the WOTS+ signature length `len * n`.
    #[must_use]
    pub const fn wots_signature_bytes(&self) -> usize {
        self.len * self.n
    }

    /// Returns the XMSS signature length `(len + h') * n`.
    #[must_use]
    pub const fn xmss_signature_bytes(&self) -> usize {
        (self.len + self.h_prime) * self.n
    }

    /// Returns the FORS signature length `k * (a + 1) * n`.
    #[must_use]
    pub const fn fors_signature_bytes(&self) -> usize {
        self.k * (self.a + 1) * self.n
    }

    /// Returns the hypertree signature length `d * (len + h') * n`.
    #[must_use]
    pub const fn hypertree_signature_bytes(&self) -> usize {
        self.d * self.xmss_signature_bytes()
    }

    /// Returns the complete signature length.
    #[must_use]
    pub const fn signature_bytes(&self) -> usize {
        self.n + self.fors_signature_bytes() + self.hypertree_signature_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::Parameters;

    #[test]
    fn parameter_sets_match_fips_205_table_2() {
        let expected = [
            (Parameters::SLH_DSA_SHAKE_128S, 7856),
            (Parameters::SLH_DSA_SHAKE_128F, 17088),
            (Parameters::SLH_DSA_SHAKE_192S, 16224),
            (Parameters::SLH_DSA_SHAKE_192F, 35664),
            (Parameters::SLH_DSA_SHAKE_256S, 29792),
            (Parameters::SLH_DSA_SHAKE_256F, 49856),
        ];
        for (params, signature) in expected {
            assert_eq!(params.signature_bytes(), signature);
            assert_eq!(params.public_key_bytes(), 2 * params.n());
            assert_eq!(params.secret_key_bytes(), 4 * params.n());
        }
        assert_eq!(Parameters::ALL_SHAKE.len(), 6);
        assert_eq!(Parameters::ALL_SHA2.len(), 6);
    }

    #[test]
    fn derived_lengths_are_consistent() {
        for params in Parameters::ALL_SHAKE
            .into_iter()
            .chain(Parameters::ALL_SHA2)
        {
            assert_eq!(params.h(), params.d() * params.h_prime());
            assert_eq!(
                params.wots_len(),
                params.wots_message_len1() + params.wots_checksum_len()
            );
            assert_eq!(params.w(), 16);
            assert_eq!(params.wots_message_len1(), 2 * params.n());
            assert_eq!(params.wots_checksum_len(), 3);
            assert_eq!(
                params.signature_bytes(),
                params.n() + params.fors_signature_bytes() + params.hypertree_signature_bytes()
            );
            assert!(params.fors_message_bytes() <= params.m());
        }
    }
}
