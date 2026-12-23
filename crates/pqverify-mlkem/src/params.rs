//! ML-KEM parameter sets (FIPS 203).

/// Maximum module rank across the three standardized parameter sets.
pub(crate) const MAX_RANK: usize = 4;

/// Largest ciphertext across the parameter sets (ML-KEM-1024, 1568 bytes).
pub(crate) const MAX_CIPHERTEXT_BYTES: usize = 1568;

/// One ML-KEM parameter set.
///
/// The fields are private: only the three standardized constants exist, so a
/// `Parameters` value is always a valid FIPS 203 parameter set.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Parameters {
    rank: usize,
    eta1: usize,
    eta2: usize,
    du: usize,
    dv: usize,
}

impl Parameters {
    /// ML-KEM-512: `k = 2`, `eta1 = 3`, `eta2 = 2`, `du = 10`, `dv = 4`.
    pub const ML_KEM_512: Self = Self {
        rank: 2,
        eta1: 3,
        eta2: 2,
        du: 10,
        dv: 4,
    };

    /// ML-KEM-768: `k = 3`, `eta1 = 2`, `eta2 = 2`, `du = 10`, `dv = 4`.
    pub const ML_KEM_768: Self = Self {
        rank: 3,
        eta1: 2,
        eta2: 2,
        du: 10,
        dv: 4,
    };

    /// ML-KEM-1024: `k = 4`, `eta1 = 2`, `eta2 = 2`, `du = 11`, `dv = 5`.
    pub const ML_KEM_1024: Self = Self {
        rank: 4,
        eta1: 2,
        eta2: 2,
        du: 11,
        dv: 5,
    };

    /// Returns the module rank `k`.
    #[must_use]
    pub const fn rank(&self) -> usize {
        self.rank
    }

    /// Returns the noise parameter `eta1`.
    #[must_use]
    pub const fn eta1(&self) -> usize {
        self.eta1
    }

    /// Returns the noise parameter `eta2`.
    #[must_use]
    pub const fn eta2(&self) -> usize {
        self.eta2
    }

    /// Returns the ciphertext compression width `du`.
    #[must_use]
    pub const fn du(&self) -> usize {
        self.du
    }

    /// Returns the ciphertext compression width `dv`.
    #[must_use]
    pub const fn dv(&self) -> usize {
        self.dv
    }

    /// Returns the encoded encapsulation-key length, `384k + 32`.
    #[must_use]
    pub const fn encapsulation_key_bytes(&self) -> usize {
        384 * self.rank + 32
    }

    /// Returns the encoded decapsulation-key length, `768k + 96`.
    #[must_use]
    pub const fn decapsulation_key_bytes(&self) -> usize {
        768 * self.rank + 96
    }

    /// Returns the ciphertext length, `32(du*k + dv)`.
    #[must_use]
    pub const fn ciphertext_bytes(&self) -> usize {
        32 * (self.du * self.rank + self.dv)
    }

    /// Returns the K-PKE secret-key length, `384k`.
    pub(crate) const fn kpke_secret_key_bytes(&self) -> usize {
        384 * self.rank
    }
}

#[cfg(test)]
mod tests {
    use super::Parameters;

    #[test]
    fn lengths_match_fips_203_parameter_sets() {
        assert_eq!(Parameters::ML_KEM_512.encapsulation_key_bytes(), 800);
        assert_eq!(Parameters::ML_KEM_512.decapsulation_key_bytes(), 1632);
        assert_eq!(Parameters::ML_KEM_512.ciphertext_bytes(), 768);
        assert_eq!(Parameters::ML_KEM_768.encapsulation_key_bytes(), 1184);
        assert_eq!(Parameters::ML_KEM_768.decapsulation_key_bytes(), 2400);
        assert_eq!(Parameters::ML_KEM_768.ciphertext_bytes(), 1088);
        assert_eq!(Parameters::ML_KEM_1024.encapsulation_key_bytes(), 1568);
        assert_eq!(Parameters::ML_KEM_1024.decapsulation_key_bytes(), 3168);
        assert_eq!(Parameters::ML_KEM_1024.ciphertext_bytes(), 1568);
    }
}
