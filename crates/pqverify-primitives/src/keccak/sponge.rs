//! Keccak sponge, SHAKE128, SHAKE256, and SHA3-256.
//!
//! Every absorb/finalize/squeeze transition is checked. Buffer indexing is
//! performed through `get`/`get_mut` so malformed lengths cannot panic.

use core::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{Error, Result};
use crate::keccak::f1600::{STATE_LANES, State, keccak_f1600};

const MAX_RATE_BYTES: usize = 200;
const SHAKE128_RATE: usize = 168;
const SHAKE256_RATE: usize = 136;
const SHA3_256_RATE: usize = 136;
const SHAKE_DOMAIN: u8 = 0x1F;
const SHA3_DOMAIN: u8 = 0x06;

/// Sponge construction over Keccak-f\[1600\].
pub struct KeccakSponge {
    state: State,
    rate: usize,
    position: usize,
    domain: u8,
    squeezing: bool,
}

impl KeccakSponge {
    /// Creates a sponge with a byte rate and domain-separation suffix.
    ///
    /// `rate` must be a non-zero multiple of eight bytes and at most 200.
    pub fn new(rate: usize, domain: u8) -> Result<Self> {
        if rate == 0 || rate > MAX_RATE_BYTES || !rate.is_multiple_of(8) {
            return Err(Error::invalid_argument(1));
        }
        Ok(Self {
            state: [0_u64; STATE_LANES],
            rate,
            position: 0,
            domain,
            squeezing: false,
        })
    }

    /// Returns the configured rate in bytes.
    #[must_use]
    pub const fn rate(&self) -> usize {
        self.rate
    }

    /// Returns the current byte position within the rate block.
    #[must_use]
    pub const fn position(&self) -> usize {
        self.position
    }

    /// Absorbs bytes while the sponge is in absorbing mode.
    pub fn absorb(&mut self, data: &[u8]) -> Result<()> {
        if self.squeezing {
            return Err(Error::invalid_state(2));
        }
        for byte in data {
            self.xor_at(self.position, *byte);
            self.position += 1;
            if self.position == self.rate {
                self.permute();
                self.position = 0;
            }
        }
        Ok(())
    }

    /// Applies domain separation and padding, then switches to squeezing mode.
    pub fn finalize(&mut self) -> Result<()> {
        if self.squeezing {
            return Err(Error::invalid_state(3));
        }
        let suffix_position = self.position;
        let final_position = self.rate.saturating_sub(1);
        self.xor_at(suffix_position, self.domain);
        self.xor_at(final_position, 0x80);
        self.permute();
        self.position = 0;
        self.squeezing = true;
        Ok(())
    }

    /// Squeezes bytes after [`Self::finalize`].
    pub fn squeeze(&mut self, out: &mut [u8]) -> Result<()> {
        if !self.squeezing {
            return Err(Error::invalid_state(4));
        }
        for destination in out {
            if self.position == self.rate {
                self.permute();
                self.position = 0;
            }
            let lane_index = self.position / 8;
            let shift = u32::try_from((self.position % 8) * 8).unwrap_or(0);
            let lane = self.state.get(lane_index).copied().unwrap_or(0);
            let value = u8::try_from((lane.checked_shr(shift).unwrap_or(0)) & 0xFF).unwrap_or(0);
            *destination = value;
            self.position += 1;
        }
        Ok(())
    }

    /// Returns a copy of the internal state for snapshot comparison.
    #[must_use]
    pub const fn state_snapshot(&self) -> State {
        self.state
    }

    /// Returns whether the sponge has been finalized.
    #[must_use]
    pub const fn is_squeezing(&self) -> bool {
        self.squeezing
    }

    /// Resets the sponge to the all-zero absorbing state.
    pub fn reset(&mut self, domain: u8) {
        self.state = [0_u64; STATE_LANES];
        self.position = 0;
        self.domain = domain;
        self.squeezing = false;
    }

    fn permute(&mut self) {
        keccak_f1600(&mut self.state);
    }

    fn xor_at(&mut self, position: usize, byte: u8) {
        if position >= self.rate {
            return;
        }
        let lane_index = position / 8;
        let shift = u32::try_from((position % 8) * 8).unwrap_or(0);
        let value = u64::from(byte).checked_shl(shift).unwrap_or(0);
        if let Some(lane) = self.state.get_mut(lane_index) {
            *lane ^= value;
        }
    }
}

impl Zeroize for KeccakSponge {
    fn zeroize(&mut self) {
        for lane in &mut self.state {
            lane.zeroize();
        }
        self.position = 0;
        self.squeezing = false;
    }
}

impl Drop for KeccakSponge {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for KeccakSponge {}

impl fmt::Debug for KeccakSponge {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KeccakSponge")
            .field("rate", &self.rate)
            .field("position", &self.position)
            .field("squeezing", &self.squeezing)
            .field("state", &"<redacted>")
            .finish()
    }
}

/// SHAKE128 extendable-output function.
pub struct Shake128 {
    sponge: KeccakSponge,
}

impl Shake128 {
    /// Creates an empty SHAKE128 instance.
    pub fn new() -> Result<Self> {
        Ok(Self {
            sponge: KeccakSponge::new(SHAKE128_RATE, SHAKE_DOMAIN)?,
        })
    }

    /// Absorbs input bytes.
    pub fn absorb(&mut self, data: &[u8]) -> Result<()> {
        self.sponge.absorb(data)
    }

    /// Finalizes the absorb phase.
    pub fn finalize(&mut self) -> Result<()> {
        self.sponge.finalize()
    }

    /// Squeezes output bytes.
    pub fn squeeze(&mut self, out: &mut [u8]) -> Result<()> {
        self.sponge.squeeze(out)
    }

    /// Returns the current Keccak state.
    #[must_use]
    pub const fn state_snapshot(&self) -> State {
        self.sponge.state_snapshot()
    }

    /// Resets the instance to its initial state.
    pub fn reset(&mut self) {
        self.sponge.reset(SHAKE_DOMAIN);
    }
}

/// SHAKE256 extendable-output function.
pub struct Shake256 {
    sponge: KeccakSponge,
}

impl Shake256 {
    /// Creates an empty SHAKE256 instance.
    pub fn new() -> Result<Self> {
        Ok(Self {
            sponge: KeccakSponge::new(SHAKE256_RATE, SHAKE_DOMAIN)?,
        })
    }

    /// Absorbs input bytes.
    pub fn absorb(&mut self, data: &[u8]) -> Result<()> {
        self.sponge.absorb(data)
    }

    /// Finalizes the absorb phase.
    pub fn finalize(&mut self) -> Result<()> {
        self.sponge.finalize()
    }

    /// Squeezes output bytes.
    pub fn squeeze(&mut self, out: &mut [u8]) -> Result<()> {
        self.sponge.squeeze(out)
    }
}

/// Computes the 32-byte SHA3-256 digest of `data`.
pub fn sha3_256(data: &[u8], out: &mut [u8; 32]) -> Result<()> {
    let mut sponge = KeccakSponge::new(SHA3_256_RATE, SHA3_DOMAIN)?;
    sponge.absorb(data)?;
    sponge.finalize()?;
    let mut digest = [0_u8; 32];
    sponge.squeeze(&mut digest)?;
    for (destination, source) in out.iter_mut().zip(digest.iter()) {
        *destination = *source;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{KeccakSponge, SHAKE_DOMAIN, Shake128, Shake256, sha3_256};
    use crate::error::{ErrorCode, Result};

    const SHA3_256_EMPTY: [u8; 32] = [
        0xA7, 0xFF, 0xC6, 0xF8, 0xBF, 0x1E, 0xD7, 0x66, 0x51, 0xC1, 0x47, 0x56, 0xA0, 0x61, 0xD6,
        0x62, 0xF5, 0x80, 0xFF, 0x4D, 0xE4, 0x3B, 0x49, 0xFA, 0x82, 0xD8, 0x0A, 0x4B, 0x80, 0xF8,
        0x43, 0x4A,
    ];

    const SHA3_256_ABC: [u8; 32] = [
        0x3A, 0x98, 0x5D, 0xA7, 0x4F, 0xE2, 0x25, 0xB2, 0x04, 0x5C, 0x17, 0x2D, 0x6B, 0xD3, 0x90,
        0xBD, 0x85, 0x5F, 0x08, 0x6E, 0x3E, 0x9D, 0x52, 0x5B, 0x46, 0xBF, 0xE2, 0x45, 0x11, 0x43,
        0x15, 0x32,
    ];

    const SHAKE128_EMPTY: [u8; 32] = [
        0x7F, 0x9C, 0x2B, 0xA4, 0xE8, 0x8F, 0x82, 0x7D, 0x61, 0x60, 0x45, 0x50, 0x76, 0x05, 0x85,
        0x3E, 0xD7, 0x3B, 0x80, 0x93, 0xF6, 0xEF, 0xBC, 0x88, 0xEB, 0x1A, 0x6E, 0xAC, 0xFA, 0x66,
        0xEF, 0x26,
    ];

    const SHAKE256_EMPTY: [u8; 32] = [
        0x46, 0xB9, 0xDD, 0x2B, 0x0B, 0xA8, 0x8D, 0x13, 0x23, 0x3B, 0x3F, 0xEB, 0x74, 0x3E, 0xEB,
        0x24, 0x3F, 0xCD, 0x52, 0xEA, 0x62, 0xB8, 0x1B, 0x82, 0xB5, 0x0C, 0x27, 0x64, 0x6E, 0xD5,
        0x76, 0x2F,
    ];

    #[test]
    fn sha3_256_empty_matches_known_answer() -> Result<()> {
        let mut digest = [0_u8; 32];
        sha3_256(&[], &mut digest)?;
        assert_eq!(digest, SHA3_256_EMPTY);
        Ok(())
    }

    #[test]
    fn sha3_256_abc_matches_known_answer() -> Result<()> {
        let mut digest = [0_u8; 32];
        sha3_256(b"abc", &mut digest)?;
        assert_eq!(digest, SHA3_256_ABC);
        Ok(())
    }

    #[test]
    fn shake128_empty_matches_known_answer() -> Result<()> {
        let mut shake = Shake128::new()?;
        shake.absorb(&[])?;
        shake.finalize()?;
        let mut output = [0_u8; 32];
        shake.squeeze(&mut output)?;
        assert_eq!(output, SHAKE128_EMPTY);
        Ok(())
    }

    #[test]
    fn shake256_empty_matches_known_answer() -> Result<()> {
        let mut shake = Shake256::new()?;
        shake.absorb(&[])?;
        shake.finalize()?;
        let mut output = [0_u8; 32];
        shake.squeeze(&mut output)?;
        assert_eq!(output, SHAKE256_EMPTY);
        Ok(())
    }

    #[test]
    fn chunked_absorb_and_squeeze_match_one_shot() -> Result<()> {
        let input: [u8; 300] = core::array::from_fn(|index| u8::try_from(index % 251).unwrap_or(0));
        let mut one_shot = Shake128::new()?;
        one_shot.absorb(&input)?;
        one_shot.finalize()?;
        let mut expected = [0_u8; 400];
        one_shot.squeeze(&mut expected)?;

        let mut chunked = Shake128::new()?;
        for chunk in input.chunks(7) {
            chunked.absorb(chunk)?;
        }
        chunked.finalize()?;
        let mut actual = [0_u8; 400];
        for chunk in actual.chunks_mut(13) {
            chunked.squeeze(chunk)?;
        }
        assert_eq!(actual, expected);
        Ok(())
    }

    #[test]
    fn invalid_rate_is_rejected() {
        assert!(matches!(
            KeccakSponge::new(0, SHAKE_DOMAIN),
            Err(error) if error.code() == ErrorCode::InvalidArgument
        ));
        assert!(matches!(
            KeccakSponge::new(9, SHAKE_DOMAIN),
            Err(error) if error.code() == ErrorCode::InvalidArgument
        ));
        assert!(matches!(
            KeccakSponge::new(201, SHAKE_DOMAIN),
            Err(error) if error.code() == ErrorCode::InvalidArgument
        ));
    }

    #[test]
    fn state_machine_rejects_out_of_order_calls() -> Result<()> {
        let mut sponge = KeccakSponge::new(136, 0x06)?;
        assert!(
            matches!(sponge.squeeze(&mut [0_u8; 1]), Err(error) if error.code() == ErrorCode::InvalidState)
        );
        sponge.absorb(b"data")?;
        sponge.finalize()?;
        assert!(
            matches!(sponge.absorb(b"more"), Err(error) if error.code() == ErrorCode::InvalidState)
        );
        assert!(matches!(sponge.finalize(), Err(error) if error.code() == ErrorCode::InvalidState));
        sponge.squeeze(&mut [0_u8; 1])?;
        Ok(())
    }

    #[test]
    fn reset_restores_initial_state() -> Result<()> {
        let mut shake = Shake128::new()?;
        shake.absorb(b"first message")?;
        shake.finalize()?;
        shake.squeeze(&mut [0_u8; 8])?;
        shake.reset();
        shake.absorb(&[])?;
        shake.finalize()?;
        let mut output = [0_u8; 32];
        shake.squeeze(&mut output)?;
        assert_eq!(output, SHAKE128_EMPTY);
        Ok(())
    }
}
