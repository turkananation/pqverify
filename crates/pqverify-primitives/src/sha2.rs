//! FIPS 180-4 SHA-256 and SHA-512, their truncated variants, and HMAC.
//!
//! The compression functions use wrapping arithmetic only, so overflow checks
//! cannot fire, and every buffer access goes through `get`/`get_mut` or slice
//! iterators. The round constants are the FIPS 180-4 fractional square/cube
//! root values of the first primes.

/// SHA-256 block size in bytes.
pub const SHA256_BLOCK_BYTES: usize = 64;
/// SHA-512 block size in bytes.
pub const SHA512_BLOCK_BYTES: usize = 128;

const SHA256_IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];

const SHA256_K: [u32; 64] = [
    0x428A_2F98,
    0x7137_4491,
    0xB5C0_FBCF,
    0xE9B5_DBA5,
    0x3956_C25B,
    0x59F1_11F1,
    0x923F_82A4,
    0xAB1C_5ED5,
    0xD807_AA98,
    0x1283_5B01,
    0x2431_85BE,
    0x550C_7DC3,
    0x72BE_5D74,
    0x80DE_B1FE,
    0x9BDC_06A7,
    0xC19B_F174,
    0xE49B_69C1,
    0xEFBE_4786,
    0x0FC1_9DC6,
    0x240C_A1CC,
    0x2DE9_2C6F,
    0x4A74_84AA,
    0x5CB0_A9DC,
    0x76F9_88DA,
    0x983E_5152,
    0xA831_C66D,
    0xB003_27C8,
    0xBF59_7FC7,
    0xC6E0_0BF3,
    0xD5A7_9147,
    0x06CA_6351,
    0x1429_2967,
    0x27B7_0A85,
    0x2E1B_2138,
    0x4D2C_6DFC,
    0x5338_0D13,
    0x650A_7354,
    0x766A_0ABB,
    0x81C2_C92E,
    0x9272_2C85,
    0xA2BF_E8A1,
    0xA81A_664B,
    0xC24B_8B70,
    0xC76C_51A3,
    0xD192_E819,
    0xD699_0624,
    0xF40E_3585,
    0x106A_A070,
    0x19A4_C116,
    0x1E37_6C08,
    0x2748_774C,
    0x34B0_BCB5,
    0x391C_0CB3,
    0x4ED8_AA4A,
    0x5B9C_CA4F,
    0x682E_6FF3,
    0x748F_82EE,
    0x78A5_636F,
    0x84C8_7814,
    0x8CC7_0208,
    0x90BE_FFFA,
    0xA450_6CEB,
    0xBEF9_A3F7,
    0xC671_78F2,
];

const SHA224_IV: [u32; 8] = [
    0xC105_9ED8,
    0x367C_D507,
    0x3070_DD17,
    0xF70E_5939,
    0xFFC0_0B31,
    0x6858_1511,
    0x64F9_8FA7,
    0xBEFA_4FA4,
];

const SHA512_IV: [u64; 8] = [
    0x6A09_E667_F3BC_C908,
    0xBB67_AE85_84CA_A73B,
    0x3C6E_F372_FE94_F82B,
    0xA54F_F53A_5F1D_36F1,
    0x510E_527F_ADE6_82D1,
    0x9B05_688C_2B3E_6C1F,
    0x1F83_D9AB_FB41_BD6B,
    0x5BE0_CD19_137E_2179,
];

const SHA384_IV: [u64; 8] = [
    0xCBBB_9D5D_C105_9ED8,
    0x629A_292A_367C_D507,
    0x9159_015A_3070_DD17,
    0x152F_ECD8_F70E_5939,
    0x6733_2667_FFC0_0B31,
    0x8EB4_4A87_6858_1511,
    0xDB0C_2E0D_64F9_8FA7,
    0x47B5_481D_BEFA_4FA4,
];

const SHA512_224_IV: [u64; 8] = [
    0x8C3D_37C8_1954_4DA2,
    0x73E1_9966_89DC_D4D6,
    0x1DFA_B7AE_32FF_9C82,
    0x679D_D514_582F_9FCF,
    0x0F6D_2B69_7BD4_4DA8,
    0x77E3_6F73_04C4_8942,
    0x3F9D_85A8_6A1D_36C8,
    0x1112_E6AD_91D6_92A1,
];

const SHA512_256_IV: [u64; 8] = [
    0x2231_2194_FC2B_F72C,
    0x9F55_5FA3_C84C_64C2,
    0x2393_B86B_6F53_B151,
    0x9638_7719_5940_EABD,
    0x9628_3EE2_A88E_FFE3,
    0xBE5E_1E25_5386_3992,
    0x2B01_99FC_2C85_B8AA,
    0x0EB7_2DDC_81C5_2CA2,
];

const SHA512_K: [u64; 80] = [
    0x428A_2F98_D728_AE22,
    0x7137_4491_23EF_65CD,
    0xB5C0_FBCF_EC4D_3B2F,
    0xE9B5_DBA5_8189_DBBC,
    0x3956_C25B_F348_B538,
    0x59F1_11F1_B605_D019,
    0x923F_82A4_AF19_4F9B,
    0xAB1C_5ED5_DA6D_8118,
    0xD807_AA98_A303_0242,
    0x1283_5B01_4570_6FBE,
    0x2431_85BE_4EE4_B28C,
    0x550C_7DC3_D5FF_B4E2,
    0x72BE_5D74_F27B_896F,
    0x80DE_B1FE_3B16_96B1,
    0x9BDC_06A7_25C7_1235,
    0xC19B_F174_CF69_2694,
    0xE49B_69C1_9EF1_4AD2,
    0xEFBE_4786_384F_25E3,
    0x0FC1_9DC6_8B8C_D5B5,
    0x240C_A1CC_77AC_9C65,
    0x2DE9_2C6F_592B_0275,
    0x4A74_84AA_6EA6_E483,
    0x5CB0_A9DC_BD41_FBD4,
    0x76F9_88DA_8311_53B5,
    0x983E_5152_EE66_DFAB,
    0xA831_C66D_2DB4_3210,
    0xB003_27C8_98FB_213F,
    0xBF59_7FC7_BEEF_0EE4,
    0xC6E0_0BF3_3DA8_8FC2,
    0xD5A7_9147_930A_A725,
    0x06CA_6351_E003_826F,
    0x1429_2967_0A0E_6E70,
    0x27B7_0A85_46D2_2FFC,
    0x2E1B_2138_5C26_C926,
    0x4D2C_6DFC_5AC4_2AED,
    0x5338_0D13_9D95_B3DF,
    0x650A_7354_8BAF_63DE,
    0x766A_0ABB_3C77_B2A8,
    0x81C2_C92E_47ED_AEE6,
    0x9272_2C85_1482_353B,
    0xA2BF_E8A1_4CF1_0364,
    0xA81A_664B_BC42_3001,
    0xC24B_8B70_D0F8_9791,
    0xC76C_51A3_0654_BE30,
    0xD192_E819_D6EF_5218,
    0xD699_0624_5565_A910,
    0xF40E_3585_5771_202A,
    0x106A_A070_32BB_D1B8,
    0x19A4_C116_B8D2_D0C8,
    0x1E37_6C08_5141_AB53,
    0x2748_774C_DF8E_EB99,
    0x34B0_BCB5_E19B_48A8,
    0x391C_0CB3_C5C9_5A63,
    0x4ED8_AA4A_E341_8ACB,
    0x5B9C_CA4F_7763_E373,
    0x682E_6FF3_D6B2_B8A3,
    0x748F_82EE_5DEF_B2FC,
    0x78A5_636F_4317_2F60,
    0x84C8_7814_A1F0_AB72,
    0x8CC7_0208_1A64_39EC,
    0x90BE_FFFA_2363_1E28,
    0xA450_6CEB_DE82_BDE9,
    0xBEF9_A3F7_B2C6_7915,
    0xC671_78F2_E372_532B,
    0xCA27_3ECE_EA26_619C,
    0xD186_B8C7_21C0_C207,
    0xEADA_7DD6_CDE0_EB1E,
    0xF57D_4F7F_EE6E_D178,
    0x06F0_67AA_7217_6FBA,
    0x0A63_7DC5_A2C8_98A6,
    0x113F_9804_BEF9_0DAE,
    0x1B71_0B35_131C_471B,
    0x28DB_77F5_2304_7D84,
    0x32CA_AB7B_40C7_2493,
    0x3C9E_BE0A_15C9_BEBC,
    0x431D_67C4_9C10_0D4C,
    0x4CC5_D4BE_CB3E_42B6,
    0x597F_299C_FC65_7E2A,
    0x5FCB_6FAB_3AD6_FAEC,
    0x6C44_198C_4A47_5817,
];

/// Streaming SHA-256 (or SHA-224 with its initial state).
#[derive(Clone, Debug)]
pub struct Sha256 {
    state: [u32; 8],
    block: [u8; SHA256_BLOCK_BYTES],
    filled: usize,
    length: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    /// Creates a SHA-256 instance.
    #[must_use]
    pub const fn new() -> Self {
        Self::with_initial_state(SHA256_IV)
    }

    const fn with_initial_state(state: [u32; 8]) -> Self {
        Self {
            state,
            block: [0_u8; SHA256_BLOCK_BYTES],
            filled: 0,
            length: 0,
        }
    }

    /// Absorbs `data`.
    #[inline(never)]
    pub fn update(&mut self, data: &[u8]) {
        self.length = self.length.wrapping_add(data.len() as u64);
        let mut rest = data;
        if self.filled > 0 {
            let needed = SHA256_BLOCK_BYTES - self.filled;
            let take = needed.min(rest.len());
            let (head, tail) = rest.split_at(take);
            if let Some(slots) = self.block.get_mut(self.filled..) {
                for (slot, byte) in slots.iter_mut().zip(head.iter()) {
                    *slot = *byte;
                }
            }
            self.filled = self.filled.saturating_add(take);
            rest = tail;
            if self.filled < SHA256_BLOCK_BYTES {
                return;
            }
            self.compress();
            self.filled = 0;
        }
        let (blocks, remainder) = rest.as_chunks::<SHA256_BLOCK_BYTES>();
        for chunk in blocks {
            if let Some(block) = self.block.get_mut(..SHA256_BLOCK_BYTES) {
                for (slot, byte) in block.iter_mut().zip(chunk.iter()) {
                    *slot = *byte;
                }
            }
            self.compress();
        }
        if let Some(block) = self.block.get_mut(..remainder.len()) {
            for (slot, byte) in block.iter_mut().zip(remainder.iter()) {
                *slot = *byte;
            }
        }
        self.filled = remainder.len();
    }

    /// Finishes the hash and returns the 32-byte digest.
    #[must_use]
    #[inline(never)]
    pub fn finalize(mut self) -> [u8; 32] {
        let bit_length = self.length.wrapping_mul(8);
        self.pad(0x80);
        while self.filled != 56 {
            self.pad(0);
        }
        for byte in bit_length.to_be_bytes() {
            self.pad(byte);
        }
        let mut digest = [0_u8; 32];
        let (words, _) = digest.as_chunks_mut::<4>();
        for (chunk, word) in words.iter_mut().zip(self.state.iter()) {
            for (slot, byte) in chunk.iter_mut().zip(word.to_be_bytes().iter()) {
                *slot = *byte;
            }
        }
        digest
    }

    fn pad(&mut self, byte: u8) {
        if let Some(slot) = self.block.get_mut(self.filled) {
            *slot = byte;
        }
        self.filled = self.filled.saturating_add(1);
        if self.filled == SHA256_BLOCK_BYTES {
            self.compress();
            self.filled = 0;
        }
    }

    fn compress(&mut self) {
        let mut schedule = [0_u32; 64];
        for (slot, chunk) in schedule
            .iter_mut()
            .take(16)
            .zip(self.block.as_chunks::<4>().0.iter())
        {
            *slot = u32::from_be_bytes(*chunk);
        }
        for index in 16..64 {
            let w15 = schedule.get(index - 15).copied().unwrap_or(0);
            let w2 = schedule.get(index - 2).copied().unwrap_or(0);
            let w16 = schedule.get(index - 16).copied().unwrap_or(0);
            let w7 = schedule.get(index - 7).copied().unwrap_or(0);
            let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
            let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
            let value = w16.wrapping_add(s0).wrapping_add(w7).wrapping_add(s1);
            if let Some(slot) = schedule.get_mut(index) {
                *slot = value;
            }
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for (index, word) in schedule.iter().enumerate() {
            let constant = SHA256_K.get(index).copied().unwrap_or(0);
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let choose = (e & f) ^ (!e & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(choose)
                .wrapping_add(constant)
                .wrapping_add(*word);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let majority = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(majority);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (slot, value) in self.state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *slot = slot.wrapping_add(value);
        }
    }
}

fn digest_256(initial: [u32; 8], parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::with_initial_state(initial);
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize()
}

/// Computes SHA-256 over the concatenation of `parts`.
#[must_use]
pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    digest_256(SHA256_IV, parts)
}

/// Computes SHA-224 over the concatenation of `parts`.
#[must_use]
pub fn sha224(parts: &[&[u8]]) -> [u8; 28] {
    let digest = digest_256(SHA224_IV, parts);
    let mut output = [0_u8; 28];
    for (slot, byte) in output.iter_mut().zip(digest.iter()) {
        *slot = *byte;
    }
    output
}

/// Streaming SHA-512 (or one of its truncated variants with their initial
/// states).
#[derive(Clone, Debug)]
pub struct Sha512 {
    state: [u64; 8],
    block: [u8; SHA512_BLOCK_BYTES],
    filled: usize,
    length: u128,
}

impl Default for Sha512 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha512 {
    /// Creates a SHA-512 instance.
    #[must_use]
    pub const fn new() -> Self {
        Self::with_initial_state(SHA512_IV)
    }

    const fn with_initial_state(state: [u64; 8]) -> Self {
        Self {
            state,
            block: [0_u8; SHA512_BLOCK_BYTES],
            filled: 0,
            length: 0,
        }
    }

    /// Absorbs `data`.
    #[inline(never)]
    pub fn update(&mut self, data: &[u8]) {
        self.length = self.length.wrapping_add(data.len() as u128);
        let mut rest = data;
        if self.filled > 0 {
            let needed = SHA512_BLOCK_BYTES - self.filled;
            let take = needed.min(rest.len());
            let (head, tail) = rest.split_at(take);
            if let Some(slots) = self.block.get_mut(self.filled..) {
                for (slot, byte) in slots.iter_mut().zip(head.iter()) {
                    *slot = *byte;
                }
            }
            self.filled = self.filled.saturating_add(take);
            rest = tail;
            if self.filled < SHA512_BLOCK_BYTES {
                return;
            }
            self.compress();
            self.filled = 0;
        }
        let (blocks, remainder) = rest.as_chunks::<SHA512_BLOCK_BYTES>();
        for chunk in blocks {
            if let Some(block) = self.block.get_mut(..SHA512_BLOCK_BYTES) {
                for (slot, byte) in block.iter_mut().zip(chunk.iter()) {
                    *slot = *byte;
                }
            }
            self.compress();
        }
        if let Some(block) = self.block.get_mut(..remainder.len()) {
            for (slot, byte) in block.iter_mut().zip(remainder.iter()) {
                *slot = *byte;
            }
        }
        self.filled = remainder.len();
    }

    /// Finishes the hash and returns the 64-byte digest.
    #[must_use]
    #[inline(never)]
    pub fn finalize(mut self) -> [u8; 64] {
        let bit_length = self.length.wrapping_mul(8);
        self.pad(0x80);
        while self.filled != 112 {
            self.pad(0);
        }
        for byte in bit_length.to_be_bytes() {
            self.pad(byte);
        }
        let mut digest = [0_u8; 64];
        let (words, _) = digest.as_chunks_mut::<8>();
        for (chunk, word) in words.iter_mut().zip(self.state.iter()) {
            for (slot, byte) in chunk.iter_mut().zip(word.to_be_bytes().iter()) {
                *slot = *byte;
            }
        }
        digest
    }

    fn pad(&mut self, byte: u8) {
        if let Some(slot) = self.block.get_mut(self.filled) {
            *slot = byte;
        }
        self.filled = self.filled.saturating_add(1);
        if self.filled == SHA512_BLOCK_BYTES {
            self.compress();
            self.filled = 0;
        }
    }

    fn compress(&mut self) {
        let mut schedule = [0_u64; 80];
        for (slot, chunk) in schedule
            .iter_mut()
            .take(16)
            .zip(self.block.as_chunks::<8>().0.iter())
        {
            *slot = u64::from_be_bytes(*chunk);
        }
        for index in 16..80 {
            let w15 = schedule.get(index - 15).copied().unwrap_or(0);
            let w2 = schedule.get(index - 2).copied().unwrap_or(0);
            let w16 = schedule.get(index - 16).copied().unwrap_or(0);
            let w7 = schedule.get(index - 7).copied().unwrap_or(0);
            let s0 = w15.rotate_right(1) ^ w15.rotate_right(8) ^ (w15 >> 7);
            let s1 = w2.rotate_right(19) ^ w2.rotate_right(61) ^ (w2 >> 6);
            let value = w16.wrapping_add(s0).wrapping_add(w7).wrapping_add(s1);
            if let Some(slot) = schedule.get_mut(index) {
                *slot = value;
            }
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for (index, word) in schedule.iter().enumerate() {
            let constant = SHA512_K.get(index).copied().unwrap_or(0);
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let choose = (e & f) ^ (!e & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(choose)
                .wrapping_add(constant)
                .wrapping_add(*word);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let majority = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(majority);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (slot, value) in self.state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *slot = slot.wrapping_add(value);
        }
    }
}

fn digest_512(initial: [u64; 8], parts: &[&[u8]]) -> [u8; 64] {
    let mut hasher = Sha512::with_initial_state(initial);
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize()
}

fn truncate<const N: usize>(digest: &[u8]) -> [u8; N] {
    let mut output = [0_u8; N];
    for (slot, byte) in output.iter_mut().zip(digest.iter()) {
        *slot = *byte;
    }
    output
}

/// Computes SHA-512 over the concatenation of `parts`.
#[must_use]
pub fn sha512(parts: &[&[u8]]) -> [u8; 64] {
    digest_512(SHA512_IV, parts)
}

/// Computes SHA-384 over the concatenation of `parts`.
#[must_use]
pub fn sha384(parts: &[&[u8]]) -> [u8; 48] {
    truncate(&digest_512(SHA384_IV, parts))
}

/// Computes SHA-512/224 over the concatenation of `parts`.
#[must_use]
pub fn sha512_224(parts: &[&[u8]]) -> [u8; 28] {
    truncate(&digest_512(SHA512_224_IV, parts))
}

/// Computes SHA-512/256 over the concatenation of `parts`.
#[must_use]
pub fn sha512_256(parts: &[&[u8]]) -> [u8; 32] {
    truncate(&digest_512(SHA512_256_IV, parts))
}

/// Computes HMAC-SHA-256 (FIPS 198-1) with `key` over the concatenation of
/// `parts`.
#[must_use]
pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut padded = [0_u8; SHA256_BLOCK_BYTES];
    if key.len() > SHA256_BLOCK_BYTES {
        let digest = sha256(&[key]);
        for (slot, byte) in padded.iter_mut().zip(digest.iter()) {
            *slot = *byte;
        }
    } else {
        for (slot, byte) in padded.iter_mut().zip(key.iter()) {
            *slot = *byte;
        }
    }
    let mut inner_pad = [0_u8; SHA256_BLOCK_BYTES];
    let mut outer_pad = [0_u8; SHA256_BLOCK_BYTES];
    for ((inner, outer), byte) in inner_pad
        .iter_mut()
        .zip(outer_pad.iter_mut())
        .zip(padded.iter())
    {
        *inner = *byte ^ 0x36;
        *outer = *byte ^ 0x5C;
    }
    let mut inner = Sha256::new();
    inner.update(&inner_pad);
    for part in parts {
        inner.update(part);
    }
    let inner_digest = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(&outer_pad);
    outer.update(&inner_digest);
    outer.finalize()
}

/// Computes HMAC-SHA-512 (FIPS 198-1) with `key` over the concatenation of
/// `parts`.
#[must_use]
pub fn hmac_sha512(key: &[u8], parts: &[&[u8]]) -> [u8; 64] {
    let mut padded = [0_u8; SHA512_BLOCK_BYTES];
    if key.len() > SHA512_BLOCK_BYTES {
        let digest = sha512(&[key]);
        for (slot, byte) in padded.iter_mut().zip(digest.iter()) {
            *slot = *byte;
        }
    } else {
        for (slot, byte) in padded.iter_mut().zip(key.iter()) {
            *slot = *byte;
        }
    }
    let mut inner_pad = [0_u8; SHA512_BLOCK_BYTES];
    let mut outer_pad = [0_u8; SHA512_BLOCK_BYTES];
    for ((inner, outer), byte) in inner_pad
        .iter_mut()
        .zip(outer_pad.iter_mut())
        .zip(padded.iter())
    {
        *inner = *byte ^ 0x36;
        *outer = *byte ^ 0x5C;
    }
    let mut inner = Sha512::new();
    inner.update(&inner_pad);
    for part in parts {
        inner.update(part);
    }
    let inner_digest = inner.finalize();
    let mut outer = Sha512::new();
    outer.update(&outer_pad);
    outer.update(&inner_digest);
    outer.finalize()
}

#[cfg(test)]
mod tests {
    use super::{
        Sha256, Sha512, hmac_sha256, hmac_sha512, sha224, sha256, sha384, sha512, sha512_224,
        sha512_256,
    };

    const ABC_SHA256: [u8; 32] = [
        0xBA, 0x78, 0x16, 0xBF, 0x8F, 0x01, 0xCF, 0xEA, 0x41, 0x41, 0x40, 0xDE, 0x5D, 0xAE, 0x22,
        0x23, 0xB0, 0x03, 0x61, 0xA3, 0x96, 0x17, 0x7A, 0x9C, 0xB4, 0x10, 0xFF, 0x61, 0xF2, 0x00,
        0x15, 0xAD,
    ];

    const ABC_SHA512: [u8; 64] = [
        0xDD, 0xAF, 0x35, 0xA1, 0x93, 0x61, 0x7A, 0xBA, 0xCC, 0x41, 0x73, 0x49, 0xAE, 0x20, 0x41,
        0x31, 0x12, 0xE6, 0xFA, 0x4E, 0x89, 0xA9, 0x7E, 0xA2, 0x0A, 0x9E, 0xEE, 0xE6, 0x4B, 0x55,
        0xD3, 0x9A, 0x21, 0x92, 0x99, 0x2A, 0x27, 0x4F, 0xC1, 0xA8, 0x36, 0xBA, 0x3C, 0x23, 0xA3,
        0xFE, 0xEB, 0xBD, 0x45, 0x4D, 0x44, 0x23, 0x64, 0x3C, 0xE8, 0x0E, 0x2A, 0x9A, 0xC9, 0x4F,
        0xA5, 0x4C, 0xA4, 0x9F,
    ];

    #[test]
    fn sha256_matches_fips_180_4_vectors() {
        assert_eq!(sha256(&[b"abc"]), ABC_SHA256);
        assert_eq!(
            sha256(&[b"a", b"b", b"c"]),
            ABC_SHA256,
            "chunked input must match"
        );
        let empty = sha256(&[]);
        assert_eq!(
            empty,
            [
                0xE3, 0xB0, 0xC4, 0x42, 0x98, 0xFC, 0x1C, 0x14, 0x9A, 0xFB, 0xF4, 0xC8, 0x99, 0x6F,
                0xB9, 0x24, 0x27, 0xAE, 0x41, 0xE4, 0x64, 0x9B, 0x93, 0x4C, 0xA4, 0x95, 0x99, 0x1B,
                0x78, 0x52, 0xB8, 0x55,
            ]
        );
    }

    #[test]
    fn sha512_matches_fips_180_4_vectors() {
        assert_eq!(sha512(&[b"abc"]), ABC_SHA512);
        assert_eq!(sha512(&[b"a", b"bc"]), ABC_SHA512);
        let empty = sha512(&[]);
        assert_eq!(
            empty.get(..8),
            Some([0xCF, 0x83, 0xE1, 0x35, 0x7E, 0xEF, 0xB8, 0xBD].as_slice())
        );
    }

    #[test]
    fn truncated_variants_match_fips_180_4_vectors() {
        // "abc" digests from FIPS 180-4 examples.
        assert_eq!(
            sha224(&[b"abc"]).get(..8),
            Some([0x23, 0x09, 0x7D, 0x22, 0x34, 0x05, 0xD8, 0x22].as_slice())
        );
        assert_eq!(
            sha384(&[b"abc"]).get(..8),
            Some([0xCB, 0x00, 0x75, 0x3F, 0x45, 0xA3, 0x5E, 0x8B].as_slice())
        );
        assert_eq!(
            sha512_224(&[b"abc"]).get(..8),
            Some([0x46, 0x34, 0x27, 0x0F, 0x70, 0x7B, 0x6A, 0x54].as_slice())
        );
        assert_eq!(
            sha512_256(&[b"abc"]).get(..8),
            Some([0x53, 0x04, 0x8E, 0x26, 0x81, 0x94, 0x1E, 0xF9].as_slice())
        );
    }

    #[test]
    fn streaming_matches_one_shot_across_block_boundaries() {
        let input: [u8; 300] = core::array::from_fn(|index| u8::try_from(index % 251).unwrap_or(0));
        let one_shot_256 = sha256(&[&input]);
        let one_shot_512 = sha512(&[&input]);
        for chunk in [1_usize, 3, 63, 64, 65, 127, 128, 129, 300] {
            let mut hasher_256 = Sha256::new();
            let mut hasher_512 = Sha512::new();
            for piece in input.chunks(chunk) {
                hasher_256.update(piece);
                hasher_512.update(piece);
            }
            assert_eq!(hasher_256.finalize(), one_shot_256);
            assert_eq!(hasher_512.finalize(), one_shot_512);
        }
    }

    #[test]
    fn hmac_matches_rfc_4231_vectors() {
        // Test case 1: 20-byte 0x0b key over "Hi There".
        let key = [0x0B_u8; 20];
        let expected_256: [u8; 32] = [
            0xB0, 0x34, 0x4C, 0x61, 0xD8, 0xDB, 0x38, 0x53, 0x5C, 0xA8, 0xAF, 0xCE, 0xAF, 0x0B,
            0xF1, 0x2B, 0x88, 0x1D, 0xC2, 0x00, 0xC9, 0x83, 0x3D, 0xA7, 0x26, 0xE9, 0x37, 0x6C,
            0x2E, 0x32, 0xCF, 0xF7,
        ];
        assert_eq!(hmac_sha256(&key, &[b"Hi There"]), expected_256);
        let expected_512: [u8; 64] = [
            0x87, 0xAA, 0x7C, 0xDE, 0xA5, 0xEF, 0x61, 0x9D, 0x4F, 0xF0, 0xB4, 0x24, 0x1A, 0x1D,
            0x6C, 0xB0, 0x23, 0x79, 0xF4, 0xE2, 0xCE, 0x4E, 0xC2, 0x78, 0x7A, 0xD0, 0xB3, 0x05,
            0x45, 0xE1, 0x7C, 0xDE, 0xDA, 0xA8, 0x33, 0xB7, 0xD6, 0xB8, 0xA7, 0x02, 0x03, 0x8B,
            0x27, 0x4E, 0xAE, 0xA3, 0xF4, 0xE4, 0xBE, 0x9D, 0x91, 0x4E, 0xEB, 0x61, 0xF1, 0x70,
            0x2E, 0x69, 0x6C, 0x20, 0x3A, 0x12, 0x68, 0x54,
        ];
        assert_eq!(hmac_sha512(&key, &[b"Hi There"]), expected_512);
    }
}
