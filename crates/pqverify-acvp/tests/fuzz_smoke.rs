//! Deterministic parser/runner fuzz smoke tests.
//!
//! These complement the optional cargo-fuzz target in `fuzz/fuzz_targets/`.
//! They run on stable Rust with no external fuzzing dependency and mutate a
//! small seed corpus with a fixed PRNG for reproducible CI evidence.

use std::path::{Path, PathBuf};

use pqverify_acvp::{Error, Result, parse_vector_set, run_vector_set};

struct XorShift64 {
    state: u64,
}

impl XorShift64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next(&mut self) -> u64 {
        let mut value = self.state;
        value ^= value << 13;
        value ^= value >> 7;
        value ^= value << 17;
        self.state = value;
        value
    }

    fn index(&mut self, upper: usize) -> usize {
        if upper == 0 {
            return 0;
        }
        usize::try_from(self.next() % (upper as u64)).unwrap_or(0)
    }
}

fn seed_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/acvp/ml_kem_reference.json")
}

fn mutate_once(rng: &mut XorShift64, bytes: &mut Vec<u8>) {
    match rng.next() % 5 {
        0 => {
            let new_len = rng.index(bytes.len() + 1);
            bytes.truncate(new_len);
        }
        1 => {
            if !bytes.is_empty() {
                let index = rng.index(bytes.len());
                let mask = u8::try_from((rng.next() & 0xFF) | 1).unwrap_or(1);
                if let Some(byte) = bytes.get_mut(index) {
                    *byte ^= mask;
                }
            }
        }
        2 => {
            let index = rng.index(bytes.len() + 1);
            let byte = u8::try_from(rng.next() & 0xFF).unwrap_or(0);
            bytes.insert(index, byte);
        }
        3 => {
            if !bytes.is_empty() {
                let index = rng.index(bytes.len());
                let _ = bytes.remove(index);
            }
        }
        _ => {
            let index = rng.index(bytes.len() + 1);
            let token = match rng.next() % 4 {
                0 => b'{',
                1 => b'}',
                2 => b'"',
                _ => b',',
            };
            bytes.insert(index, token);
        }
    }
}

#[test]
fn mutated_seed_corpus_never_panics() -> Result<()> {
    let seed = std::fs::read(seed_path()).map_err(|_| Error::internal(1))?;
    let mut rng = XorShift64::new(0x9E37_79B9_7F4A_7C15);
    for _ in 0..384 {
        let mut mutated = seed.clone();
        let mutations = 1 + rng.index(12);
        for _ in 0..mutations {
            mutate_once(&mut rng, &mut mutated);
            if mutated.is_empty() {
                break;
            }
        }
        let text = String::from_utf8_lossy(&mutated);
        if let Ok(set) = parse_vector_set(&text) {
            let report = run_vector_set(&set);
            let _ = report.to_json();
        }
    }
    Ok(())
}

#[test]
fn adversarial_json_tokens_never_panic() -> Result<()> {
    let mut rng = XorShift64::new(0xD1B5_4A32_D192_ED03);
    let alphabet = b"{}[],:\"0123456789abcdeftruefalsenull\\ \n";
    for _ in 0..256 {
        let length = rng.index(96);
        let mut document = Vec::with_capacity(length);
        for _ in 0..length {
            let index = rng.index(alphabet.len());
            if let Some(byte) = alphabet.get(index) {
                document.push(*byte);
            }
        }
        let text = String::from_utf8_lossy(&document);
        if let Ok(set) = parse_vector_set(&text) {
            let report = run_vector_set(&set);
            let _ = report.to_json();
        }
    }
    Ok(())
}
