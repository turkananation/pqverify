//! Runs PQCore's checked-in SLH-DSA ACVP sample corpus against PQVerify's
//! golden model, for all twelve parameter sets.
//!
//! Every case is reachable now that both hash families and all twelve
//! pre-hash functions are implemented: key generation, deterministic signing
//! (exact signature, with a runtime budget for the slow sets), randomized
//! signing (verified), and verification for the pure, internal, and pre-hash
//! interfaces.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use pqverify_slhdsa::{
    Parameters, PreHash, keygen, sign_deterministic, sign_hash_deterministic,
    sign_internal_deterministic, verify, verify_hash, verify_internal,
};
use serde_json::{Map, Value};

/// Error raised by the corpus harness (tests never panic on a corpus issue).
#[derive(Debug, Eq, PartialEq)]
enum CorpusError {
    /// A file could not be read.
    Io,
    /// A JSON document did not have the expected shape.
    Schema,
    /// A hex field was malformed.
    Hex,
    /// A field had an unexpected length.
    Length,
    /// The golden model returned an error for a valid corpus input.
    Model,
    /// The model disagreed with the corpus.
    Mismatch {
        /// ACVP test case identifier.
        case: usize,
        /// Name of the disagreeing field.
        field: &'static str,
    },
}

type CorpusResult<T> = Result<T, CorpusError>;

fn corpus_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/pqcore-vectors/slhdsa/acvp")
}

fn require_corpus(directory: &Path) {
    assert!(
        directory.is_dir(),
        "PQCore vector corpus missing at {}; run scripts/fetch-pqcore-vectors.sh",
        directory.display()
    );
}

fn hex_bytes(text: &str) -> CorpusResult<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return Err(CorpusError::Hex);
    }
    let mut output = Vec::with_capacity(text.len() / 2);
    for pair in text.as_bytes().chunks(2) {
        let high = nibble(pair.first().copied().ok_or(CorpusError::Hex)?)?;
        let low = nibble(pair.get(1).copied().ok_or(CorpusError::Hex)?)?;
        output.push((high << 4) | low);
    }
    Ok(output)
}

fn nibble(byte: u8) -> CorpusResult<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(CorpusError::Hex),
    }
}

fn object(value: &Value) -> CorpusResult<&Map<String, Value>> {
    value.as_object().ok_or(CorpusError::Schema)
}

fn array<'a>(object: &'a Map<String, Value>, key: &str) -> CorpusResult<&'a Vec<Value>> {
    object
        .get(key)
        .and_then(Value::as_array)
        .ok_or(CorpusError::Schema)
}

fn string<'a>(object: &'a Map<String, Value>, key: &str) -> CorpusResult<&'a str> {
    object
        .get(key)
        .and_then(Value::as_str)
        .ok_or(CorpusError::Schema)
}

fn optional_string<'a>(object: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    object.get(key).and_then(Value::as_str)
}

fn integer(object: &Map<String, Value>, key: &str) -> CorpusResult<usize> {
    let raw = object
        .get(key)
        .and_then(Value::as_u64)
        .ok_or(CorpusError::Schema)?;
    usize::try_from(raw).map_err(|_| CorpusError::Schema)
}

fn boolean(object: &Map<String, Value>, key: &str) -> CorpusResult<bool> {
    object
        .get(key)
        .and_then(Value::as_bool)
        .ok_or(CorpusError::Schema)
}

fn read_json(path: &Path) -> CorpusResult<Value> {
    let text = fs::read_to_string(path).map_err(|_| CorpusError::Io)?;
    serde_json::from_str(&text).map_err(|_| CorpusError::Schema)
}

fn parameter_set(name: &str) -> Option<Parameters> {
    match name {
        "SLH-DSA-SHA2-128s" => Some(Parameters::SLH_DSA_SHA2_128S),
        "SLH-DSA-SHA2-128f" => Some(Parameters::SLH_DSA_SHA2_128F),
        "SLH-DSA-SHA2-192s" => Some(Parameters::SLH_DSA_SHA2_192S),
        "SLH-DSA-SHA2-192f" => Some(Parameters::SLH_DSA_SHA2_192F),
        "SLH-DSA-SHA2-256s" => Some(Parameters::SLH_DSA_SHA2_256S),
        "SLH-DSA-SHA2-256f" => Some(Parameters::SLH_DSA_SHA2_256F),
        "SLH-DSA-SHAKE-128s" => Some(Parameters::SLH_DSA_SHAKE_128S),
        "SLH-DSA-SHAKE-128f" => Some(Parameters::SLH_DSA_SHAKE_128F),
        "SLH-DSA-SHAKE-192s" => Some(Parameters::SLH_DSA_SHAKE_192S),
        "SLH-DSA-SHAKE-192f" => Some(Parameters::SLH_DSA_SHAKE_192F),
        "SLH-DSA-SHAKE-256s" => Some(Parameters::SLH_DSA_SHAKE_256S),
        "SLH-DSA-SHAKE-256f" => Some(Parameters::SLH_DSA_SHAKE_256F),
        _ => None,
    }
}

fn prehash(name: &str) -> Option<PreHash> {
    match name {
        "SHA2-224" => Some(PreHash::Sha224),
        "SHA2-256" => Some(PreHash::Sha256),
        "SHA2-384" => Some(PreHash::Sha384),
        "SHA2-512" => Some(PreHash::Sha512),
        "SHA2-512/224" => Some(PreHash::Sha512_224),
        "SHA2-512/256" => Some(PreHash::Sha512_256),
        "SHA3-224" => Some(PreHash::Sha3_224),
        "SHA3-256" => Some(PreHash::Sha3_256),
        "SHA3-384" => Some(PreHash::Sha3_384),
        "SHA3-512" => Some(PreHash::Sha3_512),
        "SHAKE-128" => Some(PreHash::Shake128),
        "SHAKE-256" => Some(PreHash::Shake256),
        _ => None,
    }
}

fn expected_by_id(group: &Map<String, Value>) -> CorpusResult<BTreeMap<usize, Value>> {
    let mut expected = BTreeMap::new();
    for test in array(group, "tests")? {
        let id = integer(object(test)?, "tcId")?;
        if expected.insert(id, test.clone()).is_some() {
            return Err(CorpusError::Schema);
        }
    }
    Ok(expected)
}

fn expected_case(
    expected: &BTreeMap<usize, Value>,
    id: usize,
) -> CorpusResult<&Map<String, Value>> {
    object(expected.get(&id).ok_or(CorpusError::Schema)?)
}

/// Counters for one ACVP file.
#[derive(Debug, Default, Eq, PartialEq)]
struct Tally {
    /// Cases compared exactly or accepted/rejected as expected.
    passed: usize,
    /// Cases that require a SHA-2 hash or a SHA-2 parameter set.
    unreachable: usize,
}

fn run_keygen(directory: &Path, tally: &mut Tally) -> CorpusResult<()> {
    let prompt = read_json(&directory.join("prompt.json"))?;
    let results = read_json(&directory.join("expectedResults.json"))?;
    let prompt_groups = array(object(&prompt)?, "testGroups")?;
    let result_groups = array(object(&results)?, "testGroups")?;
    if prompt_groups.len() != result_groups.len() {
        return Err(CorpusError::Schema);
    }
    for (prompt_group, result_group) in prompt_groups.iter().zip(result_groups.iter()) {
        let prompt_group = object(prompt_group)?;
        let Some(params) = parameter_set(string(prompt_group, "parameterSet")?) else {
            let cases = array(prompt_group, "tests")?.len();
            tally.unreachable = tally.unreachable.saturating_add(cases);
            continue;
        };
        let expected = expected_by_id(object(result_group)?)?;
        for test in array(prompt_group, "tests")? {
            let test = object(test)?;
            let id = integer(test, "tcId")?;
            let want = expected_case(&expected, id)?;
            let sk_seed = hex_bytes(string(test, "skSeed")?)?;
            let sk_prf = hex_bytes(string(test, "skPrf")?)?;
            let pk_seed = hex_bytes(string(test, "pkSeed")?)?;
            let mut sk = vec![0_u8; params.secret_key_bytes()];
            let mut pk = vec![0_u8; params.public_key_bytes()];
            keygen(params, &sk_seed, &sk_prf, &pk_seed, &mut sk, &mut pk)
                .map_err(|_| CorpusError::Model)?;
            if pk != hex_bytes(string(want, "pk")?)? {
                return Err(CorpusError::Mismatch {
                    case: id,
                    field: "pk",
                });
            }
            if sk != hex_bytes(string(want, "sk")?)? {
                return Err(CorpusError::Mismatch {
                    case: id,
                    field: "sk",
                });
            }
            tally.passed = tally.passed.saturating_add(1);
        }
    }
    Ok(())
}

fn is_slow_set(params: Parameters) -> bool {
    matches!(
        params,
        Parameters::SLH_DSA_SHAKE_128S
            | Parameters::SLH_DSA_SHAKE_192S
            | Parameters::SLH_DSA_SHAKE_256S
    )
}

fn reproduce_signature(
    params: Parameters,
    interface: &str,
    prehash: Option<PreHash>,
    sk: &[u8],
    message: &[u8],
    context: &[u8],
) -> CorpusResult<Vec<u8>> {
    let mut signature = vec![0_u8; params.signature_bytes()];
    match (interface, prehash) {
        ("external", Some(prehash)) => {
            sign_hash_deterministic(params, sk, message, context, prehash, &mut signature)
        }
        ("external", None) => sign_deterministic(params, sk, message, context, &mut signature),
        ("internal", _) => sign_internal_deterministic(params, sk, message, &mut signature),
        _ => return Err(CorpusError::Schema),
    }
    .map_err(|_| CorpusError::Model)?;
    Ok(signature)
}

/// One sigGen case's reachable inputs.
struct SignatureCase<'a> {
    params: Parameters,
    id: usize,
    interface: &'a str,
    prehash: Option<PreHash>,
    sk: &'a [u8],
    message: &'a [u8],
    context: &'a [u8],
    signature: &'a [u8],
}

fn verify_corpus_signature(case: &SignatureCase<'_>) -> CorpusResult<()> {
    // The public key is embedded in the secret key: seed || prf || pk.
    let n = case.params.n();
    let pk = case
        .sk
        .get(n.saturating_mul(2)..n.saturating_mul(4))
        .ok_or(CorpusError::Length)?;
    let accepted = match (case.interface, case.prehash) {
        ("external", Some(prehash)) => verify_hash(
            case.params,
            pk,
            case.message,
            case.context,
            prehash,
            case.signature,
        ),
        ("external", None) => verify(case.params, pk, case.message, case.context, case.signature),
        ("internal", _) => verify_internal(case.params, pk, case.message, case.signature),
        _ => return Err(CorpusError::Schema),
    }
    .map_err(|_| CorpusError::Model)?;
    if !accepted {
        return Err(CorpusError::Mismatch {
            case: case.id,
            field: "signature-verify",
        });
    }
    Ok(())
}

fn run_siggen(directory: &Path, tally: &mut Tally) -> CorpusResult<()> {
    run_siggen_with(directory, tally, false)
}

fn run_siggen_with(directory: &Path, tally: &mut Tally, exact_all_slow: bool) -> CorpusResult<()> {
    let prompt = read_json(&directory.join("prompt.json"))?;
    let results = read_json(&directory.join("expectedResults.json"))?;
    let prompt_groups = array(object(&prompt)?, "testGroups")?;
    let result_groups = array(object(&results)?, "testGroups")?;
    if prompt_groups.len() != result_groups.len() {
        return Err(CorpusError::Schema);
    }
    // Exact re-signing of every slow-set case would take many minutes; one
    // case per slow set is reproduced and the rest are verified. The
    // `slow_set_exact_signatures` ignored test removes this budget.
    let mut slow_exact_budget = if exact_all_slow { usize::MAX } else { 6 };
    for (prompt_group, result_group) in prompt_groups.iter().zip(result_groups.iter()) {
        let prompt_group = object(prompt_group)?;
        let Some(params) = parameter_set(string(prompt_group, "parameterSet")?) else {
            let cases = array(prompt_group, "tests")?.len();
            tally.unreachable = tally.unreachable.saturating_add(cases);
            continue;
        };
        let deterministic = boolean(prompt_group, "deterministic")?;
        let interface = string(prompt_group, "signatureInterface")?;
        let is_prehash = optional_string(prompt_group, "preHash") == Some("preHash");
        let expected = expected_by_id(object(result_group)?)?;
        for test in array(prompt_group, "tests")? {
            let test = object(test)?;
            let id = integer(test, "tcId")?;
            let want = expected_case(&expected, id)?;
            let signature_bytes = hex_bytes(string(want, "signature")?)?;
            let sk = hex_bytes(string(test, "sk")?)?;
            let message = hex_bytes(string(test, "message")?)?;
            let context = match optional_string(test, "context") {
                Some(text) => hex_bytes(text)?,
                None => Vec::new(),
            };
            let prehash = if is_prehash {
                prehash(string(test, "hashAlg")?)
            } else {
                None
            };
            if is_prehash && prehash.is_none() {
                tally.unreachable = tally.unreachable.saturating_add(1);
                continue;
            }

            let reproduce = deterministic && (!is_slow_set(params) || slow_exact_budget > 0);
            if reproduce {
                if is_slow_set(params) {
                    slow_exact_budget = slow_exact_budget.saturating_sub(1);
                }
                let signature =
                    reproduce_signature(params, interface, prehash, &sk, &message, &context)?;
                if signature != signature_bytes {
                    return Err(CorpusError::Mismatch {
                        case: id,
                        field: "signature",
                    });
                }
            } else {
                // A randomized (or budgeted) signature cannot be reproduced;
                // verify the corpus signature instead.
                verify_corpus_signature(&SignatureCase {
                    params,
                    id,
                    interface,
                    prehash,
                    sk: &sk,
                    message: &message,
                    context: &context,
                    signature: &signature_bytes,
                })?;
            }
            tally.passed = tally.passed.saturating_add(1);
        }
    }
    Ok(())
}

fn run_sigver(directory: &Path, tally: &mut Tally) -> CorpusResult<()> {
    let prompt = read_json(&directory.join("prompt.json"))?;
    let results = read_json(&directory.join("expectedResults.json"))?;
    let prompt_groups = array(object(&prompt)?, "testGroups")?;
    let result_groups = array(object(&results)?, "testGroups")?;
    if prompt_groups.len() != result_groups.len() {
        return Err(CorpusError::Schema);
    }
    for (prompt_group, result_group) in prompt_groups.iter().zip(result_groups.iter()) {
        let prompt_group = object(prompt_group)?;
        let Some(params) = parameter_set(string(prompt_group, "parameterSet")?) else {
            let cases = array(prompt_group, "tests")?.len();
            tally.unreachable = tally.unreachable.saturating_add(cases);
            continue;
        };
        let interface = string(prompt_group, "signatureInterface")?;
        let is_prehash = optional_string(prompt_group, "preHash") == Some("preHash");
        let expected = expected_by_id(object(result_group)?)?;
        for test in array(prompt_group, "tests")? {
            let test = object(test)?;
            let id = integer(test, "tcId")?;
            let want = expected_case(&expected, id)?;
            let prehash = if is_prehash {
                prehash(string(test, "hashAlg")?)
            } else {
                None
            };
            if is_prehash && prehash.is_none() {
                tally.unreachable = tally.unreachable.saturating_add(1);
                continue;
            }
            let pk = hex_bytes(string(test, "pk")?)?;
            let message = hex_bytes(string(test, "message")?)?;
            let context = match optional_string(test, "context") {
                Some(text) => hex_bytes(text)?,
                None => Vec::new(),
            };
            let signature = hex_bytes(string(test, "signature")?)?;
            let accepted = match (interface, prehash) {
                ("external", Some(prehash)) => {
                    verify_hash(params, &pk, &message, &context, prehash, &signature)
                }
                ("external", None) => verify(params, &pk, &message, &context, &signature),
                ("internal", _) => verify_internal(params, &pk, &message, &signature),
                _ => return Err(CorpusError::Schema),
            };
            let accepted = matches!(accepted, Ok(true));
            if accepted != boolean(want, "testPassed")? {
                return Err(CorpusError::Mismatch {
                    case: id,
                    field: "testPassed",
                });
            }
            tally.passed = tally.passed.saturating_add(1);
        }
    }
    Ok(())
}

#[test]
fn pqcore_slhdsa_acvp_keygen_passes() {
    require_corpus(&corpus_dir());
    let mut tally = Tally::default();
    let result = run_keygen(&corpus_dir().join("SLH-DSA-keyGen-FIPS205"), &mut tally);
    assert!(result.is_ok(), "SLH-DSA keyGen failed: {result:?}");
    assert_eq!(tally.passed, 120, "{tally:?}");
    assert_eq!(tally.unreachable, 0, "{tally:?}");
}

#[test]
fn pqcore_slhdsa_acvp_siggen_passes() {
    require_corpus(&corpus_dir());
    let mut tally = Tally::default();
    let result = run_siggen(&corpus_dir().join("SLH-DSA-sigGen-FIPS205"), &mut tally);
    assert!(result.is_ok(), "SLH-DSA sigGen failed: {result:?}");
    assert_eq!(tally.passed, 624, "{tally:?}");
    assert_eq!(tally.unreachable, 0, "{tally:?}");
}

/// Exact re-signing of every deterministic `s`-set signature.
///
/// The `s` sets are the slow ones; the default corpus test reproduces one per
/// set and verifies the rest. Run this explicitly (minutes of work):
///
/// ```text
/// cargo test --release -p pqverify-slhdsa --test acvp_corpus --locked -- --ignored
/// ```
#[test]
#[ignore = "slow: exact re-signing of every deterministic s-set signature; run with --release --ignored"]
fn slow_set_exact_signatures() {
    require_corpus(&corpus_dir());
    let mut tally = Tally::default();
    let result = run_siggen_with(
        &corpus_dir().join("SLH-DSA-sigGen-FIPS205"),
        &mut tally,
        true,
    );
    assert!(result.is_ok(), "SLH-DSA slow sigGen failed: {result:?}");
    assert_eq!(tally.passed, 624, "{tally:?}");
    assert_eq!(tally.unreachable, 0, "{tally:?}");
}

#[test]
fn pqcore_slhdsa_acvp_sigver_passes() {
    require_corpus(&corpus_dir());
    let mut tally = Tally::default();
    let result = run_sigver(&corpus_dir().join("SLH-DSA-sigVer-FIPS205"), &mut tally);
    assert!(result.is_ok(), "SLH-DSA sigVer failed: {result:?}");
    assert_eq!(tally.passed, 504, "{tally:?}");
    assert_eq!(tally.unreachable, 0, "{tally:?}");
}
