//! Runs PQCore's checked-in ML-KEM corpora against PQVerify's golden model.
//!
//! - The `.rsp` corpus is the Dart `pqcrypto` FIPS 203 known-answer corpus
//!   (1000 records per parameter set, 3000 total). Each record checks
//!   deterministic key generation, deterministic encapsulation, honest
//!   decapsulation, and implicit rejection.
//! - The ACVP corpus is PQCore's checked-in `ML-KEM-keyGen-FIPS203` and
//!   `ML-KEM-encapDecap-FIPS203` prompt/expectedResults pairs (240 records).
//!
//! The corpora are data, not code: nothing from PQCore is copied, and the
//! model under test is `pqverify-mlkem`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use pqverify_mlkem::{
    Parameters, decapsulate, encapsulate_deterministic, keygen_from_seed,
    validate_decapsulation_key, validate_encapsulation_key,
};
use serde_json::{Map, Value};

/// Error raised by the corpus harness (tests never panic on a corpus issue).
#[derive(Debug, Eq, PartialEq)]
enum CorpusError {
    /// A file could not be read.
    Io,
    /// A JSON document or line did not have the expected shape.
    Schema,
    /// A hex field was malformed.
    Hex,
    /// A field had an unexpected length.
    Length,
    /// The golden model returned an error for a valid corpus input.
    Model,
    /// The model disagreed with the corpus.
    Mismatch {
        /// Record index inside the corpus file or ACVP group.
        case: usize,
        /// Name of the disagreeing field.
        field: &'static str,
    },
}

type CorpusResult<T> = Result<T, CorpusError>;

fn corpus_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/pqcore-vectors/mlkem")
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

fn fixed<const N: usize>(bytes: &[u8]) -> CorpusResult<[u8; N]> {
    bytes.try_into().map_err(|_| CorpusError::Length)
}

struct KatRecord {
    count: usize,
    d: [u8; 32],
    z: [u8; 32],
    msg: [u8; 32],
    pk: Vec<u8>,
    sk: Vec<u8>,
    ct: Vec<u8>,
    ss: [u8; 32],
    ct_n: Vec<u8>,
    ss_n: [u8; 32],
}

fn take(fields: &mut BTreeMap<String, String>, key: &str) -> CorpusResult<String> {
    fields.remove(key).ok_or(CorpusError::Schema)
}

fn finish_record(mut fields: BTreeMap<String, String>) -> CorpusResult<KatRecord> {
    let count = take(&mut fields, "count")?
        .parse::<usize>()
        .map_err(|_| CorpusError::Schema)?;
    let d = fixed(&hex_bytes(&take(&mut fields, "d")?)?)?;
    let z = fixed(&hex_bytes(&take(&mut fields, "z")?)?)?;
    let msg = fixed(&hex_bytes(&take(&mut fields, "msg")?)?)?;
    let pk = hex_bytes(&take(&mut fields, "pk")?)?;
    let sk = hex_bytes(&take(&mut fields, "sk")?)?;
    let ct = hex_bytes(&take(&mut fields, "ct")?)?;
    let ss = fixed(&hex_bytes(&take(&mut fields, "ss")?)?)?;
    let ct_n = hex_bytes(&take(&mut fields, "ct_n")?)?;
    let ss_n = fixed(&hex_bytes(&take(&mut fields, "ss_n")?)?)?;
    let _seed = fixed::<48>(&hex_bytes(&take(&mut fields, "seed")?)?)?;
    if !fields.is_empty() {
        return Err(CorpusError::Schema);
    }
    Ok(KatRecord {
        count,
        d,
        z,
        msg,
        pk,
        sk,
        ct,
        ss,
        ct_n,
        ss_n,
    })
}

fn parse_kat_file(path: &Path) -> CorpusResult<Vec<KatRecord>> {
    let text = fs::read_to_string(path).map_err(|_| CorpusError::Io)?;
    let mut records = Vec::new();
    let mut fields = BTreeMap::new();
    for line in text.lines() {
        if line.is_empty() {
            if !fields.is_empty() {
                records.push(finish_record(core::mem::take(&mut fields))?);
            }
        } else {
            let (key, value) = line.split_once(" = ").ok_or(CorpusError::Schema)?;
            if key == "count" && !fields.is_empty() {
                records.push(finish_record(core::mem::take(&mut fields))?);
            }
            if fields.insert(key.to_owned(), value.to_owned()).is_some() {
                return Err(CorpusError::Schema);
            }
        }
    }
    if !fields.is_empty() {
        records.push(finish_record(fields)?);
    }
    Ok(records)
}

fn check_kat_record(record: &KatRecord, params: Parameters) -> CorpusResult<()> {
    let mut ek = vec![0_u8; params.encapsulation_key_bytes()];
    let mut dk = vec![0_u8; params.decapsulation_key_bytes()];
    keygen_from_seed(params, &record.d, &record.z, &mut ek, &mut dk)
        .map_err(|_| CorpusError::Model)?;
    if ek != record.pk {
        return Err(CorpusError::Mismatch {
            case: record.count,
            field: "pk",
        });
    }
    if dk != record.sk {
        return Err(CorpusError::Mismatch {
            case: record.count,
            field: "sk",
        });
    }

    let mut ciphertext = vec![0_u8; params.ciphertext_bytes()];
    let mut shared = [0_u8; 32];
    encapsulate_deterministic(params, &ek, &record.msg, &mut ciphertext, &mut shared)
        .map_err(|_| CorpusError::Model)?;
    if ciphertext != record.ct {
        return Err(CorpusError::Mismatch {
            case: record.count,
            field: "ct",
        });
    }
    if shared != record.ss {
        return Err(CorpusError::Mismatch {
            case: record.count,
            field: "ss",
        });
    }

    let mut recovered = [0_u8; 32];
    decapsulate(params, &dk, &record.ct, &mut recovered).map_err(|_| CorpusError::Model)?;
    if recovered != record.ss {
        return Err(CorpusError::Mismatch {
            case: record.count,
            field: "decaps",
        });
    }

    let mut rejected = [0_u8; 32];
    decapsulate(params, &dk, &record.ct_n, &mut rejected).map_err(|_| CorpusError::Model)?;
    if rejected != record.ss_n {
        return Err(CorpusError::Mismatch {
            case: record.count,
            field: "ss_n",
        });
    }
    Ok(())
}

fn run_kat_file(file: &str, params: Parameters) -> CorpusResult<usize> {
    let records = parse_kat_file(&corpus_dir().join(file))?;
    for record in &records {
        check_kat_record(record, params)?;
    }
    Ok(records.len())
}

fn run_kat_corpus() -> CorpusResult<usize> {
    let mut total = 0_usize;
    for (file, params) in [
        ("kat_MLKEM_512.rsp", Parameters::ML_KEM_512),
        ("kat_MLKEM_768.rsp", Parameters::ML_KEM_768),
        ("kat_MLKEM_1024.rsp", Parameters::ML_KEM_1024),
    ] {
        let count = run_kat_file(file, params)?;
        if count != 1000 {
            return Err(CorpusError::Length);
        }
        total = total.checked_add(count).ok_or(CorpusError::Length)?;
    }
    Ok(total)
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

fn parameter_set(name: &str) -> CorpusResult<Parameters> {
    match name {
        "ML-KEM-512" => Ok(Parameters::ML_KEM_512),
        "ML-KEM-768" => Ok(Parameters::ML_KEM_768),
        "ML-KEM-1024" => Ok(Parameters::ML_KEM_1024),
        _ => Err(CorpusError::Schema),
    }
}

fn read_json(path: &Path) -> CorpusResult<Value> {
    let text = fs::read_to_string(path).map_err(|_| CorpusError::Io)?;
    serde_json::from_str(&text).map_err(|_| CorpusError::Schema)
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

fn run_acvp_keygen(directory: &Path) -> CorpusResult<usize> {
    let prompt = read_json(&directory.join("prompt.json"))?;
    let results = read_json(&directory.join("expectedResults.json"))?;
    let prompt_groups = array(object(&prompt)?, "testGroups")?;
    let result_groups = array(object(&results)?, "testGroups")?;
    if prompt_groups.len() != result_groups.len() {
        return Err(CorpusError::Schema);
    }
    let mut total = 0_usize;
    for (prompt_group, result_group) in prompt_groups.iter().zip(result_groups.iter()) {
        let prompt_group = object(prompt_group)?;
        let params = parameter_set(string(prompt_group, "parameterSet")?)?;
        let expected = expected_by_id(object(result_group)?)?;
        for test in array(prompt_group, "tests")? {
            let test = object(test)?;
            let id = integer(test, "tcId")?;
            let want = expected_case(&expected, id)?;
            let d = fixed(&hex_bytes(string(test, "d")?)?)?;
            let z = fixed(&hex_bytes(string(test, "z")?)?)?;
            let mut ek = vec![0_u8; params.encapsulation_key_bytes()];
            let mut dk = vec![0_u8; params.decapsulation_key_bytes()];
            keygen_from_seed(params, &d, &z, &mut ek, &mut dk).map_err(|_| CorpusError::Model)?;
            if ek != hex_bytes(string(want, "ek")?)? {
                return Err(CorpusError::Mismatch {
                    case: id,
                    field: "ek",
                });
            }
            if dk != hex_bytes(string(want, "dk")?)? {
                return Err(CorpusError::Mismatch {
                    case: id,
                    field: "dk",
                });
            }
            total = total.checked_add(1).ok_or(CorpusError::Length)?;
        }
    }
    Ok(total)
}

fn run_acvp_encapdecap(directory: &Path) -> CorpusResult<usize> {
    let prompt = read_json(&directory.join("prompt.json"))?;
    let results = read_json(&directory.join("expectedResults.json"))?;
    let prompt_groups = array(object(&prompt)?, "testGroups")?;
    let result_groups = array(object(&results)?, "testGroups")?;
    if prompt_groups.len() != result_groups.len() {
        return Err(CorpusError::Schema);
    }
    let mut total = 0_usize;
    for (prompt_group, result_group) in prompt_groups.iter().zip(result_groups.iter()) {
        let prompt_group = object(prompt_group)?;
        let params = parameter_set(string(prompt_group, "parameterSet")?)?;
        let function = string(prompt_group, "function")?;
        let expected = expected_by_id(object(result_group)?)?;
        for test in array(prompt_group, "tests")? {
            let test = object(test)?;
            let id = integer(test, "tcId")?;
            let want = expected_case(&expected, id)?;
            match function {
                "encapsulation" => {
                    let ek = hex_bytes(string(test, "ek")?)?;
                    let message = fixed(&hex_bytes(string(test, "m")?)?)?;
                    let mut ciphertext = vec![0_u8; params.ciphertext_bytes()];
                    let mut shared = [0_u8; 32];
                    encapsulate_deterministic(params, &ek, &message, &mut ciphertext, &mut shared)
                        .map_err(|_| CorpusError::Model)?;
                    if ciphertext != hex_bytes(string(want, "c")?)? {
                        return Err(CorpusError::Mismatch {
                            case: id,
                            field: "c",
                        });
                    }
                    if shared != fixed::<32>(&hex_bytes(string(want, "k")?)?)? {
                        return Err(CorpusError::Mismatch {
                            case: id,
                            field: "k",
                        });
                    }
                }
                "decapsulation" => {
                    let dk = hex_bytes(string(test, "dk")?)?;
                    let ciphertext = hex_bytes(string(test, "c")?)?;
                    let mut shared = [0_u8; 32];
                    decapsulate(params, &dk, &ciphertext, &mut shared)
                        .map_err(|_| CorpusError::Model)?;
                    if shared != fixed::<32>(&hex_bytes(string(want, "k")?)?)? {
                        return Err(CorpusError::Mismatch {
                            case: id,
                            field: "k",
                        });
                    }
                }
                "encapsulationKeyCheck" => {
                    let ek = hex_bytes(string(test, "ek")?)?;
                    let accepted = validate_encapsulation_key(params, &ek).is_ok();
                    if accepted != boolean(want, "testPassed")? {
                        return Err(CorpusError::Mismatch {
                            case: id,
                            field: "ek-check",
                        });
                    }
                }
                "decapsulationKeyCheck" => {
                    let dk = hex_bytes(string(test, "dk")?)?;
                    let accepted = validate_decapsulation_key(params, &dk).is_ok();
                    if accepted != boolean(want, "testPassed")? {
                        return Err(CorpusError::Mismatch {
                            case: id,
                            field: "dk-check",
                        });
                    }
                }
                _ => return Err(CorpusError::Schema),
            }
            total = total.checked_add(1).ok_or(CorpusError::Length)?;
        }
    }
    Ok(total)
}

#[test]
fn pqcore_mlkem_kat_corpus_passes() {
    require_corpus(&corpus_dir());
    let result = run_kat_corpus();
    assert!(result.is_ok(), "KAT corpus failed: {result:?}");
    assert_eq!(result.unwrap_or(0), 3000);
}

#[test]
fn pqcore_mlkem_acvp_corpus_passes() {
    require_corpus(&corpus_dir());
    let directory = corpus_dir().join("acvp");
    let keygen = run_acvp_keygen(&directory.join("ML-KEM-keyGen-FIPS203"));
    assert!(keygen.is_ok(), "ACVP keyGen failed: {keygen:?}");
    let encapdecap = run_acvp_encapdecap(&directory.join("ML-KEM-encapDecap-FIPS203"));
    assert!(encapdecap.is_ok(), "ACVP encapDecap failed: {encapdecap:?}");
    let total = keygen.unwrap_or(0).checked_add(encapdecap.unwrap_or(0));
    assert_eq!(total, Some(240));
}
