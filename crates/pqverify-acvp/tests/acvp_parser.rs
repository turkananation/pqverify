//! Integration tests for ACVP parsing, corpus loading, dispatch, and reports.

use std::path::{Path, PathBuf};

use pqverify_acvp::{
    AlgorithmFamily, CaseStatus, Error, ErrorCode, Result, RunReport,
    corpus::{MAX_VECTOR_FILE_BYTES, load_corpus_dir, load_vector_set},
    parse_vector_set, run_vector_set,
};
use pqverify_primitives::keccak::sha3_256;
use serde_json::Value;

fn testdata_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata")
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut output = Vec::with_capacity(bytes.len() / 2);
    let (pairs, remainder) = bytes.as_chunks::<2>();
    if !remainder.is_empty() {
        return None;
    }
    for pair in pairs {
        let [high_byte, low_byte] = *pair;
        let high = (high_byte as char).to_digit(16)?;
        let low = (low_byte as char).to_digit(16)?;
        output.push(u8::try_from((high << 4) | low).ok()?);
    }
    Some(output)
}

fn case_status(report: &RunReport, tc_id: u32) -> Option<CaseStatus> {
    report
        .groups()
        .iter()
        .flat_map(|group| group.cases().iter())
        .find(|case| case.tc_id() == tc_id)
        .map(|case| case.status())
}

#[test]
fn loads_and_runs_ml_kem_reference_vectors() -> Result<()> {
    let set = load_vector_set(&testdata_dir().join("acvp/ml_kem_reference.json"))?;
    assert_eq!(set.algorithm(), AlgorithmFamily::MlKem);
    let report = run_vector_set(&set);
    assert_eq!(report.total(), 3);
    if cfg!(feature = "ml-kem-adapter") {
        assert!(report.is_success());
        assert_eq!(report.passed(), 3);
        assert_eq!(report.failed(), 0);
        assert_eq!(report.unsupported(), 0);
    } else {
        assert_eq!(report.passed(), 0);
        assert_eq!(report.unsupported(), 3);
    }
    Ok(())
}

#[test]
fn loads_and_runs_ml_dsa_reference_vectors() -> Result<()> {
    let set = load_vector_set(&testdata_dir().join("acvp/ml_dsa_reference.json"))?;
    assert_eq!(set.algorithm(), AlgorithmFamily::MlDsa);
    let report = run_vector_set(&set);
    assert_eq!(report.total(), 3);
    if cfg!(feature = "ml-dsa-adapter") {
        assert!(report.is_success());
        assert_eq!(report.passed(), 3);
    } else {
        assert_eq!(report.unsupported(), 3);
    }
    Ok(())
}

#[test]
fn corpus_covers_all_five_families_and_unsupported_families_are_typed() -> Result<()> {
    let corpus = load_corpus_dir(&testdata_dir().join("acvp"))?;
    assert_eq!(corpus.len(), 5);
    assert!(!corpus.is_empty());
    let mut saw_slh = false;
    let mut saw_lms = false;
    let mut saw_fn = false;
    for set in corpus.sets() {
        match set.algorithm() {
            AlgorithmFamily::SlhDsa => {
                saw_slh = true;
                let report = run_vector_set(set);
                assert_eq!(report.unsupported(), 1);
                assert_eq!(report.total(), 1);
                assert!(!report.is_success());
            }
            AlgorithmFamily::LmsXmss => {
                saw_lms = true;
                let report = run_vector_set(set);
                assert_eq!(report.unsupported(), 1);
            }
            AlgorithmFamily::FnDsa => {
                saw_fn = true;
                let report = run_vector_set(set);
                assert_eq!(report.unsupported(), 1);
            }
            AlgorithmFamily::MlKem | AlgorithmFamily::MlDsa => {
                let report = run_vector_set(set);
                assert_eq!(report.total(), 3);
                assert_eq!(report.errors(), 0);
            }
        }
    }
    assert!(saw_slh);
    assert!(saw_lms);
    assert!(saw_fn);
    assert_eq!(MAX_VECTOR_FILE_BYTES, 1_048_576);
    Ok(())
}

#[test]
fn negative_vectors_report_failures_and_field_errors() -> Result<()> {
    let wrong = load_vector_set(&testdata_dir().join("acvp/negative/ml_kem_wrong_output.json"))?;
    let wrong_report = run_vector_set(&wrong);
    assert_eq!(wrong_report.total(), 3);
    if cfg!(feature = "ml-kem-adapter") {
        assert_eq!(wrong_report.failed(), 1);
        assert_eq!(wrong_report.errors(), 0);
        assert!(matches!(
            case_status(&wrong_report, 101),
            Some(CaseStatus::Fail)
        ));
    } else {
        assert_eq!(wrong_report.unsupported(), 3);
    }

    let bad_field = load_vector_set(&testdata_dir().join("acvp/negative/ml_kem_bad_field.json"))?;
    let bad_report = run_vector_set(&bad_field);
    if cfg!(feature = "ml-kem-adapter") {
        assert!(matches!(
            case_status(&bad_report, 1),
            Some(CaseStatus::Error(error)) if error.code() == ErrorCode::InvalidArgument
        ));
        assert_eq!(bad_report.errors(), 1);
    } else {
        assert_eq!(bad_report.unsupported(), 1);
    }
    Ok(())
}

#[test]
fn malformed_documents_and_missing_files_return_typed_errors() {
    for document in [
        "",
        "not json",
        "[]",
        r#"{"algorithm":"unknown","testGroups":[]}"#,
        r#"{"algorithm":"ML-KEM","testGroups":[{"tgId":1,"operation":"x","tests":[]}]}"#,
    ] {
        assert!(matches!(
            parse_vector_set(document),
            Err(error) if matches!(error.code(), ErrorCode::InvalidArgument | ErrorCode::Unsupported)
        ));
    }
    assert!(matches!(
        load_vector_set(Path::new("/definitely/missing/vector.json")),
        Err(error) if error.code() == ErrorCode::InvalidArgument
    ));
    assert!(matches!(
        load_corpus_dir(Path::new("/definitely/missing/corpus")),
        Err(error) if error.code() == ErrorCode::InvalidArgument
    ));
}

#[test]
fn report_renders_json_with_algorithm_and_case_statuses() -> Result<()> {
    let set = load_vector_set(&testdata_dir().join("acvp/slh_dsa_dispatch.json"))?;
    let report = run_vector_set(&set);
    let json = report.to_json()?;
    assert!(json.contains("\"algorithm\": \"SLH-DSA\""));
    assert!(json.contains("\"status\": \"unsupported\""));
    assert!(json.contains("\"unsupported\": 1"));

    let kem = load_vector_set(&testdata_dir().join("acvp/ml_kem_reference.json"))?;
    let kem_report = run_vector_set(&kem);
    let kem_json = kem_report.to_json()?;
    assert!(kem_json.contains("\"algorithm\": \"ML-KEM\""));
    if cfg!(feature = "ml-kem-adapter") {
        assert!(kem_json.contains("\"status\": \"pass\""));
        assert!(kem_json.contains("\"passed\": 3"));
    } else {
        assert!(kem_json.contains("\"unsupported\": 3"));
    }
    Ok(())
}

#[test]
fn sha3_kat_file_matches_primitive_outputs() -> Result<()> {
    let path = testdata_dir().join("kat/sha3_256.json");
    let text = std::fs::read_to_string(&path).map_err(|_| Error::internal(1))?;
    let document: Value = serde_json::from_str(&text).map_err(|_| Error::invalid_argument(1))?;
    let vectors = document
        .get("vectors")
        .and_then(Value::as_array)
        .ok_or_else(|| Error::invalid_argument(2))?;
    assert_eq!(vectors.len(), 2);
    for vector in vectors {
        let message = vector
            .get("message_hex")
            .and_then(Value::as_str)
            .and_then(decode_hex)
            .ok_or_else(|| Error::invalid_argument(3))?;
        let expected = vector
            .get("digest_hex")
            .and_then(Value::as_str)
            .and_then(decode_hex)
            .ok_or_else(|| Error::invalid_argument(4))?;
        let mut actual = [0_u8; 32];
        sha3_256(&message, &mut actual)?;
        assert_eq!(actual.as_slice(), expected.as_slice());
    }
    Ok(())
}
