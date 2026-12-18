//! ACVP/KAT vector schema and strict structural validation.
//!
//! A [`VectorSet`] contains one algorithm family, optional revision and vector
//! set identifiers, and one or more [`TestGroup`] values. Operation-specific
//! payload fields remain as typed JSON values on [`TestCase`] and are
//! validated by the adapter that consumes them.

use serde_json::{Map, Value};

use crate::error::{
    DETAIL_EMPTY_TEST_GROUPS, DETAIL_EMPTY_TESTS, DETAIL_INVALID_CASE, DETAIL_INVALID_FIELD,
    DETAIL_INVALID_GROUP, DETAIL_JSON_SYNTAX, DETAIL_MISSING_ALGORITHM, DETAIL_MISSING_CASE_ID,
    DETAIL_MISSING_GROUP_ID, DETAIL_MISSING_OPERATION, DETAIL_MISSING_TEST_GROUPS,
    DETAIL_MISSING_TESTS, DETAIL_ROOT_NOT_OBJECT, DETAIL_UNKNOWN_ALGORITHM, Result, invalid,
    unsupported,
};

/// Algorithm family recognized by the vector parser and dispatch layer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AlgorithmFamily {
    /// ML-KEM (FIPS 203).
    MlKem,
    /// ML-DSA (FIPS 204).
    MlDsa,
    /// SLH-DSA (FIPS 205).
    SlhDsa,
    /// LMS and XMSS stateful hash-based signatures.
    LmsXmss,
    /// FN-DSA / Falcon-family lattice signatures.
    FnDsa,
}

impl AlgorithmFamily {
    /// Parses a canonical algorithm name or accepted alias.
    pub fn parse(name: &str) -> Result<Self> {
        let trimmed = name.trim();
        if trimmed.eq_ignore_ascii_case("ML-KEM") || trimmed.eq_ignore_ascii_case("MLKEM") {
            Ok(Self::MlKem)
        } else if trimmed.eq_ignore_ascii_case("ML-DSA") || trimmed.eq_ignore_ascii_case("MLDSA") {
            Ok(Self::MlDsa)
        } else if trimmed.eq_ignore_ascii_case("SLH-DSA") || trimmed.eq_ignore_ascii_case("SLHDSA")
        {
            Ok(Self::SlhDsa)
        } else if trimmed.eq_ignore_ascii_case("LMS")
            || trimmed.eq_ignore_ascii_case("XMSS")
            || trimmed.eq_ignore_ascii_case("LMS/XMSS")
            || trimmed.eq_ignore_ascii_case("LMS-XMSS")
        {
            Ok(Self::LmsXmss)
        } else if trimmed.eq_ignore_ascii_case("FN-DSA") || trimmed.eq_ignore_ascii_case("FNDSA") {
            Ok(Self::FnDsa)
        } else {
            Err(unsupported(DETAIL_UNKNOWN_ALGORITHM))
        }
    }

    /// Returns the canonical algorithm string used in reports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MlKem => "ML-KEM",
            Self::MlDsa => "ML-DSA",
            Self::SlhDsa => "SLH-DSA",
            Self::LmsXmss => "LMS/XMSS",
            Self::FnDsa => "FN-DSA",
        }
    }
}

/// One parsed ACVP/KAT vector set.
#[derive(Clone, Debug)]
pub struct VectorSet {
    vs_id: Option<u64>,
    algorithm: AlgorithmFamily,
    revision: Option<String>,
    test_groups: Vec<TestGroup>,
}

impl VectorSet {
    /// Returns the optional vector set identifier.
    #[must_use]
    pub const fn vs_id(&self) -> Option<u64> {
        self.vs_id
    }

    /// Returns the algorithm family.
    #[must_use]
    pub const fn algorithm(&self) -> AlgorithmFamily {
        self.algorithm
    }

    /// Returns the optional specification revision string.
    #[must_use]
    pub fn revision(&self) -> Option<&str> {
        self.revision.as_deref()
    }

    /// Returns the test groups in file order.
    #[must_use]
    pub fn test_groups(&self) -> &[TestGroup] {
        &self.test_groups
    }
}

/// One test group within a vector set.
#[derive(Clone, Debug)]
pub struct TestGroup {
    tg_id: u32,
    operation: String,
    parameter_set: Option<String>,
    tests: Vec<TestCase>,
}

impl TestGroup {
    /// Returns the numeric test group identifier.
    #[must_use]
    pub const fn tg_id(&self) -> u32 {
        self.tg_id
    }

    /// Returns the operation name from `operation` or `testType`.
    #[must_use]
    pub fn operation(&self) -> &str {
        &self.operation
    }

    /// Returns the optional parameter-set label.
    #[must_use]
    pub fn parameter_set(&self) -> Option<&str> {
        self.parameter_set.as_deref()
    }

    /// Returns the test cases in file order.
    #[must_use]
    pub fn tests(&self) -> &[TestCase] {
        &self.tests
    }
}

/// One test case retaining its validated JSON object fields.
#[derive(Clone, Debug)]
pub struct TestCase {
    tc_id: u32,
    fields: Map<String, Value>,
}

impl TestCase {
    /// Returns the numeric test case identifier.
    #[must_use]
    pub const fn tc_id(&self) -> u32 {
        self.tc_id
    }

    /// Returns a named field from the original JSON object.
    #[must_use]
    pub fn field(&self, name: &str) -> Option<&Value> {
        self.fields.get(name)
    }
}

/// Parses and validates one ACVP/KAT vector set JSON document.
pub fn parse_vector_set(json: &str) -> Result<VectorSet> {
    let value: Value = serde_json::from_str(json).map_err(|_| invalid(DETAIL_JSON_SYNTAX))?;
    parse_value(&value)
}

fn parse_value(value: &Value) -> Result<VectorSet> {
    let root = value
        .as_object()
        .ok_or_else(|| invalid(DETAIL_ROOT_NOT_OBJECT))?;
    let algorithm_name = required_str(root, "algorithm", DETAIL_MISSING_ALGORITHM)?;
    let algorithm = AlgorithmFamily::parse(algorithm_name)?;
    let revision = optional_str(root, "revision", DETAIL_INVALID_FIELD)?.map(str::to_owned);
    let vs_id = optional_u64(root, "vsId", DETAIL_INVALID_FIELD)?;
    let groups_value = root
        .get("testGroups")
        .ok_or_else(|| invalid(DETAIL_MISSING_TEST_GROUPS))?;
    let groups_array = match groups_value {
        Value::Array(array) => array,
        _ => return Err(invalid(DETAIL_INVALID_FIELD)),
    };
    if groups_array.is_empty() {
        return Err(invalid(DETAIL_EMPTY_TEST_GROUPS));
    }
    let mut test_groups = Vec::with_capacity(groups_array.len());
    for group_value in groups_array {
        test_groups.push(parse_group(group_value)?);
    }
    Ok(VectorSet {
        vs_id,
        algorithm,
        revision,
        test_groups,
    })
}

fn parse_group(value: &Value) -> Result<TestGroup> {
    let object = value
        .as_object()
        .ok_or_else(|| invalid(DETAIL_INVALID_GROUP))?;
    let tg_id = required_u32(object, "tgId", DETAIL_MISSING_GROUP_ID)?;
    let operation = match object.get("operation") {
        Some(Value::String(operation)) => operation.as_str(),
        Some(_) => return Err(invalid(DETAIL_INVALID_FIELD)),
        None => required_str(object, "testType", DETAIL_MISSING_OPERATION)?,
    };
    if operation.is_empty() {
        return Err(invalid(DETAIL_INVALID_FIELD));
    }
    let parameter_set =
        optional_str(object, "parameterSet", DETAIL_INVALID_FIELD)?.map(str::to_owned);
    let tests_value = object
        .get("tests")
        .ok_or_else(|| invalid(DETAIL_MISSING_TESTS))?;
    let tests_array = match tests_value {
        Value::Array(array) => array,
        _ => return Err(invalid(DETAIL_INVALID_FIELD)),
    };
    if tests_array.is_empty() {
        return Err(invalid(DETAIL_EMPTY_TESTS));
    }
    let mut tests = Vec::with_capacity(tests_array.len());
    for test_value in tests_array {
        tests.push(parse_case(test_value)?);
    }
    Ok(TestGroup {
        tg_id,
        operation: operation.to_owned(),
        parameter_set,
        tests,
    })
}

fn parse_case(value: &Value) -> Result<TestCase> {
    let object = value
        .as_object()
        .ok_or_else(|| invalid(DETAIL_INVALID_CASE))?;
    let tc_id = required_u32(object, "tcId", DETAIL_MISSING_CASE_ID)?;
    Ok(TestCase {
        tc_id,
        fields: object.clone(),
    })
}

fn required_str<'a>(
    object: &'a Map<String, Value>,
    key: &str,
    missing_detail: u32,
) -> Result<&'a str> {
    match object.get(key) {
        Some(Value::String(value)) => Ok(value.as_str()),
        Some(_) => Err(invalid(DETAIL_INVALID_FIELD)),
        None => Err(invalid(missing_detail)),
    }
}

fn optional_str<'a>(
    object: &'a Map<String, Value>,
    key: &str,
    invalid_detail: u32,
) -> Result<Option<&'a str>> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.as_str())),
        Some(_) => Err(invalid(invalid_detail)),
    }
}

fn required_u32(object: &Map<String, Value>, key: &str, missing_detail: u32) -> Result<u32> {
    let value = object.get(key).ok_or_else(|| invalid(missing_detail))?;
    let number = value
        .as_u64()
        .ok_or_else(|| invalid(DETAIL_INVALID_FIELD))?;
    u32::try_from(number).map_err(|_| invalid(DETAIL_INVALID_FIELD))
}

fn optional_u64(
    object: &Map<String, Value>,
    key: &str,
    invalid_detail: u32,
) -> Result<Option<u64>> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(number)) => number
            .as_u64()
            .map(Some)
            .ok_or_else(|| invalid(invalid_detail)),
        Some(_) => Err(invalid(invalid_detail)),
    }
}

#[cfg(test)]
mod tests {
    use super::{AlgorithmFamily, parse_vector_set};
    use crate::error::{ErrorCode, Result};

    const VALID: &str = r#"{
        "vsId": 7,
        "algorithm": "ML-KEM",
        "revision": "FIPS203",
        "testGroups": [
            {
                "tgId": 1,
                "operation": "ML-KEM-NTT",
                "parameterSet": "ML-KEM-512",
                "tests": [{"tcId": 11, "input": "00", "output": "00"}]
            }
        ]
    }"#;

    #[test]
    fn parses_valid_vector_set() -> Result<()> {
        let set = parse_vector_set(VALID)?;
        assert_eq!(set.vs_id(), Some(7));
        assert_eq!(set.algorithm(), AlgorithmFamily::MlKem);
        assert_eq!(set.revision(), Some("FIPS203"));
        assert_eq!(set.test_groups().len(), 1);
        let group = set
            .test_groups()
            .first()
            .ok_or_else(|| crate::error::internal(1))?;
        assert_eq!(group.tg_id(), 1);
        assert_eq!(group.operation(), "ML-KEM-NTT");
        assert_eq!(group.parameter_set(), Some("ML-KEM-512"));
        assert_eq!(group.tests().len(), 1);
        let case = group
            .tests()
            .first()
            .ok_or_else(|| crate::error::internal(2))?;
        assert_eq!(case.tc_id(), 11);
        Ok(())
    }

    #[test]
    fn recognizes_all_five_algorithm_families() -> Result<()> {
        for name in ["ML-KEM", "ML-DSA", "SLH-DSA", "LMS", "XMSS", "FN-DSA"] {
            let family = AlgorithmFamily::parse(name)?;
            assert!(!family.as_str().is_empty());
        }
        assert!(matches!(
            AlgorithmFamily::parse("unknown-family"),
            Err(error) if error.code() == ErrorCode::Unsupported
        ));
        Ok(())
    }

    #[test]
    fn rejects_malformed_documents_without_panicking() {
        let malformed = [
            "",
            "{",
            "[]",
            r#"{"algorithm":"ML-KEM"}"#,
            r#"{"algorithm":"ML-KEM","testGroups":[]}"#,
            r#"{"algorithm":"ML-KEM","testGroups":[{}]}"#,
            r#"{"algorithm":"ML-KEM","testGroups":[{"tgId":1,"operation":"x","tests":[]}]}"#,
            r#"{"algorithm":"ML-KEM","testGroups":[{"tgId":1,"operation":"x","tests":[{}]}]}"#,
            r#"{"algorithm":"ML-KEM","testGroups":[{"tgId":"1","operation":"x","tests":[{"tcId":1}]}]}"#,
        ];
        for document in malformed {
            assert!(matches!(
                parse_vector_set(document),
                Err(error) if error.code() == ErrorCode::InvalidArgument
            ));
        }
    }
}
