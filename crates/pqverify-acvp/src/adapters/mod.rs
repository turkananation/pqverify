//! Feature-gated reference/KAT adapters for ACVP vector test groups.

#[cfg(feature = "ml-dsa-adapter")]
pub(crate) mod ml_dsa;
#[cfg(feature = "ml-kem-adapter")]
pub(crate) mod ml_kem;

#[cfg(any(feature = "ml-kem-adapter", feature = "ml-dsa-adapter"))]
use serde_json::Value;

#[cfg(any(feature = "ml-kem-adapter", feature = "ml-dsa-adapter"))]
use crate::error::{
    DETAIL_ADAPTER_FIELD_RANGE, DETAIL_ADAPTER_FIELD_TYPE, DETAIL_ADAPTER_MISSING_FIELD, invalid,
};
use crate::error::{DETAIL_UNSUPPORTED_FAMILY, Result, unsupported};
use crate::schema::{AlgorithmFamily, TestCase};

#[cfg(any(feature = "ml-kem-adapter", feature = "ml-dsa-adapter"))]
pub(crate) fn supports(family: AlgorithmFamily, operation: &str) -> bool {
    match family {
        #[cfg(feature = "ml-kem-adapter")]
        AlgorithmFamily::MlKem => ml_kem::supports(operation),
        #[cfg(feature = "ml-dsa-adapter")]
        AlgorithmFamily::MlDsa => ml_dsa::supports(operation),
        _ => false,
    }
}

#[cfg(not(any(feature = "ml-kem-adapter", feature = "ml-dsa-adapter")))]
pub(crate) fn supports(_family: AlgorithmFamily, _operation: &str) -> bool {
    false
}

#[cfg(any(feature = "ml-kem-adapter", feature = "ml-dsa-adapter"))]
pub(crate) fn run_case(family: AlgorithmFamily, operation: &str, case: &TestCase) -> Result<bool> {
    match family {
        #[cfg(feature = "ml-kem-adapter")]
        AlgorithmFamily::MlKem => ml_kem::run_case(operation, case),
        #[cfg(feature = "ml-dsa-adapter")]
        AlgorithmFamily::MlDsa => ml_dsa::run_case(operation, case),
        _ => Err(unsupported(DETAIL_UNSUPPORTED_FAMILY)),
    }
}

#[cfg(not(any(feature = "ml-kem-adapter", feature = "ml-dsa-adapter")))]
pub(crate) fn run_case(
    _family: AlgorithmFamily,
    _operation: &str,
    _case: &TestCase,
) -> Result<bool> {
    Err(unsupported(DETAIL_UNSUPPORTED_FAMILY))
}

#[cfg(any(feature = "ml-kem-adapter", feature = "ml-dsa-adapter"))]
pub(crate) fn required_str<'a>(case: &'a TestCase, name: &str) -> Result<&'a str> {
    match case.field(name) {
        Some(Value::String(value)) => Ok(value.as_str()),
        Some(_) => Err(invalid(DETAIL_ADAPTER_FIELD_TYPE)),
        None => Err(invalid(DETAIL_ADAPTER_MISSING_FIELD)),
    }
}

#[cfg(any(feature = "ml-kem-adapter", feature = "ml-dsa-adapter"))]
pub(crate) fn required_u8(case: &TestCase, name: &str) -> Result<u8> {
    match case.field(name) {
        Some(Value::Number(number)) => {
            let value = number
                .as_u64()
                .ok_or_else(|| invalid(DETAIL_ADAPTER_FIELD_TYPE))?;
            u8::try_from(value).map_err(|_| invalid(DETAIL_ADAPTER_FIELD_RANGE))
        }
        Some(_) => Err(invalid(DETAIL_ADAPTER_FIELD_TYPE)),
        None => Err(invalid(DETAIL_ADAPTER_MISSING_FIELD)),
    }
}
