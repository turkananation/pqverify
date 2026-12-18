//! Stable error codes and detail tags for ACVP parsing and execution.
//!
//! Status codes reuse [`pqverify_primitives::ErrorCode`] so host tooling and
//! the FFI boundary observe the same numeric contract.

pub use pqverify_primitives::{Error, ErrorCode, Result};

pub(crate) const DETAIL_JSON_SYNTAX: u32 = 0x0401;
pub(crate) const DETAIL_ROOT_NOT_OBJECT: u32 = 0x0402;
pub(crate) const DETAIL_MISSING_ALGORITHM: u32 = 0x0403;
pub(crate) const DETAIL_UNKNOWN_ALGORITHM: u32 = 0x0404;
pub(crate) const DETAIL_MISSING_TEST_GROUPS: u32 = 0x0405;
pub(crate) const DETAIL_EMPTY_TEST_GROUPS: u32 = 0x0406;
pub(crate) const DETAIL_INVALID_GROUP: u32 = 0x0407;
pub(crate) const DETAIL_MISSING_GROUP_ID: u32 = 0x0408;
pub(crate) const DETAIL_MISSING_OPERATION: u32 = 0x0409;
pub(crate) const DETAIL_MISSING_TESTS: u32 = 0x040A;
pub(crate) const DETAIL_EMPTY_TESTS: u32 = 0x040B;
pub(crate) const DETAIL_INVALID_CASE: u32 = 0x040C;
pub(crate) const DETAIL_MISSING_CASE_ID: u32 = 0x040D;
pub(crate) const DETAIL_INVALID_FIELD: u32 = 0x040E;

pub(crate) const DETAIL_FILE_TOO_LARGE: u32 = 0x0420;
pub(crate) const DETAIL_FILE_IO: u32 = 0x0421;
pub(crate) const DETAIL_DIRECTORY_IO: u32 = 0x0422;
pub(crate) const DETAIL_DIRECTORY_ENTRY: u32 = 0x0423;

#[cfg(any(feature = "ml-kem-adapter", feature = "ml-dsa-adapter"))]
pub(crate) const DETAIL_HEX_ODD_LENGTH: u32 = 0x0501;
#[cfg(any(feature = "ml-kem-adapter", feature = "ml-dsa-adapter"))]
pub(crate) const DETAIL_HEX_INVALID_DIGIT: u32 = 0x0502;
#[cfg(any(feature = "ml-kem-adapter", feature = "ml-dsa-adapter"))]
pub(crate) const DETAIL_HEX_LENGTH_MISMATCH: u32 = 0x0503;
#[cfg(any(feature = "ml-kem-adapter", feature = "ml-dsa-adapter"))]
pub(crate) const DETAIL_ADAPTER_MISSING_FIELD: u32 = 0x0504;
#[cfg(any(feature = "ml-kem-adapter", feature = "ml-dsa-adapter"))]
pub(crate) const DETAIL_ADAPTER_FIELD_TYPE: u32 = 0x0505;
#[cfg(any(feature = "ml-kem-adapter", feature = "ml-dsa-adapter"))]
pub(crate) const DETAIL_ADAPTER_FIELD_RANGE: u32 = 0x0506;
#[cfg(any(feature = "ml-kem-adapter", feature = "ml-dsa-adapter"))]
pub(crate) const DETAIL_UNSUPPORTED_OPERATION: u32 = 0x0507;
pub(crate) const DETAIL_UNSUPPORTED_FAMILY: u32 = 0x0508;

pub(crate) const DETAIL_REPORT_SERIALIZATION: u32 = 0x0610;

pub(crate) const fn invalid(detail: u32) -> Error {
    Error::invalid_argument(detail)
}

pub(crate) const fn unsupported(detail: u32) -> Error {
    Error::new(ErrorCode::Unsupported, detail)
}

pub(crate) const fn internal(detail: u32) -> Error {
    Error::internal(detail)
}
