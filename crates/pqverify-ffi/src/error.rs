//! Stable C ABI status codes and error payload.

use pqverify_primitives::{Error, ErrorCode};

/// Success status code.
pub const PQVERIFY_STATUS_OK: i32 = 0;
/// Caller argument failed validation.
pub const PQVERIFY_STATUS_INVALID_ARGUMENT: i32 = -1;
/// Operation is invalid for the current state.
pub const PQVERIFY_STATUS_INVALID_STATE: i32 = -2;
/// Buffer or slice length did not match the contract.
pub const PQVERIFY_STATUS_LENGTH_MISMATCH: i32 = -4;
/// A value was outside its permitted range.
pub const PQVERIFY_STATUS_OUT_OF_RANGE: i32 = -5;
/// Checked arithmetic overflowed.
pub const PQVERIFY_STATUS_OVERFLOW: i32 = -6;
/// Bounded rejection sampling exhausted its budget.
pub const PQVERIFY_STATUS_SAMPLING_EXHAUSTED: i32 = -7;
/// Requested operation is not supported.
pub const PQVERIFY_STATUS_UNSUPPORTED: i32 = -16;
/// Internal invariant failed.
pub const PQVERIFY_STATUS_INTERNAL: i32 = -18;

const _: () = {
    assert!(PQVERIFY_STATUS_OK == ErrorCode::Ok as i32);
    assert!(PQVERIFY_STATUS_INVALID_ARGUMENT == ErrorCode::InvalidArgument as i32);
    assert!(PQVERIFY_STATUS_INVALID_STATE == ErrorCode::InvalidState as i32);
    assert!(PQVERIFY_STATUS_LENGTH_MISMATCH == ErrorCode::LengthMismatch as i32);
    assert!(PQVERIFY_STATUS_OUT_OF_RANGE == ErrorCode::OutOfRange as i32);
    assert!(PQVERIFY_STATUS_OVERFLOW == ErrorCode::Overflow as i32);
    assert!(PQVERIFY_STATUS_SAMPLING_EXHAUSTED == ErrorCode::SamplingExhausted as i32);
    assert!(PQVERIFY_STATUS_UNSUPPORTED == ErrorCode::Unsupported as i32);
    assert!(PQVERIFY_STATUS_INTERNAL == ErrorCode::Internal as i32);
};

/// C ABI error payload matching the eight-byte core error layout.
///
/// `code` is one of the `PQVERIFY_STATUS_*` values and `detail` is an opaque
/// module-specific diagnostic tag.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PqverifyError {
    /// Stable `PQVERIFY_STATUS_*` status code.
    pub code: i32,
    /// Opaque module-specific detail tag.
    pub detail: u32,
}

impl PqverifyError {
    /// Returns the all-zero success value.
    #[must_use]
    pub const fn ok() -> Self {
        Self {
            code: PQVERIFY_STATUS_OK,
            detail: 0,
        }
    }

    pub(crate) const fn from_error(error: Error) -> Self {
        Self {
            code: error.status(),
            detail: error.detail(),
        }
    }
}

const _: () = assert!(core::mem::size_of::<PqverifyError>() == 8);
const _: () = assert!(core::mem::align_of::<PqverifyError>() == 4);
const _: () = assert!(core::mem::offset_of!(PqverifyError, code) == 0);
const _: () = assert!(core::mem::offset_of!(PqverifyError, detail) == 4);
