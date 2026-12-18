//! Stable status codes for the primitive layer.
//!
//! Numeric values are part of the FFI and hardware-facing contract. Existing
//! discriminants must never be renumbered.

use core::fmt;

/// Exhaustive status code returned by every fallible primitive operation.
#[repr(i32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErrorCode {
    /// Operation completed successfully.
    Ok = 0,
    /// A caller-supplied argument failed validation.
    InvalidArgument = -1,
    /// The operation is not valid for the current state.
    InvalidState = -2,
    /// A supplied buffer or slice has an unexpected length.
    LengthMismatch = -4,
    /// A coefficient or index is outside its permitted range.
    OutOfRange = -5,
    /// A checked arithmetic operation would overflow.
    Overflow = -6,
    /// A bounded rejection-sampling loop exhausted its attempt budget.
    SamplingExhausted = -7,
    /// The requested operation is not supported.
    Unsupported = -16,
    /// An internal invariant was violated.
    Internal = -18,
}

/// Error value with a stable status code and a small numeric detail field.
///
/// The layout is fixed at eight bytes so the same code can cross a C ABI.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Error {
    code: ErrorCode,
    detail: u32,
}

const _: () = assert!(core::mem::size_of::<ErrorCode>() == 4);
const _: () = assert!(core::mem::align_of::<ErrorCode>() == 4);
const _: () = assert!(core::mem::size_of::<Error>() == 8);
const _: () = assert!(core::mem::align_of::<Error>() == 4);

impl Error {
    /// Constructs an error from a status code and an opaque detail value.
    #[must_use]
    pub const fn new(code: ErrorCode, detail: u32) -> Self {
        Self { code, detail }
    }

    /// Returns the stable status code.
    #[must_use]
    pub const fn code(self) -> ErrorCode {
        self.code
    }

    /// Returns the numeric detail value.
    #[must_use]
    pub const fn detail(self) -> u32 {
        self.detail
    }

    /// Returns the stable numeric status value.
    #[must_use]
    pub const fn status(self) -> i32 {
        self.code as i32
    }

    /// Creates an invalid-argument error with a caller-defined detail tag.
    #[must_use]
    pub const fn invalid_argument(detail: u32) -> Self {
        Self::new(ErrorCode::InvalidArgument, detail)
    }

    /// Creates an invalid-state error with a caller-defined detail tag.
    #[must_use]
    pub const fn invalid_state(detail: u32) -> Self {
        Self::new(ErrorCode::InvalidState, detail)
    }

    /// Creates an out-of-range error with a caller-defined detail tag.
    #[must_use]
    pub const fn out_of_range(detail: u32) -> Self {
        Self::new(ErrorCode::OutOfRange, detail)
    }

    /// Creates an internal-invariant error with a caller-defined detail tag.
    #[must_use]
    pub const fn internal(detail: u32) -> Self {
        Self::new(ErrorCode::Internal, detail)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{:?} (status={}, detail={})",
            self.code,
            self.status(),
            self.detail
        )
    }
}

impl core::error::Error for Error {}

/// Convenience result type used throughout the crate.
pub type Result<T> = core::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::{Error, ErrorCode};
    use std::format;

    #[test]
    fn status_codes_are_stable() {
        assert_eq!(ErrorCode::Ok as i32, 0);
        assert_eq!(ErrorCode::InvalidArgument as i32, -1);
        assert_eq!(ErrorCode::InvalidState as i32, -2);
        assert_eq!(ErrorCode::LengthMismatch as i32, -4);
        assert_eq!(ErrorCode::OutOfRange as i32, -5);
        assert_eq!(ErrorCode::Overflow as i32, -6);
        assert_eq!(ErrorCode::SamplingExhausted as i32, -7);
        assert_eq!(ErrorCode::Unsupported as i32, -16);
        assert_eq!(ErrorCode::Internal as i32, -18);
    }

    #[test]
    fn error_accessors_and_display_preserve_fields() {
        let error = Error::out_of_range(7);
        assert_eq!(error.code(), ErrorCode::OutOfRange);
        assert_eq!(error.status(), -5);
        assert_eq!(error.detail(), 7);
        let rendered = format!("{error}");
        assert!(rendered.contains("OutOfRange"));
        assert!(rendered.contains("status=-5"));
        assert!(rendered.contains("detail=7"));
    }
}
