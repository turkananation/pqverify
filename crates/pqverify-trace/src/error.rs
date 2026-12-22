//! Errors returned by trace encoding, decoding, and transcript operations.

use core::fmt;

use pqverify_core::Error;

/// Errors returned by trace encoding, decoding, and transcript operations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TraceError {
    /// The input was shorter than a canonical trace record.
    Truncated {
        /// Number of bytes actually supplied.
        actual: usize,
    },
    /// The input had bytes after a canonical trace record.
    Trailing {
        /// Number of unexpected bytes after the record.
        extra: usize,
    },
    /// A record counter would overflow.
    RecordCountOverflow,
    /// The underlying Keccak sponge rejected an internal constant.
    Hash(Error),
}

impl fmt::Display for TraceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated { actual } => {
                write!(formatter, "truncated trace record: {actual} bytes")
            }
            Self::Trailing { extra } => {
                write!(formatter, "trailing bytes after trace record: {extra}")
            }
            Self::RecordCountOverflow => formatter.write_str("trace record counter overflow"),
            Self::Hash(error) => write!(formatter, "trace hash failure: {error}"),
        }
    }
}

impl core::error::Error for TraceError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Hash(error) => Some(error),
            _ => None,
        }
    }
}

impl From<Error> for TraceError {
    fn from(error: Error) -> Self {
        Self::Hash(error)
    }
}
