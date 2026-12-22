//! Lockstep comparison of a golden source against an observed source.

use std::fmt;

use pqverify_trace::{Digest, FirstMismatch, TraceComparator, TraceError, TraceRecord};

use crate::source::TraceSource;

/// A source that ended before its peer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LengthMismatch {
    /// The golden source had a record the observed source did not.
    GoldenExtra {
        /// Zero-based pair index where the observed source ended.
        index: u64,
        /// The unconsumed golden record.
        record: TraceRecord,
    },
    /// The observed source had a record the golden source did not.
    ObservedExtra {
        /// Zero-based pair index where the golden source ended.
        index: u64,
        /// The unconsumed observed record.
        record: TraceRecord,
    },
}

/// Result of comparing two trace sources in lockstep.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Report {
    compared: u64,
    first_mismatch: Option<FirstMismatch>,
    length_mismatch: Option<LengthMismatch>,
    transcript_digest: Digest,
}

impl Report {
    /// Returns the number of record pairs compared.
    #[must_use]
    pub const fn compared(&self) -> u64 {
        self.compared
    }

    /// Returns the first field mismatch, if any.
    #[must_use]
    pub const fn first_mismatch(&self) -> Option<FirstMismatch> {
        self.first_mismatch
    }

    /// Returns the length mismatch, if one source ended early.
    #[must_use]
    pub const fn length_mismatch(&self) -> Option<LengthMismatch> {
        self.length_mismatch
    }

    /// Returns the transcript digest over all observed records.
    #[must_use]
    pub const fn transcript_digest(&self) -> Digest {
        self.transcript_digest
    }

    /// Returns `true` when every pair matched and both sources ended together.
    #[must_use]
    pub const fn is_match(&self) -> bool {
        self.first_mismatch.is_none() && self.length_mismatch.is_none()
    }
}

impl fmt::Display for Report {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(mismatch) = self.first_mismatch {
            write!(
                formatter,
                "mismatch at record {} ({:?}): expected {:?}, observed {:?}",
                mismatch.index(),
                mismatch.kind(),
                mismatch.expected(),
                mismatch.observed()
            )?;
        } else {
            write!(formatter, "{} record(s) matched", self.compared)?;
        }
        match self.length_mismatch {
            Some(LengthMismatch::GoldenExtra { index, .. }) => {
                write!(formatter, "; golden trace has an extra record at {index}")?;
            }
            Some(LengthMismatch::ObservedExtra { index, .. }) => {
                write!(formatter, "; observed trace has an extra record at {index}")?;
            }
            None => {}
        }
        Ok(())
    }
}

/// Error raised while running a comparison.
#[derive(Debug)]
pub enum RunError<GE, OE> {
    /// The golden source failed.
    Golden(GE),
    /// The observed source failed.
    Observed(OE),
    /// A record could not be absorbed into the transcript.
    Trace(TraceError),
}

impl<GE: fmt::Display, OE: fmt::Display> fmt::Display for RunError<GE, OE> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Golden(error) => write!(formatter, "golden trace source failed: {error}"),
            Self::Observed(error) => write!(formatter, "observed trace source failed: {error}"),
            Self::Trace(error) => write!(formatter, "trace comparison failed: {error}"),
        }
    }
}

impl<GE, OE> std::error::Error for RunError<GE, OE>
where
    GE: std::error::Error + 'static,
    OE: std::error::Error + 'static,
{
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Golden(error) => Some(error),
            Self::Observed(error) => Some(error),
            Self::Trace(error) => Some(error),
        }
    }
}

/// Compares two trace sources in lockstep until both end or a source is long.
///
/// The first field mismatch is latched and never overwritten; a length
/// mismatch is reported when one source ends before the other.
///
/// # Errors
///
/// Returns [`RunError`] when either source fails or a record cannot be
/// absorbed.
pub fn compare_sources<G, O>(
    golden: &mut G,
    observed: &mut O,
) -> Result<Report, RunError<G::Error, O::Error>>
where
    G: TraceSource,
    O: TraceSource,
{
    let mut comparator = TraceComparator::new();
    let mut length_mismatch = None;
    loop {
        let expected = golden.next_record().map_err(RunError::Golden)?;
        let actual = observed.next_record().map_err(RunError::Observed)?;
        let index = comparator.compared();
        match (expected, actual) {
            (Some(expected), Some(actual)) => {
                comparator
                    .observe(expected, actual)
                    .map_err(RunError::Trace)?;
            }
            (Some(record), None) => {
                length_mismatch = Some(LengthMismatch::GoldenExtra { index, record });
                break;
            }
            (None, Some(record)) => {
                length_mismatch = Some(LengthMismatch::ObservedExtra { index, record });
                break;
            }
            (None, None) => break,
        }
    }
    Ok(Report {
        compared: comparator.compared(),
        first_mismatch: comparator.first_mismatch(),
        length_mismatch,
        transcript_digest: comparator.transcript_digest(),
    })
}
