//! Events flowing from reader threads into the reducer.

use pqverify_cosim::LengthMismatch;

use crate::model::{AcvpSummary, Latch, Row, SourceHealth};

/// One reducer input.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Event {
    /// A lockstep or single-source row.
    Row(Row),
    /// The first mismatch, also mirrored in shared state.
    FirstMismatch(Latch),
    /// One source ended before its peer.
    LengthMismatch(LengthMismatch),
    /// Updated health for one source.
    Source(SourceHealth),
    /// ACVP run summary.
    Acvp(AcvpSummary),
    /// A `pqtrace` sequence gap.
    SequenceGap {
        /// Stream identifier.
        stream: String,
        /// Next expected sequence.
        expected: u64,
        /// Observed sequence.
        actual: u64,
    },
    /// A `pqtrace` sequence regression.
    SequenceRegression {
        /// Stream identifier.
        stream: String,
        /// Previous sequence.
        previous: u64,
        /// Observed sequence.
        actual: u64,
    },
    /// Rows dropped by the bounded channel so far.
    Dropped(u64),
    /// Every source reached end of input.
    Finished,
    /// The run failed with a message.
    Failed(String),
}
