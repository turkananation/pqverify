//! Transport-agnostic destination for trace records.

use crate::error::TraceError;
use crate::record::TraceRecord;
use crate::transcript::TraceTranscript;

/// A destination that consumes trace records.
///
/// Implementations are intentionally small so a binary record stream can feed
/// a transcript, a comparator, or an RTL capture without knowing the
/// transport.
pub trait TraceSink {
    /// Error returned by this sink.
    type Error;

    /// Consumes one record.
    ///
    /// # Errors
    ///
    /// Returns the sink-specific error when the record cannot be accepted.
    fn record(&mut self, record: TraceRecord) -> Result<(), Self::Error>;
}

impl<S: TraceSink + ?Sized> TraceSink for &mut S {
    type Error = S::Error;

    fn record(&mut self, record: TraceRecord) -> Result<(), Self::Error> {
        (**self).record(record)
    }
}

impl TraceSink for TraceTranscript {
    type Error = TraceError;

    fn record(&mut self, record: TraceRecord) -> Result<(), Self::Error> {
        self.absorb(&record).map(|_| ())
    }
}
