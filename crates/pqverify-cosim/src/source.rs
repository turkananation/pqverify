//! Transport-agnostic trace sources.

use pqverify_trace::TraceRecord;

/// A stream of trace records from any transport.
///
/// Implementations wrap a file reader, an in-memory capture, a socket, or a
/// hardware mailbox; the comparison driver only sees records.
pub trait TraceSource {
    /// Source-specific error.
    type Error;

    /// Returns the next record, or `None` at the end of the trace.
    ///
    /// # Errors
    ///
    /// Returns the source-specific error when the next record cannot be read.
    fn next_record(&mut self) -> Result<Option<TraceRecord>, Self::Error>;
}

/// In-memory trace source over a slice of records.
#[derive(Clone, Debug)]
pub struct SliceTrace<'a> {
    records: &'a [TraceRecord],
    position: usize,
}

impl<'a> SliceTrace<'a> {
    /// Creates a source over `records`.
    #[must_use]
    pub const fn new(records: &'a [TraceRecord]) -> Self {
        Self {
            records,
            position: 0,
        }
    }

    /// Returns how many records have been yielded.
    #[must_use]
    pub const fn position(&self) -> usize {
        self.position
    }
}

impl TraceSource for SliceTrace<'_> {
    type Error = core::convert::Infallible;

    fn next_record(&mut self) -> Result<Option<TraceRecord>, Self::Error> {
        let record = self.records.get(self.position).copied();
        if record.is_some() {
            self.position += 1;
        }
        Ok(record)
    }
}
