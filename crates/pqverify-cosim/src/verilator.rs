//! Reader for line-oriented Verilator trace files.
//!
//! Each record line is `stage sequence kind digest`, whitespace separated and
//! entirely hexadecimal: stage is a `u16`, sequence a `u32`, kind a `u8`, and
//! digest exactly 64 hex characters. Blank lines and lines whose first
//! non-space character is `#` are skipped.

use std::fmt;
use std::io::{self, BufRead};

use pqverify_trace::{Digest, TraceRecord};

use crate::source::TraceSource;

/// Length of the hexadecimal digest field.
const DIGEST_HEX_CHARS: usize = 64;

/// Why a trace line was rejected.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MalformedReason {
    /// Fewer than four whitespace-separated fields.
    MissingFields,
    /// More than four whitespace-separated fields.
    ExtraFields,
    /// The stage field is not a hexadecimal `u16`.
    InvalidStage,
    /// The sequence field is not a hexadecimal `u32`.
    InvalidSequence,
    /// The kind field is not a hexadecimal `u8`.
    InvalidKind,
    /// The digest field is not 64 hexadecimal characters.
    InvalidDigest,
}

impl fmt::Display for MalformedReason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::MissingFields => "missing fields",
            Self::ExtraFields => "extra fields",
            Self::InvalidStage => "invalid stage",
            Self::InvalidSequence => "invalid sequence",
            Self::InvalidKind => "invalid kind",
            Self::InvalidDigest => "invalid digest",
        };
        formatter.write_str(text)
    }
}

/// Error from a line-oriented trace file.
#[derive(Debug)]
pub enum TraceFileError {
    /// The underlying reader failed.
    Io(io::Error),
    /// A line was not a valid trace record.
    Malformed {
        /// One-based line number.
        line: usize,
        /// Why the line was rejected.
        reason: MalformedReason,
    },
}

impl fmt::Display for TraceFileError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "trace file I/O error: {error}"),
            Self::Malformed { line, reason } => {
                write!(formatter, "malformed trace at line {line}: {reason}")
            }
        }
    }
}

impl std::error::Error for TraceFileError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Malformed { .. } => None,
        }
    }
}

impl From<io::Error> for TraceFileError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Reader for a line-oriented Verilator trace file.
#[derive(Debug)]
pub struct VerilatorTraceReader<R> {
    reader: R,
    line: usize,
}

impl<R: BufRead> VerilatorTraceReader<R> {
    /// Creates a reader over `reader`.
    #[must_use]
    pub const fn new(reader: R) -> Self {
        Self { reader, line: 0 }
    }

    /// Returns the number of lines read so far.
    #[must_use]
    pub const fn line_number(&self) -> usize {
        self.line
    }
}

impl<R: BufRead> TraceSource for VerilatorTraceReader<R> {
    type Error = TraceFileError;

    fn next_record(&mut self) -> Result<Option<TraceRecord>, Self::Error> {
        loop {
            let mut line = String::new();
            let read = self.reader.read_line(&mut line)?;
            if read == 0 {
                return Ok(None);
            }
            self.line += 1;
            if let Some(record) = parse_line(&line).map_err(|reason| TraceFileError::Malformed {
                line: self.line,
                reason,
            })? {
                return Ok(Some(record));
            }
        }
    }
}

fn parse_line(line: &str) -> Result<Option<TraceRecord>, MalformedReason> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return Ok(None);
    }
    let mut fields = trimmed.split_whitespace();
    let (Some(stage), Some(sequence), Some(kind), Some(digest)) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return Err(MalformedReason::MissingFields);
    };
    if fields.next().is_some() {
        return Err(MalformedReason::ExtraFields);
    }
    let stage = u32::from_str_radix(stage, 16)
        .ok()
        .and_then(|value| u16::try_from(value).ok())
        .ok_or(MalformedReason::InvalidStage)?;
    let sequence =
        u32::from_str_radix(sequence, 16).map_err(|_| MalformedReason::InvalidSequence)?;
    let kind = u32::from_str_radix(kind, 16)
        .ok()
        .and_then(|value| u8::try_from(value).ok())
        .ok_or(MalformedReason::InvalidKind)?;
    let digest = parse_digest(digest).ok_or(MalformedReason::InvalidDigest)?;
    Ok(Some(TraceRecord::new(
        stage,
        sequence,
        kind,
        Digest::from_bytes(digest),
    )))
}

fn parse_digest(text: &str) -> Option<[u8; 32]> {
    if text.len() != DIGEST_HEX_CHARS {
        return None;
    }
    let mut digest = [0_u8; 32];
    let (pairs, remainder) = text.as_bytes().as_chunks::<2>();
    for (slot, pair) in digest.iter_mut().zip(pairs) {
        let pair = core::str::from_utf8(pair).ok()?;
        *slot = u8::from_str_radix(pair, 16).ok()?;
    }
    if remainder.is_empty() {
        Some(digest)
    } else {
        None
    }
}
