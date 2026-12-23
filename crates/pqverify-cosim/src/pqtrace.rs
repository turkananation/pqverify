//! Host-side `pqtrace` v1 JSONL reader.
//!
//! The `no_std` codec in `pqverify-trace` handles the strict canonical form
//! used on device and in golden output. Hosts need to accept the same envelope
//! with arbitrary JSON field content, nested objects, and open-vocabulary
//! kinds, so this reader is built on `serde_json` (which needs allocation for
//! owned strings and maps) and reuses `pqverify-trace`'s checkpoint mapping
//! rules and secret-field-name predicate.
//!
//! The reader enforces the protocol rules that matter to a consumer:
//!
//! - one event per line, UTF-8, at most [`MAX_LINE_BYTES`] bytes;
//! - required members with the documented types, unknown members rejected;
//! - no secret field names at any depth of `fields`;
//! - `seq` gaps and regressions are surfaced as their own events;
//! - checkpoint events carry exactly the four canonical fields and map back
//!   to a 39-byte [`TraceRecord`].

use std::collections::HashMap;
use std::fmt;
use std::io::{self, BufRead};

use pqverify_trace::{Digest, Level, MAX_LINE_BYTES, TraceRecord, is_secret_field_name};
use serde_json::{Map, Value};

/// One validated `pqtrace` envelope with owned members.
#[derive(Clone, Debug, PartialEq)]
pub struct Envelope {
    ts: u64,
    repo: String,
    source: String,
    stream: String,
    seq: u64,
    level: Level,
    kind: String,
    fields: Map<String, Value>,
    digest: Option<String>,
    checkpoint: Option<TraceRecord>,
}

impl Envelope {
    /// Returns the protocol version (always 1 after validation).
    #[must_use]
    pub const fn version(&self) -> u8 {
        pqverify_trace::PTRACE_VERSION
    }

    /// Returns the producer timestamp.
    #[must_use]
    pub const fn ts(&self) -> u64 {
        self.ts
    }

    /// Returns the producing repository.
    #[must_use]
    pub fn repo(&self) -> &str {
        &self.repo
    }

    /// Returns the producing source within the repository.
    #[must_use]
    pub fn source(&self) -> &str {
        &self.source
    }

    /// Returns the stream identifier.
    #[must_use]
    pub fn stream(&self) -> &str {
        &self.stream
    }

    /// Returns the per-stream sequence number.
    #[must_use]
    pub const fn seq(&self) -> u64 {
        self.seq
    }

    /// Returns the event severity.
    #[must_use]
    pub const fn level(&self) -> Level {
        self.level
    }

    /// Returns the event kind.
    #[must_use]
    pub fn kind(&self) -> &str {
        &self.kind
    }

    /// Returns the validated field object.
    #[must_use]
    pub fn fields(&self) -> &Map<String, Value> {
        &self.fields
    }

    /// Returns the optional content digest.
    #[must_use]
    pub fn digest(&self) -> Option<&str> {
        self.digest.as_deref()
    }

    /// Returns the checkpoint record when the kind is `checkpoint`.
    #[must_use]
    pub const fn checkpoint(&self) -> Option<TraceRecord> {
        self.checkpoint
    }

    /// Returns `true` when this is a reserved checkpoint event.
    #[must_use]
    pub const fn is_checkpoint(&self) -> bool {
        self.checkpoint.is_some()
    }
}

/// Events produced by [`PqTraceReader::next_event`].
#[derive(Clone, Debug, PartialEq)]
pub enum PqTraceEvent {
    /// One validated envelope.
    Envelope(Envelope),
    /// A stream skipped one or more sequence numbers.
    SequenceGap {
        /// Stream whose sequence jumped.
        stream: String,
        /// Next expected sequence number.
        expected: u64,
        /// Sequence number actually observed.
        actual: u64,
    },
    /// A stream repeated or went backwards.
    SequenceRegression {
        /// Stream whose sequence regressed.
        stream: String,
        /// Last accepted sequence number.
        previous: u64,
        /// Sequence number actually observed.
        actual: u64,
    },
}

/// Errors from a `pqtrace` JSONL input.
#[derive(Debug)]
pub enum PqTraceFileError {
    /// The underlying reader failed (including invalid UTF-8).
    Io(io::Error),
    /// A line exceeded the protocol bound.
    LineTooLong {
        /// One-based line number.
        line: usize,
        /// Actual content length, excluding the terminator.
        length: usize,
    },
    /// The line was not a JSON object or carried unknown members.
    Malformed {
        /// One-based line number.
        line: usize,
        /// Human-readable reason.
        detail: String,
    },
    /// A required member was absent.
    MissingMember {
        /// One-based line number.
        line: usize,
        /// Member name.
        member: &'static str,
    },
    /// A member had the wrong type or an out-of-range value.
    InvalidMember {
        /// One-based line number.
        line: usize,
        /// Member name.
        member: &'static str,
    },
    /// A field name at some depth is forbidden.
    SecretFieldName {
        /// One-based line number.
        line: usize,
        /// Offending field name.
        name: String,
    },
}

impl fmt::Display for PqTraceFileError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "pqtrace I/O error: {error}"),
            Self::LineTooLong { line, length } => {
                write!(formatter, "pqtrace line {line} too long: {length} bytes")
            }
            Self::Malformed { line, detail } => {
                write!(formatter, "malformed pqtrace line {line}: {detail}")
            }
            Self::MissingMember { line, member } => {
                write!(formatter, "pqtrace line {line} missing member {member}")
            }
            Self::InvalidMember { line, member } => {
                write!(formatter, "pqtrace line {line} invalid member {member}")
            }
            Self::SecretFieldName { line, name } => {
                write!(formatter, "pqtrace line {line} secret field name: {name}")
            }
        }
    }
}

impl std::error::Error for PqTraceFileError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for PqTraceFileError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Line-oriented reader for `pqtrace` v1 JSONL.
#[derive(Debug)]
pub struct PqTraceReader<R> {
    reader: R,
    line: usize,
    last_seq: HashMap<String, u64>,
    pending: Option<PqTraceEvent>,
}

impl<R: BufRead> PqTraceReader<R> {
    /// Creates a reader over `reader`.
    #[must_use]
    pub fn new(reader: R) -> Self {
        Self {
            reader,
            line: 0,
            last_seq: HashMap::new(),
            pending: None,
        }
    }

    /// Returns the number of lines consumed so far.
    #[must_use]
    pub const fn line_number(&self) -> usize {
        self.line
    }

    /// Returns the next validated envelope or sequence anomaly.
    ///
    /// Blank lines are skipped. Sequence gaps are reported once, before the
    /// envelope that caused them.
    ///
    /// # Errors
    ///
    /// Returns [`PqTraceFileError`] on I/O failure, an over-long line, or a
    /// malformed envelope.
    pub fn next_event(&mut self) -> Result<Option<PqTraceEvent>, PqTraceFileError> {
        if let Some(event) = self.pending.take() {
            return Ok(Some(event));
        }
        loop {
            let mut line = String::new();
            let read = self.reader.read_line(&mut line)?;
            if read == 0 {
                return Ok(None);
            }
            self.line = self.line.saturating_add(1);
            let content = line.trim_end_matches(['\n', '\r']);
            if content.trim().is_empty() {
                continue;
            }
            if content.len() > MAX_LINE_BYTES {
                return Err(PqTraceFileError::LineTooLong {
                    line: self.line,
                    length: content.len(),
                });
            }
            let envelope = parse_envelope(content, self.line)?;
            if let Some(anomaly) = self.sequence_anomaly(&envelope) {
                self.pending = Some(PqTraceEvent::Envelope(envelope));
                return Ok(Some(anomaly));
            }
            return Ok(Some(PqTraceEvent::Envelope(envelope)));
        }
    }

    fn sequence_anomaly(&mut self, envelope: &Envelope) -> Option<PqTraceEvent> {
        let stream = envelope.stream.clone();
        let actual = envelope.seq;
        let previous = self.last_seq.insert(stream.clone(), actual);
        match previous {
            None if actual == 0 => None,
            None => Some(PqTraceEvent::SequenceGap {
                stream,
                expected: 0,
                actual,
            }),
            Some(previous) if actual == previous.saturating_add(1) => None,
            Some(previous) if actual > previous => Some(PqTraceEvent::SequenceGap {
                stream,
                expected: previous.saturating_add(1),
                actual,
            }),
            Some(previous) => Some(PqTraceEvent::SequenceRegression {
                stream,
                previous,
                actual,
            }),
        }
    }
}

fn parse_envelope(line: &str, number: usize) -> Result<Envelope, PqTraceFileError> {
    let value: Value = serde_json::from_str(line).map_err(|error| PqTraceFileError::Malformed {
        line: number,
        detail: error.to_string(),
    })?;
    let Value::Object(mut object) = value else {
        return Err(PqTraceFileError::Malformed {
            line: number,
            detail: "root is not an object".to_owned(),
        });
    };
    reject_unknown_members(&object, number)?;
    let version = take_u64(&mut object, "v", number)?;
    if version != u64::from(pqverify_trace::PTRACE_VERSION) {
        return Err(PqTraceFileError::InvalidMember {
            line: number,
            member: "v",
        });
    }
    let ts = take_u64(&mut object, "ts", number)?;
    let repo = take_string(&mut object, "repo", number)?;
    let source = take_string(&mut object, "source", number)?;
    let stream = take_string(&mut object, "stream", number)?;
    let seq = take_u64(&mut object, "seq", number)?;
    let level_text = take_string(&mut object, "level", number)?;
    let level = Level::parse(&level_text).ok_or(PqTraceFileError::InvalidMember {
        line: number,
        member: "level",
    })?;
    let kind = take_string(&mut object, "kind", number)?;
    let fields = take_fields(&mut object, number)?;
    if let Some(name) = find_secret_key(&Value::Object(fields.clone())) {
        return Err(PqTraceFileError::SecretFieldName { line: number, name });
    }
    let digest = take_digest(&mut object, number)?;
    if !object.is_empty() {
        return Err(PqTraceFileError::Malformed {
            line: number,
            detail: "duplicate or unconsumed members".to_owned(),
        });
    }
    let checkpoint = if kind == pqverify_trace::CHECKPOINT_KIND {
        Some(
            checkpoint_from_fields(&fields).map_err(|member| PqTraceFileError::InvalidMember {
                line: number,
                member,
            })?,
        )
    } else {
        None
    };
    Ok(Envelope {
        ts,
        repo,
        source,
        stream,
        seq,
        level,
        kind,
        fields,
        digest,
        checkpoint,
    })
}

fn reject_unknown_members(
    object: &Map<String, Value>,
    line: usize,
) -> Result<(), PqTraceFileError> {
    let allowed = [
        "v", "ts", "repo", "source", "stream", "seq", "level", "kind", "fields", "digest",
    ];
    if let Some(unknown) = object.keys().find(|key| !allowed.contains(&key.as_str())) {
        return Err(PqTraceFileError::Malformed {
            line,
            detail: format!("unknown member {unknown}"),
        });
    }
    Ok(())
}

fn take_fields(
    object: &mut Map<String, Value>,
    line: usize,
) -> Result<Map<String, Value>, PqTraceFileError> {
    match object.remove("fields") {
        Some(Value::Object(fields)) => Ok(fields),
        Some(_) => Err(PqTraceFileError::InvalidMember {
            line,
            member: "fields",
        }),
        None => Err(PqTraceFileError::MissingMember {
            line,
            member: "fields",
        }),
    }
}

fn take_digest(
    object: &mut Map<String, Value>,
    line: usize,
) -> Result<Option<String>, PqTraceFileError> {
    match object.remove("digest") {
        Some(Value::String(digest)) => {
            validate_digest(&digest).map_err(|()| PqTraceFileError::InvalidMember {
                line,
                member: "digest",
            })?;
            Ok(Some(digest))
        }
        Some(_) => Err(PqTraceFileError::InvalidMember {
            line,
            member: "digest",
        }),
        None => Ok(None),
    }
}

fn take_u64(
    object: &mut Map<String, Value>,
    member: &'static str,
    line: usize,
) -> Result<u64, PqTraceFileError> {
    match object.remove(member) {
        Some(Value::Number(number)) => number
            .as_u64()
            .ok_or(PqTraceFileError::InvalidMember { line, member }),
        Some(_) => Err(PqTraceFileError::InvalidMember { line, member }),
        None => Err(PqTraceFileError::MissingMember { line, member }),
    }
}

fn take_string(
    object: &mut Map<String, Value>,
    member: &'static str,
    line: usize,
) -> Result<String, PqTraceFileError> {
    match object.remove(member) {
        Some(Value::String(text)) if !text.is_empty() => Ok(text),
        Some(_) => Err(PqTraceFileError::InvalidMember { line, member }),
        None => Err(PqTraceFileError::MissingMember { line, member }),
    }
}

fn find_secret_key(value: &Value) -> Option<String> {
    match value {
        Value::Object(object) => {
            for (key, child) in object {
                if is_secret_field_name(key) {
                    return Some(key.clone());
                }
                if let Some(found) = find_secret_key(child) {
                    return Some(found);
                }
            }
            None
        }
        Value::Array(items) => items.iter().find_map(find_secret_key),
        _ => None,
    }
}

fn validate_digest(text: &str) -> Result<(), ()> {
    if text.is_empty()
        || !text.len().is_multiple_of(2)
        || !text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(());
    }
    Ok(())
}

fn checkpoint_from_fields(fields: &Map<String, Value>) -> Result<TraceRecord, &'static str> {
    if fields.len() != 4 {
        return Err("fields");
    }
    let stage = fields
        .get("stage")
        .and_then(Value::as_u64)
        .and_then(|value| u16::try_from(value).ok())
        .ok_or("stage")?;
    let sequence = fields
        .get("sequence")
        .and_then(Value::as_u64)
        .and_then(|value| u32::try_from(value).ok())
        .ok_or("sequence")?;
    let kind = fields
        .get("record_kind")
        .and_then(Value::as_u64)
        .and_then(|value| u8::try_from(value).ok())
        .ok_or("record_kind")?;
    let digest = fields
        .get("digest")
        .and_then(Value::as_str)
        .ok_or("digest")?;
    let mut bytes = [0_u8; 32];
    if digest.len() != 64 {
        return Err("digest");
    }
    let (pairs, remainder) = digest.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return Err("digest");
    }
    for (slot, pair) in bytes.iter_mut().zip(pairs) {
        if !pair
            .iter()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
        {
            return Err("digest");
        }
        let pair = std::str::from_utf8(pair).map_err(|_| "digest")?;
        *slot = u8::from_str_radix(pair, 16).map_err(|_| "digest")?;
    }
    Ok(TraceRecord::new(
        stage,
        sequence,
        kind,
        Digest::from_bytes(bytes),
    ))
}
