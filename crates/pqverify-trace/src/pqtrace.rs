//! `pqtrace` v1 JSONL envelope, checkpoint mapping, and field-name redaction.
//!
//! One event is one JSON object per line, in canonical form:
//!
//! ```text
//! {"v":1,"ts":0,"repo":"pqverify","source":"golden","stream":"run","seq":0,
//!  "level":"info","kind":"checkpoint",
//!  "fields":{"stage":258,"sequence":50595078,"record_kind":7,"digest":"00.."}}
//! ```
//!
//! (The canonical form is a single line with no spaces.) The full specification
//! lives in `docs/pqtrace.md`. This module is `no_std` and allocation-free: it
//! encodes a [`CheckpointEvent`] or a raw [`Envelope`] into a caller-provided
//! buffer, decodes one canonical envelope line into borrowed slices, and
//! decodes a checkpoint's fields back into the canonical 39-byte
//! [`TraceRecord`].
//!
//! Hosts that need to accept arbitrary JSON (unknown keys, nested field
//! objects) use the `serde_json` reader in `pqverify-cosim` instead; this
//! module deliberately implements the strict canonical form only.

use core::fmt::{self, Write as _};

use pqverify_core::Digest;

use crate::record::TraceRecord;

/// The only supported `pqtrace` protocol version.
pub const PTRACE_VERSION: u8 = 1;
/// Maximum line length in bytes, excluding the line terminator.
pub const MAX_LINE_BYTES: usize = 4096;
/// Reserved event kind carrying a canonical [`TraceRecord`] checkpoint.
pub const CHECKPOINT_KIND: &str = "checkpoint";

/// Field-name tokens whose presence is a redaction violation.
///
/// Names are matched per token after splitting on separators and camel-case
/// boundaries, case-insensitively, with trailing digits ignored, so
/// `privateKey`, `drbg_state`, and `puf2` are all rejected.
pub const SECRET_FIELD_NAMES: &[&str] = &[
    "approval",
    "approvals",
    "attestation",
    "attestations",
    "drbg",
    "key",
    "keys",
    "nonce",
    "nonces",
    "otp",
    "passphrase",
    "password",
    "pin",
    "private",
    "puf",
    "secret",
    "secrets",
    "seed",
    "seeds",
    "sk",
];

/// Severity of one `pqtrace` event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Level {
    /// A failure that stops the run.
    Error,
    /// A recoverable anomaly.
    Warn,
    /// Normal progress.
    Info,
    /// Diagnostic detail.
    Debug,
    /// Fine-grained detail.
    Trace,
}

impl Level {
    /// Returns the canonical lowercase label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }

    /// Parses a canonical level label.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "error" => Some(Self::Error),
            "warn" => Some(Self::Warn),
            "info" => Some(Self::Info),
            "debug" => Some(Self::Debug),
            "trace" => Some(Self::Trace),
            _ => None,
        }
    }
}

/// Errors returned by `pqtrace` encoding, decoding, and redaction checks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PqTraceError {
    /// The line exceeds [`MAX_LINE_BYTES`].
    LineTooLong {
        /// Actual line length in bytes.
        length: usize,
    },
    /// A required envelope member is missing or out of order.
    MissingMember {
        /// Member name.
        member: &'static str,
    },
    /// A member value is malformed or out of range.
    InvalidMember {
        /// Member name.
        member: &'static str,
    },
    /// Input ended inside a value.
    Truncated,
    /// Bytes remain after the closing brace.
    TrailingBytes,
    /// A field name matches [`SECRET_FIELD_NAMES`].
    SecretFieldName,
}

impl fmt::Display for PqTraceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LineTooLong { length } => {
                write!(formatter, "pqtrace line too long: {length} bytes")
            }
            Self::MissingMember { member } => write!(formatter, "missing pqtrace member: {member}"),
            Self::InvalidMember { member } => write!(formatter, "invalid pqtrace member: {member}"),
            Self::Truncated => formatter.write_str("truncated pqtrace line"),
            Self::TrailingBytes => formatter.write_str("trailing bytes after pqtrace object"),
            Self::SecretFieldName => formatter.write_str("secret field name in pqtrace fields"),
        }
    }
}

impl core::error::Error for PqTraceError {}

/// One decoded canonical envelope line with borrowed values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Envelope<'a> {
    ts: u64,
    repo: &'a str,
    source: &'a str,
    stream: &'a str,
    seq: u64,
    level: Level,
    kind: &'a str,
    fields: &'a str,
    digest: Option<&'a str>,
}

impl<'a> Envelope<'a> {
    /// Returns the protocol version (always [`PTRACE_VERSION`]).
    #[must_use]
    pub const fn version(&self) -> u8 {
        PTRACE_VERSION
    }

    /// Returns the producer timestamp.
    #[must_use]
    pub const fn ts(&self) -> u64 {
        self.ts
    }

    /// Returns the producing repository.
    #[must_use]
    pub const fn repo(&self) -> &'a str {
        self.repo
    }

    /// Returns the producing source within the repository.
    #[must_use]
    pub const fn source(&self) -> &'a str {
        self.source
    }

    /// Returns the stream identifier.
    #[must_use]
    pub const fn stream(&self) -> &'a str {
        self.stream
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
    pub const fn kind(&self) -> &'a str {
        self.kind
    }

    /// Returns the raw `fields` JSON object, braces included.
    #[must_use]
    pub const fn fields(&self) -> &'a str {
        self.fields
    }

    /// Returns the optional content digest.
    #[must_use]
    pub const fn digest(&self) -> Option<&'a str> {
        self.digest
    }

    /// Encodes the envelope in canonical form into `out`.
    ///
    /// # Errors
    ///
    /// Returns [`PqTraceError::InvalidMember`] when a string member is empty
    /// or contains a quote, backslash, or control character, when `fields` is
    /// not a brace-delimited object, or when `digest` is not lowercase hex of
    /// even length; [`PqTraceError::SecretFieldName`] when a `fields` key
    /// matches [`SECRET_FIELD_NAMES`]; and [`PqTraceError::LineTooLong`] when
    /// `out` is too small.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, PqTraceError> {
        validate_text(self.repo, "repo")?;
        validate_text(self.source, "source")?;
        validate_text(self.stream, "stream")?;
        validate_text(self.kind, "kind")?;
        if let Some(digest) = self.digest {
            validate_digest_text(digest)?;
        }
        if !is_object(self.fields) {
            return Err(PqTraceError::InvalidMember { member: "fields" });
        }
        if fields_contain_secret_names(self.fields) {
            return Err(PqTraceError::SecretFieldName);
        }
        let capacity = out.len();
        let mut writer = LineWriter::new(out);
        write_envelope(&mut writer, self)
            .map_err(|_| PqTraceError::LineTooLong { length: capacity })?;
        Ok(writer.len())
    }
}

/// One checkpoint event ready to be encoded as a `pqtrace` line.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CheckpointEvent<'a> {
    ts: u64,
    repo: &'a str,
    source: &'a str,
    stream: &'a str,
    seq: u64,
    level: Level,
    record: TraceRecord,
}

impl<'a> CheckpointEvent<'a> {
    /// Creates a checkpoint event.
    #[must_use]
    pub const fn new(
        ts: u64,
        repo: &'a str,
        source: &'a str,
        stream: &'a str,
        seq: u64,
        level: Level,
        record: TraceRecord,
    ) -> Self {
        Self {
            ts,
            repo,
            source,
            stream,
            seq,
            level,
            record,
        }
    }

    /// Returns the canonical record carried by this event.
    #[must_use]
    pub const fn record(&self) -> TraceRecord {
        self.record
    }

    /// Encodes the checkpoint in canonical form into `out`.
    ///
    /// # Errors
    ///
    /// Same conditions as [`Envelope::encode`]; the generated `fields` object
    /// never contains a secret field name.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, PqTraceError> {
        let mut fields = [0_u8; CHECKPOINT_FIELDS_BYTES];
        let fields_len = encode_checkpoint_fields(&self.record, &mut fields)?;
        let fields = core::str::from_utf8(fields.get(..fields_len).ok_or(PqTraceError::Truncated)?)
            .map_err(|_| PqTraceError::InvalidMember { member: "fields" })?;
        let envelope = Envelope {
            ts: self.ts,
            repo: self.repo,
            source: self.source,
            stream: self.stream,
            seq: self.seq,
            level: self.level,
            kind: CHECKPOINT_KIND,
            fields,
            digest: None,
        };
        envelope.encode(out)
    }
}

/// Decodes one canonical envelope line.
///
/// # Errors
///
/// Returns [`PqTraceError::LineTooLong`] past [`MAX_LINE_BYTES`],
/// [`PqTraceError::MissingMember`] for a missing or reordered member,
/// [`PqTraceError::InvalidMember`] for a malformed value,
/// [`PqTraceError::Truncated`] for an unterminated value,
/// [`PqTraceError::TrailingBytes`] after the closing brace, and
/// [`PqTraceError::SecretFieldName`] when a `fields` key is forbidden.
pub fn decode_envelope(line: &str) -> Result<Envelope<'_>, PqTraceError> {
    check_line(line)?;
    let rest = expect(line, "{\"v\":", "v")?;
    let (version, rest) = parse_u64(rest)?;
    if version != u64::from(PTRACE_VERSION) {
        return Err(PqTraceError::InvalidMember { member: "v" });
    }
    let rest = expect(rest, ",\"ts\":", "ts")?;
    let (ts, rest) = parse_u64(rest)?;
    let rest = expect(rest, ",\"repo\":", "repo")?;
    let (repo, rest) = parse_string(rest)?;
    let rest = expect(rest, ",\"source\":", "source")?;
    let (source, rest) = parse_string(rest)?;
    let rest = expect(rest, ",\"stream\":", "stream")?;
    let (stream, rest) = parse_string(rest)?;
    let rest = expect(rest, ",\"seq\":", "seq")?;
    let (seq, rest) = parse_u64(rest)?;
    let rest = expect(rest, ",\"level\":", "level")?;
    let (level, rest) = parse_string(rest)?;
    let level = Level::parse(level).ok_or(PqTraceError::InvalidMember { member: "level" })?;
    let rest = expect(rest, ",\"kind\":", "kind")?;
    let (kind, rest) = parse_string(rest)?;
    for (value, member) in [
        (repo, "repo"),
        (source, "source"),
        (stream, "stream"),
        (kind, "kind"),
    ] {
        if value.is_empty() {
            return Err(PqTraceError::InvalidMember { member });
        }
    }
    let rest = expect(rest, ",\"fields\":", "fields")?;
    let (fields, rest) = take_object(rest)?;
    if fields_contain_secret_names(fields) {
        return Err(PqTraceError::SecretFieldName);
    }
    let (digest, rest) = match rest.strip_prefix(",\"digest\":") {
        Some(rest) => {
            let (digest, rest) = parse_string(rest)?;
            validate_digest_text(digest)?;
            (Some(digest), rest)
        }
        None => (None, rest),
    };
    let rest = rest.strip_prefix('}').ok_or(PqTraceError::Truncated)?;
    if !rest.is_empty() {
        return Err(PqTraceError::TrailingBytes);
    }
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
    })
}

/// Decodes one canonical checkpoint envelope line into its record.
///
/// # Errors
///
/// Returns the [`decode_envelope`] errors, plus
/// [`PqTraceError::InvalidMember`] when the kind is not
/// [`CHECKPOINT_KIND`] or the checkpoint fields are malformed.
pub fn decode_checkpoint(line: &str) -> Result<TraceRecord, PqTraceError> {
    let envelope = decode_envelope(line)?;
    if envelope.kind != CHECKPOINT_KIND {
        return Err(PqTraceError::InvalidMember { member: "kind" });
    }
    decode_checkpoint_fields(envelope.fields)
}

/// Decodes a canonical checkpoint `fields` object into a record.
///
/// The accepted form is exactly
/// `{"stage":N,"sequence":N,"record_kind":N,"digest":"<64 lowercase hex>"}`.
///
/// # Errors
///
/// Returns [`PqTraceError::MissingMember`] when a member is missing or out of
/// order, [`PqTraceError::InvalidMember`] when a value is out of range or not
/// canonical, and [`PqTraceError::Truncated`] on unterminated input.
pub fn decode_checkpoint_fields(fields: &str) -> Result<TraceRecord, PqTraceError> {
    let rest = expect(fields, "{\"stage\":", "stage")?;
    let (stage, rest) = parse_u64(rest)?;
    let stage =
        u16::try_from(stage).map_err(|_| PqTraceError::InvalidMember { member: "stage" })?;
    let rest = expect(rest, ",\"sequence\":", "sequence")?;
    let (sequence, rest) = parse_u64(rest)?;
    let sequence =
        u32::try_from(sequence).map_err(|_| PqTraceError::InvalidMember { member: "sequence" })?;
    let rest = expect(rest, ",\"record_kind\":", "record_kind")?;
    let (kind, rest) = parse_u64(rest)?;
    let kind = u8::try_from(kind).map_err(|_| PqTraceError::InvalidMember {
        member: "record_kind",
    })?;
    let rest = expect(rest, ",\"digest\":", "digest")?;
    let (digest, rest) = parse_hex_digest(rest)?;
    let rest = rest.strip_prefix('}').ok_or(PqTraceError::Truncated)?;
    if !rest.is_empty() {
        return Err(PqTraceError::TrailingBytes);
    }
    Ok(TraceRecord::new(
        stage,
        sequence,
        kind,
        Digest::from_bytes(digest),
    ))
}

/// Returns `true` when `name` is a forbidden secret field name.
///
/// The name is split on non-alphanumeric characters and camel-case
/// boundaries; each token is compared case-insensitively with trailing
/// digits removed against [`SECRET_FIELD_NAMES`].
#[must_use]
pub fn is_secret_field_name(name: &str) -> bool {
    let mut start = 0;
    let mut previous: Option<char> = None;
    for (index, ch) in name.char_indices() {
        if let Some(prev) = previous {
            let boundary = is_token_boundary(prev, ch);
            if boundary && index > start {
                if let Some(token) = name.get(start..index)
                    && token_is_secret(token)
                {
                    return true;
                }
                start = index;
            }
        }
        if !ch.is_ascii_alphanumeric() {
            start = index + ch.len_utf8();
            previous = None;
            continue;
        }
        previous = Some(ch);
    }
    name.get(start..).is_some_and(token_is_secret)
}

/// Returns `true` when any object key in `fields` is a secret field name.
///
/// Every JSON string immediately followed by `:` is treated as a key; escaped
/// keys are rejected conservatively. The object is not otherwise validated.
#[must_use]
pub fn fields_contain_secret_names(fields: &str) -> bool {
    let mut in_string = false;
    let mut escaped = false;
    let mut start = 0;
    for (index, ch) in fields.char_indices() {
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
                let Some((key, rest)) = fields
                    .get(start..index)
                    .and_then(|key| fields.get(index + 1..).map(|rest| (key, rest)))
                else {
                    return true;
                };
                if rest.trim_start().starts_with(':')
                    && (key.contains('\\') || is_secret_field_name(key))
                {
                    return true;
                }
            }
            continue;
        }
        if ch == '"' {
            in_string = true;
            start = index + 1;
        }
    }
    false
}

/// Maximum encoded checkpoint fields length: 4 keys plus 64 hex characters.
const CHECKPOINT_FIELDS_BYTES: usize = 160;

fn encode_checkpoint_fields(record: &TraceRecord, out: &mut [u8]) -> Result<usize, PqTraceError> {
    let capacity = out.len();
    let mut writer = LineWriter::new(out);
    let written = write_checkpoint_fields(&mut writer, record)
        .map_err(|_| PqTraceError::LineTooLong { length: capacity });
    written.map(|()| writer.len())
}

fn write_checkpoint_fields(writer: &mut LineWriter<'_>, record: &TraceRecord) -> fmt::Result {
    write!(
        writer,
        "{{\"stage\":{},\"sequence\":{},\"record_kind\":{},\"digest\":\"",
        record.stage(),
        record.sequence(),
        record.kind()
    )?;
    for byte in record.digest().as_bytes() {
        write!(writer, "{byte:02x}")?;
    }
    writer.write_str("\"}")
}

fn write_envelope(writer: &mut LineWriter<'_>, envelope: &Envelope<'_>) -> fmt::Result {
    write!(
        writer,
        "{{\"v\":{},\"ts\":{},\"repo\":\"{}\",\"source\":\"{}\",\"stream\":\"{}\",\"seq\":{},\"level\":\"{}\",\"kind\":\"{}\",\"fields\":{}",
        PTRACE_VERSION,
        envelope.ts,
        envelope.repo,
        envelope.source,
        envelope.stream,
        envelope.seq,
        envelope.level.as_str(),
        envelope.kind,
        envelope.fields,
    )?;
    if let Some(digest) = envelope.digest {
        write!(writer, ",\"digest\":\"{digest}\"")?;
    }
    writer.write_str("}")
}

fn check_line(line: &str) -> Result<(), PqTraceError> {
    if line.len() > MAX_LINE_BYTES {
        return Err(PqTraceError::LineTooLong { length: line.len() });
    }
    if line.contains('\n') || line.contains('\r') {
        return Err(PqTraceError::TrailingBytes);
    }
    Ok(())
}

fn expect<'a>(
    input: &'a str,
    prefix: &'static str,
    member: &'static str,
) -> Result<&'a str, PqTraceError> {
    input
        .strip_prefix(prefix)
        .ok_or(PqTraceError::MissingMember { member })
}

fn validate_text(text: &str, member: &'static str) -> Result<(), PqTraceError> {
    if text.is_empty()
        || text
            .chars()
            .any(|ch| ch == '"' || ch == '\\' || ch.is_control())
    {
        return Err(PqTraceError::InvalidMember { member });
    }
    Ok(())
}

fn validate_digest_text(text: &str) -> Result<(), PqTraceError> {
    if text.is_empty()
        || !text.len().is_multiple_of(2)
        || !text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(PqTraceError::InvalidMember { member: "digest" });
    }
    Ok(())
}

fn is_object(fields: &str) -> bool {
    fields.starts_with('{') && fields.ends_with('}')
}

fn parse_u64(input: &str) -> Result<(u64, &str), PqTraceError> {
    let end = input
        .find(|ch: char| !ch.is_ascii_digit())
        .unwrap_or(input.len());
    let (digits, rest) = input.split_at_checked(end).ok_or(PqTraceError::Truncated)?;
    if digits.is_empty() || (digits.len() > 1 && digits.starts_with('0')) {
        return Err(PqTraceError::InvalidMember { member: "number" });
    }
    let value = digits
        .parse::<u64>()
        .map_err(|_| PqTraceError::InvalidMember { member: "number" })?;
    Ok((value, rest))
}

fn parse_string(input: &str) -> Result<(&str, &str), PqTraceError> {
    let rest = input.strip_prefix('"').ok_or(PqTraceError::Truncated)?;
    for (index, ch) in rest.char_indices() {
        match ch {
            '"' => {
                let (value, quoted_tail) = rest
                    .split_at_checked(index)
                    .ok_or(PqTraceError::Truncated)?;
                let tail = quoted_tail
                    .strip_prefix('"')
                    .ok_or(PqTraceError::Truncated)?;
                return Ok((value, tail));
            }
            '\\' => return Err(PqTraceError::InvalidMember { member: "string" }),
            ch if ch.is_control() => {
                return Err(PqTraceError::InvalidMember { member: "string" });
            }
            _ => {}
        }
    }
    Err(PqTraceError::Truncated)
}

fn take_object(input: &str) -> Result<(&str, &str), PqTraceError> {
    let mut chars = input.char_indices();
    let Some((_, '{')) = chars.next() else {
        return Err(PqTraceError::InvalidMember { member: "fields" });
    };
    let mut depth = 1_usize;
    let mut in_string = false;
    let mut escaped = false;
    for (index, ch) in chars {
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        match ch {
            '"' => in_string = true,
            '{' => depth = depth.saturating_add(1),
            '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    let end = index + ch.len_utf8();
                    let (object, rest) =
                        input.split_at_checked(end).ok_or(PqTraceError::Truncated)?;
                    return Ok((object, rest));
                }
            }
            _ => {}
        }
    }
    Err(PqTraceError::Truncated)
}

fn parse_hex_digest(input: &str) -> Result<([u8; 32], &str), PqTraceError> {
    let quoted = input
        .strip_prefix('"')
        .ok_or(PqTraceError::InvalidMember { member: "digest" })?;
    let end = quoted
        .find('"')
        .ok_or(PqTraceError::InvalidMember { member: "digest" })?;
    let (text, tail) = quoted
        .split_at_checked(end)
        .ok_or(PqTraceError::InvalidMember { member: "digest" })?;
    let tail = tail
        .strip_prefix('"')
        .ok_or(PqTraceError::InvalidMember { member: "digest" })?;
    if text.len() != 64 {
        return Err(PqTraceError::InvalidMember { member: "digest" });
    }
    let mut digest = [0_u8; 32];
    let (pairs, remainder) = text.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(PqTraceError::InvalidMember { member: "digest" });
    }
    for (slot, pair) in digest.iter_mut().zip(pairs) {
        if !pair
            .iter()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
        {
            return Err(PqTraceError::InvalidMember { member: "digest" });
        }
        let pair = core::str::from_utf8(pair)
            .map_err(|_| PqTraceError::InvalidMember { member: "digest" })?;
        *slot = u8::from_str_radix(pair, 16)
            .map_err(|_| PqTraceError::InvalidMember { member: "digest" })?;
    }
    Ok((digest, tail))
}

fn is_token_boundary(previous: char, current: char) -> bool {
    !current.is_ascii_alphanumeric()
        || (previous.is_ascii_lowercase() && current.is_ascii_uppercase())
}

fn token_is_secret(token: &str) -> bool {
    let trimmed = token.trim_end_matches(|ch: char| ch.is_ascii_digit());
    !trimmed.is_empty()
        && SECRET_FIELD_NAMES
            .iter()
            .any(|secret| trimmed.eq_ignore_ascii_case(secret))
}

/// Fixed-capacity UTF-8 line writer.
struct LineWriter<'a> {
    out: &'a mut [u8],
    len: usize,
}

impl<'a> LineWriter<'a> {
    const fn new(out: &'a mut [u8]) -> Self {
        Self { out, len: 0 }
    }

    const fn len(&self) -> usize {
        self.len
    }
}

impl fmt::Write for LineWriter<'_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let remaining = self.out.get_mut(self.len..).ok_or(fmt::Error)?;
        let target = remaining.get_mut(..text.len()).ok_or(fmt::Error)?;
        for (slot, byte) in target.iter_mut().zip(text.as_bytes()) {
            *slot = *byte;
        }
        self.len = self.len.saturating_add(text.len());
        Ok(())
    }
}
