# `pqtrace` v1 JSONL

Status: implemented (P0 slice of the cross-repository TUI plan). This is an
internal trace-interchange format, not a published or certified protocol.

`pqtrace` is the shared event envelope used by host-side consoles and
monitors across the PQ repositories. It is a **presentation and transport**
view of trace data. Where a binary record exists (PQVerify checkpoints), the
binary form stays canonical for golden-vs-observed comparison; JSON is never
used to decide equality.

## 1. Line format

- One JSON object per line, encoded as UTF-8, terminated by `\n` (a final line
  without a terminator is accepted at end of input). `\r\n` is accepted on
  input.
- Blank lines (only whitespace) are ignored by consumers.
- A line is at most **4096 bytes excluding the line terminator**
  (`MAX_LINE_BYTES`). A consumer must reject a longer line and surface it as
  an error; it must not parse a prefix of it.
- Producers that would exceed the bound either refuse to emit the line (the
  `pqverify-trace` reference encoder returns `LineTooLong`) or truncate
  *string values inside `fields`* and set `fields.truncated` to `true`.
  Structural members (`v`, `ts`, `repo`, `source`, `stream`, `seq`, `level`,
  `kind`, `digest`) are never truncated. A consumer that sees
  `truncated: true` displays the event as incomplete.
- No comments, no multi-line values, no trailing commas.

## 2. Envelope members

| Member | Type | Required | Meaning |
| --- | --- | --- | --- |
| `v` | integer | yes | Protocol version. Only `1` is defined. |
| `ts` | integer | yes | Producer timestamp, microseconds since the Unix epoch. Informational; never used for ordering. |
| `repo` | string | yes | Producing repository, e.g. `pqverify`, `pqfoundry`, `pqfirmware`. Non-empty. |
| `source` | string | yes | Logical producer inside the repository, e.g. `golden`, `verilator`, `firmware`. Non-empty. |
| `stream` | string | yes | Stream (run/session) identifier. Sequence numbers are per `stream`. Non-empty. |
| `seq` | integer | yes | Per-stream sequence number, `u64`, starting at `0` and strictly increasing. |
| `level` | string | yes | One of `error`, `warn`, `info`, `debug`, `trace`. |
| `kind` | string | yes | Event kind. Open vocabulary; `checkpoint` is reserved (section 4). Non-empty. |
| `fields` | object | yes | Kind-specific payload. Keys are strings; values are JSON. |
| `digest` | string | no | Content digest of the event payload: lowercase hex, even length. Absent when not computed. |

Unknown top-level members are a protocol error in v1: a consumer rejects the
line rather than guessing. New members require a new `v`.

Canonical form (what the `no_std` encoder emits) has no whitespace and this
member order:

```text
{"v":1,"ts":0,"repo":"pqverify","source":"golden","stream":"run","seq":0,"level":"info","kind":"checkpoint","fields":{"stage":258,"sequence":50595078,"record_kind":7,"digest":"1011...2f"}}
```

The canonical-form decoder in `pqverify-trace` accepts exactly this order and
no string escapes. The host-side reader in `pqverify-cosim` accepts the same
member set through `serde_json` (any member order, escaped strings, nested
field values) and applies the same semantic validation.

## 3. Sequence numbers, gaps, and unknown kinds

- `seq` is scoped to (`stream`); independent streams restart at `0`.
- A consumer keeps the last accepted `seq` per stream and surfaces:
  - a **gap** when the new `seq` is greater than `last + 1` (report the
    expected and actual values),
  - a **regression** when the new `seq` is less than or equal to the last
    accepted value (duplicate or reordering).
- Neither condition is silently dropped: the anomaly is displayed (or
  counted in the summary) and the envelope that caused it is still delivered.
- `kind` is open vocabulary. A consumer must not discard an event because it
  does not recognise the kind; it labels it unknown and keeps it in the log.
  Only `checkpoint` has reserved semantics.

## 4. Checkpoint mapping

`kind: "checkpoint"` carries exactly the four fields of the existing 39-byte
`TraceRecord` from `pqverify-trace`:

| `TraceRecord` field | Wire bytes | JSON field | JSON type |
| --- | --- | --- | --- |
| `stage` (`u16`) | offsets 0..2, big-endian | `fields.stage` | integer `0..=65535` |
| `sequence` (`u32`) | offsets 2..6, big-endian | `fields.sequence` | integer `0..=4294967295` |
| `kind` (`u8`) | offset 6 | `fields.record_kind` | integer `0..=255` |
| `digest` (`[u8; 32]`) | offsets 7..39 | `fields.digest` | 64 lowercase hex characters |

`fields` contains exactly these four keys for a checkpoint event; the envelope
`digest` member is separate and optional. Decoding a checkpoint event must
reproduce the exact `TraceRecord`, and the canonical binary encoding remains
the comparison artifact: a mismatch is decided on the 39 bytes (digest
equality through the constant-time comparison), never on JSON text.

Checkpoint events are machine-generated, so they use the canonical member and
field order. The host reader maps the same four fields from its JSON model and
a cross-check test asserts both decoders agree on the golden fixture.

## 5. No-secrets rule

Traces are evidence, not storage. The following are **forbidden in any field
name at any depth of `fields`**, and their values must never be written:

- cryptographic keys, private keys, signing keys (`key`, `sk`, `private`);
- PUF/OTP contents (`puf`, `otp`);
- approvals and attestations (`approval`, `attestation`);
- DRBG state, seeds, nonces (`drbg`, `seed`, `nonce`);
- passwords, passphrases, PINs.

Field names are matched case-insensitively per token after splitting on
non-alphanumeric separators and camel-case boundaries, ignoring trailing
digits: `privateKey`, `drbg_state`, and `puf2` are all rejected; `monkey`,
`keyword`, and `digest` are not. The token list lives in
`pqverify_trace::SECRET_FIELD_NAMES` and is shared by the `no_std` codec and
the host reader.

Digests and counts are the intended substitute: hash or MAC the value, or
report its length, and put the digest in `fields` or the envelope `digest`.

**Redaction test rule:** every new field name emitted by a producer must be
run through `is_secret_field_name` (unit test or a fixture that the reader
must reject). The golden redaction fixture `testdata/pqtrace/secret.jsonl`
must always be rejected with `SecretFieldName` by both decoders; a test that
accepts it is a failure, not a tolerance.

## 6. Versioning and compatibility

- `v` identifies the envelope schema. Consumers reject unknown versions.
- Adding a member, changing a type, or changing checkpoint semantics requires
  `v` to increase.
- Producers may add new `kind` values and new `fields` keys without a version
  bump; consumers must tolerate both (unknown kinds are surfaced, unknown
  field keys are displayed).
- Within v1 the canonical form is frozen: the byte-level golden fixtures in
  `testdata/pqtrace/` are the compatibility test.

## 7. Implementation map

| Piece | Location |
| --- | --- |
| Canonical `no_std` encode/decode, checkpoint mapping, redaction predicate | `crates/pqverify-trace/src/pqtrace.rs` |
| Host-side JSONL reader (owned envelopes, gaps, redaction, checkpoint) | `crates/pqverify-cosim/src/pqtrace.rs` |
| Golden and redaction fixtures | `testdata/pqtrace/*.jsonl` |
| Console consumer | `crates/pqverify-console` (see `docs/console.md`) |

The split is deliberate: `pqverify-trace` is `no_std` and allocation-free, so
it handles the strict canonical form with borrowed slices and a fixed output
buffer. The host reader needs owned strings and arbitrary JSON field values,
so it uses `serde_json` in the `std` `pqverify-cosim` crate.

## 8. Non-goals

- No claim about ACVP, FIPS, or side-channel behaviour.
- No compression, framing beyond one-line-per-event, or transport.
- No secret material, ever, even if a producer is tempted to add it for
  debugging.
