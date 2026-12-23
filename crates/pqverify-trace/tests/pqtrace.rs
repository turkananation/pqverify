//! Golden-fixture and rejection tests for the `pqtrace` v1 envelope codec.
//!
//! The fixtures under `testdata/pqtrace` are the canonical known answers; the
//! expected checkpoint line was written independently (Python `json`) rather
//! than produced by this crate.

use std::path::Path;

use pqverify_trace::{
    CheckpointEvent, Digest, Level, MAX_LINE_BYTES, PqTraceError, SECRET_FIELD_NAMES, TraceRecord,
    decode_checkpoint, decode_checkpoint_fields, decode_envelope, fields_contain_secret_names,
    is_secret_field_name,
};

fn fixture(name: &str) -> Result<String, Box<dyn std::error::Error>> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/pqtrace")
        .join(name);
    Ok(std::fs::read_to_string(path)?)
}

fn fixture_line(name: &str, index: usize) -> Result<String, Box<dyn std::error::Error>> {
    let text = fixture(name)?;
    text.lines()
        .nth(index)
        .map(str::to_owned)
        .ok_or_else(|| format!("fixture {name} has no line {index}").into())
}

fn record_a() -> TraceRecord {
    let mut digest = [0_u8; 32];
    for (slot, value) in digest.iter_mut().zip(0x10_u8..=0x2F) {
        *slot = value;
    }
    TraceRecord::new(0x0102, 0x0304_0506, 0x07, Digest::from_bytes(digest))
}

fn encode_checkpoint(event: &CheckpointEvent<'_>) -> Result<String, Box<dyn std::error::Error>> {
    let mut buffer = [0_u8; MAX_LINE_BYTES];
    let length = event.encode(&mut buffer)?;
    let line = buffer.get(..length).ok_or("encoded length out of range")?;
    Ok(std::str::from_utf8(line)?.to_owned())
}

#[test]
fn checkpoint_encoding_matches_golden_fixture() -> Result<(), Box<dyn std::error::Error>> {
    let expected = fixture_line("checkpoint.jsonl", 0)?;
    let event = CheckpointEvent::new(0, "pqverify", "golden", "run", 0, Level::Info, record_a());
    assert_eq!(encode_checkpoint(&event)?, expected);
    assert_eq!(event.record(), record_a());
    Ok(())
}

#[test]
fn checkpoint_decoding_matches_golden_fixture() -> Result<(), Box<dyn std::error::Error>> {
    let line = fixture_line("checkpoint.jsonl", 0)?;
    assert_eq!(decode_checkpoint(&line)?, record_a());
    Ok(())
}

#[test]
fn envelope_decode_exposes_every_member() -> Result<(), Box<dyn std::error::Error>> {
    let line = fixture_line("checkpoint.jsonl", 0)?;
    let envelope = decode_envelope(&line)?;
    assert_eq!(envelope.version(), 1);
    assert_eq!(envelope.ts(), 0);
    assert_eq!(envelope.repo(), "pqverify");
    assert_eq!(envelope.source(), "golden");
    assert_eq!(envelope.stream(), "run");
    assert_eq!(envelope.seq(), 0);
    assert_eq!(envelope.level(), Level::Info);
    assert_eq!(envelope.kind(), "checkpoint");
    assert_eq!(envelope.digest(), None);
    assert!(envelope.fields().starts_with("{\"stage\":258"));
    Ok(())
}

#[test]
fn envelope_with_digest_round_trips() -> Result<(), Box<dyn std::error::Error>> {
    let line = fixture_line("mixed.jsonl", 2)?;
    let envelope = decode_envelope(&line)?;
    assert_eq!(envelope.level(), Level::Info);
    assert_eq!(envelope.kind(), "vendor.custom");
    assert_eq!(
        envelope.digest(),
        Some("abababababababababababababababababababababababababababababababab")
    );
    let mut buffer = [0_u8; MAX_LINE_BYTES];
    let length = envelope.encode(&mut buffer)?;
    let encoded = buffer.get(..length).ok_or("encoded length out of range")?;
    assert_eq!(std::str::from_utf8(encoded)?, line);
    Ok(())
}

#[test]
fn secret_fixture_is_rejected() -> Result<(), Box<dyn std::error::Error>> {
    let line = fixture_line("secret.jsonl", 0)?;
    assert_eq!(decode_envelope(&line), Err(PqTraceError::SecretFieldName));
    assert!(fields_contain_secret_names(
        "{\"outer\":{\"privateKey\":\"00\"}}"
    ));
    Ok(())
}

#[test]
fn oversized_line_is_rejected() {
    let line = "a".repeat(MAX_LINE_BYTES + 1);
    assert_eq!(
        decode_envelope(&line),
        Err(PqTraceError::LineTooLong {
            length: MAX_LINE_BYTES + 1
        })
    );
    assert_eq!(MAX_LINE_BYTES, 4096);
}

#[test]
fn non_canonical_lines_are_rejected() -> Result<(), Box<dyn std::error::Error>> {
    let line = fixture_line("checkpoint.jsonl", 0)?;

    let missing_v = line.get(1..).ok_or("fixture too short")?;
    assert!(matches!(
        decode_envelope(missing_v),
        Err(PqTraceError::MissingMember { member: "v" })
    ));

    let wrong_version = line.replacen("\"v\":1", "\"v\":2", 1);
    assert_eq!(
        decode_envelope(&wrong_version),
        Err(PqTraceError::InvalidMember { member: "v" })
    );

    let missing_ts = line.replacen(",\"ts\":0", "", 1);
    assert!(matches!(
        decode_envelope(&missing_ts),
        Err(PqTraceError::MissingMember { member: "ts" })
    ));

    let empty_repo = line.replacen("\"repo\":\"pqverify\"", "\"repo\":\"\"", 1);
    assert_eq!(
        decode_envelope(&empty_repo),
        Err(PqTraceError::InvalidMember { member: "repo" })
    );

    let bad_level = line.replacen("\"info\"", "\"loud\"", 1);
    assert_eq!(
        decode_envelope(&bad_level),
        Err(PqTraceError::InvalidMember { member: "level" })
    );

    let trailing = format!("{line}x");
    assert_eq!(decode_envelope(&trailing), Err(PqTraceError::TrailingBytes));

    let truncated = line.get(..line.len() - 1).ok_or("fixture too short")?;
    assert_eq!(decode_envelope(truncated), Err(PqTraceError::Truncated));
    Ok(())
}

#[test]
fn malformed_checkpoint_fields_are_rejected() -> Result<(), Box<dyn std::error::Error>> {
    let line = fixture_line("checkpoint.jsonl", 0)?;

    let uppercase_digest = line.replace("10111213", "1011121A");
    assert_eq!(
        decode_checkpoint(&uppercase_digest),
        Err(PqTraceError::InvalidMember { member: "digest" })
    );

    let out_of_range_stage = line.replace("\"stage\":258", "\"stage\":70000");
    assert_eq!(
        decode_checkpoint(&out_of_range_stage),
        Err(PqTraceError::InvalidMember { member: "stage" })
    );

    let reordered = line.replace(
        "\"stage\":258,\"sequence\":50595078",
        "\"sequence\":50595078,\"stage\":258",
    );
    assert!(matches!(
        decode_checkpoint(&reordered),
        Err(PqTraceError::MissingMember { member: "stage" })
    ));

    let short_digest = line.replace(
        "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
        "1011",
    );
    assert_eq!(
        decode_checkpoint(&short_digest),
        Err(PqTraceError::InvalidMember { member: "digest" })
    );

    let wrong_kind = line.replace("\"kind\":\"checkpoint\"", "\"kind\":\"status\"");
    assert_eq!(
        decode_checkpoint(&wrong_kind),
        Err(PqTraceError::InvalidMember { member: "kind" })
    );
    Ok(())
}

#[test]
fn checkpoint_fields_decode_directly() -> Result<(), Box<dyn std::error::Error>> {
    let fields = "{\"stage\":258,\"sequence\":50595078,\"record_kind\":7,\"digest\":\"101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f\"}";
    assert_eq!(decode_checkpoint_fields(fields)?, record_a());
    Ok(())
}

#[test]
fn encode_rejects_invalid_members_and_short_buffers() -> Result<(), Box<dyn std::error::Error>> {
    let event = CheckpointEvent::new(0, "pq\"verify", "golden", "run", 0, Level::Info, record_a());
    let mut buffer = [0_u8; MAX_LINE_BYTES];
    assert_eq!(
        event.encode(&mut buffer),
        Err(PqTraceError::InvalidMember { member: "repo" })
    );

    let event = CheckpointEvent::new(0, "pqverify", "golden", "run", 0, Level::Info, record_a());
    let mut small = [0_u8; 16];
    assert_eq!(
        event.encode(&mut small),
        Err(PqTraceError::LineTooLong { length: 16 })
    );
    Ok(())
}

#[test]
fn secret_field_names_are_classified() {
    for name in SECRET_FIELD_NAMES {
        assert!(is_secret_field_name(name), "expected {name} to be secret");
    }
    for name in [
        "privateKey",
        "drbg_state",
        "puf2",
        "attestations",
        "signingSeed",
        "otp_contents",
        "approver",
    ] {
        if name == "approver" {
            assert!(!is_secret_field_name(name));
        } else {
            assert!(is_secret_field_name(name), "expected {name} to be secret");
        }
    }
    for name in ["monkey", "keyword", "digest", "stage", "sequence", "count"] {
        assert!(!is_secret_field_name(name), "expected {name} to be public");
    }
    assert!(fields_contain_secret_names(
        "{\"a\":{\"b\":[{\"seed\":1}]}}"
    ));
    assert!(!fields_contain_secret_names(
        "{\"stage\":1,\"digest\":\"00\",\"note\":\"seed\"}"
    ));
}
