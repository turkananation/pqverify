//! Fixture, rejection, and property tests for the host-side `pqtrace` reader.

use std::io::Cursor;
use std::path::Path;

use pqverify_cosim::{PqTraceEvent, PqTraceFileError, PqTraceReader};
use pqverify_trace::{Digest, Level, TraceRecord, decode_checkpoint};

fn fixture(name: &str) -> Result<String, Box<dyn std::error::Error>> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/pqtrace")
        .join(name);
    Ok(std::fs::read_to_string(path)?)
}

fn fixture_line(name: &str, index: usize) -> Result<String, Box<dyn std::error::Error>> {
    fixture(name)?
        .lines()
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

fn next(
    reader: &mut PqTraceReader<Cursor<String>>,
) -> Result<PqTraceEvent, Box<dyn std::error::Error>> {
    reader
        .next_event()?
        .ok_or_else(|| "expected one event".into())
}

#[test]
fn checkpoint_fixture_maps_to_record() -> Result<(), Box<dyn std::error::Error>> {
    let mut reader = PqTraceReader::new(Cursor::new(fixture("checkpoint.jsonl")?));
    let PqTraceEvent::Envelope(envelope) = next(&mut reader)? else {
        return Err("expected an envelope".into());
    };
    assert_eq!(envelope.version(), 1);
    assert_eq!(envelope.ts(), 0);
    assert_eq!(envelope.repo(), "pqverify");
    assert_eq!(envelope.source(), "golden");
    assert_eq!(envelope.stream(), "run");
    assert_eq!(envelope.seq(), 0);
    assert_eq!(envelope.level(), Level::Info);
    assert_eq!(envelope.kind(), "checkpoint");
    assert_eq!(envelope.digest(), None);
    assert!(envelope.is_checkpoint());
    assert_eq!(envelope.checkpoint(), Some(record_a()));
    assert_eq!(reader.next_event()?, None);
    Ok(())
}

#[test]
fn checkpoint_mapping_agrees_with_no_std_codec() -> Result<(), Box<dyn std::error::Error>> {
    let line = fixture_line("checkpoint.jsonl", 0)?;
    let canonical = decode_checkpoint(&line)?;
    let mut reader = PqTraceReader::new(Cursor::new(line));
    let PqTraceEvent::Envelope(envelope) = next(&mut reader)? else {
        return Err("expected an envelope".into());
    };
    assert_eq!(envelope.checkpoint(), Some(canonical));
    assert_eq!(canonical, record_a());
    Ok(())
}

#[test]
fn mixed_fixture_surfaces_gap_and_unknown_kind() -> Result<(), Box<dyn std::error::Error>> {
    let mut reader = PqTraceReader::new(Cursor::new(fixture("mixed.jsonl")?));
    let first = next(&mut reader)?;
    assert!(matches!(first, PqTraceEvent::Envelope(ref envelope) if envelope.seq() == 0));
    let second = next(&mut reader)?;
    assert!(matches!(second, PqTraceEvent::Envelope(ref envelope) if envelope.seq() == 1));
    let gap = next(&mut reader)?;
    assert!(matches!(
        gap,
        PqTraceEvent::SequenceGap {
            ref stream,
            expected: 2,
            actual: 4
        } if stream == "run"
    ));
    let unknown = next(&mut reader)?;
    let PqTraceEvent::Envelope(envelope) = unknown else {
        return Err("expected an envelope".into());
    };
    assert_eq!(envelope.kind(), "vendor.custom");
    assert!(!envelope.is_checkpoint());
    assert_eq!(
        envelope.digest(),
        Some("abababababababababababababababababababababababababababababababab")
    );
    assert_eq!(reader.next_event()?, None);
    Ok(())
}

#[test]
fn sequence_regression_is_surfaced() -> Result<(), Box<dyn std::error::Error>> {
    let line = |seq: u64| {
        format!(
            "{{\"v\":1,\"ts\":0,\"repo\":\"r\",\"source\":\"s\",\"stream\":\"t\",\"seq\":{seq},\"level\":\"info\",\"kind\":\"status\",\"fields\":{{}}}}"
        )
    };
    let text = format!("{}\n{}\n", line(5), line(5));
    let mut reader = PqTraceReader::new(Cursor::new(text));
    assert!(matches!(
        next(&mut reader)?,
        PqTraceEvent::SequenceGap {
            expected: 0,
            actual: 5,
            ..
        }
    ));
    assert!(matches!(next(&mut reader)?, PqTraceEvent::Envelope(_)));
    assert!(matches!(
        next(&mut reader)?,
        PqTraceEvent::SequenceRegression {
            previous: 5,
            actual: 5,
            ..
        }
    ));
    Ok(())
}

#[test]
fn secret_fixture_is_rejected() -> Result<(), Box<dyn std::error::Error>> {
    let mut reader = PqTraceReader::new(Cursor::new(fixture("secret.jsonl")?));
    assert!(matches!(
        reader.next_event(),
        Err(PqTraceFileError::SecretFieldName { name, .. }) if name == "privateKey"
    ));
    Ok(())
}

#[test]
fn oversized_line_is_rejected() -> Result<(), Box<dyn std::error::Error>> {
    let mut text = String::from(
        "{\"v\":1,\"ts\":0,\"repo\":\"r\",\"source\":\"s\",\"stream\":\"t\",\"seq\":0,\"level\":\"info\",\"kind\":\"k\",\"fields\":{\"x\":\"",
    );
    text.push_str(&"a".repeat(pqverify_trace::MAX_LINE_BYTES));
    text.push_str("\"}}");
    let mut reader = PqTraceReader::new(Cursor::new(text));
    assert!(matches!(
        reader.next_event(),
        Err(PqTraceFileError::LineTooLong { length, .. }) if length > pqverify_trace::MAX_LINE_BYTES
    ));
    Ok(())
}

#[test]
fn malformed_members_are_rejected() -> Result<(), Box<dyn std::error::Error>> {
    let cases = [
        "not json".to_owned(),
        "[]".to_owned(),
        "{\"v\":1}".to_owned(),
        "{\"v\":2,\"ts\":0,\"repo\":\"r\",\"source\":\"s\",\"stream\":\"t\",\"seq\":0,\"level\":\"info\",\"kind\":\"k\",\"fields\":{}}".to_owned(),
        "{\"v\":1,\"ts\":0,\"repo\":\"r\",\"source\":\"s\",\"stream\":\"t\",\"seq\":0,\"level\":\"loud\",\"kind\":\"k\",\"fields\":{}}".to_owned(),
        "{\"v\":1,\"ts\":0,\"repo\":\"r\",\"source\":\"s\",\"stream\":\"t\",\"seq\":0,\"level\":\"info\",\"kind\":\"k\",\"fields\":{},\"extra\":1}".to_owned(),
        "{\"v\":1,\"ts\":0,\"repo\":\"r\",\"source\":\"s\",\"stream\":\"t\",\"seq\":0,\"level\":\"info\",\"kind\":\"k\",\"fields\":[]}".to_owned(),
        "{\"v\":1,\"ts\":0,\"repo\":\"r\",\"source\":\"s\",\"stream\":\"t\",\"seq\":0,\"level\":\"info\",\"kind\":\"k\",\"fields\":{},\"digest\":\"ABC\"}".to_owned(),
    ];
    for text in cases {
        let mut reader = PqTraceReader::new(Cursor::new(text.clone()));
        assert!(reader.next_event().is_err(), "expected rejection of {text}");
    }
    Ok(())
}

#[test]
fn malformed_checkpoint_fields_are_rejected() -> Result<(), Box<dyn std::error::Error>> {
    let base = fixture_line("checkpoint.jsonl", 0)?;
    let cases = [
        base.replace("\"stage\":258,", ""),
        base.replace("\"stage\":258", "\"stage\":70000"),
        base.replace("\"record_kind\":7", "\"record_kind\":999"),
        base.replace(
            "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
            "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2A",
        ),
        base.replace("\"record_kind\":7,", ""),
    ];
    for text in cases {
        let mut reader = PqTraceReader::new(Cursor::new(text.clone()));
        assert!(
            matches!(
                reader.next_event(),
                Err(PqTraceFileError::InvalidMember { .. })
            ),
            "expected invalid member for {text}"
        );
    }
    Ok(())
}

#[test]
fn blank_lines_are_skipped_and_line_numbers_are_one_based() -> Result<(), Box<dyn std::error::Error>>
{
    let text = format!("\n \n{}", fixture("checkpoint.jsonl")?);
    let mut reader = PqTraceReader::new(Cursor::new(text));
    assert!(matches!(next(&mut reader)?, PqTraceEvent::Envelope(_)));
    assert_eq!(reader.line_number(), 3);
    Ok(())
}

#[test]
fn io_errors_are_reported() {
    let mut reader = PqTraceReader::new(Cursor::new([0xFF_u8, b'\n']));
    assert!(matches!(reader.next_event(), Err(PqTraceFileError::Io(_))));
}

#[test]
fn every_error_renders_a_non_empty_message() -> Result<(), Box<dyn std::error::Error>> {
    let mut reader = PqTraceReader::new(Cursor::new(fixture("secret.jsonl")?));
    let error = reader
        .next_event()
        .err()
        .ok_or("expected a secret-field error")?;
    let text = error.to_string();
    assert!(text.contains("secret field name"));
    Ok(())
}

/// Deterministic xorshift used to mutate fixtures without a dependency.
struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        let mut value = self.0;
        value ^= value << 13;
        value ^= value >> 7;
        value ^= value << 17;
        self.0 = value;
        value
    }
}

#[test]
fn mutated_fixture_lines_never_panic() -> Result<(), Box<dyn std::error::Error>> {
    let base = fixture_line("mixed.jsonl", 2)?;
    let alphabet: Vec<char> = "{}[]\",:0123456789abcdefXYZ \\".chars().collect();
    let alphabet_len = u64::try_from(alphabet.len())?;
    let mut rng = XorShift(0x9E37_79B9_7F4A_7C15);
    for _ in 0..2000 {
        let mut line: String = base.clone();
        let mutations = rng.next() % 4;
        for _ in 0..mutations {
            let len = line.len();
            if len == 0 {
                break;
            }
            let position = usize::try_from(rng.next() % u64::try_from(len)?)?;
            let Some(replacement_index) = rng.next().checked_rem(alphabet_len) else {
                break;
            };
            let Some(replacement) = alphabet.get(usize::try_from(replacement_index)?) else {
                break;
            };
            if let Some((head, tail)) = line.split_at_checked(position)
                && let Some((offset, ch)) = tail.char_indices().next()
            {
                let after = tail.get(offset + ch.len_utf8()..).unwrap_or("");
                line = format!("{head}{replacement}{after}");
            }
        }
        let mut reader = PqTraceReader::new(Cursor::new(line.clone()));
        if let Ok(Some(PqTraceEvent::Envelope(envelope))) = reader.next_event() {
            assert!(!envelope.kind().is_empty());
            if envelope.is_checkpoint() {
                assert_eq!(envelope.kind(), "checkpoint");
                assert!(envelope.checkpoint().is_some());
            }
        }
    }
    Ok(())
}
