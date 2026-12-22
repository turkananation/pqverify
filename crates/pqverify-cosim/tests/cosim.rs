//! Synthetic-trace tests for the Verilator reader and the comparison driver.

use std::io::Cursor;

use pqverify_cosim::{
    LengthMismatch, MalformedReason, SliceTrace, TraceFileError, TraceSource, VerilatorTraceReader,
    compare_sources,
};
use pqverify_trace::{Digest, MismatchKind, TraceRecord};

fn record(stage: u16, sequence: u32, kind: u8, seed: u8) -> TraceRecord {
    TraceRecord::new(stage, sequence, kind, Digest::from_bytes([seed; 32]))
}

fn hex_digest(record: &TraceRecord) -> String {
    record
        .digest()
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn line(record: &TraceRecord) -> String {
    format!(
        "{:04x} {:08x} {:02x} {}\n",
        record.stage(),
        record.sequence(),
        record.kind(),
        hex_digest(record)
    )
}

fn trace_text(records: &[TraceRecord]) -> String {
    records.iter().map(line).collect()
}

#[test]
fn matching_sources_report_success() -> Result<(), Box<dyn std::error::Error>> {
    let records = [record(1, 2, 3, 0x11), record(4, 5, 6, 0x22)];
    let mut golden = SliceTrace::new(&records);
    let mut observed = VerilatorTraceReader::new(Cursor::new(format!(
        "# synthetic trace\n\n{}",
        trace_text(&records)
    )));

    let report = compare_sources(&mut golden, &mut observed)?;
    assert!(report.is_match());
    assert_eq!(report.compared(), 2);
    assert_eq!(report.first_mismatch(), None);
    assert_eq!(report.length_mismatch(), None);
    Ok(())
}

#[test]
fn mismatch_latches_the_first_differing_record() -> Result<(), Box<dyn std::error::Error>> {
    let golden_records = [
        record(1, 1, 1, 0x10),
        record(2, 2, 2, 0x20),
        record(3, 3, 3, 0x30),
    ];
    let observed_records = [
        record(1, 1, 1, 0x10),
        record(2, 2, 9, 0x20),
        record(3, 3, 9, 0x30),
    ];
    let mut golden = SliceTrace::new(&golden_records);
    let mut observed = VerilatorTraceReader::new(Cursor::new(trace_text(&observed_records)));

    let report = compare_sources(&mut golden, &mut observed)?;
    assert!(!report.is_match());
    assert_eq!(report.compared(), 3);
    let Some(mismatch) = report.first_mismatch() else {
        return Err("expected a mismatch".into());
    };
    assert_eq!(mismatch.index(), 1);
    assert_eq!(mismatch.kind(), MismatchKind::Kind);
    assert_eq!(Some(mismatch.expected()), golden_records.get(1).copied());
    assert_eq!(Some(mismatch.observed()), observed_records.get(1).copied());
    Ok(())
}

#[test]
fn malformed_lines_report_line_and_reason() {
    let cases = [
        ("0102 03040506 07\n", MalformedReason::MissingFields),
        (
            "0102 03040506 07 00000000000000000000000000000000000000000000000000000000000000ff extra\n",
            MalformedReason::ExtraFields,
        ),
        (
            "10002 03040506 07 00000000000000000000000000000000000000000000000000000000000000ff\n",
            MalformedReason::InvalidStage,
        ),
        (
            "0102 100000003 07 00000000000000000000000000000000000000000000000000000000000000ff\n",
            MalformedReason::InvalidSequence,
        ),
        (
            "0102 03040506 107 00000000000000000000000000000000000000000000000000000000000000ff\n",
            MalformedReason::InvalidKind,
        ),
        ("0102 03040506 07 00ff\n", MalformedReason::InvalidDigest),
    ];
    for (text, reason) in cases {
        let mut reader = VerilatorTraceReader::new(Cursor::new(text));
        assert!(matches!(
            reader.next_record(),
            Err(TraceFileError::Malformed { line: 1, reason: actual }) if actual == reason
        ));
    }
}

#[test]
fn malformed_line_number_counts_skipped_lines() {
    let text = "# header\n\n0102 03040506 07 zz\n";
    let mut reader = VerilatorTraceReader::new(Cursor::new(text));
    assert!(matches!(
        reader.next_record(),
        Err(TraceFileError::Malformed {
            line: 3,
            reason: MalformedReason::InvalidDigest
        })
    ));
}

#[test]
fn comments_and_blank_lines_are_skipped() -> Result<(), Box<dyn std::error::Error>> {
    let record = record(7, 8, 9, 0xAB);
    let text = format!(
        "# leading comment\n\n   \n{}# trailing comment\n",
        line(&record)
    );
    let mut reader = VerilatorTraceReader::new(Cursor::new(text));
    assert_eq!(reader.next_record()?, Some(record));
    assert_eq!(reader.next_record()?, None);
    assert_eq!(reader.line_number(), 5);
    Ok(())
}

#[test]
fn length_mismatch_reports_the_unpaired_record() -> Result<(), Box<dyn std::error::Error>> {
    let golden_records = [record(1, 1, 1, 0x01), record(2, 2, 2, 0x02)];
    let observed_records = [record(1, 1, 1, 0x01)];

    let mut golden = SliceTrace::new(&golden_records);
    let mut observed = VerilatorTraceReader::new(Cursor::new(trace_text(&observed_records)));
    let report = compare_sources(&mut golden, &mut observed)?;
    assert_eq!(
        report.length_mismatch(),
        Some(LengthMismatch::GoldenExtra {
            index: 1,
            record: record(2, 2, 2, 0x02),
        })
    );
    assert!(!report.is_match());

    let mut golden = SliceTrace::new(&observed_records);
    let mut observed = VerilatorTraceReader::new(Cursor::new(trace_text(&golden_records)));
    let report = compare_sources(&mut golden, &mut observed)?;
    assert_eq!(
        report.length_mismatch(),
        Some(LengthMismatch::ObservedExtra {
            index: 1,
            record: record(2, 2, 2, 0x02),
        })
    );
    Ok(())
}

#[test]
fn io_errors_are_reported() {
    let mut reader = VerilatorTraceReader::new(Cursor::new([0xFF_u8, b'\n']));
    assert!(matches!(reader.next_record(), Err(TraceFileError::Io(_))));
}

#[test]
fn report_display_summarizes_matches_and_mismatches() -> Result<(), Box<dyn std::error::Error>> {
    let records = [record(1, 1, 1, 0x01)];
    let mut golden = SliceTrace::new(&records);
    let mut observed = VerilatorTraceReader::new(Cursor::new(trace_text(&records)));
    let report = compare_sources(&mut golden, &mut observed)?;
    assert!(format!("{report}").contains("1 record(s) matched"));
    Ok(())
}
