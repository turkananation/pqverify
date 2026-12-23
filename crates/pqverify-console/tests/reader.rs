//! Reader-thread integration: counters and the first mismatch survive the
//! bounded channel, and each source maps into the reducer.

use std::path::{Path, PathBuf};

use pqverify_console::{App, ReaderConfig, RunState, SourceState, spawn_reader};
use pqverify_trace::MismatchKind;

fn data(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata")
        .join(name)
}

fn collected(config: ReaderConfig, capacity: usize) -> App {
    let handle = spawn_reader(config, capacity);
    let mut app = App::new(capacity.max(16));
    while let Some(event) = handle.channel.pop() {
        app.apply(event);
    }
    app.merge_snapshot(&handle.shared.snapshot());
    let _ = handle.thread.join();
    app
}

fn pair_config(observed: &str) -> ReaderConfig {
    ReaderConfig {
        golden: Some(data("trace/golden.txt")),
        observed: Some(data(&format!("trace/{observed}"))),
        ..ReaderConfig::default()
    }
}

#[test]
fn matching_sources_finish_cleanly() {
    let app = collected(pair_config("observed_match.txt"), 16);
    assert_eq!(app.state(), RunState::Finished);
    assert_eq!(app.status_word(), "MATCH");
    assert_eq!(app.exit_code(), 0);
    assert_eq!(app.counters().pairs, 3);
    assert_eq!(app.counters().matches, 3);
    assert_eq!(app.counters().mismatches, 0);
    assert!(app.latch().is_none());
    assert!(app.transcript().is_some());
    assert_eq!(app.rows().len(), 3);
}

#[test]
fn mismatch_fixture_latches_only_the_first() -> Result<(), Box<dyn std::error::Error>> {
    let app = collected(pair_config("observed_mismatch.txt"), 16);
    assert_eq!(app.status_word(), "MISMATCH");
    assert_eq!(app.exit_code(), 1);
    assert_eq!(app.counters().pairs, 3);
    assert_eq!(app.counters().mismatches, 2);
    let Some(latch) = app.latch() else {
        return Err("expected a latched mismatch".into());
    };
    assert_eq!(latch.index, 1);
    assert_eq!(latch.kind, MismatchKind::Digest);
    let later = app.rows().iter().filter(|row| row.is_mismatch()).count();
    assert_eq!(later, 2);
    Ok(())
}

#[test]
fn length_mismatch_reports_the_extra_record() {
    let app = collected(pair_config("observed_short.txt"), 16);
    assert_eq!(app.status_word(), "MISMATCH");
    assert!(app.length().is_some());
    assert!(app.message().is_some_and(|text| text.contains("golden")));
}

#[test]
fn backpressure_never_loses_counters_or_the_first_mismatch() {
    // Capacity one forces the ring to drop rows while the reader runs ahead.
    let app = collected(pair_config("observed_mismatch.txt"), 1);
    assert_eq!(app.counters().pairs, 3);
    assert_eq!(app.counters().mismatches, 2);
    assert_eq!(app.latch().map(|latch| latch.index), Some(1));
    assert_eq!(app.status_word(), "MISMATCH");
}

#[test]
fn trace_file_maps_checkpoints_and_anomalies() -> Result<(), Box<dyn std::error::Error>> {
    let app = collected(
        ReaderConfig {
            trace: Some(data("pqtrace/mixed.jsonl")),
            ..ReaderConfig::default()
        },
        16,
    );
    assert_eq!(app.counters().records, 3);
    assert_eq!(app.counters().seq_gaps, 1);
    assert_eq!(app.counters().unknown_kinds, 2);
    assert_eq!(app.status_word(), "ERROR");
    assert_eq!(app.exit_code(), 1);
    let Some(row) = app.rows().first() else {
        return Err("expected a trace row".into());
    };
    assert!(row.golden.is_some());
    assert_eq!(row.label.as_deref(), Some("checkpoint"));
    Ok(())
}

#[test]
fn trace_fixture_is_clean() {
    let app = collected(
        ReaderConfig {
            trace: Some(data("pqtrace/checkpoint.jsonl")),
            ..ReaderConfig::default()
        },
        16,
    );
    assert_eq!(app.counters().records, 1);
    assert_eq!(app.counters().seq_gaps, 0);
    assert_eq!(app.status_word(), "MATCH");
    assert_eq!(app.exit_code(), 0);
}

#[test]
fn secret_fixture_marks_the_source_malformed() {
    let app = collected(
        ReaderConfig {
            trace: Some(data("pqtrace/secret.jsonl")),
            ..ReaderConfig::default()
        },
        16,
    );
    assert_eq!(app.counters().malformed, 1);
    assert_eq!(app.status_word(), "ERROR");
    assert_eq!(app.exit_code(), 1);
}

#[test]
fn acvp_file_produces_a_summary() -> Result<(), Box<dyn std::error::Error>> {
    let app = collected(
        ReaderConfig {
            acvp: Some(data("acvp/ml_kem_reference.json")),
            ..ReaderConfig::default()
        },
        16,
    );
    let Some(summary) = app.acvp() else {
        return Err("expected an ACVP summary".into());
    };
    assert!(summary.cases > 0);
    assert_eq!(summary.failed, 0);
    assert_eq!(summary.errors, 0);
    assert_eq!(app.status_word(), "MATCH");
    assert_eq!(app.exit_code(), 0);
    assert!(
        app.sources()
            .iter()
            .any(|source| source.name == "acvp" && source.state == SourceState::Eof)
    );
    Ok(())
}

#[test]
fn missing_files_fail_without_hanging() {
    let app = collected(
        ReaderConfig {
            golden: Some(data("trace/does_not_exist.txt")),
            observed: Some(data("trace/golden.txt")),
            ..ReaderConfig::default()
        },
        16,
    );
    assert_eq!(app.state(), RunState::Failed);
    assert_eq!(app.status_word(), "ERROR");
    assert_eq!(app.exit_code(), 1);
    assert!(
        app.message()
            .is_some_and(|text| text.contains("cannot open"))
    );
}
