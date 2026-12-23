//! Reader-thread integration: counters and the first mismatch survive the
//! bounded channel, and each source maps into the reducer.

use std::path::{Path, PathBuf};

use pqverify_console::{App, ReaderConfig, RunState, SourceState, acvp_totals, spawn_reader};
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
            acvp: vec![data("acvp/ml_kem_reference.json")],
            ..ReaderConfig::default()
        },
        16,
    );
    let Some(summary) = app.acvp_reports().first() else {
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

#[test]
fn multiple_acvp_files_keep_every_report_and_aggregate() {
    let app = collected(
        ReaderConfig {
            acvp: vec![
                data("acvp/ml_kem_reference.json"),
                data("acvp/ml_dsa_reference.json"),
            ],
            ..ReaderConfig::default()
        },
        16,
    );
    let reports = app.acvp_reports();
    assert_eq!(reports.len(), 2);
    assert_eq!(
        reports.first().map(|report| report.algorithm.as_str()),
        Some("ML-KEM")
    );
    assert_eq!(
        reports.get(1).map(|report| report.algorithm.as_str()),
        Some("ML-DSA")
    );
    let totals = acvp_totals(reports);
    assert_eq!(totals.files, 2);
    assert_eq!(
        totals.cases,
        reports.iter().map(|report| report.cases).sum::<usize>()
    );
    assert_eq!(totals.failed, 0);
    assert_eq!(totals.errors, 0);
    assert_eq!(app.status_word(), "MATCH");
    assert_eq!(app.exit_code(), 0);
    let source = app.sources().iter().find(|source| source.name == "acvp");
    assert!(source.is_some_and(|source| source.state == SourceState::Eof));
}

#[test]
fn an_unreadable_acvp_file_is_reported_without_losing_the_others() {
    let app = collected(
        ReaderConfig {
            acvp: vec![
                data("acvp/ml_kem_reference.json"),
                data("acvp/missing.json"),
            ],
            ..ReaderConfig::default()
        },
        16,
    );
    assert_eq!(app.acvp_reports().len(), 1);
    assert_eq!(app.status_word(), "ERROR");
    assert_eq!(app.exit_code(), 1);
    assert!(
        app.message()
            .is_some_and(|text| text.contains("ACVP error in"))
    );
}

#[cfg(unix)]
#[test]
fn fifo_golden_stream_is_read_incrementally() -> Result<(), Box<dyn std::error::Error>> {
    use std::fs;
    use std::io::Write as _;
    use std::process::Command;
    use std::time::{SystemTime, UNIX_EPOCH};

    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    let directory = std::env::temp_dir().join(format!(
        "pqverify-console-fifo-{}-{stamp}",
        std::process::id()
    ));
    fs::create_dir_all(&directory)?;
    let fifo = directory.join("golden.fifo");
    let status = Command::new("mkfifo").arg(&fifo).status()?;
    if !status.success() {
        fs::remove_dir_all(&directory)?;
        return Err("mkfifo failed".into());
    }

    let script = fs::read(data("trace/golden.txt"))?;
    let producer = std::thread::spawn({
        let fifo = fifo.clone();
        move || -> std::io::Result<()> {
            let mut writer = fs::OpenOptions::new().write(true).open(fifo)?;
            writer.write_all(&script)?;
            writer.flush()
        }
    });

    let app = collected(
        ReaderConfig {
            golden: Some(fifo),
            observed: Some(data("trace/observed_match.txt")),
            ..ReaderConfig::default()
        },
        16,
    );
    producer
        .join()
        .map_err(|_| "FIFO producer panicked")?
        .map_err(|error| format!("FIFO producer failed: {error}"))?;
    fs::remove_dir_all(&directory)?;

    assert_eq!(app.state(), RunState::Finished);
    assert_eq!(app.status_word(), "MATCH");
    assert_eq!(app.counters().pairs, 3);
    assert_eq!(app.counters().matches, 3);
    Ok(())
}

#[test]
fn shared_memory_trace_streams_through_the_console() -> Result<(), Box<dyn std::error::Error>> {
    use std::time::{SystemTime, UNIX_EPOCH};

    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    let path = std::env::temp_dir().join(format!(
        "pqverify-console-shm-{}-{stamp}",
        std::process::id()
    ));
    let content = std::fs::read(data("pqtrace/checkpoint.jsonl"))?;
    let mut writer = pqverify_cosim::SharedMemoryWriter::create(&path)?;
    writer.append(&content)?;
    writer.close()?;

    let scheme = PathBuf::from(format!("shm:{}", path.display()));
    let app = collected(
        ReaderConfig {
            trace: Some(scheme),
            ..ReaderConfig::default()
        },
        16,
    );
    std::fs::remove_file(&path)?;

    assert_eq!(app.counters().records, 1);
    assert_eq!(app.counters().seq_gaps, 0);
    assert_eq!(app.status_word(), "MATCH");
    Ok(())
}
