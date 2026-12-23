//! Line-oriented and JSON renderers for non-TTY or forced-headless runs.
//!
//! Both renderers read the same [`App`] state as the TUI, so there is one
//! source of truth. `--plain` emits stable `key: value` lines; `--json` emits
//! the export document.

use serde_json::{Value, json};

use crate::app::{App, transcript_word};
use crate::model::{
    AcvpSummary, Row, SourceState, acvp_totals, digest_text, length_label, mismatch_label,
    record_text,
};
use pqverify_trace::TraceRecord;

/// Renders the state as line-oriented text.
#[must_use]
pub fn render_plain(app: &App) -> String {
    let counters = app.counters();
    let mut lines = vec![
        format!(
            "pqverify-console status={} run={}",
            app.status_word(),
            app.run_word()
        ),
        format!(
            "sources: {}",
            app.sources()
                .iter()
                .map(|source| format!("{}={}", source.name, source.state.label()))
                .collect::<Vec<_>>()
                .join(" ")
        ),
        format!(
            "counters: pairs={} matches={} mismatches={} records={} malformed={} dropped={} gaps={} regressions={} unknown={}",
            counters.pairs,
            counters.matches,
            counters.mismatches,
            counters.records,
            counters.malformed,
            counters.dropped_rows,
            counters.seq_gaps,
            counters.seq_regressions,
            counters.unknown_kinds
        ),
        format!("transcript: {}", transcript_word(app.transcript())),
        format!(
            "filter: {} selected: {}",
            app.filter().label(),
            app.selected()
                .map_or_else(|| "-".to_owned(), |value| value.to_string())
        ),
        "lockstep:".to_owned(),
    ];
    if app.rows().is_empty() {
        lines.push("  (no rows)".to_owned());
    }
    for row in app.rows() {
        lines.push(format!("  {}", plain_row(row)));
    }
    match app.latch() {
        Some(latch) => lines.push(format!(
            "latch: pair={} kind={} golden=[{}] observed=[{}]",
            latch.index,
            mismatch_label(latch.kind),
            record_text(&latch.expected),
            record_text(&latch.observed)
        )),
        None => lines.push("latch: none".to_owned()),
    }
    match app.length() {
        Some(length) => lines.push(format!("length: {}", length_label(&length))),
        None => lines.push("length: none".to_owned()),
    }
    let reports = app.acvp_reports();
    if reports.is_empty() {
        lines.push("acvp: none".to_owned());
    } else {
        for summary in reports {
            lines.push(format!(
                "acvp: file={} algorithm={} groups={} cases={} pass={} fail={} unsupported={} errors={}",
                summary.file,
                summary.algorithm,
                summary.groups,
                summary.cases,
                summary.passed,
                summary.failed,
                summary.unsupported,
                summary.errors
            ));
        }
        let totals = acvp_totals(reports);
        lines.push(format!(
            "acvp-totals: files={} groups={} cases={} pass={} fail={} unsupported={} errors={}",
            totals.files,
            totals.groups,
            totals.cases,
            totals.passed,
            totals.failed,
            totals.unsupported,
            totals.errors
        ));
    }
    lines.push(format!("message: {}", app.message().unwrap_or("none")));
    lines.push(format!("export: {}", app.last_export().unwrap_or("none")));
    lines.join("\n")
}

fn plain_row(row: &Row) -> String {
    let golden = row.golden.map_or_else(|| "-".to_owned(), short);
    let observed = row.observed.map_or_else(|| "-".to_owned(), short);
    format!(
        "{} stage={} seq={} kind={} outcome={} label={} golden={} observed={}",
        row.index,
        optional(row.stage()),
        optional(row.sequence()),
        optional(row.record_kind()),
        row.outcome.label(),
        row.label.as_deref().unwrap_or("-"),
        golden,
        observed
    )
}

fn optional<T: ToString>(value: Option<T>) -> String {
    value.map_or_else(|| "-".to_owned(), |value| value.to_string())
}

fn short(record: TraceRecord) -> String {
    let digest = digest_text(&record.digest());
    let prefix: String = digest.chars().take(8).collect();
    format!(
        "stage:{} seq:{} kind:{} digest:{}..",
        record.stage(),
        record.sequence(),
        record.kind(),
        prefix
    )
}

/// Returns the JSON value for one record.
#[must_use]
pub fn record_value(record: &TraceRecord) -> Value {
    json!({
        "stage": record.stage(),
        "sequence": record.sequence(),
        "kind": record.kind(),
        "digest": digest_text(&record.digest()),
    })
}

fn acvp_export(reports: &[AcvpSummary]) -> (Vec<Value>, Value) {
    let files: Vec<Value> = reports
        .iter()
        .map(|summary| {
            json!({
                "file": summary.file,
                "algorithm": summary.algorithm,
                "groups": summary.groups,
                "cases": summary.cases,
                "passed": summary.passed,
                "failed": summary.failed,
                "unsupported": summary.unsupported,
                "errors": summary.errors,
            })
        })
        .collect();
    let totals = acvp_totals(reports);
    let aggregate = if files.is_empty() {
        Value::Null
    } else {
        json!({
            "files": totals.files,
            "groups": totals.groups,
            "cases": totals.cases,
            "passed": totals.passed,
            "failed": totals.failed,
            "unsupported": totals.unsupported,
            "errors": totals.errors,
        })
    };
    (files, aggregate)
}

/// Renders the state as the export JSON document.
///
/// # Errors
///
/// Returns the `serde_json` error if a value cannot be serialized (it always
/// can for this document, but the error is not swallowed).
pub fn render_json(app: &App) -> Result<String, serde_json::Error> {
    let counters = app.counters();
    let rows: Vec<Value> = app
        .rows()
        .iter()
        .map(|row| {
            json!({
                "index": row.index,
                "stage": row.stage(),
                "sequence": row.sequence(),
                "record_kind": row.record_kind(),
                "outcome": row.outcome.label(),
                "label": row.label,
                "golden": row.golden.as_ref().map(record_value),
                "observed": row.observed.as_ref().map(record_value),
            })
        })
        .collect();
    let sources: Vec<Value> = app
        .sources()
        .iter()
        .map(|source| match &source.state {
            SourceState::Error(message) => json!({
                "name": source.name,
                "records": source.records,
                "malformed": source.malformed,
                "state": "error",
                "error": message,
            }),
            other => json!({
                "name": source.name,
                "records": source.records,
                "malformed": source.malformed,
                "state": other.label(),
            }),
        })
        .collect();
    let latch = app.latch().map(|latch| {
        json!({
            "index": latch.index,
            "kind": mismatch_label(latch.kind),
            "golden": record_value(&latch.expected),
            "observed": record_value(&latch.observed),
        })
    });
    let (acvp, acvp_totals) = acvp_export(app.acvp_reports());
    let document = json!({
        "format": "pqverify-console-export/1",
        "status": app.status_word(),
        "run": app.run_word(),
        "counters": {
            "pairs": counters.pairs,
            "matches": counters.matches,
            "mismatches": counters.mismatches,
            "records": counters.records,
            "malformed": counters.malformed,
            "dropped_rows": counters.dropped_rows,
            "seq_gaps": counters.seq_gaps,
            "seq_regressions": counters.seq_regressions,
            "unknown_kinds": counters.unknown_kinds,
        },
        "transcript": app.transcript().map(|digest| digest_text(&digest)),
        "filter": app.filter().label(),
        "selected": app.selected(),
        "latch": latch,
        "length": app.length().map(|length| length_label(&length)),
        "sources": sources,
        "acvp": acvp,
        "acvp_totals": acvp_totals,
        "rows": rows,
    });
    serde_json::to_string_pretty(&document)
}
