//! Piped (non-TTY) CLI tests: plain and JSON output, exit codes, and the
//! guarantee that no terminal escape sequences are written.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn fixture(name: &str) -> String {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata")
        .join(name)
        .display()
        .to_string()
}

fn run(args: &[String]) -> Result<Output, Box<dyn std::error::Error>> {
    Ok(Command::new(env!("CARGO_BIN_EXE_pqverify-console"))
        .args(args)
        .output()?)
}

/// Runs the binary with `input` written to its stdin by a producer thread,
/// modelling a live pipe or FIFO.
fn run_with_stdin(args: &[String], input: Vec<u8>) -> Result<Output, Box<dyn std::error::Error>> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_pqverify-console"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stdin = child.stdin.take().ok_or("child stdin is not piped")?;
    let producer = std::thread::spawn(move || -> std::io::Result<()> {
        stdin.write_all(&input)?;
        stdin.flush()
    });
    let output = child.wait_with_output()?;
    producer
        .join()
        .map_err(|_| "stdin producer panicked")?
        .map_err(|error| format!("stdin producer failed: {error}"))?;
    Ok(output)
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}

fn stdout(output: &Output) -> Result<String, Box<dyn std::error::Error>> {
    Ok(String::from_utf8(output.stdout.clone())?)
}

fn pair_args(observed: &str, extra: &[&str]) -> Vec<String> {
    let mut args = vec![
        "--golden".to_owned(),
        fixture("trace/golden.txt"),
        "--observed".to_owned(),
        fixture(&format!("trace/{observed}")),
    ];
    args.extend(strings(extra));
    args
}

fn assert_no_escapes(text: &str) {
    assert!(
        !text.contains('\u{1b}'),
        "terminal escape in headless output"
    );
}

#[test]
fn piped_stdout_defaults_to_plain() -> Result<(), Box<dyn std::error::Error>> {
    let output = run(&pair_args("observed_match.txt", &[]))?;
    let text = stdout(&output)?;
    assert_eq!(output.status.code(), Some(0), "stdout:\n{text}");
    assert_no_escapes(&text);
    assert!(
        text.contains("pqverify-console status=MATCH run=FINISHED"),
        "stdout:\n{text}"
    );
    assert!(
        text.contains("counters: pairs=3 matches=3 mismatches=0"),
        "stdout:\n{text}"
    );
    Ok(())
}

#[test]
fn plain_mismatch_exits_nonzero() -> Result<(), Box<dyn std::error::Error>> {
    let output = run(&pair_args("observed_mismatch.txt", &["--plain"]))?;
    let text = stdout(&output)?;
    assert_eq!(output.status.code(), Some(1));
    assert_no_escapes(&text);
    assert!(text.contains("status=MISMATCH"));
    assert!(text.contains("latch: pair=1 kind=digest"));
    assert!(text.contains("outcome=mismatch:digest"));
    assert!(text.contains("outcome=mismatch:kind"));
    Ok(())
}

#[test]
fn json_mode_is_the_export_document() -> Result<(), Box<dyn std::error::Error>> {
    let output = run(&pair_args("observed_mismatch.txt", &["--json"]))?;
    let text = stdout(&output)?;
    assert_eq!(output.status.code(), Some(1));
    assert_no_escapes(&text);
    let document: serde_json::Value = serde_json::from_str(&text)?;
    assert_eq!(
        document.get("format").and_then(|v| v.as_str()),
        Some("pqverify-console-export/1")
    );
    assert_eq!(
        document.get("status").and_then(|v| v.as_str()),
        Some("MISMATCH")
    );
    assert_eq!(
        document
            .pointer("/latch/index")
            .and_then(serde_json::Value::as_u64),
        Some(1)
    );
    assert_eq!(
        document
            .pointer("/counters/pairs")
            .and_then(serde_json::Value::as_u64),
        Some(3)
    );
    assert_eq!(
        document
            .get("rows")
            .and_then(serde_json::Value::as_array)
            .map(Vec::len),
        Some(3)
    );
    Ok(())
}

#[test]
fn trace_input_is_headless_safe() -> Result<(), Box<dyn std::error::Error>> {
    let args = vec![
        "--trace".to_owned(),
        fixture("pqtrace/checkpoint.jsonl"),
        "--plain".to_owned(),
    ];
    let output = run(&args)?;
    let text = stdout(&output)?;
    assert_eq!(output.status.code(), Some(0));
    assert_no_escapes(&text);
    assert!(text.contains("status=MATCH"));
    assert!(text.contains("records=1"));
    Ok(())
}

#[test]
fn malformed_trace_exits_nonzero() -> Result<(), Box<dyn std::error::Error>> {
    let args = vec![
        "--trace".to_owned(),
        fixture("pqtrace/secret.jsonl"),
        "--plain".to_owned(),
    ];
    let output = run(&args)?;
    let text = stdout(&output)?;
    assert_eq!(output.status.code(), Some(1));
    assert!(text.contains("status=ERROR"));
    assert!(text.contains("malformed=1"));
    Ok(())
}

#[test]
fn acvp_summary_is_reported() -> Result<(), Box<dyn std::error::Error>> {
    let args = vec![
        "--acvp".to_owned(),
        fixture("acvp/ml_kem_reference.json"),
        "--plain".to_owned(),
    ];
    let output = run(&args)?;
    let text = stdout(&output)?;
    assert_eq!(output.status.code(), Some(0));
    assert!(text.contains("acvp: file="));
    assert!(text.contains("algorithm=ML-KEM"));
    assert!(text.contains("fail=0"));
    Ok(())
}

#[test]
fn trace_streams_from_stdin_through_a_pipe() -> Result<(), Box<dyn std::error::Error>> {
    let script = std::fs::read(fixture("pqtrace/checkpoint.jsonl"))?;
    let args = strings(&["--trace", "-", "--plain", "--capacity", "1"]);
    let output = run_with_stdin(&args, script)?;
    let text = stdout(&output)?;
    assert_eq!(output.status.code(), Some(0), "stdout:\n{text}");
    assert_no_escapes(&text);
    assert!(text.contains("status=MATCH"), "stdout:\n{text}");
    assert!(text.contains("records=1"), "stdout:\n{text}");
    assert!(
        text.contains("trace=eof"),
        "source did not reach EOF:\n{text}"
    );
    Ok(())
}

#[test]
fn golden_streams_from_stdin_through_a_pipe() -> Result<(), Box<dyn std::error::Error>> {
    let script = std::fs::read(fixture("trace/golden.txt"))?;
    let args = vec![
        "--golden".to_owned(),
        "-".to_owned(),
        "--observed".to_owned(),
        fixture("trace/observed_match.txt"),
        "--plain".to_owned(),
        "--capacity".to_owned(),
        "1".to_owned(),
    ];
    let output = run_with_stdin(&args, script)?;
    let text = stdout(&output)?;
    assert_eq!(output.status.code(), Some(0), "stdout:\n{text}");
    assert!(text.contains("status=MATCH"), "stdout:\n{text}");
    assert!(text.contains("pairs=3 matches=3"), "stdout:\n{text}");
    Ok(())
}

#[test]
fn acvp_flag_is_repeatable_and_exported_per_file() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = vec!["--acvp".to_owned(), fixture("acvp/ml_kem_reference.json")];
    args.push("--acvp".to_owned());
    args.push(fixture("acvp/ml_dsa_reference.json"));
    args.push("--plain".to_owned());
    let output = run(&args)?;
    let text = stdout(&output)?;
    assert_eq!(output.status.code(), Some(0), "stdout:\n{text}");
    assert_eq!(text.matches("acvp: file=").count(), 2, "stdout:\n{text}");
    assert!(text.contains("algorithm=ML-KEM"), "stdout:\n{text}");
    assert!(text.contains("algorithm=ML-DSA"), "stdout:\n{text}");
    assert!(text.contains("acvp-totals: files=2"), "stdout:\n{text}");

    args.pop();
    args.push("--json".to_owned());
    let output = run(&args)?;
    let document: serde_json::Value = serde_json::from_str(&stdout(&output)?)?;
    assert_eq!(
        document
            .get("acvp")
            .and_then(|value| value.as_array())
            .map(Vec::len),
        Some(2)
    );
    assert_eq!(
        document
            .pointer("/acvp_totals/files")
            .and_then(serde_json::Value::as_u64),
        Some(2)
    );
    Ok(())
}

#[test]
fn usage_errors_exit_two() -> Result<(), Box<dyn std::error::Error>> {
    let cases = [
        vec!["--golden".to_owned(), fixture("trace/golden.txt")],
        strings(&["--unknown"]),
        strings(&["--plain", "--json"]),
        vec!["--capacity".to_owned(), "0".to_owned()],
        strings(&["--golden", "-", "--observed", "-"]),
        strings(&["--acvp", "-"]),
    ];
    for args in cases {
        let output = run(&args)?;
        assert_eq!(output.status.code(), Some(2), "args: {args:?}");
    }
    Ok(())
}

#[test]
fn help_is_available_without_a_terminal() -> Result<(), Box<dyn std::error::Error>> {
    let output = run(&strings(&["--help"]))?;
    let text = stdout(&output)?;
    assert_eq!(output.status.code(), Some(0));
    assert!(text.contains("USAGE:"));
    assert!(text.contains("--plain"));
    assert!(text.contains("Exit codes: 0 clean"));
    Ok(())
}

#[test]
fn export_path_flag_is_accepted() -> Result<(), Box<dyn std::error::Error>> {
    // In headless mode the export file is not written (there is no `e` key),
    // but the flag must parse and the run must stay clean.
    let path: PathBuf = std::env::temp_dir().join("pqverify-console-test-export.json");
    let mut args = pair_args("observed_match.txt", &["--plain"]);
    args.push("--export".to_owned());
    args.push(path.display().to_string());
    let output = run(&args)?;
    assert_eq!(output.status.code(), Some(0));
    Ok(())
}
