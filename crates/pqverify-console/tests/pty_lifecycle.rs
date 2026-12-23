//! PTY lifecycle tests, gated on `/dev/ptmx` and `script(1)`.
//!
//! The parent runs a command under a real pseudo-terminal via `script` and
//! inspects what was written to it. Two properties are covered:
//!
//! - quitting the console leaves the alternate screen (`CSI ?1049l`) and
//!   exits cleanly;
//! - a panic inside the TUI restores the terminal in the panic hook before
//!   unwinding: raw mode is off afterwards and the alternate screen was left.
//!
//! The panic probe is an ignored test in this same binary; the parent
//! re-invokes the test binary under the PTY with `--exact ... --ignored`.

use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const ENTER_ALT_SCREEN: &str = "\u{1b}[?1049h";
const LEAVE_ALT_SCREEN: &str = "\u{1b}[?1049l";

fn pty_available() -> bool {
    Path::new("/dev/ptmx").exists()
        && Command::new("script")
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
}

fn shell_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

fn script_command(command: &str) -> Command {
    let mut process = Command::new("script");
    process.args(["-q", "-e", "-c", command, "/dev/null"]);
    process.env("TERM", "xterm-256color");
    process
}

fn wait_with_timeout(
    mut child: Child,
    timeout: Duration,
) -> Result<Output, Box<dyn std::error::Error>> {
    let deadline = Instant::now() + timeout;
    loop {
        if child.try_wait()?.is_some() {
            return Ok(child.wait_with_output()?);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let output = child.wait_with_output()?;
            return Err(format!(
                "timed out; captured output:\n{}",
                String::from_utf8_lossy(&output.stdout)
            )
            .into());
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn fixture(name: &str) -> String {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata")
        .join(name)
        .display()
        .to_string()
}

#[test]
fn pty_quit_leaves_alternate_screen_and_exits_cleanly() -> Result<(), Box<dyn std::error::Error>> {
    if !pty_available() {
        eprintln!("skip: /dev/ptmx or script(1) unavailable");
        return Ok(());
    }
    let binary = env!("CARGO_BIN_EXE_pqverify-console");
    let command = format!(
        "stty rows 40 cols 120 2>/dev/null; exec {} --trace {} --no-color",
        shell_quote(binary),
        shell_quote(&fixture("pqtrace/checkpoint.jsonl"))
    );
    let mut child = script_command(&command)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        use std::io::Write as _;
        stdin.write_all(b"q")?;
    }
    let output = wait_with_timeout(child, Duration::from_secs(20))?;
    let screen = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "console exited with {:?}; output:\n{screen}",
        output.status.code()
    );
    assert!(
        screen.contains(ENTER_ALT_SCREEN),
        "missing alternate-screen enter; output:\n{screen}"
    );
    assert!(
        screen.contains(LEAVE_ALT_SCREEN),
        "alternate screen was not restored; output:\n{screen}"
    );
    assert!(!screen.contains("panicked"), "unexpected panic:\n{screen}");
    Ok(())
}

#[test]
fn pty_panic_hook_restores_the_terminal() -> Result<(), Box<dyn std::error::Error>> {
    if !pty_available() {
        eprintln!("skip: /dev/ptmx or script(1) unavailable");
        return Ok(());
    }
    let exe = std::env::current_exe()?;
    let command = format!(
        "stty rows 40 cols 120 2>/dev/null; exec {} pty_probe_panic_restores --exact --ignored --nocapture",
        shell_quote(&exe.display().to_string())
    );
    let child = script_command(&command)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let output = wait_with_timeout(child, Duration::from_secs(20))?;
    let screen = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "probe failed with {:?}; output:\n{screen}",
        output.status.code()
    );
    assert!(
        screen.contains(ENTER_ALT_SCREEN),
        "probe did not enter the alternate screen; output:\n{screen}"
    );
    assert!(
        screen.contains(LEAVE_ALT_SCREEN),
        "panic hook did not leave the alternate screen; output:\n{screen}"
    );
    assert!(
        screen.contains("PTY_PROBE_RESTORED"),
        "probe did not reach the restored marker; output:\n{screen}"
    );
    Ok(())
}

/// Ignored probe run only under the PTY parent test.
#[test]
#[ignore = "run under a PTY by pty_panic_hook_restores_the_terminal"]
fn pty_probe_panic_restores() -> Result<(), Box<dyn std::error::Error>> {
    use std::panic::{AssertUnwindSafe, catch_unwind};

    use crossterm::terminal::is_raw_mode_enabled;
    use pqverify_console::terminal::TerminalGuard;

    let mut guard = TerminalGuard::enter()?;
    assert!(is_raw_mode_enabled()?);
    let caught = catch_unwind(AssertUnwindSafe(|| {
        // Deliberately force an unwind with a capacity-overflow panic: the
        // workspace lints deny `panic!`, `panic_any`, unwrap, and indexing, so
        // this is the one panicking operation available to a test.
        let _ = Vec::<u8>::with_capacity(usize::MAX);
    }));
    assert!(caught.is_err());
    assert!(!is_raw_mode_enabled()?, "panic hook left raw mode enabled");
    println!("\nPTY_PROBE_RESTORED");
    guard.restore();
    Ok(())
}
