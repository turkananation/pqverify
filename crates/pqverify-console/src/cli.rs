//! Command-line parsing and the headless/interactive dispatch.

use std::io::{self, IsTerminal, Write as _};
use std::path::{Path, PathBuf};

use crate::app::App;
use crate::headless::{render_json, render_plain};
use crate::reader::{ReaderConfig, ReaderHandle, spawn_reader};
use crate::render::Theme;
use crate::terminal::run_tui;

/// Default number of rows retained by the ring and the table history.
pub const DEFAULT_CAPACITY: usize = 256;
/// Default export file name.
pub const DEFAULT_EXPORT: &str = "pqverify-console-export.json";

/// Parsed command line for one run.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Options {
    /// Golden-side trace file.
    pub golden: Option<PathBuf>,
    /// Observed-side trace file.
    pub observed: Option<PathBuf>,
    /// `pqtrace` JSONL file.
    pub trace: Option<PathBuf>,
    /// ACVP vector-set files, in command-line order.
    pub acvp: Vec<PathBuf>,
    /// Force line-oriented output.
    pub plain: bool,
    /// Force JSON output.
    pub json: bool,
    /// Use ASCII borders.
    pub ascii: bool,
    /// Disable colour.
    pub no_color: bool,
    /// Ring/channel capacity.
    pub capacity: usize,
    /// JSON export path.
    pub export: PathBuf,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            golden: None,
            observed: None,
            trace: None,
            acvp: Vec::new(),
            plain: false,
            json: false,
            ascii: false,
            no_color: false,
            capacity: DEFAULT_CAPACITY,
            export: PathBuf::from(DEFAULT_EXPORT),
        }
    }
}

/// What the command line asked for.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Command {
    /// Run the console with these options.
    Run(Options),
    /// Print help and exit.
    Help,
}

/// Parses arguments (without the program name).
///
/// # Errors
///
/// Returns a usage message for unknown flags, missing values, or conflicting
/// sources.
pub fn parse<I: IntoIterator<Item = String>>(args: I) -> Result<Command, String> {
    let mut options = Options::default();
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--golden" => options.golden = Some(PathBuf::from(next_value(&mut args, &arg)?)),
            "--observed" => options.observed = Some(PathBuf::from(next_value(&mut args, &arg)?)),
            "--trace" => options.trace = Some(PathBuf::from(next_value(&mut args, &arg)?)),
            "--acvp" => options
                .acvp
                .push(PathBuf::from(next_value(&mut args, &arg)?)),
            "--export" => options.export = PathBuf::from(next_value(&mut args, &arg)?),
            "--capacity" => {
                let value = next_value(&mut args, &arg)?;
                options.capacity = value
                    .parse::<usize>()
                    .map_err(|_| format!("--capacity expects a positive integer, got {value}"))?;
            }
            "--plain" => options.plain = true,
            "--json" => options.json = true,
            "--ascii" => options.ascii = true,
            "--no-color" => options.no_color = true,
            "--help" | "-h" => return Ok(Command::Help),
            other => return Err(format!("unknown argument {other}")),
        }
    }
    if options.plain && options.json {
        return Err("--plain and --json are mutually exclusive".to_owned());
    }
    if options.golden.is_some() != options.observed.is_some() {
        return Err("--golden and --observed must be supplied together".to_owned());
    }
    if options.golden.is_some() && options.trace.is_some() {
        return Err("choose either --golden/--observed or --trace".to_owned());
    }
    if options.golden.as_deref() == Some(stdin_path())
        && options.observed.as_deref() == Some(stdin_path())
    {
        return Err("--golden and --observed cannot both read standard input".to_owned());
    }
    if options.acvp.iter().any(|path| path == stdin_path()) {
        return Err(
            "--acvp reads files; standard input feeds --golden/--observed/--trace".to_owned(),
        );
    }
    if options.capacity == 0 {
        return Err("--capacity must be at least 1".to_owned());
    }
    Ok(Command::Run(options))
}

/// Returns the path that selects standard input.
#[must_use]
pub fn stdin_path() -> &'static Path {
    Path::new("-")
}

fn reads_stdin(options: &Options) -> bool {
    [
        options.golden.as_deref(),
        options.observed.as_deref(),
        options.trace.as_deref(),
    ]
    .into_iter()
    .flatten()
    .any(|path| path == stdin_path())
}

fn next_value<I: Iterator<Item = String>>(args: &mut I, flag: &str) -> Result<String, String> {
    args.next().ok_or_else(|| format!("{flag} needs a value"))
}

/// Runs the console and returns the process exit code.
///
/// Codes: `0` clean, `1` mismatch/error, `2` usage or terminal failure.
#[must_use]
pub fn run(options: Options) -> i32 {
    let interactive = io::stdout().is_terminal() && !options.plain && !options.json;
    if interactive && reads_stdin(&options) {
        eprintln!(
            "pqverify-console: standard input cannot feed both the trace and the interactive keys; use --plain or --json"
        );
        return 2;
    }
    let config = ReaderConfig {
        golden: options.golden.clone(),
        observed: options.observed.clone(),
        trace: options.trace.clone(),
        acvp: options.acvp.clone(),
    };
    let handle = spawn_reader(config, options.capacity);
    if interactive {
        let app = App::new(options.capacity);
        let theme = Theme::detect(options.no_color, options.ascii);
        return match run_tui(app, &handle, theme, &options.export) {
            Ok(code) => code,
            Err(error) => {
                eprintln!("pqverify-console: terminal error: {error}");
                handle.channel.close();
                2
            }
        };
    }
    run_headless(handle, options.capacity, options.json)
}

fn run_headless(handle: ReaderHandle, capacity: usize, json_mode: bool) -> i32 {
    let mut app = App::new(capacity);
    while let Some(event) = handle.channel.pop() {
        app.apply(event);
    }
    app.merge_snapshot(&handle.shared.snapshot());
    let _ = handle.thread.join();
    if json_mode {
        return match render_json(&app) {
            Ok(document) => {
                println!("{document}");
                app.exit_code()
            }
            Err(error) => {
                eprintln!("pqverify-console: JSON error: {error}");
                2
            }
        };
    }
    println!("{}", render_plain(&app));
    app.exit_code()
}

/// Returns the help text.
#[must_use]
pub fn help_text() -> &'static str {
    "pqverify-console - host-only PQVerify trace console

USAGE:
  pqverify-console [OPTIONS]

OPTIONS:
  --golden FILE     golden-side Verilator trace (needs --observed)
  --observed FILE   observed-side Verilator trace (needs --golden)
  --trace FILE      pqtrace v1 JSONL input
  --acvp FILE       ACVP/KAT vector-set JSON input (repeatable)
  --capacity N      rows retained under backpressure (default 256)
  --export FILE     JSON export path (default pqverify-console-export.json)
  --plain           force line-oriented output
  --json            force JSON output
  --ascii           ASCII borders instead of rounded Unicode
  --no-color        disable colour (NO_COLOR is also honoured)
  -h, --help        print this help

FILE may be - to stream the golden/observed/trace input from standard input,
a FIFO or Unix stream socket path, or shm:PATH for a shared-memory append log.
Standard input cannot be used while the interactive TUI owns the keyboard;
use --plain or --json for live input.

KEYS (interactive):
  q quit   space pause/resume   s step   f filter
  m first mismatch   e export   ? help   tab switch   up/down move
  pgup/pgdn scroll   home/end scroll to the edge   [ / ] scroll ACVP

Non-TTY stdout, --plain, and --json never enter raw mode or the alternate
screen. Exit codes: 0 clean, 1 mismatch/error, 2 usage or terminal failure.
"
}

/// Writes `text` plus a newline to stdout, reporting failures.
pub fn write_line(text: &str) -> io::Result<()> {
    let mut out = io::stdout();
    writeln!(out, "{text}")
}
