# pqverify-console

Status: implemented (P1 slice of the cross-repository TUI plan). Host-only
tooling; nothing here enters a `no_std` library crate, the FIPS boundary, or
the firmware image.

`pqverify-console` is a read-only terminal console over PQVerify's trace
contract. It does not decide correctness: the golden model, the comparator,
and the binary `TraceRecord` remain the source of truth. The console displays
what they produced and latches the first mismatch so an operator cannot lose
it while scrolling.

## Inputs

| Flag | Source | Notes |
| --- | --- | --- |
| `--golden FILE` | `pqverify-cosim::VerilatorTraceReader` | Requires `--observed`. |
| `--observed FILE` | `pqverify-cosim::VerilatorTraceReader` | Hex `stage sequence kind digest` lines. |
| `--trace FILE` | `pqverify-cosim::PqTraceReader` | `pqtrace` v1 JSONL (see `docs/pqtrace.md`). |
| `--acvp FILE` | `pqverify-acvp` | Parsed and run through `run_vector_set`; the summary is shown in the ACVP tab. |

Golden/observed and trace inputs are mutually exclusive; ACVP may be combined
with either. With no inputs the console renders its empty state.

## Layout

- **80x24 (compact):** status header and lockstep table only.
- **120x40 (full):** status header, lockstep table, latch detail, source
  health, ACVP/summary tabs, and the key footer.
- The breakpoint is width < 100 or height < 30.

Panes:

- **Status:** status word (`MATCH`, `MISMATCH`, `ERROR`, `RUNNING`,
  `PAUSED`, `EMPTY`), run word, per-source state, pairs/matches/mismatches,
  dropped rows, transcript digest, active filter and tab.
- **Lockstep table:** pair index, stage, sequence, kind, short golden and
  observed digests, outcome, and a note column. The first mismatch is marked
  `FIRST` and pinned by the table's scroll offset; later mismatches are marked
  `later` and rendered muted. In single-source trace mode rows are `recorded`
  or `unknown` with the `pqtrace` kind label.
- **Latch detail:** pair index, mismatch kind, both full records, length
  direction, and the latest message. The latch is never overwritten.
- **Source health:** records, malformed lines, and `open`/`eof`/`error` state
  per source.
- **ACVP tab:** file, algorithm, groups, cases, and pass/fail/unsupported/error
  counts.
- **Summary/export:** run state, counters, transcript, filter, selection,
  export path, and the last export result.

## Keys (keyboard only)

| Key | Action |
| --- | --- |
| `q` / Ctrl-C | Quit. |
| `space` | Pause or resume display updates. The reader keeps running. |
| `s` | While paused, apply exactly one queued event. |
| `f` | Filter prompt: `all`, `stage:N`, or `kind:NAME`. Enter applies, Esc cancels. |
| `m` | Jump to the first mismatch; resets the filter if it hides the latch. |
| `e` | Export the JSON document to `--export` (default `pqverify-console-export.json`). |
| `?` | Help overlay. |
| `tab` | Switch ACVP / summary. |
| `up` / `down` | Move the table selection. |

No mouse, no editing of sources, no writes back into the trace: the console is
read-only.

## Backpressure

The reader thread feeds a bounded ring (`--capacity`, default 256):

- `push` never waits for space. When the ring is full it drops the oldest
  **unpinned** entry and keeps going.
- The row carrying the first mismatch is pushed pinned, and pinned entries are
  never dropped. If every entry is pinned the new entry is refused.
- Counters, the latched `FirstMismatch`, the length mismatch, the transcript
  digest, source health, and the ACVP summary live in `Shared` (a mutex-
  protected snapshot), not in the ring. Dropping rows therefore cannot lose
  them; the UI merges that snapshot on every frame.
- The consumer blocks on the ring via a condition variable; the producer does
  not.

## Headless-first

If stdout is not a TTY, or `--plain`/`--json` is passed, the console never
enters raw mode or the alternate screen:

- plain output is line-oriented (`status=`, `counters:`, `lockstep:`,
  `latch:`, `length:`, `acvp:`, `message:`), with one line per retained row;
- `--json` prints the same document used by the `e` export;
- exit codes: `0` clean, `1` mismatch/error (including a latched mismatch,
  length mismatch, malformed input, sequence gap/regression, or a failing ACVP
  case), `2` usage or terminal failure.

The TUI and headless renderers read the same `App`, so they cannot disagree
about the state.

## Accessibility

- `NO_COLOR` (non-empty) or `--no-color` disables every colour style.
- `--ascii` switches to `+ - |` borders; the default is rounded Unicode.
- Status is always a word, never only a colour.
- Later mismatches carry the word `later`, not just a dim style.
- The 80x24 layout is usable without the side panes.

## Terminal lifecycle

`TerminalGuard` enables raw mode and the alternate screen on entry and restores
both in `Drop` (normal return and unwind). A panic hook restores the terminal
*before* the panic message is printed, because `Drop` runs after the default
hook. The PTY lifecycle tests run the binary and an ignored panic probe under
`script(1)` (gated on `/dev/ptmx`): they assert the alternate screen is entered
and left, that quitting exits cleanly, and that after a deliberate panic
`crossterm::terminal::is_raw_mode_enabled()` is false again. The probe forces
the unwind with a capacity-overflow panic because the workspace lints deny
`panic!`, `panic_any`, unwrap, and indexing.

## Dependencies

Exact pins in the workspace dependency table, per repository policy:

- `ratatui = "=0.30.2"` (`default-features = false`, `crossterm`,
  `crossterm_0_29`, `std`)
- `crossterm = "=0.29.0"` (`default-features = false`, `events`)

No FFI dependency was added; the PTY tests shell out to `script(1)` instead.

## Verification

Commands run from the repository root:

```text
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --all-targets --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
scripts/check-no-alloc.sh
scripts/check-unsafe.sh
scripts/check-hygiene.sh
scripts/check-headers.sh
```

All pass. The workspace test run reports **179 passed, 0 failed, 1 ignored**.
`pqverify-console` contributes 42 passed plus the ignored PTY panic probe:
reducer 16, render 6, reader 9, headless CLI 9, PTY lifecycle 2. `pqtrace`
adds 11 tests to `pqverify-trace` (24 total) and 12 to `pqverify-cosim` (20
total). The ignored probe is run by the PTY parent test, not by the harness.

`scripts/check-no-alloc.sh` now lists `pqverify-cosim` and
`pqverify-console` as host crates (both are `std` crates by design); the
allowlist had not been updated when `pqverify-cosim` was added.

## Limitations

- Inputs are files; there is no live socket or shared-memory transport yet.
- The ACVP tab summarizes one vector file per run.
- The table keeps a bounded history (`--capacity`); the export and the shared
  counters are the complete record.
- No scrolling keys beyond selection; the pinned first mismatch and the
  centered selection cover the operator flows in this slice.
- No RTL, FPGA, or silicon is attached, so the Verilator reader is exercised
  with synthetic traces.
- This is verification tooling, not an ACVP, FIPS, or side-channel claim.
