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
| `--golden FILE` | `pqverify-cosim::VerilatorTraceReader` | Requires `--observed`; `-` streams from stdin. |
| `--observed FILE` | `pqverify-cosim::VerilatorTraceReader` | Hex `stage sequence kind digest` lines; `-` streams from stdin. |
| `--trace FILE` | `pqverify-cosim::PqTraceReader` | `pqtrace` v1 JSONL (see `docs/pqtrace.md`); `-` streams from stdin. |
| `--acvp FILE` | `pqverify-acvp` | Repeatable. Each file is parsed and run through `run_vector_set`; every report is shown in the ACVP tab. |

Golden/observed and trace inputs are mutually exclusive; ACVP may be combined
with either. With no inputs the console renders its empty state.

`FILE` may be `-` (or a FIFO/named pipe path) for streaming input, a Unix
stream socket path (connected when the path is a socket), or `shm:PATH` for a
shared-memory append log (see below). Readers consume lines incrementally
through `BufRead`; the whole stream is never loaded into memory. `--golden`
and `--observed` cannot both read stdin, and stdin is unavailable while the
interactive TUI owns the keyboard (`--plain` or `--json` are required for live
input).

### Shared-memory append logs

`shm:PATH` reads a shared-memory log through
`pqverify_cosim::SharedMemoryReader`: a flat file with a 24-byte header
(magic `PQSHM001`, published payload length, closed flag, all little-endian)
followed by payload bytes. A producer appends payload and then publishes the
new length, so the reader never sees partially written bytes; the reader polls
until the producer publishes the closed flag, then reports end of input.
`SharedMemoryWriter` implements the producer side. The protocol assumes a
single producer.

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
- **ACVP tab:** one block per vector file (file, algorithm, groups, cases,
  pass/fail/unsupported/error counts) plus an aggregate `TOTAL` line when more
  than one file was supplied.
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
| `pgup` / `pgdn` | Scroll the lockstep table by a page, independently of the selection. |
| `[` / `]` | Scroll the ACVP tab up / down by a page. |
| `home` / `end` | Scroll to the first / last retained row. |

The first mismatch stays pinned in the model and is reachable at any time with
`m`, which clears an explicit scroll offset and selects the latched row.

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
- Live stdin/FIFO/socket/shared-memory input uses the same readers and the
  same ring, so drop-oldest backpressure applies identically to streams and
  files.

## FFI trace session

`pqverify-ffi` exposes the same lockstep session to C hosts:

| Entry point | Input |
| --- | --- |
| `pqverify_engine_push_trace_record` | One `pqverify_trace_record_t` (stage, sequence, kind, 32-byte digest). |
| `pqverify_engine_push_trace_line` | One NUL-terminated `stage sequence kind digest` line, hexadecimal like a Verilator trace file. Deprecated: the NUL scan is unbounded. |
| `pqverify_engine_push_trace_line_n` | The same line with an explicit `line_len`; no NUL terminator is required, the pointer is never read past `line_len`, and lengths above 4096 are rejected before any read. |

Records are consumed in lockstep order: the first of a pair is the golden side,
the second is the observed side. A completed pair is compared with the same
rules as `pqverify_engine_push` (stage, sequence, digest; `kind` is carried for
the host but does not affect comparison), and the first mismatch is latched
forever. Both calls write a `pqverify_trace_state_t` with the live pair count,
the first-mismatch kind/index, a `pending` flag for an odd record awaiting its
peer, and the transcript digest. `pqverify_engine_finish` rejects an incomplete
pair with `PQVERIFY_STATUS_INVALID_STATE`. The ABI layout version stays `1`:
no existing type, layout, or symbol changed; the entry points are additive.

## Headless-first

If stdout is not a TTY, or `--plain`/`--json` is passed, the console never
enters raw mode or the alternate screen:

- plain output is line-oriented (`status=`, `counters:`, `lockstep:`,
  `latch:`, `length:`, `acvp:`/`acvp-totals:`, `message:`), with one line per
  retained row and one `acvp:` line per vector file;
- `--json` prints the same document used by the `e` export; `acvp` is an array
  of per-file reports and `acvp_totals` aggregates them;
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

All pass. The workspace test run reports **248 passed, 0 failed, 2 ignored**.
`pqverify-console` contributes 55 passed plus the ignored PTY panic probe:
reducer 20, render 8, reader 13, headless CLI 12, PTY lifecycle 2.
`pqverify-ffi` adds 5 roundtrip tests (including the trace-record/line push
and the pending-pair finish guard). `pqtrace` adds 11 tests to
`pqverify-trace` (24 total) and 12 to `pqverify-cosim` (24 total, including
4 live-transport unit tests). The ignored probe is run by the PTY parent
test, not by the harness.

`scripts/check-no-alloc.sh` now lists `pqverify-cosim` and
`pqverify-console` as host crates (both are `std` crates by design); the
allowlist had not been updated when `pqverify-cosim` was added.

## Limitations

- The ACVP tab scrolls vertically with `[` / `]`; very long file names are
  still truncated horizontally by the pane width. The JSON export always
  carries all reports and the totals.
- The table keeps a bounded history (`--capacity`); the export and the shared
  counters are the complete record.
- The shared-memory log assumes a single producer and is polled, not
  lock-free ring-buffered; a multi-producer or overwrite ring remains open.
- No RTL, FPGA, or silicon is attached, so the Verilator reader is exercised
  with synthetic traces.
- This is verification tooling, not an ACVP, FIPS, or side-channel claim.

## Example screen

Captured from a 120x40 terminal with the mismatch fixture:

```text
$ cargo run -q -p pqverify-console -- \
    --golden testdata/trace/golden.txt \
    --observed testdata/trace/observed_mismatch.txt

╭STATUS────────────────────────────────────────────────────────────────────────────────────────────────────────────────╮
│status: MISMATCH  run: FINISHED                                                                                       │
│sources: golden=eof observed=eof  pairs: 3  matches: 1  mismatches: 2  dropped: 0                                     │
╰──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────╯
╭LOCKSTEP────────────────────────────────────────────────────────────────╮╭LATCH───────────────────────────────────────╮
│#    stage seq       kind     golden    observed  outcome       note    ││pair 1  kind digest                         │
│0    1     0         1        11111111. 11111111. match                 ││golden   stage=2 seq=1 kind=2               │
│>1   2     1         2        22222222. aaaaaaaa. mismatch:dige FIRST   ││digest=2222222222222222222222222222222222222│
│2    3     2         3        33333333. 33333333. mismatch:kind later   ││222222222222222222222222222                 │
│                                                                        ││observed stage=2 seq=1 kind=2               │
│                                                                        ││digest=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa│
│                                                                        ││aaaaaaaaaaaaaaaaaaaaaaaaaaa                 │
│                                                                        │╰────────────────────────────────────────────╯
│                                                                        │╭SOURCE HEALTH───────────────────────────────╮
│                                                                        ││golden records=3 malformed=0 state=eof      │
│                                                                        ││observed records=3 malformed=0 state=eof    │
│                                                                        │╰────────────────────────────────────────────╯
╰────────────────────────────────────────────────────────────────────────╯
 ACVP │ SUMMARY
╭ACVP SUMMARY──────────────────────────────────────────────────────────────────────────────────────────────────────────╮
│no ACVP input (pass --acvp FILE)                                                                                      │
│the tab stays empty rather than guessing a result                                                                     │
╰──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────╯
q quit  space pause  s step  f filter  m mismatch  e export  ? help  pgup/pgdn scroll  [/] acvp
```

Pane meanings:

- **STATUS**: run state, per-source EOF, pair/match/mismatch counters.
- **LOCKSTEP**: every golden/observed pair. The first mismatch is pinned
  with `>` and `FIRST`; later mismatches are marked `later` and can never
  replace the latch.
- **LATCH**: the full first-mismatch record (kind, index, both digests).
- **SOURCE HEALTH**: records read, malformed lines and source state.
- **ACVP / SUMMARY tabs**: vector reports and totals; empty without
  `--acvp`.
