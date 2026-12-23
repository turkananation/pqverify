# pqverify

Reference primitives, trace contracts, and verification orchestration for the
Yardenah PQ Lab verification stack.

`pqverify` is the golden-model side of post-quantum hardware verification. It
combines `#![no_std]`, allocation-free, `#![forbid(unsafe_code)]` Rust core
crates with host-side `std` ACVP/KAT, co-simulation, and C ABI crates for
Verilator/cocotb integration and cross-checks against the sibling PQCore
checkout.

> **Status: host-side software and synthetic traces only.** No RTL, FPGA, or
> silicon is attached. Nothing here is a claim of full ACVP or FIPS 203/204/205
> conformance, and there is no FIPS 140-3/CMVP validation, no side-channel
> evaluation, and no timing or RTL-equivalence proof.

## Foundry bottleneck

The bottleneck is not producing more test vectors. It is proving that RTL
intermediate states—Keccak lanes, NTT butterflies, sampler accept/reject
streams, and checkpoint digests—match an auditable fixed-width golden model
under the same no-allocation, no-panic, constant-time-comparison rules, while
keeping every proof, ABI struct, and diff small enough to review in one sitting.

## Crates

| Crate | Role | Environment | Unsafe |
| --- | --- | --- | --- |
| `pqverify-primitives` | Keccak/SHA-3/SHAKE, ML-KEM/ML-DSA NTT/INTT, sampling, error and secret types | `no_std`, no alloc | forbidden |
| `pqverify-core` | Digest, frame codec, chained SHA3-256 transcript, trace session and checkpoint comparison | `no_std`, no alloc | forbidden |
| `pqverify-trace` | Fixed-width trace records, chained transcript, first-mismatch comparator, trace sink | `no_std`, no alloc | forbidden |
| `pqverify-acvp` | Bounded ACVP/KAT envelope parsing, corpus loading, feature-gated ML-KEM/ML-DSA adapters, dispatch, JSON reports | host `std` | forbidden |
| `pqverify-ffi` | C ABI v1: opaque engine handles, `#[repr(C)]` checkpoint/summary types, status codes, SHA3-256 | host `std` | isolated in `src/ffi.rs` |
| `pqverify-pqcore` | Cross-implementation checks against the sibling PQCore checkout (hash, NTT, sampling, ML-KEM, SLH-DSA, XMSS, LMS) | host `std` | forbidden |
| `pqverify-cosim` | Transport-agnostic trace sources, Verilator trace reader, golden-vs-observed comparison | host `std` | forbidden |

## Architecture and trust boundaries

```text
Untrusted ACVP/KAT JSON files              Untrusted C/C++/Python pointers
              |                                              |
              v                                              v
+--------------------------------+        +------------------------------------+
| pqverify-acvp                  |        | pqverify-ffi                       |
| std, #![forbid(unsafe_code)]   |        | std; unsafe isolated to src/ffi.rs |
| corpus -> schema -> runner     |        | status/error + repr(C) layout      |
|   |            |               |        |   |                                |
|   |            +--> report     |        |   +--> engine.rs (safe wrapper)    |
|   v                            |        +------------------------------------+
| adapters/{ml_kem,ml_dsa}.rs    |                         |
+--------------------------------+                         |
              |                                            |
              +----------------------+---------------------+
                                     |
                                     v
+-------------------------------------------------------------------+
| pqverify-core  (golden-model orchestration)                       |
| #![no_std]  #![forbid(unsafe_code)]  no alloc                     |
| digest | frame | transcript | session                             |
+-------------------------------------------------------------------+
                                     | uses trusted primitives
                                     v
+-------------------------------------------------------------------+
| pqverify-primitives  (reference arithmetic and sponge logic)      |
| #![no_std]  #![forbid(unsafe_code)]  no alloc  no secret IO       |
| error | secret | keccak | ntt::{ml_kem, ml_dsa}                   |
| sampling::{ml_kem, ml_dsa}                                        |
+-------------------------------------------------------------------+
                                     |
                                     v
RTL simulator / FPGA / silicon validation  (outside this proof boundary)
```

Two host-side paths sit beside that core:

```text
pqverify-trace (no_std)  <--  pqverify-cosim (std)
  records, transcript          trace source, Verilator reader,
  first-mismatch compare       golden-vs-observed report

pqverify-pqcore (std)  -->  pqverify-primitives
                      -->  ../../../pqcore (path dependency, never a copy)
```

Trust-boundary rules:

- `pqverify-primitives`, `pqverify-core`, and `pqverify-trace` are
  `#![no_std]`, `#![forbid(unsafe_code)]`, allocation-free, and free of
  panicking constructs.
- `pqverify-acvp` is host-side `std`, forbids `unsafe`, caps vector files at
  1 MiB, strictly validates the shared ACVP envelope, and reports unsupported
  families/operations per case instead of aborting.
- `pqverify-ffi` is the only crate permitted `unsafe`, confined to
  `src/ffi.rs` with one operation per block and `// SAFETY:` contracts. All
  other modules wrap safe core types.
- FFI structs are `#[repr(C)]` with explicit reserved/padding fields,
  compile-time size/offset assertions, and matching C `_Static_assert`s.
- C status codes map 1:1 to `pqverify_primitives::ErrorCode`; details are
  opaque module-specific tags. Errors are returned as stable `i32` values and
  optionally written to `pqverify_error_t`.
- All fallible inputs are length- or range-checked and return
  `Result<T, Error>`.
- Digest equality, including the digest leg of checkpoint comparison, routes
  through `subtle::ConstantTimeEq`; stage and sequence remain public metadata.
  The first mismatch is latched with index, kind, and both checkpoints.
- Core evidence consists of public digests and checkpoints. Secret storage stays
  in `pqverify-primitives::secret` with `Zeroize`/`ZeroizeOnDrop`.
- RTL equivalence, timing equivalence, side-channel resistance, and physical
  silicon behavior remain outside this boundary and require separate evidence.

## Modules

### `pqverify-primitives` (`no_std`, safe, no alloc)

| Module | Scope |
| --- | --- |
| `error` | `#[repr(C)]` eight-byte `Error`/`ErrorCode` value with stable status codes |
| `secret` | Fixed-size `SecretBytes<N>` with `Zeroize`/`ZeroizeOnDrop` and `ConstantTimeEq` |
| `keccak` | Keccak-f[1600], generic sponge, SHAKE128, SHAKE256, SHA3-256 |
| `ntt::ml_kem` | Canonical ML-KEM NTT and inverse NTT (FIPS 203 Algorithms 9 and 10) |
| `ntt::ml_dsa` | Canonical ML-DSA NTT and inverse NTT (FIPS 204 Algorithms 41 and 42) |
| `sampling::ml_kem` | Deterministic `SampleNTT` (FIPS 203 Algorithm 7) |
| `sampling::ml_dsa` | Deterministic `RejNTTPoly` (FIPS 204 Algorithm 30) |

Twiddle tables are checked against their FIPS root definitions in unit tests.

### `pqverify-core` (`no_std`, safe, no alloc)

| Module | Scope |
| --- | --- |
| `digest` | 32-byte `Digest`, constant-time equality including `PartialEq`, full hex `Debug` |
| `frame` | Canonical 12-byte big-endian `FrameHeader`, version/reserved/length validation, 512-byte payload budget |
| `transcript` | Chained SHA3-256 transcript with domain tag, canonical framing, known-answer vectors, reset |
| `session` | `Checkpoint`, `compare_checkpoints`, `MismatchLatch`, `TraceSession`, `SessionSummary`, first-mismatch capture |

Transcript framing is `SHA3-256(DOMAIN_TAG || previous_chain || canonical_header
|| payload)`; the empty transcript digest is the corresponding domain-separated
genesis value. The first mismatch is latched and never overwritten, while every
accepted pair appends the observed checkpoint to the transcript.

### `pqverify-trace` (`no_std`, safe, no alloc)

| Module | Scope |
| --- | --- |
| `record` | 39-byte `TraceRecord { stage, sequence, kind, digest }`, canonical big-endian encode/decode |
| `transcript` | Chained SHA3-256 transcript over records |
| `comparison` | `TraceComparator`, `FirstMismatch`, `MismatchKind`, summary |
| `sink` | `TraceSink` trait implemented by transports and captures |
| `error` | Typed trace errors |

### `pqverify-acvp` (`std`, `#![forbid(unsafe_code)]`)

| Module | Scope |
| --- | --- |
| `schema` | Strict five-family parser (`ML-KEM`, `ML-DSA`, `SLH-DSA`, `LMS/XMSS`, `FN-DSA`) for the common vector-set/group/case envelope |
| `corpus` | Bounded file loading (1 MiB cap) and sorted top-level corpus discovery |
| `adapters::ml_kem` | Feature `ml-kem-adapter` (default): `ML-KEM-NTT`, `ML-KEM-INTT`, `ML-KEM-SampleNTT` |
| `adapters::ml_dsa` | Feature `ml-dsa-adapter` (default): `ML-DSA-NTT`, `ML-DSA-INTT`, `ML-DSA-RejNTTPoly` |
| `runner` | Per-case dispatch to `Pass`, `Fail`, `Unsupported`, or typed `Error` without aborting |
| `report` | Deterministic counts and pretty JSON report rendering |

With both adapters disabled, parsing, dispatch, reporting, and KAT checks still
work; ML-KEM/ML-DSA cases report `Unsupported`. SLH-DSA, LMS/XMSS, and FN-DSA
are parser/dispatch-ready and report typed `Unsupported` until their backends
land. Hand-selected reference vectors live in `testdata/acvp/` and
`testdata/kat/`; they are local reference/KAT fixtures, not claimed upstream
ACVP conformance files. The host parser uses exact-pinned
`serde_json 1.0.157`; supply-chain policy checks advisories, bans, licenses, and
sources.

### `pqverify-ffi` (`std`, isolated `unsafe` in `src/ffi.rs`)

| Module | Scope |
| --- | --- |
| `error` | Stable `PQVERIFY_STATUS_*` codes and 8-byte `PqverifyError` |
| `types` | 40-byte `PqverifyCheckpoint`, 120-byte `PqverifySummary`, outcome/mismatch constants, static layout assertions |
| `engine` | Safe internal wrapper over `pqverify_core::TraceSession` |
| `ffi` | Exported C ABI: create/destroy/reset/push/finish/digest, ABI version, SHA3-256 |

The checked-in header `include/pqverify.h` is generated with pinned cbindgen
0.29.4 and diffed in CI. C and C++ smoke programs link the static library and
verify layout assertions and behavior; the Python ctypes driver under
`examples/cocotb/` exercises the shared library.

### `pqverify-pqcore` (`std`, safe)

Cross-implementation checks that link the sibling PQCore checkout by path:

| Module | Compared with PQCore |
| --- | --- |
| `hash` | SHA3-256, SHAKE128, SHAKE256 |
| `ntt` | ML-KEM NTT/INTT, ML-DSA NTT/INTT |
| `sampling` | ML-DSA `RejNTTPoly` |
| `mlkem` | Deterministic keygen layout, encapsulation KDF, decapsulation, implicit rejection |
| `slhdsa` | Address encoding |
| `xmss` | Domain hashing, `base_w`, WOTS+ digits and chain steps |
| `lms` | Hash over concatenated parts |

Representation differences are compared through checked conversions, never by
weakening the assertion. This is cross-implementation evidence, not ACVP or
FIPS validation.

### `pqverify-cosim` (`std`, safe)

| Module | Scope |
| --- | --- |
| `source` | `TraceSource` trait and a slice-backed source |
| `verilator` | `VerilatorTraceReader` for `stage sequence kind digest` hex lines |
| `session` | `compare_sources` returning the first field mismatch plus length mismatch |

The Verilator reader is exercised with synthetic trace files only; no live
simulation dump is attached.

## Claim boundary

This repository claims only the following for the current workspace:

- Reference primitives match included SHA-3/SHAKE known-answer vectors,
  ML-KEM/ML-DSA reference prefixes/suffixes, round-trip identities, and the
  ML-DSA negacyclic ring-homomorphism test.
- Core frame codecs honor the canonical layout and payload budget. Transcript
  chaining/reset match independent SHA3-256 vectors. Session tests verify
  first-mismatch capture, transcript coupling, and finished-state guarding.
- Trace records have byte-level known answers, transcript known answers were
  computed independently, and the comparator preserves the first mismatch.
- ACVP parsing rejects malformed envelopes and bounded oversize files with
  typed errors; feature-gated ML-KEM/ML-DSA primitive adapters pass included
  reference vectors and fail negative vectors; unsupported families and
  operations report typed `Unsupported`; reports render deterministic JSON.
- The C ABI v1 layout, error codes, opaque engine lifecycle, first-mismatch
  summary, transcript digest, SHA3-256 KAT, and null/oversize input rejection
  are covered by Rust, C, C++, and Python tests plus deterministic fuzz smoke.
- Mutated JSON and arbitrary FFI buffer/checkpoint inputs do not panic in the
  deterministic smoke suite; optional cargo-fuzz targets are provided for
  longer runs.
- Kani proves the listed bounded properties for the Keccak round, both NTT
  butterflies, both sampler candidate parsers, canonical frame codec behavior,
  constant-time digest equality semantics, checkpoint classification, first
  mismatch latching, session finish guarding, and oversize transcript rejection
  on the pinned toolchain.
- `pqverify-primitives` and `pqverify-core` compile for
  `riscv32imac-unknown-none-elf` without `std` or `alloc`, and their release
  `.text` footprints stay within checked budgets.
- `pqverify-pqcore` agrees with PQCore's public API on the listed hash, NTT,
  sampling, ML-KEM, SLH-DSA, XMSS, and LMS boundaries. No mismatch is currently
  recorded.

It does **not** claim:

- Full ML-KEM/ML-DSA/SLH-DSA/LMS/XMSS/FN-DSA key generation, encapsulation,
  signing, verification, or FIPS 203/204/205 conformance; the ACVP adapters
  cover the listed primitive operations only, and PQVerify has no complete
  KEM or signature implementation.
- Full NIST ACVP JSON schema coverage, NIST server interoperability, or
  FIPS 140-3/CMVP validation.
- Adapter backends for SLH-DSA, LMS/XMSS, or FN-DSA; they are intentionally
  typed `Unsupported` in the ACVP crate.
- RTL equivalence, cycle/timing equivalence, or post-quantum accelerator
  behavior. The Verilator/cocotb files are compilable integration examples, not
  simulator proof harnesses bound to a specific RTL model.
- Side-channel resistance, fault-injection resistance, or physical PUF behavior;
  use of `subtle` is a constant-time-comparison construction, not a physical
  side-channel evaluation.
- Keccak or transcript collision resistance beyond the verified primitive and
  framing behavior.
- NASA/JPL certification. The layout and evidence model are **aligned with**
  NASA NPR 7150.2, NASA-STD-8739.8, NASA-STD-8719.13, and JPL Power of Ten
  practices for small, reviewable, verifiable components; they are not certified.

## Verification evidence and build matrix

The original packet 1–3 evidence was recorded on 2026-12-18 with Rust
`1.100.0`, Kani `0.68.0` (CBMC `6.11.0`), cbindgen `0.29.4`, and
`cargo-deny 0.22.3`. The workspace test count below was re-run on 2026-12-22
after the trace, co-simulation, and PQCore cross-check crates landed. Re-run
the commands to refresh; a passing gate is evidence for that build only, not
a certification.

| Gate | Command | Result |
| --- | --- | --- |
| Formatting | `cargo fmt --all -- --check` | pass |
| Lints | `cargo clippy --workspace --all-targets --locked -- -D warnings` | pass |
| Tests | `cargo test --workspace --all-targets --locked` | 248 passed, 0 failed, 2 ignored (PTY probe, slow-set exactness) |
| Doc tests | `cargo test --workspace --doc --locked` | pass (0 doc tests) |
| ACVP feature matrix | default, `--no-default-features`, `ml-kem-adapter` only, `ml-dsa-adapter` only | pass |
| Docs | `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` | pass |
| RISC-V `no_std` build | `cargo build -p pqverify-primitives -p pqverify-core --target riscv32imac-unknown-none-elf --release --locked` | pass |
| No allocation | `scripts/check-no-alloc.sh` | pass: host crates allowlisted, logic crates `no_std`, no explicit `alloc` |
| No unsafe | `scripts/check-unsafe.sh` | pass: forbid in logic crates; `pqverify-ffi/src/ffi.rs` documented boundary |
| Source hygiene | `scripts/check-hygiene.sh` | pass: no panic constructs or lint suppressions |
| Size budget | `scripts/check-size.sh` | last recorded pass: primitives 21,117 B / 24,576 B; core 2,079 B / 8,192 B |
| C header contract | `scripts/check-headers.sh` | pass: cbindgen diff, C11 smoke syntax, C++17 harness syntax |
| FFI smoke | `scripts/check-ffi-smoke.sh` | pass: C link/run, C++ link/run, Python ctypes self-test |
| Deterministic fuzz smoke | `cargo test -p pqverify-acvp -p pqverify-ffi --test fuzz_smoke --locked` | pass: 4 tests |
| Fuzz target check | `cargo check --manifest-path fuzz/Cargo.toml --locked` | pass: `acvp_json`, `ffi_buffers`, `pqtrace_canonical`, `pqtrace_host` compile against `libfuzzer-sys 0.4.13` |
| Supply chain | `cargo-deny 0.22.3 check` | advisories, bans, licenses, sources ok |
| Kani gate (primitives) | `cargo kani -p pqverify-primitives` | last recorded: 5/5 harnesses successful |
| Kani gate (core) | `cargo kani -p pqverify-core` | last recorded: 6/6 harnesses successful |

The cargo-fuzz targets in `fuzz/fuzz_targets/` compile-check on stable Rust and
are provided for optional longer fuzzing sessions; the blocking local/CI smoke
gate is the deterministic Rust suite above, which requires no `libfuzzer-sys`
dependency at test time.

The Kani harness matrix and the properties each harness proves are listed in
[`docs/kani-matrix.md`](docs/kani-matrix.md).

## Repository layout

```text
pqverify/
├── crates/
│   ├── pqverify-primitives/    no_std reference primitives (Kani harnesses)
│   ├── pqverify-mlkem/         no_std ML-KEM golden model
│   ├── pqverify-core/          no_std golden-model core (Kani harnesses)
│   ├── pqverify-trace/         no_std trace contract
│   ├── pqverify-acvp/          host ACVP/KAT parsing and dispatch
│   ├── pqverify-ffi/           C ABI
│   ├── pqverify-pqcore/        cross-checks against ../../../pqcore
│   ├── pqverify-cosim/         host co-simulation trace readers
│   └── pqverify-console/       host terminal console
├── include/pqverify.h          generated C header
├── examples/cocotb/            Python ctypes driver
├── examples/verilator/         C++ testbench example
├── testdata/                  reference vectors (ACVP/KAT, pqtrace, trace)
├── tests/ffi_header_smoke.c
├── fuzz/fuzz_targets/          optional cargo-fuzz targets
├── docs/                       assurance, PQCore integration, Kani matrix,
│                               review checklist, index
├── scripts/                    local and CI verification gates
├── .github/workflows/ci.yml
└── Cargo.toml / Cargo.lock / rust-toolchain.toml
```

## Local verification

```bash
# Format only PQVerify packages: the sibling PQCore checkout is a path
# dependency and may contain concurrently edited files.
for crate in pqverify-primitives pqverify-mlkem pqverify-slhdsa pqverify-core \
    pqverify-trace pqverify-acvp pqverify-ffi pqverify-pqcore pqverify-cosim \
    pqverify-console; do
  cargo fmt -p "$crate" -- --check
done
cargo clippy --workspace --all-targets --locked -- -D warnings
scripts/fetch-pqcore-vectors.sh   # checksum-pinned PQCore corpora into testdata/
cargo test --workspace --all-targets --locked
cargo test --workspace --doc --locked
cargo test -p pqverify-acvp --no-default-features --locked
cargo test -p pqverify-acvp --no-default-features --features ml-kem-adapter --locked
cargo test -p pqverify-acvp --no-default-features --features ml-dsa-adapter --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
cargo build -p pqverify-primitives -p pqverify-core \
  --target riscv32imac-unknown-none-elf --release --locked
scripts/check-no-alloc.sh
scripts/check-unsafe.sh
scripts/check-hygiene.sh
scripts/check-size.sh
scripts/check-headers.sh
scripts/check-ffi-smoke.sh
cargo check --manifest-path fuzz/Cargo.toml --locked

# Install pinned Kani locally, then:
export PATH="$HOME/.kani/kani-0.68.0/bin:$PATH"
env -u RUSTC_WRAPPER cargo kani -p pqverify-primitives
env -u RUSTC_WRAPPER cargo kani -p pqverify-core
```

`pqverify-pqcore` needs the sibling PQCore checkout at `../../../pqcore`.
`scripts/check-headers.sh` and `scripts/check-ffi-smoke.sh` require cbindgen
`0.29.4` in `PATH`, plus `cc`, `c++`, and `python3`. `env -u RUSTC_WRAPPER`
avoids wrapper incompatibilities with `kani-compiler` (for example when
`sccache` is enabled locally); CI does not set a wrapper.

## Documentation

| Document | What it covers |
| --- | --- |
| [docs/assurance.md](docs/assurance.md) | Assurance basis, standards cited, claim limits |
| [docs/pqcore_integration.md](docs/pqcore_integration.md) | PQCore cross-checks and trace/co-sim work with recorded results |
| [docs/kani-matrix.md](docs/kani-matrix.md) | Kani harness inventory and proved properties |
| [docs/review-checklist.md](docs/review-checklist.md) | Per-crate and per-change review checklist |
| [docs/README.md](docs/README.md) | Documentation index |

## License

Apache-2.0 only. See [LICENSE](LICENSE).
