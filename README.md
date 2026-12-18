# pqverify

Foundry-grade reference primitives and verification orchestration for the
Yardenah PQ Lab verification stack.

`pqverify` is the golden-model side of post-quantum hardware verification. It
combines `#![no_std]`, allocation-free, `#![forbid(unsafe_code)]` Rust core
crates with a host-side `std` ACVP/KAT harness and a C ABI boundary for
Verilator/cocotb co-simulation.

**Packet status:** packets 1–3 are implemented and locally verified:

1. `pqverify-primitives` — Keccak/SHA-3/SHAKE, ML-KEM/ML-DSA NTT/INTT, sampling.
2. `pqverify-core` — digest, frame codec, chained transcript, trace session.
3. `pqverify-acvp` + `pqverify-ffi` — bounded ACVP parsing/dispatch/reports,
   C ABI with opaque engine handles, generated header, examples, testdata, and
   deterministic parser/FFI fuzz smoke tests.

This is a foundation-level reference and verification harness, **not** a claim
of full ACVP or FIPS 203/204/205 conformance.

## Foundry bottleneck

The bottleneck is not producing more test vectors. It is proving that RTL
intermediate states—Keccak lanes, NTT butterflies, sampler accept/reject
streams, and checkpoint digests—match an auditable fixed-width golden model
under the same no-allocation, no-panic, constant-time-comparison rules, while
keeping every proof, ABI struct, and diff small enough to review in one sitting.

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

Trust-boundary rules:

- `pqverify-primitives` and `pqverify-core` are `#![no_std]`,
  `#![forbid(unsafe_code)]`, allocation-free, and free of panicking constructs.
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
- All fallible inputs are length- or range-checked and return `Result<T, Error>`.
- Digest equality, including the digest leg of checkpoint comparison, routes
  through `subtle::ConstantTimeEq`; stage and sequence remain public metadata.
  The first mismatch is latched with index, kind, and both checkpoints.
- Core evidence consists of public digests and checkpoints. Secret storage stays
  in `pqverify-primitives::secret` with `Zeroize`/`ZeroizeOnDrop`.
- RTL equivalence, timing equivalence, side-channel resistance, and physical
  silicon behavior remain outside this boundary and require separate evidence.

## Implemented modules (packets 1–3)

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
ACVP conformance files. The host parser uses exact-pinned `serde_json 1.0.157`;
supply-chain policy checks advisories, bans, licenses, and sources.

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

## Claim boundary

This repository claims only the following for packets 1–3:

- Reference primitives match included SHA-3/SHAKE known-answer vectors,
  ML-KEM/ML-DSA reference prefixes/suffixes, round-trip identities, and the
  ML-DSA negacyclic ring-homomorphism test.
- Core frame codecs honor the canonical layout and payload budget. Transcript
  chaining/reset match independent SHA3-256 vectors. Session tests verify
  first-mismatch capture, transcript coupling, and finished-state guarding.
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

It does **not** claim:

- Full ML-KEM/ML-DSA/SLH-DSA/LMS/XMSS/FN-DSA key generation, encapsulation,
  signing, verification, or FIPS 203/204/205 conformance; adapters cover the
  listed primitive operations only.
- Full NIST ACVP JSON schema coverage, NIST server interoperability, or
  FIPS 140-3/CMVP validation.
- Adapter backends for SLH-DSA, LMS/XMSS, or FN-DSA; they are intentionally
  typed `Unsupported` in packet 3.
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

Local evidence recorded on 2026-12-18 with Rust `1.100.0`, Kani `0.68.0`
(CBMC `6.11.0`), cbindgen `0.29.4`, and `cargo-deny 0.22.3`:

| Gate | Command | Result |
| --- | --- | --- |
| Formatting | `cargo fmt --all -- --check` | pass |
| Lints | `cargo clippy --workspace --all-targets --locked -- -D warnings` | pass |
| Tests | `cargo test --workspace --all-targets --locked` | 70 passed (31 primitives + 19 core + 14 ACVP + 6 FFI) |
| Doc tests | `cargo test --workspace --doc --locked` | pass (0 doc tests) |
| ACVP feature matrix | default, `--no-default-features`, `ml-kem-adapter` only, `ml-dsa-adapter` only | pass |
| Docs | `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` | pass |
| RISC-V `no_std` build | `cargo build -p pqverify-primitives -p pqverify-core --target riscv32imac-unknown-none-elf --release --locked` | pass |
| No allocation | `scripts/check-no-alloc.sh` | pass: host crates allowlisted, logic crates `no_std`, no explicit `alloc` |
| No unsafe | `scripts/check-unsafe.sh` | pass: forbid in logic crates; `pqverify-ffi/src/ffi.rs` documented boundary |
| Source hygiene | `scripts/check-hygiene.sh` | pass: no panic constructs or lint suppressions |
| Size budget | `scripts/check-size.sh` | pass: primitives 12,090 B / 16,384 B; core 2,079 B / 8,192 B |
| C header contract | `scripts/check-headers.sh` | pass: cbindgen diff, C11 smoke syntax, C++17 harness syntax |
| FFI smoke | `scripts/check-ffi-smoke.sh` | pass: C link/run, C++ link/run, Python ctypes self-test |
| Deterministic fuzz smoke | `cargo test -p pqverify-acvp -p pqverify-ffi --test fuzz_smoke --locked` | pass: 4 tests |
| Fuzz target check | `cargo check --manifest-path fuzz/Cargo.toml --locked` | pass: `acvp_json`, `ffi_buffers` compile against `libfuzzer-sys 0.4.13` |
| Supply chain | `cargo-deny 0.22.3 check` | advisories, bans, licenses, sources ok |
| Kani gate (primitives) | `cargo kani -p pqverify-primitives` | 5/5 harnesses successful |
| Kani gate (core) | `cargo kani -p pqverify-core` | 6/6 harnesses successful |

The cargo-fuzz targets in `fuzz/fuzz_targets/` compile-check on stable Rust and
are provided for optional longer fuzzing sessions; the blocking local/CI smoke
gate is the deterministic Rust suite above, which requires no `libfuzzer-sys`
dependency at test time.

### Kani harness matrix

`crates/pqverify-primitives/kani/proofs.rs`:

1. `keccak_round_never_panics`: one Keccak-f round over symbolic 25-lane state and
   symbolic valid round index; all 25-lane loop bounds unwind cleanly.
2. `mlkem_butterfly_stays_canonical`: canonical ML-KEM butterfly inputs stay in
   `[0, 3329)` with no arithmetic overflow.
3. `mldsa_butterfly_stays_canonical`: canonical ML-DSA butterfly inputs stay in
   `[0, 8_380_417)` with no arithmetic overflow.
4. `mlkem_sampler_accepts_only_reduced_candidates`: every accepted candidate from
   arbitrary 3-byte chunks is below 3329.
5. `mldsa_sampler_accepts_only_reduced_candidates`: every accepted candidate from
   arbitrary 3-byte chunks is below 8_380_417 (with the top bit masked).

`crates/pqverify-core/kani/proofs.rs`:

1. `frame_header_codec_is_canonical`: arbitrary 12-byte input decodes only if it
   is canonical, and every valid symbolic header round-trips through
   `encode`/`decode`.
2. `digest_ct_eq_matches_byte_equality`: `Digest::ct_eq` matches bytewise
   equality for arbitrary 32-byte digests.
3. `checkpoint_classification_is_exact`: symbolic stage, sequence, and digest
   pairs classify as `Stage`, `Sequence`, `Digest`, or match with the documented
   precedence.
4. `mismatch_latch_preserves_first_mismatch`: the first latched mismatch index,
   kind, and checkpoint pair are unchanged by later observations.
5. `session_rejects_push_after_finish`: after `finish`, `push` and a repeated
   `finish` return `InvalidState` and the pair count remains unchanged.
6. `transcript_rejects_oversize_payload_without_mutation`: an oversized payload
   returns `InvalidArgument` and leaves digest and frame count unchanged.

The same gates run as blocking CI jobs in `.github/workflows/ci.yml`; the
mandatory Kani job runs both packages and is not marked continue-on-error.
Packet 3 adds no new Kani harnesses; host parser/FFI boundaries use typed error
tests, ABI static assertions, C/C++/Python smoke, and deterministic fuzz smoke.

## Layout

```text
pqverify/
├── crates/pqverify-core/
│   ├── REVIEW.md
│   ├── kani/proofs.rs
│   ├── src/{lib,digest,frame,transcript,session}.rs
│   └── tests/trace_divergence.rs
├── crates/pqverify-primitives/
│   ├── REVIEW.md
│   ├── kani/proofs.rs
│   └── src/
│       ├── error.rs
│       ├── secret.rs
│       ├── keccak/{f1600,sponge,mod}.rs
│       ├── ntt/{ml_kem,ml_dsa,tables,util,mod}.rs
│       └── sampling/{ml_kem,ml_dsa,mod}.rs
├── crates/pqverify-acvp/
│   ├── REVIEW.md
│   ├── src/{lib,error,schema,corpus,hex,report,runner}.rs
│   ├── src/adapters/{mod,ml_kem,ml_dsa}.rs
│   └── tests/{acvp_parser,fuzz_smoke}.rs
├── crates/pqverify-ffi/
│   ├── REVIEW.md
│   ├── src/{lib,error,types,engine,ffi}.rs
│   └── tests/{ffi_roundtrip,fuzz_smoke}.rs
├── include/pqverify.h
├── examples/cocotb/pqverify_driver.py
├── examples/verilator/pqverify_tb.cpp
├── testdata/acvp/*.json
├── testdata/acvp/negative/*.json
├── testdata/kat/sha3_256.json
├── tests/ffi_header_smoke.c
├── fuzz/fuzz_targets/{acvp_json,ffi_buffers}.rs
├── scripts/{check-no-alloc,check-unsafe,check-hygiene,check-size,check-headers,check-ffi-smoke,install-kani}.sh
├── .github/workflows/ci.yml
├── cbindgen.toml
├── deny.toml
├── rust-toolchain.toml
└── README.md
```

## Local verification

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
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

`scripts/check-headers.sh` and `scripts/check-ffi-smoke.sh` require cbindgen
`0.29.4` in `PATH`, plus `cc`, `c++`, and `python3`. `env -u RUSTC_WRAPPER`
avoids wrapper incompatibilities with `kani-compiler` (for example when
`sccache` is enabled locally); CI does not set a wrapper.

## License

Apache-2.0 only. See [LICENSE](LICENSE).
