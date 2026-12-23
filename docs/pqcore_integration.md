# PQCore integration notes

Status: analysis, proposed slices, and recorded results. The first slices are
implemented (`pqverify-pqcore`, `pqverify-trace`, `pqverify-cosim`); the result
sections below record what ran and what remains limited. Nothing here is a
validation or certification claim, and no registry row changes because of it.

PQCore has advanced past the assumptions this repository was scaffolded on:
it now exports a 36-function C ABI, ships full ACVP/Wycheproof corpora,
has SIMD and hardware-seam kernels, and has a firmware consumer with a
concrete boot-image format. This note records where PQVerify fits and what
the next slices are.

## What PQVerify already provides

- `pqverify-primitives`: Keccak/SHA-3/SHAKE, ML-KEM and ML-DSA NTT/INTT,
  sampling - all `no_std`, safe, allocation-free.
- `pqverify-core`: 32-byte digest, 12-byte frame header with a 512-byte
  payload budget, chained SHA3-256 transcript, trace session and checkpoint
  comparison with first-mismatch latching.
- `pqverify-acvp` and `pqverify-ffi`: bounded vector parsing and an opaque
  engine handle behind a stable C ABI.

## Where PQCore can plug in

| Slice | PQCore input | PQVerify output |
| --- | --- | --- |
| Golden-model cross-check | PQCore reference kernels and corpora | Stage-by-stage equality evidence for Keccak, NTT and sampling |
| Measured-boot attestation | PQFW `MeasurementLog` digests | Chained transcript with checkpoint comparison |
| Co-simulation checkpoints | Checkpoint digests emitted by PQCore harnesses | Engine-side comparison against RTL traces |
| ACVP corpus reuse | PQCore `testdata/` corpora | One vector inventory instead of two |
| Frame alignment | PQFoundry wire frame (CRC-32C) | Decision: shared envelope or documented distinct protocols |

## Proposed first slice: `pqverify-pqcore` cross-check

Create a new workspace member `crates/pqverify-pqcore` that depends on the
sibling PQCore checkout by path and proves agreement stage by stage:

1. `pqcore-hash` vs `pqverify-primitives::keccak` for SHA3-256, SHAKE128 and
   SHAKE256 on fixed and rate-boundary inputs.
2. `pqcore-math` ML-KEM NTT/INTT vs `pqverify-primitives::ntt::ml_kem`,
   including the representation differences (canonical vs lazy range) - if
   the representations differ, compare after an explicit documented
   canonicalization, never by weakening the assertion.
3. ML-DSA NTT likewise.
4. Sampling: PQCore's `SampleNTT`/`RejNTTPoly` vs PQVerify's samplers on
   identical seed streams.

Rules:

- Path dependency on `../../../pqcore` (the checkout is a sibling), never a
  copy of PQCore code.
- `#![forbid(unsafe_code)]`, no allocation in the comparison itself, and no
  panicking constructs in production code (tests may use the existing test
  conventions).
- Record any mismatch as a finding, not as a tolerance change.
- This is cross-implementation evidence, not ACVP or FIPS validation.

## Constraints and non-claims

- No RTL, FPGA or silicon is present; PQVerify's hardware role remains a
  golden model and a host harness.
- No FIPS 140-3, CMVP, ACVP or side-channel claim is made here.

## Result: first slice implemented

Status: implemented as the workspace member `crates/pqverify-pqcore` with
path dependencies on `pqcore-hash`, `pqcore-math` and `pqcore-mldsa` in the
sibling checkout. No PQCore code was copied.

Commands run from the repository root:

```text
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --all-targets --locked
```

All three pass. The workspace test run reports 84 passed, 0 failed
(`pqverify-pqcore` contributes 14 of them). No mismatches were found.

Comparison coverage:

- SHA3-256: fixed inputs and every input length `0..=300` (crosses the
  136-byte rate twice).
- SHAKE128: fixed inputs; input lengths
  `{0,1,167,168,169,335,336,337,400}` crossed with output lengths
  `{1,16,167,168,169,336,512}`.
- SHAKE256: fixed inputs; input lengths
  `{0,1,135,136,137,271,272,273,400}` crossed with output lengths
  `{1,16,135,136,137,272,512}`.
- ML-KEM NTT/INTT: zero, all-`q-1`, three pseudo-random polynomials, and an
  NTT/INTT round trip, all compared against `pqcore-math::mlkem`.
- ML-DSA NTT/INTT: zero, all-`q-1`, three pseudo-random polynomials, and an
  NTT/INTT round trip, all compared against `pqcore-mldsa::ntt`.
- ML-DSA sampling: `RejNTTPoly` compared against
  `pqcore-mldsa::sampling::rej_ntt_poly` for five `rho` patterns and seven
  index pairs, plus determinism and canonical-range checks.

Limitations recorded honestly:

- PQCore's ML-KEM `SampleNTT` (`sample_ntt` in `pqcore-mlkem`) is private,
  so there is no public ML-KEM sampler to cross-check. Only the ML-DSA
  sampler is compared.
- PQCore stores ML-DSA coefficients as `i32` while PQVerify uses `u32`. The
  PQCore NTT kernels keep coefficients canonical `[0, q)` at their
  boundaries, so the comparison converts with checked `try_from`; a negative
  or out-of-range representative is reported as an error, never normalized
  or tolerated.
- This is cross-implementation evidence, not ACVP or FIPS validation.

## Result: trace contract, co-simulation reader, and extended PQCore cross-checks

Status: implemented. Two workspace members were added and `pqverify-pqcore`
was extended. No PQCore code was copied, and every comparison is made through
PQCore's public API.

Crates added or changed:

- `crates/pqverify-trace` (new, `no_std`, safe, allocation-free): 39-byte
  `TraceRecord { stage: u16, sequence: u32, kind: u8, digest: [u8; 32] }`
  with canonical big-endian encoding and strict decoding; a chained
  SHA3-256 transcript over records; the `TraceSink` trait; and a
  `TraceComparator` that latches the first mismatch and never overwrites it.
- `crates/pqverify-cosim` (new, host-only, `std` allowed): the
  transport-agnostic `TraceSource` trait, a `VerilatorTraceReader` for
  `stage sequence kind digest` hex lines, and `compare_sources`, which
  reports the first field mismatch plus any length mismatch.
- `crates/pqverify-pqcore`: added `mlkem`, `slhdsa`, `xmss`, and `lms`
  modules with path dependencies on `pqcore-mlkem`, `pqcore-secret`,
  `pqcore-slhdsa`, `pqcore-lms`, and `pqcore-xmss`.

Commands run from the repository root, all passing:

```text
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --all-targets --locked
```

The workspace test run reports 114 passed, 0 failed: `pqverify-primitives`
31, `pqverify-core` 19, `pqverify-trace` 13, `pqverify-acvp` 14,
`pqverify-ffi` 6, `pqverify-pqcore` 23, `pqverify-cosim` 8. The
`pqverify-pqcore` count grew from 14 to 23.

Comparison coverage added in `pqverify-pqcore`:

- ML-KEM (512, 768, 1024): deterministic key generation is checked for the
  `dkPKE || ek || H(ek) || z` layout, the embedded `H(ek)` and `z`; the
  encapsulation shared secret is recomputed as
  `K = SHA3-512(m || SHA3-256(ek))[0..32]`; honest decapsulation must return
  that secret; and decapsulation of a corrupted ciphertext must return the
  implicit-rejection secret `J(z || c) = SHAKE256(z || c, 32)` and must differ
  from the honest secret.
- SLH-DSA: PQCore `Address` full and compressed encodings are compared with
  an independent FIPS 205 encoder for all seven address types and three field
  patterns (zero, mixed, all-ones).
- XMSS: domain hashing for both SHAKE256 sets (`SHAKE256(toByte(domain, pad)
  || parts)`), `base_w` for every input length `0..=33`, WOTS+ message digits
  for all four hash functions, and full WOTS+ chain batches
  `(start, steps) in {(0,0), (0,15), (2,5), (14,1)}` for both SHAKE256 sets
  against an independent SP 800-208 tweaked-hash chain.
- LMS: `hash_parts` for both SHAKE256 sets over five part lists, including an
  empty part list.

Trace and co-simulation coverage:

- Record encoding has an explicit byte-level known answer, decode round
  trips, and rejects truncated (0, 1, 6, 7, 38 bytes) and trailing input.
- Transcript known answers were computed independently with Python
  `hashlib`: the empty chain, one record, two records, and a reordered chain,
  each asserted against the Rust implementation.
- A deliberate comparator mismatch is followed by two later mismatches and
  the first one (pair index, kind, both records) is still reported.
- The Verilator reader is tested with matching traces, a mismatching trace,
  every malformed reason, comment/blank skipping, I/O failure, and both
  length-mismatch directions.

Limitations recorded honestly:

- PQVerify still has no complete ML-KEM KEM, SLH-DSA, LMS, or XMSS
  implementation, so those comparisons cover public KDF, encoding, and hash
  boundaries rather than full KEM or signature outputs.
- ML-KEM `SampleNTT` remains private in `pqcore-mlkem`, so no ML-KEM sampler
  comparison is claimed.
- `pqcore-slhdsa`'s WOTS+ module is private, so SLH-DSA WOTS message digits
  are not reachable; only address encoding is compared.
- SHA-256-based LMS and XMSS paths cannot be compared because PQVerify has
  only Keccak primitives; those calls return `Unsupported` instead of being
  silently skipped.
- No RTL, FPGA, or silicon is attached, so the Verilator reader is exercised
  with synthetic traces only, not a live simulation dump.
- The optional ACVP SLH-DSA/LMS adapters were not added because PQVerify has
  no SLH-DSA or LMS implementation to adapt. The optional FFI trace session is
  now provided by `pqverify_engine_push_trace_record`,
  `pqverify_engine_push_trace_line` and the bounded
  `pqverify_engine_push_trace_line_n`; the ACVP adapters remain open slices.
- This is cross-implementation evidence, not ACVP, FIPS, or side-channel
  validation.

## Result: full ML-KEM golden model

Status: implemented. PQVerify now has its own complete ML-KEM-512/768/1024
implementation, validated against PQCore's checked-in corpora. No PQCore
code was copied; the corpora are data files read by the harness.

Crates added or changed:

- `crates/pqverify-mlkem` (new, `no_std`, safe, allocation-free): FIPS 203
  `ML-KEM.KeyGen_internal`, `Encaps_internal`, and `Decaps` with
  constant-time implicit rejection, plus the Section 7 encapsulation-key
  modulus check and decapsulation-key hash check. It is built only on
  `pqverify-primitives` (Keccak/SHA-3/SHAKE, the ML-KEM NTT/INTT, and
  `SampleNTT`); CBD sampling, compression, byte encoding, matrix generation,
  and the base-case multiply live in the new crate. Keys, ciphertexts, and
  shared secrets are written into caller-owned buffers, so the model never
  allocates.
- `crates/pqverify-pqcore/tests/mlkem_corpus.rs` (new): parses and runs the
  PQCore corpora against the model.

Validation results (exact counts):

- KAT corpus (`pqcore/testdata/mlkem/kat_MLKEM_{512,768,1024}.rsp`):
  **3000/3000 records pass** (1000 per parameter set). Each record checks the
  deterministic `pk` and `sk`, the deterministic `ct` and `ss`, honest
  decapsulation, and implicit rejection (`ct_n` must decapsulate to `ss_n`).
- ACVP corpus (`pqcore/testdata/mlkem/acvp/`): **240/240 records pass** -
  75 keyGen records, plus 165 encapDecap records (75 encapsulation,
  30 decapsulation, 30 encapsulation-key checks, 30 decapsulation-key
  checks). Key-check records include both accepted and rejected keys.

Commands run from the repository root, all passing:

```text
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --all-targets --locked
scripts/check-no-alloc.sh
scripts/check-unsafe.sh
scripts/check-hygiene.sh
scripts/check-headers.sh
```

The workspace test run reports **208 passed, 0 failed, 1 ignored**.
`pqverify-mlkem` contributes 16 unit tests and the corpus harness 2
integration tests (3000 KAT records and 240 ACVP records).

The root manifest adds `[profile.test.package.pqverify-mlkem]` and
`[profile.test.package.pqverify-primitives]` with `opt-level = 3`: in an
unoptimized test build the 3000-vector KAT run takes about 253 seconds,
and about 7 seconds optimized. Overflow checks stay enabled; only codegen
optimization changes.

Limitations recorded honestly:

- The model is a golden model, not a hardened deployment library. Constant
  time is claimed only for the implicit-rejection selection and the
  decapsulation-key hash comparison; no broader side-channel claim is made.
- The KAT/ACVP harness reads the sibling PQCore checkout's corpus files by
  path, like the existing path dependencies; it does not vendor them.
- This is cross-implementation and corpus evidence, not ACVP certification,
  FIPS 203 validation, or a side-channel evaluation.

## Result: console ACVP scrolling, live transports, and pqtrace fuzz targets

Status: implemented. This slice is host-only console/co-simulation polish; no
`no_std` library crate or the FIPS boundary changed.

Changes:

- `crates/pqverify-console`: the ACVP tab is no longer clipped to the pane
  height. `App` keeps an ACVP scroll offset (`[` / `]` page it, clamped to the
  last rendered line), the renderer applies `Paragraph::scroll`, and the
  footer/help overlay mention the keys. The lockstep table keeps its existing
  `pgup`/`pgdn`/`home`/`end` paging, so no existing key changed meaning.
- `crates/pqverify-cosim/src/live.rs` (new): `open_live_input` opens a regular
  file or FIFO as before, connects to a Unix stream socket when the path is a
  socket, and reads `shm:PATH` shared-memory append logs through
  `SharedMemoryReader`. `SharedMemoryWriter` implements the producer side of
  the documented header protocol (magic, published length, closed flag). The
  console's `open_source` now delegates to it, so `--golden`, `--observed`,
  and `--trace` accept all three transports; `-` still means standard input.
- `fuzz/fuzz_targets/pqtrace_canonical.rs` (new): fuzzes the `no_std` pqtrace
  decoder (`decode_envelope`, `decode_checkpoint`, checkpoint fields, secret
  field detection) in `pqverify-trace`.
- `fuzz/fuzz_targets/pqtrace_host.rs` (new): fuzzes the host JSONL reader
  (`PqTraceReader::next_event`) in `pqverify-cosim` with a bounded loop.
  `fuzz/Cargo.toml` now path-depends on both crates.

Commands run from the repository root, all passing:

```text
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --all-targets --locked
cargo check --manifest-path fuzz/Cargo.toml --bins
```

The workspace test run reports **215 passed, 0 failed, 1 ignored**: the
console adds three tests (reducer ACVP paging, renderer scroll visibility,
shared-memory console input) and `pqverify-cosim` adds four live-transport
unit tests. The fuzz workspace compiles all four targets; the two new targets
also ran 200 libFuzzer iterations each with no crash. Linking the fuzz
binaries in this environment needs a `libstdc++.so` development symlink that
the image does not ship; that affects the pre-existing targets too.

Limitations recorded honestly:

- The ACVP view scrolls vertically only; long file names are still truncated
  horizontally by the pane width.
- The shared-memory transport is a single-producer append log polled by the
  reader, not a multi-producer lock-free ring; torn-line handling is left to
  the line readers' buffering.
- Fuzzing here is smoke evidence (short runs), not a coverage claim.
- No RTL, FPGA, or silicon is attached, so the transports are exercised with
  synthetic producers only.

## Result: SLH-DSA SHAKE golden model

Status: implemented. PQVerify now has its own FIPS 205 SLH-DSA implementation
for the six SHAKE parameter sets, cross-checked against PQCore's public API
and against PQCore's checked-in ACVP sample corpus. No PQCore code was
copied.

Crates added or changed:

- `crates/pqverify-slhdsa` (new, `no_std`, safe, allocation-free): FIPS 205
  address encoding (32-byte and 22-byte compressed forms), the
  `F`/`H`/`T`/`PRF`/`PRF_msg`/`H_msg` functions over SHAKE256, WOTS+ message
  digits (including the checksum), chains, `wots_pkGen`, `wots_sign`, and
  `wots_pkFromSig`, FORS, XMSS, the hypertree, key generation, deterministic
  pure/internal/pre-hash signing, and verification. `PreHash` covers the
  Keccak-based pre-hash functions (SHA3-224/256/384/512, SHAKE128,
  SHAKE256); the SHA-2 pre-hashes are absent.
- `crates/pqverify-slhdsa/tests/acvp_corpus.rs` (new): runs PQCore's ACVP
  sample corpus. The corpus is data, read from the sibling checkout; the
  runner does not link PQCore.
- `crates/pqverify-pqcore/tests/slhdsa_model.rs` (new): cross-checks the
  model against PQCore's public keygen/sign/verify API.

Cross-check results against PQCore (public API only):

- Deterministic key generation is byte-identical for all six SHAKE sets.
- PQCore accepts the PQVerify signature for all six sets (and PQVerify
  verifies its own signatures).
- The full deterministic signature is byte-identical on
  SLH-DSA-SHAKE-128f. Exact equality on the other sets is bounded because
  PQCore's signing is roughly two orders of magnitude slower (29 s versus
  0.28 s for SHAKE-128f on the reference host); the ACVP corpus still checks
  exact signatures for every set.

ACVP sample corpus results (`pqcore/testdata/slhdsa/acvp/`), SHAKE-set
cases only:

- keyGen: **60/60 pass**, 60 unreachable (the six SHA-2 sets).
- sigGen: **240/240 pass**, 384 unreachable. Of the passing cases, every
  deterministic signature for the `f` sets and one per `s` set is reproduced
  exactly (the slow sets are budgeted), pre-hash cases cover the Keccak
  pre-hashes, and randomized cases are verified rather than reproduced.
- sigVer: **212/212 pass**, 292 unreachable.
- Unreachable total: 736 of 1248 cases, all requiring SHA-2.

Unit tests in `pqverify-slhdsa` (17) include the FIPS 205 encodings, the
checksum digits, WOTS+ chain round trips, FORS round trips, and an XMSS node
known answer generated by the independent `slh-dsa-py` model.

Commands run from the repository root, all passing:

```text
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --all-targets --locked
```

The workspace test run reports **241 passed, 0 failed, 1 ignored**:
`pqverify-slhdsa` contributes 17 unit tests and 3 corpus tests, and
`pqverify-pqcore` 6 cross-check tests.

Limitations recorded honestly:

- The six SHA-2 parameter sets and the SHA-2 pre-hash functions cannot run
  because PQVerify's primitive layer has no SHA-256/SHA-512, HMAC, or MGF1.
- `pqcore-slhdsa` keeps WOTS+, FORS, XMSS, hypertree, hashing, and the engine
  private, so internal stages are cross-checked only through its public
  keygen/sign/verify outputs, not stage by stage.
- Exact re-signing of every deterministic case for the slow sets is bounded
  for runtime reasons; those cases are verified instead.
- The corpus runner reads the sibling PQCore checkout's test data by path; it
  does not vendor it.
- This is cross-implementation and corpus evidence, not ACVP certification,
  FIPS 205 validation, or a side-channel evaluation.

## Result: SHA-2 SLH-DSA sets, pinned corpora, and slow-set exactness

Status: implemented. This slice closes the limitations recorded for the
SLH-DSA golden model: the SHA-2 hash suite, every pre-hash interface, corpus
independence from the sibling checkout, and exact re-signing of the slow sets
behind an ignored test.

Changes:

- `crates/pqverify-primitives/src/sha2.rs` (new): SHA-256 and SHA-512 with the
  SHA-224/384/512-224/512-256 initial states, plus HMAC-SHA-256 and
  HMAC-SHA-512 (FIPS 180-4, FIPS 198-1). Streaming and one-shot APIs, `no_std`,
  allocation-free, no unsafe code, no panicking constructs; the constants are
  the FIPS fractional-root values and are checked by FIPS/RFC 4231 KATs.
- `crates/pqverify-slhdsa`: all twelve FIPS 205 parameter sets, the SHA-2 hash
  suite (compressed addresses, block-size zero padding of `PK.seed`, HMAC
  `PRF_msg`, MGF1 `T`/`H_msg`), and all twelve pre-hash functions.
- `scripts/fetch-pqcore-vectors.sh` (new) plus
  `testdata/pqcore-vectors.sha256`: copies the 13 corpus files the tests read
  from a PQCore checkout and verifies each SHA-256 pin. The corpus tests read
  `testdata/pqcore-vectors/` and fail with an explicit message when it is
  absent. The corpus is 102 MiB, so it is fetched rather than vendored, and
  `testdata/pqcore-vectors/` is ignored by git.

ACVP sample corpus: every one of the **1,248 cases is reachable and passes** -
keyGen 120/120, sigGen 624/624, sigVer 504/504 - across all twelve parameter
sets and the external pure, external pre-hash, and internal interfaces. Each
set contributes 10 keyGen, 52 sigGen, and 42 sigVer cases; per set the sigGen
split is 14 external pure, 24 external pre-hash (12 deterministic + 12
randomized), and 14 internal (7 + 7), and the sigVer split is 14 per
interface.

PQCore cross-check (`crates/pqverify-pqcore/tests/slhdsa_model.rs`): the six
SHAKE sets keep their existing keygen equality, PQCore acceptance of the
PQVerify signature, and exact 128f signature equality, and SLH-DSA-SHA2-128f
is added for keygen equality plus PQCore acceptance of the PQVerify
signature. Exact SHA-2 signature equality against PQCore is not added
because PQCore's signing is about two orders of magnitude slower than the
model's; the ACVP corpus checks exact SHA-2 signatures instead.

Slow sets: `slow_set_exact_signatures` in
`crates/pqverify-slhdsa/tests/acvp_corpus.rs` is `#[ignore]`d and reproduces
every deterministic signature exactly (budget removed). Measured runtime:
about 13 minutes 20 seconds (800 s). Command:

```text
cargo test --release -p pqverify-slhdsa --test acvp_corpus --locked -- --ignored
```

Size budget: the SHA-2 addition grew the `pqverify-primitives` text section
from 12,090 B to 21,117 B on riscv32imac, so `scripts/check-size.sh` now uses
a 24,576 B primitives budget (documented in the script and README). The
`pqverify-core` budget is unchanged.

Limitations recorded honestly:

- `pqcore-slhdsa` keeps WOTS+, FORS, XMSS, hypertree, hashing, and the engine
  private, so internal stages remain cross-checked only through its public
  keygen/sign/verify outputs, not stage by stage.
- The corpus runner reads a fetched, checksum-pinned copy; it does not vendor
  the 102 MiB into git.
- The slow-set exact test takes about 13 minutes 20 seconds (800 s); the default corpus test
  reproduces one slow-set signature per set and verifies the rest.
- Fuzzing and unit tests are smoke/regression evidence, not a coverage claim.
- This is cross-implementation and corpus evidence, not ACVP certification,
  FIPS 205 validation, or a side-channel evaluation.
