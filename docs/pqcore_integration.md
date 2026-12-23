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
  now provided by `pqverify_engine_push_trace_record` and
  `pqverify_engine_push_trace_line`; the ACVP adapters remain open slices.
- This is cross-implementation evidence, not ACVP, FIPS, or side-channel
  validation.
