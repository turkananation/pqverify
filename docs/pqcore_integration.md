# PQCore integration notes

Status: analysis and proposed slices. Nothing here is a validation or
certification claim, and no registry row changes because of it.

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
