# Changelog

## [Unreleased]

### Added

- Workspace now has ten crates: `pqverify-primitives`, `pqverify-mlkem`,
  `pqverify-slhdsa`, `pqverify-core`, `pqverify-trace`, `pqverify-acvp`,
  `pqverify-ffi`, `pqverify-pqcore`, `pqverify-cosim`, and
  `pqverify-console`.
- Full ML-KEM-512/768/1024 golden model (`pqverify-mlkem`) validated against
  the 3000-vector KAT corpus and 240 ACVP records.
- SLH-DSA SHAKE golden model (`pqverify-slhdsa`) covering addresses, WOTS+,
  FORS, XMSS, and the hypertree, cross-checked against PQCore and the ACVP
  sample corpus.
- SHA-256, SHA-512, their truncated variants, and HMAC in
  `pqverify-primitives`, enabling the six SHA-2 SLH-DSA parameter sets and
  every ACVP pre-hash interface.
- Checksum-pinned PQCore vector corpus (`scripts/fetch-pqcore-vectors.sh`)
  so tests do not silently depend on a sibling checkout.
- Console ACVP scrolling (`[` / `]`), Unix-socket and shared-memory live trace
  transports, and `pqtrace` fuzz targets.
- Keccak-f[1600], SHAKE128/256, SHA3-256, ML-KEM and ML-DSA NTT/INTT and
  rejection sampling.
- Fixed-buffer transcripts, canonical frame headers, constant-time digest
  comparison, and first-mismatch trace sessions.
- Five-family ACVP envelope parsing and dispatch with feature-gated ML-KEM and
  ML-DSA reference adapters.
- C ABI with opaque engine handles, `repr(C)` checkpoint/summary types, and a
  cbindgen-generated header.
- `pqverify_engine_push_trace_line_n`, a bounded trace-line entry point taking
  an explicit length: no NUL requirement, no scan past `line_len`, embedded
  NULs treated as ordinary bytes, and the 4096-byte line bound enforced before
  the pointer is read. `pqverify_engine_push_trace_line` is kept and
  documented as deprecated.
- Cocotb and Verilator host examples.
- Kani harnesses for primitive arithmetic and core state machines.
- Review packets and a documented claim boundary.

[Unreleased]: https://github.com/turkananation/pqverify
