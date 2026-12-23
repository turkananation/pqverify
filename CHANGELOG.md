# Changelog

## [Unreleased]

### Added

- Workspace now has seven crates: `pqverify-primitives`, `pqverify-core`,
  `pqverify-trace`, `pqverify-acvp`, `pqverify-ffi`, `pqverify-pqcore`, and
  `pqverify-cosim`.
- Keccak-f[1600], SHAKE128/256, SHA3-256, ML-KEM and ML-DSA NTT/INTT and
  rejection sampling.
- Fixed-buffer transcripts, canonical frame headers, constant-time digest
  comparison, and first-mismatch trace sessions.
- Five-family ACVP envelope parsing and dispatch with feature-gated ML-KEM and
  ML-DSA reference adapters.
- C ABI with opaque engine handles, `repr(C)` checkpoint/summary types, and a
  cbindgen-generated header.
- Cocotb and Verilator host examples.
- Kani harnesses for primitive arithmetic and core state machines.
- Review packets and a documented claim boundary.

[Unreleased]: https://github.com/turkananation/pqverify
