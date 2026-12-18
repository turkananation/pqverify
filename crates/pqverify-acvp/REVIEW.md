# Review packet: `pqverify-acvp`

Estimated human review time: **20–30 minutes**.

## 1. Purpose and non-goals

`pqverify-acvp` is the host-side ingress for ACVP/KAT JSON vector files. It
loads bounded files, validates the common vector-set/group/case envelope,
dispatches supported primitive operations to `pqverify-primitives`, and renders
a deterministic JSON report.

Non-goals:

- Full ACVP/FIPS 203/204/205 protocol conformance or NIST server integration.
- Full key generation, encapsulation, decapsulation, signing, or verification.
- Adapter backends for SLH-DSA, LMS/XMSS, or FN-DSA in this packet.

## 2. Trust boundary and dataflow

```text
Untrusted filesystem / JSON text
                |
                v
+----------------------------------------------+
| pqverify-acvp  (std, #![forbid(unsafe_code)]) |
| corpus.rs -> schema.rs -> runner.rs           |
|                |              |               |
|                |              +--> report.rs  |
|                v                              |
| adapters/{ml_kem,ml_dsa}.rs (feature-gated)   |
+----------------------------------------------+
                |
                | typed arrays / Result<bool>
                v
+----------------------------------------------+
| pqverify-primitives  (no_std, safe, no alloc) |
+----------------------------------------------+
```

Rules:

- File reads are capped at `MAX_VECTOR_FILE_BYTES` (1 MiB).
- Structural validation rejects non-object roots, missing/empty groups, missing
  operations, missing/empty tests, wrong field types, and unknown algorithms.
- Operation-specific fields are validated by the selected adapter; malformed
  fields produce `CaseStatus::Error(Error)` without aborting the run.
- Unsupported families/operations are reported per case as
  `CaseStatus::Unsupported`.
- The crate forbids `unsafe` and denies panicking/unwrapped/indexing constructs.

## 3. Public API

- `parse_vector_set(&str) -> Result<VectorSet>`
- `AlgorithmFamily::{MlKem, MlDsa, SlhDsa, LmsXmss, FnDsa}` with `parse`/`as_str`
- `VectorSet`, `TestGroup`, `TestCase` accessors
- `corpus::{MAX_VECTOR_FILE_BYTES, Corpus, load_vector_set, load_corpus_dir}`
- `run_vector_set(&VectorSet) -> RunReport`
- `RunReport::{algorithm, groups, total, passed, failed, unsupported, errors,
  is_success, to_json}` and `GroupReport`/`CaseReport`/`CaseStatus`

Feature flags `ml-kem-adapter` and `ml-dsa-adapter` are enabled by default.
Disabling them keeps parsing/dispatch/reporting available and reports all
ML-KEM/ML-DSA operations as `Unsupported`.

## 4. State machine and invariants

- Parsing is a pure `&str -> Result<VectorSet>` transition; no shared state.
- A parsed `VectorSet` is immutable. Every group/case is reported in input order.
- `RunReport::is_success` requires at least one case and all cases `Pass`.
- Error codes reuse `pqverify_primitives::ErrorCode`; detail tags are stable
  per module and never panic on malformed input.
- Primitive adapters are deterministic: same input bytes yield same output.

## 5. Unsafe justification

None. The crate is `#![forbid(unsafe_code)]`; `scripts/check-unsafe.sh` enforces
that no unsafe token appears outside the isolated FFI crate.

## 6. Requirements mapped to tests

| ID | Requirement | Evidence |
| --- | --- | --- |
| ACVP-R1 | Parse all five family names and aliases | `schema::tests::recognizes_all_five_algorithm_families`, `tests/acvp_parser.rs::corpus_covers_all_five_families...` |
| ACVP-R2 | Reject malformed JSON/envelopes with typed errors | `schema::tests::rejects_malformed_documents_without_panicking`, `tests/acvp_parser.rs::malformed_documents_and_missing_files_return_typed_errors` |
| ACVP-R3 | Bound file size and handle I/O errors | `tests/acvp_parser.rs` negative path checks; `corpus.rs` constants/checks |
| ACVP-R4 | Hex decode little-endian vectors exactly | `hex::tests::{decodes_hex_case_insensitively, rejects_malformed_hex}` |
| ACVP-R5 | Run ML-KEM NTT/INTT/SampleNTT reference vectors | `tests/acvp_parser.rs::{loads_and_runs_ml_kem_reference_vectors, negative_vectors_report_failures_and_field_errors}` |
| ACVP-R6 | Run ML-DSA NTT/INTT/RejNTTPoly reference vectors | `tests/acvp_parser.rs::loads_and_runs_ml_dsa_reference_vectors` |
| ACVP-R7 | Unsupported families/operations are typed `Unsupported` | `tests/acvp_parser.rs::corpus_covers_all_five_families...`, `report_renders_json...` |
| ACVP-R8 | Reports are machine-readable JSON | `tests/acvp_parser.rs::report_renders_json_with_algorithm_and_case_statuses` |
| ACVP-R9 | KAT file matches SHA3-256 primitive | `tests/acvp_parser.rs::sha3_kat_file_matches_primitive_outputs` |
| ACVP-R10 | Malformed mutations never panic | `tests/fuzz_smoke.rs`, optional `fuzz/fuzz_targets/acvp_json.rs` |

## 7. Residual risks and claim limits

- The envelope schema is intentionally a foundation subset, not the complete
  NIST ACVP JSON schema (prompt fields, capabilities, vendor metadata, etc.).
- Adapters cover primitive-level ML-KEM/ML-DSA operations only; they do not
  validate full FIPS keygen/encap/sign flows.
- `serde_json` is a host-side dependency and is excluded from RISC-V/no_std
  builds; its resource use is bounded by the 1 MiB file cap and structural
  validation, not by a fixed parser memory budget.
- No Kani proofs target this crate in packet 3; fuzz smoke tests and typed
  error tests cover parser robustness.

## 8. Review checklist

- [ ] Confirm the host-only trust boundary and feature gating.
- [ ] Confirm unsupported operations never panic or misclassify success.
- [ ] Confirm testdata files are hand-selected reference vectors, not claimed
      upstream ACVP conformance files.
