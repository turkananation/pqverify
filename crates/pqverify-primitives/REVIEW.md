# Review packet: `pqverify-primitives`

Estimated human review time: **25–35 minutes**.

## 1. Purpose and non-goals

`pqverify-primitives` provides fixed-width, deterministic reference arithmetic
and sponge primitives used as the golden model above RTL: Keccak-f[1600],
SHAKE128/SHAKE256/SHA3-256, ML-KEM and ML-DSA NTT/INTT, and the corresponding
deterministic rejection samplers. It also provides the shared `#[repr(C)]`
error type and fixed-size secret storage.

Non-goals: full ML-KEM/ML-DSA key generation, encapsulation, signing, or
verification; SLH-DSA/LMS/XMSS/FN-DSA; host-side JSON/FFI concerns; physical
side-channel or fault-injection evaluation.

## 2. Trust boundary and dataflow

```text
Untrusted coefficients, byte slices, seeds, domain/rate parameters
                                |
                                v
+--------------------------------------------------------------+
| pqverify-primitives  (no_std, #![forbid(unsafe_code)], no alloc) |
| error.rs | secret.rs | keccak/ | ntt/ | sampling/             |
+--------------------------------------------------------------+
                                |
                                v
Result<T, Error> or fixed-size output arrays; no I/O, no panics
```

Every fallible public operation validates lengths, ranges, and state-machine
ordering before arithmetic or buffered mutation. Secrets are confined to
`SecretBytes<N>`, which implements `Zeroize`, `ZeroizeOnDrop`, and
`ConstantTimeEq` and redacts `Debug`.

## 3. Public API

- `error::{Error, ErrorCode, Result}` with stable `#[repr(i32)]` status codes
  and `#[repr(C)]` eight-byte `Error`.
- `secret::SecretBytes<N>` with `new`, `zeroed`, `len`, `is_empty`, `as_slice`,
  `as_mut_slice`, `ct_eq`, and zeroize-on-drop behavior.
- `keccak::{State, STATE_LANES, keccak_f1600, KeccakSponge, Shake128, Shake256,
  sha3_256}`.
- `ntt::ml_kem::{N, MODULUS, ntt, intt}` and `ntt::ml_dsa::{N, MODULUS, ntt,
  intt}`.
- `sampling::ml_kem::sample_ntt`, `sampling::ml_dsa::rej_ntt_poly`.

## 4. State machine and invariants

- `KeccakSponge` moves `Absorbing -> Squeezing` via `finalize`; out-of-order
  calls, invalid rates, and squeezed-state absorbing return typed errors.
- ML-KEM coefficients are canonical in `[0, 3329)`; ML-DSA coefficients are
  canonical in `[0, 8_380_417)`. Out-of-range inputs return `OutOfRange`.
- Rejection samplers accept only reduced candidates and have bounded loop
  budgets; exhaustion returns `SamplingExhausted`.
- NTT/INTT round-trip and ML-DSA ring-homomorphism properties are checked in
  tests; no recursion is used in arithmetic loops.
- `SecretBytes` comparisons use `subtle::ConstantTimeEq`; drop zeroizes bytes.

## 5. Unsafe justification

None. The crate is `#![no_std]`, `#![forbid(unsafe_code)]`, and uses no `alloc`.
`clippy::indexing_slicing`, `unwrap_used`, `expect_used`, `panic`, `todo`,
`unimplemented`, and `unreachable` are denied.

## 6. Requirements mapped to tests

| ID | Requirement | Evidence |
| --- | --- | --- |
| PRIM-R1 | Stable error layout/codes | `error::tests::{status_codes_are_stable, error_accessors_and_display_preserve_fields}` |
| PRIM-R2 | Secret zeroization/redaction/constant-time compare | `secret::tests::{zeroize_clears_every_byte, debug_output_is_redacted, equal_secrets_compare_equal, different_secrets_compare_unequal}` |
| PRIM-R3 | Keccak/Sponge/SHAKE/SHA3 KAT and state guards | `keccak::sponge::tests::*` |
| PRIM-R4 | ML-KEM NTT/INTT canonical behavior | `ntt::ml_kem::tests::*`, `ntt::tables::tests::ml_kem_table_matches_root_definition` |
| PRIM-R5 | ML-DSA NTT/INTT canonical behavior and ring homomorphism | `ntt::ml_dsa::tests::*`, `ntt::tables::tests::ml_dsa_table_matches_root_definition` |
| PRIM-R6 | Sampler determinism and canonical output | `sampling::ml_kem::tests::*`, `sampling::ml_dsa::tests::*` |
| PRIM-R7 | Bounded arithmetic/sampler safety | `kani/proofs.rs` (5 harnesses), `scripts/check-size.sh` |

## 7. Residual risks and claim limits

- Tests cover reference prefixes/suffixes and structural properties, not a full
  upstream ACVP corpus or complete FIPS conformance.
- Constant-time comparison and zeroization are construction choices, not a
  physical side-channel or fault-injection evaluation.
- Kani proofs are bounded to the five listed harnesses, not full functional
  correctness of every loop.
- `riscv32imac` release `.text` budget is 16,384 B; current measured size is
  12,090 B.

## 8. Review checklist

- [ ] Confirm range checks precede arithmetic and sampling budgets stay bounded.
- [ ] Confirm no secret bytes leak through `Debug` output or error payloads.
- [ ] Confirm Kani harness assumptions match the public API preconditions.
