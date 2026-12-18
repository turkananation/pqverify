# Review packet: `pqverify-core`

Estimated human review time: **25–35 minutes**.

## 1. Purpose and non-goals

`pqverify-core` is the fixed-buffer golden-model orchestration layer: canonical
digest values, frame headers, chained SHA3-256 transcripts, and trace sessions
that compare golden versus observed checkpoints and latch the first mismatch.
It depends only on `pqverify-primitives`.

Non-goals: ACVP/JSON parsing, C ABI handling, RTL simulation, host transport,
full post-quantum schemes, or side-channel/fault certification.

## 2. Trust boundary and dataflow

```text
Untrusted golden/observed checkpoints, frame bytes, payload slices
                               |
                               v
+--------------------------------------------------------------+
| pqverify-core  (no_std, #![forbid(unsafe_code)], no alloc)   |
| digest.rs | frame.rs | transcript.rs | session.rs            |
+--------------------------------------------------------------+
                               |
                               | safe primitive calls
                               v
+--------------------------------------------------------------+
| pqverify-primitives  (Keccak, error codes)                    |
+--------------------------------------------------------------+
```

Rules: payload length is capped at 512 bytes, frame headers are canonical
12-byte big-endian values with version/reserved/length checks, digest equality
routes through `subtle::ConstantTimeEq`, and finished sessions reject further
pushes or finishes.

## 3. Public API

- `digest::{DIGEST_BYTES, Digest}` with `from_bytes`, `as_bytes`, `into_bytes`,
  `ct_eq`, constant-time `PartialEq`, and hex `Debug`.
- `frame::{PROTOCOL_VERSION, FRAME_HEADER_BYTES, MAX_PAYLOAD_BYTES,
  FrameHeader}` with `new`, `from_parts`, accessors, `encode`, `decode`, `parse`.
- `transcript::Transcript` with `new`, `digest`, `frame_count`, `append`,
  `reset`.
- `session::{MismatchKind, Checkpoint, PairOutcome, FirstMismatch,
  SessionSummary, compare_checkpoints, TraceSession}` plus re-exported
  `Error`/`ErrorCode`/`Result`.

## 4. State machine and invariants

`TraceSession`: `Running -> Finished` via `finish`; `reset` returns to empty.

- Every accepted push appends the observed checkpoint to the transcript,
  whether it matched or not; the first mismatch is latched and never replaced.
- Mismatch precedence is `Stage`, then `Sequence`, then constant-time `Digest`.
- `finish` captures pair count, first mismatch, and transcript digest; repeated
  `finish` or any later `push` returns `InvalidState`.
- `Transcript::append` rejects payloads over `MAX_PAYLOAD_BYTES` without
  mutating digest or frame count.
- Frame parse rejects wrong lengths, unsupported version, non-zero reserved
  bytes, and out-of-budget payload lengths.

## 5. Unsafe justification

None. The crate is `#![no_std]`, `#![forbid(unsafe_code)]`, and uses no `alloc`;
panicking/indexing constructs are denied by workspace and crate lints.

## 6. Requirements mapped to tests

| ID | Requirement | Evidence |
| --- | --- | --- |
| CORE-R1 | Digest constants/round-trip/redacted debug/constant-time eq | `digest::tests::*`, Kani `digest_ct_eq_matches_byte_equality` |
| CORE-R2 | Canonical frame codec and payload budget | `frame::tests::*`, Kani `frame_header_codec_is_canonical` |
| CORE-R3 | Transcript framing/chaining/reset/known answers | `transcript::tests::*`, Kani `transcript_rejects_oversize_payload_without_mutation` |
| CORE-R4 | Checkpoint mismatch precedence | `session::tests::compare_reports_first_differing_field`, Kani `checkpoint_classification_is_exact` |
| CORE-R5 | First-mismatch latch and transcript coupling | `session::tests::first_mismatch_is_latched_and_transcript_covers_all_pairs`, Kani `mismatch_latch_preserves_first_mismatch` |
| CORE-R6 | Finish guard | `session::tests::finish_is_guarded_and_blocks_further_pushes`, Kani `session_rejects_push_after_finish` |
| CORE-R7 | Integrated divergence scan | `tests/trace_divergence.rs::trace_divergence_latches_first_mismatch_and_preserves_transcript` |
| CORE-R8 | no_std/no-alloc/unsafe-free and size budget | RISC-V build, `scripts/check-{no-alloc,unsafe,size}.sh` |

## 7. Residual risks and claim limits

- Transcript and session behavior is proven only for the listed bounded
  properties; unbounded session lengths rely on checked pair-count increments
  and SHA3-256 transcript assumptions.
- `Digest` carries public evidence values, not secret key material; constant-
  time comparison does not imply broader side-channel resistance.
- `riscv32imac` release `.text` budget is 8,192 B; current measured size is
  2,079 B.

## 8. Review checklist

- [ ] Confirm all state mutations occur only after validation.
- [ ] Confirm observed checkpoints are chained on every accepted push.
- [ ] Confirm Kani harnesses cover the claimed state-machine invariants.
