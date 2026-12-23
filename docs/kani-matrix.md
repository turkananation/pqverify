# Kani harness matrix

Last recorded run: Kani `0.68.0` (CBMC `6.11.0`) on the pinned Rust toolchain,
2026-12-18. Re-run the commands below to refresh. These are bounded proofs over
the listed properties, not full functional correctness or cryptographic
security proofs.

```bash
export PATH="$HOME/.kani/kani-0.68.0/bin:$PATH"
env -u RUSTC_WRAPPER cargo kani -p pqverify-primitives
env -u RUSTC_WRAPPER cargo kani -p pqverify-core
```

## `crates/pqverify-primitives/kani/proofs.rs` (5 harnesses)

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

## `crates/pqverify-core/kani/proofs.rs` (6 harnesses)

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
Later crates add no new Kani harnesses; host parser/FFI boundaries use typed
error tests, ABI static assertions, C/C++/Python smoke, and deterministic fuzz
smoke instead.
