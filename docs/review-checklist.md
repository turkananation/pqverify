# Review checklist

## Review packet (per crate)

- [ ] Purpose and non-goals are accurate.
- [ ] Trust boundary and dataflow match the code.
- [ ] Every public API item is documented.
- [ ] Invariants are stated and testable.
- [ ] Unsafe justification lists every boundary and `SAFETY` argument.
- [ ] Requirement IDs map to real tests or gates.
- [ ] Residual risks and claim limits are honest.

## Code

- [ ] No `unwrap`, `expect`, `panic!`, `todo!`, `unimplemented!`,
      `unreachable!`, implicit indexing, or lint suppression.
- [ ] Every fallible path returns `Result<T, Error>`.
- [ ] Validation precedes mutation and pointer arithmetic.
- [ ] Checked arithmetic on lengths, offsets, and counters.
- [ ] Loops bounded; no recursion.
- [ ] Secrets use `Zeroize`/`ZeroizeOnDrop`; comparisons use `ConstantTimeEq`.
- [ ] `#[repr(C)]` types have reserved fields and layout assertions.
- [ ] Each `unsafe` block is one operation with a `SAFETY` comment.
- [ ] ACVP adapters re-check lengths and ranges decoded from JSON.
- [ ] Unsupported families/operations return typed `Unsupported`, not a pass.

## Verification

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets --locked -- -D warnings`
- [ ] `cargo test --workspace --all-targets --locked`
- [ ] `cargo test --workspace --doc --locked`
- [ ] ACVP feature matrix (default, no-default, each adapter)
- [ ] `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked`
- [ ] RISC-V `no_std` builds for primitives and core
- [ ] `scripts/check-no-alloc.sh`
- [ ] `scripts/check-unsafe.sh`
- [ ] `scripts/check-hygiene.sh`
- [ ] `scripts/check-size.sh`
- [ ] `scripts/check-headers.sh`
- [ ] `scripts/check-ffi-smoke.sh`
- [ ] `cargo kani -p pqverify-primitives`
- [ ] `cargo kani -p pqverify-core`
- [ ] `cargo-deny check`

## Sign-off

| Role | Name | Date | Scope |
| --- | --- | --- | --- |
| Author | | | |
| Reviewer | | | |
| Security reviewer | | | |
| Safety reviewer | | | |

Sign-off records a review of the packet, not NASA/JPL certification.
