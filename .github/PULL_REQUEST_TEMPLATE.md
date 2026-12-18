## Summary

<!-- What changed and why. -->

## Scope

- [ ] ABI change (header regenerated, version considered)
- [ ] ACVP schema or adapter change (feature matrix updated)
- [ ] Primitive arithmetic change (Kani harness added/updated)
- [ ] Unsafe boundary change (README trust boundary updated)

## Verification

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets --locked -- -D warnings`
- [ ] `cargo test --workspace --all-targets --locked`
- [ ] `cargo test --workspace --doc --locked`
- [ ] ACVP feature matrix (default, no-default, each adapter)
- [ ] `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked`
- [ ] RISC-V `no_std` build for primitives and core
- [ ] `scripts/check-no-alloc.sh`
- [ ] `scripts/check-unsafe.sh`
- [ ] `scripts/check-hygiene.sh`
- [ ] `scripts/check-size.sh`
- [ ] `scripts/check-headers.sh`
- [ ] `scripts/check-ffi-smoke.sh`
- [ ] `cargo kani -p pqverify-primitives`
- [ ] `cargo kani -p pqverify-core`
- [ ] `cargo-deny check`

## Claim boundary

- [ ] No documentation claims full ACVP/FIPS conformance, certification, or RTL equivalence.
