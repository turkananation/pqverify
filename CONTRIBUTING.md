# Contributing

1. One responsibility per crate; keep the trust boundaries in the README
   intact.
2. No `unwrap`, `expect`, `panic!`, `todo!`, `unimplemented!`, `unreachable!`,
   implicit indexing, or lint suppression in `crates/**/*.rs`.
3. `unsafe` only in `pqverify-ffi/src/ffi.rs` (or its tests), one operation per
   block, with a `SAFETY` justification.
4. Core crates stay `no_std` and allocation-free.
5. ACVP changes must keep the feature matrix green:
   default, `--no-default-features`, and each single adapter.
6. ABI or header changes require regenerating `include/pqverify.h` and updating
   the C `_Static_assert`s.
7. Update the crate `REVIEW.md` and the README evidence table.

Run the local gates:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --all-targets --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
scripts/check-no-alloc.sh
scripts/check-unsafe.sh
scripts/check-hygiene.sh
scripts/check-size.sh
scripts/check-headers.sh
scripts/check-ffi-smoke.sh
cargo kani -p pqverify-primitives
cargo kani -p pqverify-core
```

Rust 2024, pinned toolchain, 100-column formatting, functions under 60 lines,
no recursion.
