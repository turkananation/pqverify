#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

# pqverify-ffi is the only allowlisted unsafe boundary. Every other crate must
# forbid unsafe code, and ffi pointer operations must live in src/ffi.rs with
# documented SAFETY comments (also enforced by clippy lints).
boundary_crates=("pqverify-ffi")

is_boundary_crate() {
    local name="$1"
    local boundary
    for boundary in "${boundary_crates[@]}"; do
        if [[ "$name" == "$boundary" ]]; then
            return 0
        fi
    done
    return 1
}

status=0

while IFS= read -r -d '' manifest; do
    crate_dir="$(dirname "$manifest")"
    crate_name="$(basename "$crate_dir")"
    lib="$crate_dir/src/lib.rs"
    if [[ ! -f "$lib" ]]; then
        echo "missing library root: $lib" >&2
        status=1
        continue
    fi
    if is_boundary_crate "$crate_name"; then
        if [[ ! -f "$crate_dir/src/ffi.rs" ]]; then
            echo "missing isolated FFI boundary: $crate_dir/src/ffi.rs" >&2
            status=1
        elif ! grep -q '// SAFETY:' "$crate_dir/src/ffi.rs"; then
            echo "missing SAFETY documentation in $crate_dir/src/ffi.rs" >&2
            status=1
        fi
        continue
    fi
    if ! grep -q '^#!\[forbid(unsafe_code)\]' "$lib"; then
        echo "missing #![forbid(unsafe_code)]: $lib" >&2
        status=1
    fi
done < <(find crates -mindepth 2 -maxdepth 2 -name Cargo.toml -print0 | sort -z)

matches="$(grep -rnE '\bunsafe\b' crates --include='*.rs' || true)"
code_matches="$(printf '%s\n' "$matches" | grep -vE '^[^:]+:[0-9]+:[[:space:]]*//' || true)"

non_boundary="$(printf '%s\n' "$code_matches" | grep -vE '^crates/pqverify-ffi/' || true)"
if [[ -n "$non_boundary" ]]; then
    echo "unsafe code is allowed only in crates/pqverify-ffi:" >&2
    printf '%s\n' "$non_boundary" >&2
    status=1
fi

ffi_misplaced="$(printf '%s\n' "$code_matches" \
    | grep -E '^crates/pqverify-ffi/' \
    | grep -vE '^crates/pqverify-ffi/(src/ffi\.rs|tests/)' || true)"
if [[ -n "$ffi_misplaced" ]]; then
    echo "unsafe code is confined to crates/pqverify-ffi/src/ffi.rs (and its tests):" >&2
    printf '%s\n' "$ffi_misplaced" >&2
    status=1
fi

if [[ "$status" -eq 0 ]]; then
    echo "unsafe check: passed (forbid unsafe in logic crates; documented FFI boundary)"
fi
exit "$status"
