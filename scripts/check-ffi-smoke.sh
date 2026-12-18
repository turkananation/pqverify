#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

cargo build -p pqverify-ffi --locked

target_dir="${CARGO_TARGET_DIR:-$root/target}/debug"
static_lib="$target_dir/libpqverify_ffi.a"
shared_lib="$target_dir/libpqverify_ffi.so"

if [[ ! -f "$static_lib" || ! -f "$shared_lib" ]]; then
    echo "ffi smoke check: expected FFI libraries are missing in $target_dir" >&2
    exit 1
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

cc -std=c11 -Wall -Wextra -Werror -Iinclude \
    tests/ffi_header_smoke.c "$static_lib" -lpthread -ldl -lm \
    -o "$tmp/ffi_smoke"
"$tmp/ffi_smoke"

c++ -std=c++17 -Wall -Wextra -Werror -Iinclude \
    examples/verilator/pqverify_tb.cpp "$static_lib" -lpthread -ldl -lm \
    -o "$tmp/verilator_tb"
"$tmp/verilator_tb"

PYTHONPYCACHEPREFIX="$tmp/pycache" PQVERIFY_LIB="$shared_lib" \
    python3 examples/cocotb/pqverify_driver.py

echo "ffi smoke check: passed (C link/run, C++ link/run, Python ctypes self-test)"
