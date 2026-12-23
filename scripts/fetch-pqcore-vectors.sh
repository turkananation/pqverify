#!/usr/bin/env bash
# Copies the PQCore vector corpora used by PQVerify tests into
# testdata/pqcore-vectors/ and verifies every file against the SHA-256 pins in
# testdata/pqcore-vectors.sha256.
#
# Source: a PQCore checkout, default ../pqcore, overridden with
# PQCORE_DIR. The corpus is data only; no PQCore code is copied.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source_dir="${PQCORE_DIR:-$root/../pqcore}"
source_testdata="$source_dir/testdata"
destination="$root/testdata/pqcore-vectors"
manifest="$root/testdata/pqcore-vectors.sha256"

if [[ ! -d "$source_testdata" ]]; then
    echo "fetch-pqcore-vectors: no PQCore testdata at $source_testdata" >&2
    echo "fetch-pqcore-vectors: set PQCORE_DIR to a PQCore checkout" >&2
    exit 1
fi
if [[ ! -f "$manifest" ]]; then
    echo "fetch-pqcore-vectors: missing checksum manifest $manifest" >&2
    exit 1
fi

while read -r expected relative; do
    [[ -z "${expected:-}" ]] && continue
    source="$source_testdata/$relative"
    target="$destination/$relative"
    if [[ ! -f "$source" ]]; then
        echo "fetch-pqcore-vectors: missing source file $source" >&2
        exit 1
    fi
    mkdir -p "$(dirname "$target")"
    cp "$source" "$target"
    actual="$(sha256sum "$target" | awk '{print $1}')"
    if [[ "$actual" != "$expected" ]]; then
        echo "fetch-pqcore-vectors: checksum mismatch for $relative" >&2
        echo "  expected $expected" >&2
        echo "  actual   $actual" >&2
        rm -f "$target"
        exit 1
    fi
    echo "verified $relative"
done < "$manifest"

echo "fetch-pqcore-vectors: $destination is ready"
