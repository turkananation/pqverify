# Security policy

## Reporting a vulnerability

Report suspected vulnerabilities privately to the maintainers before opening a
public issue. Include the affected crate, a minimal reproduction, and the
toolchain version. Do not include real key material, device credentials, or
proprietary firmware.

## Scope

In scope: memory-safety issues in the FFI boundary, parser panics or
mis-dispatch on malformed ACVP/JSON input, incorrect constant-time comparison,
secret-retention defects, and header/ABI mismatches.

Out of scope for this scaffold: side-channel or fault-injection attacks on real
silicon, RTL equivalence claims, and FIPS 140-3/CMVP validation.

## Secrets

`SecretBytes` redacts `Debug`, compares with `subtle::ConstantTimeEq`, and
zeroizes on drop. Shared or test data must never contain real key material.

## Supported versions

Version 0.1.x while the ABI is version 1.
