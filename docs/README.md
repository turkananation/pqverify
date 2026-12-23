# PQVerify documentation index

Start with the repository [README](../README.md) for status, crate map, build
commands, and the claim boundary. No document here is a FIPS, ACVP, RTL, or
side-channel validation result.

## Start here

| Document | What it answers |
| --- | --- |
| [assurance.md](assurance.md) | Which NASA/JPL practices are cited, how, and what is explicitly not claimed |
| [review-checklist.md](review-checklist.md) | What a reviewer checks per crate and per change |

## Verification evidence

| Document | What it covers |
| --- | --- |
| [kani-matrix.md](kani-matrix.md) | Kani harness inventory, proved properties, commands, last recorded run |
| [pqcore_integration.md](pqcore_integration.md) | PQCore cross-implementation checks, trace contract, co-simulation reader, recorded results and limitations |

## Architecture and interfaces

The architecture, crate responsibilities, trust boundaries, FFI contract, and
module tables live in the [README](../README.md). Per-crate review packets are
in `crates/*/REVIEW.md`, and the C interface is `include/pqverify.h`.
