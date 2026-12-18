"""Cocotb/ctypes driver for the PQVerify C ABI.

The driver has no cocotb import dependency so it can also be used from a
plain Python host process. Inside a cocotb test, feed RTL checkpoint digests
into ``PqverifyEngine.push_checkpoint`` on each captured stage boundary.

Set ``PQVERIFY_LIB`` to an explicit ``libpqverify_ffi`` path, or build the
crate and let the driver search ``target/{debug,release}``.
"""

from __future__ import annotations

import ctypes
import os
from pathlib import Path
from typing import Optional

PQVERIFY_STATUS_OK = 0
PQVERIFY_STATUS_INVALID_STATE = -2
PQVERIFY_STATUS_INVALID_ARGUMENT = -1
PQVERIFY_OUTCOME_MATCH = 0
PQVERIFY_OUTCOME_STAGE = 1
PQVERIFY_OUTCOME_SEQUENCE = 2
PQVERIFY_OUTCOME_DIGEST = 3
PQVERIFY_MISMATCH_NONE = 0
PQVERIFY_MISMATCH_STAGE = 1
PQVERIFY_MISMATCH_SEQUENCE = 2
PQVERIFY_MISMATCH_DIGEST = 3
PQVERIFY_CHECKPOINT_DIGEST_BYTES = 32

OUTCOME_NAMES = {
    PQVERIFY_OUTCOME_MATCH: "match",
    PQVERIFY_OUTCOME_STAGE: "stage",
    PQVERIFY_OUTCOME_SEQUENCE: "sequence",
    PQVERIFY_OUTCOME_DIGEST: "digest",
}
MISMATCH_NAMES = {
    PQVERIFY_MISMATCH_NONE: "none",
    PQVERIFY_MISMATCH_STAGE: "stage",
    PQVERIFY_MISMATCH_SEQUENCE: "sequence",
    PQVERIFY_MISMATCH_DIGEST: "digest",
}


class PqverifyError(ctypes.Structure):
    _fields_ = [("code", ctypes.c_int32), ("detail", ctypes.c_uint32)]


class PqverifyCheckpoint(ctypes.Structure):
    _fields_ = [
        ("stage", ctypes.c_uint16),
        ("reserved0", ctypes.c_uint16),
        ("sequence", ctypes.c_uint32),
        ("digest", ctypes.c_uint8 * PQVERIFY_CHECKPOINT_DIGEST_BYTES),
    ]


class PqverifySummary(ctypes.Structure):
    _fields_ = [
        ("pair_count", ctypes.c_uint32),
        ("has_mismatch", ctypes.c_uint8),
        ("mismatch_kind", ctypes.c_uint8),
        ("reserved0", ctypes.c_uint16),
        ("mismatch_index", ctypes.c_uint32),
        ("expected_stage", ctypes.c_uint16),
        ("observed_stage", ctypes.c_uint16),
        ("expected_sequence", ctypes.c_uint32),
        ("observed_sequence", ctypes.c_uint32),
        ("expected_digest", ctypes.c_uint8 * PQVERIFY_CHECKPOINT_DIGEST_BYTES),
        ("observed_digest", ctypes.c_uint8 * PQVERIFY_CHECKPOINT_DIGEST_BYTES),
        ("transcript_digest", ctypes.c_uint8 * PQVERIFY_CHECKPOINT_DIGEST_BYTES),
    ]


def _find_library() -> Path:
    configured = os.environ.get("PQVERIFY_LIB")
    if configured:
        return Path(configured)
    root = Path(__file__).resolve().parents[2]
    names = [
        "libpqverify_ffi.so",
        "libpqverify_ffi.dylib",
        "pqverify_ffi.dll",
    ]
    for profile in ("debug", "release"):
        for name in names:
            candidate = root / "target" / profile / name
            if candidate.exists():
                return candidate
    raise FileNotFoundError(
        "pqverify_ffi shared library not found; build pqverify-ffi or set PQVERIFY_LIB"
    )


def load_library(path: Optional[Path] = None) -> ctypes.CDLL:
    library = ctypes.CDLL(str(path or _find_library()))
    library.pqverify_abi_version.argtypes = []
    library.pqverify_abi_version.restype = ctypes.c_uint32
    library.pqverify_engine_create.argtypes = [
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(PqverifyError),
    ]
    library.pqverify_engine_create.restype = ctypes.c_int32
    library.pqverify_engine_destroy.argtypes = [ctypes.c_void_p]
    library.pqverify_engine_destroy.restype = None
    library.pqverify_engine_reset.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(PqverifyError),
    ]
    library.pqverify_engine_reset.restype = ctypes.c_int32
    library.pqverify_engine_push.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(PqverifyCheckpoint),
        ctypes.POINTER(PqverifyCheckpoint),
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.POINTER(PqverifyError),
    ]
    library.pqverify_engine_push.restype = ctypes.c_int32
    library.pqverify_engine_finish.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(PqverifySummary),
        ctypes.POINTER(PqverifyError),
    ]
    library.pqverify_engine_finish.restype = ctypes.c_int32
    library.pqverify_engine_digest.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.POINTER(PqverifyError),
    ]
    library.pqverify_engine_digest.restype = ctypes.c_int32
    library.pqverify_sha3_256.argtypes = [
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.POINTER(PqverifyError),
    ]
    library.pqverify_sha3_256.restype = ctypes.c_int32
    return library


def make_checkpoint(stage: int, sequence: int, digest: bytes) -> PqverifyCheckpoint:
    if len(digest) != PQVERIFY_CHECKPOINT_DIGEST_BYTES:
        raise ValueError("checkpoint digest must be exactly 32 bytes")
    checkpoint = PqverifyCheckpoint()
    checkpoint.stage = stage
    checkpoint.reserved0 = 0
    checkpoint.sequence = sequence
    ctypes.memmove(checkpoint.digest, digest, PQVERIFY_CHECKPOINT_DIGEST_BYTES)
    return checkpoint


class PqverifyEngine:
    """Opaque handle wrapper for one verification session."""

    def __init__(self, library: Optional[ctypes.CDLL] = None) -> None:
        self.lib = library or load_library()
        self._handle = ctypes.c_void_p()
        self._error = PqverifyError()
        status = self.lib.pqverify_engine_create(
            ctypes.byref(self._handle), ctypes.byref(self._error)
        )
        if status != PQVERIFY_STATUS_OK:
            raise RuntimeError(f"pqverify_engine_create failed: {status}")
        self._closed = False

    def _handle_value(self) -> ctypes.c_void_p:
        if self._closed:
            raise RuntimeError("engine is closed")
        return self._handle

    def reset(self) -> None:
        status = self.lib.pqverify_engine_reset(
            self._handle_value(), ctypes.byref(self._error)
        )
        if status != PQVERIFY_STATUS_OK:
            raise RuntimeError(f"pqverify_engine_reset failed: {status}")

    def push_checkpoint(
        self, expected: PqverifyCheckpoint, observed: PqverifyCheckpoint
    ) -> str:
        outcome = ctypes.c_uint32(0)
        status = self.lib.pqverify_engine_push(
            self._handle_value(),
            ctypes.byref(expected),
            ctypes.byref(observed),
            ctypes.byref(outcome),
            ctypes.byref(self._error),
        )
        if status != PQVERIFY_STATUS_OK:
            raise RuntimeError(f"pqverify_engine_push failed: {status}")
        return OUTCOME_NAMES.get(outcome.value, f"unknown({outcome.value})")

    def digest(self) -> bytes:
        output = (ctypes.c_uint8 * PQVERIFY_CHECKPOINT_DIGEST_BYTES)()
        status = self.lib.pqverify_engine_digest(
            self._handle_value(), output, ctypes.byref(self._error)
        )
        if status != PQVERIFY_STATUS_OK:
            raise RuntimeError(f"pqverify_engine_digest failed: {status}")
        return bytes(output)

    def finish(self) -> dict[str, object]:
        summary = PqverifySummary()
        status = self.lib.pqverify_engine_finish(
            self._handle_value(), ctypes.byref(summary), ctypes.byref(self._error)
        )
        if status != PQVERIFY_STATUS_OK:
            raise RuntimeError(f"pqverify_engine_finish failed: {status}")
        return {
            "pair_count": int(summary.pair_count),
            "has_mismatch": bool(summary.has_mismatch),
            "mismatch_kind": MISMATCH_NAMES.get(
                int(summary.mismatch_kind), f"unknown({summary.mismatch_kind})"
            ),
            "mismatch_index": int(summary.mismatch_index),
            "expected_digest": bytes(summary.expected_digest).hex(),
            "observed_digest": bytes(summary.observed_digest).hex(),
            "transcript_digest": bytes(summary.transcript_digest).hex(),
        }

    def close(self) -> None:
        if not self._closed:
            self.lib.pqverify_engine_destroy(self._handle)
            self._closed = True

    def __enter__(self) -> "PqverifyEngine":
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()


def sha3_256(data: bytes, library: Optional[ctypes.CDLL] = None) -> bytes:
    lib = library or load_library()
    buffer = (ctypes.c_uint8 * len(data)).from_buffer_copy(data) if data else None
    output = (ctypes.c_uint8 * PQVERIFY_CHECKPOINT_DIGEST_BYTES)()
    error = PqverifyError()
    input_pointer = buffer if buffer is not None else ctypes.POINTER(ctypes.c_uint8)()
    status = lib.pqverify_sha3_256(
        input_pointer, len(data), output, ctypes.byref(error)
    )
    if status != PQVERIFY_STATUS_OK:
        raise RuntimeError(f"pqverify_sha3_256 failed: {status}")
    return bytes(output)


def _self_test() -> None:
    lib = load_library()
    if lib.pqverify_abi_version() != 1:
        raise RuntimeError("unexpected ABI version")
    expected_abc = bytes.fromhex(
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
    )
    if sha3_256(b"abc", lib) != expected_abc:
        raise RuntimeError("SHA3-256 KAT mismatch")
    with PqverifyEngine(lib) as engine:
        boot = make_checkpoint(1, 0, bytes([0x11]) * 32)
        golden = make_checkpoint(2, 1, bytes([0x22]) * 32)
        observed = make_checkpoint(2, 1, bytes([0x33]) * 32)
        if engine.push_checkpoint(boot, boot) != "match":
            raise RuntimeError("expected boot match")
        if engine.push_checkpoint(golden, observed) != "digest":
            raise RuntimeError("expected digest mismatch")
        summary = engine.finish()
        if summary["pair_count"] != 2 or summary["mismatch_index"] != 1:
            raise RuntimeError("unexpected summary")
    print("pqverify cocotb driver self-test: ok")


if __name__ == "__main__":
    _self_test()
