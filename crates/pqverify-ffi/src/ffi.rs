//! Raw C ABI entry points for PQVerify co-simulation and host integration.
//!
//! Every raw pointer is validated before use. On failure the function returns
//! a stable `PQVERIFY_STATUS_*` value and writes a [`PqverifyError`] when
//! `out_error` is non-null.

use core::slice;

use pqverify_core::Result;
use pqverify_primitives::{Error, keccak::sha3_256};

use crate::engine::{Engine, PqverifyEngine};
use crate::error::{PQVERIFY_STATUS_OK, PqverifyError};
use crate::types::{
    PQVERIFY_CHECKPOINT_DIGEST_BYTES, PqverifyCheckpoint, PqverifySummary, outcome_code,
};

const DETAIL_NULL_OUTPUT: u32 = 0x0702;
const DETAIL_NULL_INPUT: u32 = 0x0703;
const DETAIL_NULL_ENGINE: u32 = 0x0704;
const DETAIL_INPUT_TOO_LARGE: u32 = 0x0705;

/// Returns the PQVerify C ABI layout version.
#[unsafe(no_mangle)]
pub extern "C" fn pqverify_abi_version() -> u32 {
    1
}

/// Creates a new opaque verification engine.
///
/// # Safety
///
/// `out_engine` must be non-null and valid for writing one pointer.
/// `out_error` must be null or valid for writing one [`PqverifyError`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqverify_engine_create(
    out_engine: *mut *mut PqverifyEngine,
    out_error: *mut PqverifyError,
) -> i32 {
    // SAFETY: out_engine is checked for null and writable inside create_impl.
    let result = unsafe { create_impl(out_engine) };
    // SAFETY: out_error is null or writable per this function's contract.
    unsafe { finish_status(out_error, result) }
}

/// Destroys an opaque verification engine handle. Passing null is a no-op.
///
/// # Safety
///
/// `engine` must be null or a live handle returned by [`pqverify_engine_create`]
/// that has not already been destroyed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqverify_engine_destroy(engine: *mut PqverifyEngine) {
    if !engine.is_null() {
        // SAFETY: engine is non-null and comes from Box::into_raw in create_impl.
        unsafe { drop(Box::from_raw(engine)) };
    }
}

/// Resets an engine to an empty, running session.
///
/// # Safety
///
/// `engine` must be null or a live handle returned by [`pqverify_engine_create`].
/// `out_error` must be null or valid for writing one [`PqverifyError`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqverify_engine_reset(
    engine: *mut PqverifyEngine,
    out_error: *mut PqverifyError,
) -> i32 {
    // SAFETY: pointer validity is part of the caller contract and checked in engine_mut.
    let result = unsafe { reset_impl(engine) };
    // SAFETY: out_error is null or writable per this function's contract.
    unsafe { finish_status(out_error, result) }
}

/// Pushes one golden/observed checkpoint pair into the session transcript.
///
/// # Safety
///
/// `engine` must be null or a live handle returned by [`pqverify_engine_create`].
/// `expected` and `observed` must be null or valid for reading one checkpoint.
/// `outcome_out` must be null or valid for writing one `u32` outcome code.
/// `out_error` must be null or valid for writing one [`PqverifyError`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqverify_engine_push(
    engine: *mut PqverifyEngine,
    expected: *const PqverifyCheckpoint,
    observed: *const PqverifyCheckpoint,
    outcome_out: *mut u32,
    out_error: *mut PqverifyError,
) -> i32 {
    // SAFETY: pointer validity is part of the caller contract and checked in push_impl.
    let result = unsafe { push_impl(engine, expected, observed, outcome_out) };
    // SAFETY: out_error is null or writable per this function's contract.
    unsafe { finish_status(out_error, result) }
}

/// Finalizes a session and writes its summary.
///
/// # Safety
///
/// `engine` must be null or a live handle returned by [`pqverify_engine_create`].
/// `summary_out` must be null or valid for writing one [`PqverifySummary`].
/// `out_error` must be null or valid for writing one [`PqverifyError`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqverify_engine_finish(
    engine: *mut PqverifyEngine,
    summary_out: *mut PqverifySummary,
    out_error: *mut PqverifyError,
) -> i32 {
    // SAFETY: pointer validity is part of the caller contract and checked in finish_impl.
    let result = unsafe { finish_impl(engine, summary_out) };
    // SAFETY: out_error is null or writable per this function's contract.
    unsafe { finish_status(out_error, result) }
}

/// Writes the current transcript digest of a session.
///
/// # Safety
///
/// `engine` must be null or a live handle returned by [`pqverify_engine_create`].
/// `digest_out` must be null or valid for writing 32 bytes.
/// `out_error` must be null or valid for writing one [`PqverifyError`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqverify_engine_digest(
    engine: *const PqverifyEngine,
    digest_out: *mut u8,
    out_error: *mut PqverifyError,
) -> i32 {
    // SAFETY: pointer validity is part of the caller contract and checked in digest_impl.
    let result = unsafe { digest_impl(engine, digest_out) };
    // SAFETY: out_error is null or writable per this function's contract.
    unsafe { finish_status(out_error, result) }
}

/// Computes SHA3-256 over a caller-provided byte buffer.
///
/// # Safety
///
/// `input` must be null only when `input_len` is zero; otherwise it must be
/// valid for reading `input_len` bytes. `digest_out` must be null or valid for
/// writing 32 bytes. `out_error` must be null or valid for writing one
/// [`PqverifyError`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqverify_sha3_256(
    input: *const u8,
    input_len: usize,
    digest_out: *mut u8,
    out_error: *mut PqverifyError,
) -> i32 {
    // SAFETY: pointer validity is part of the caller contract and checked in sha3_impl.
    let result = unsafe { sha3_impl(input, input_len, digest_out) };
    // SAFETY: out_error is null or writable per this function's contract.
    unsafe { finish_status(out_error, result) }
}

unsafe fn create_impl(out_engine: *mut *mut PqverifyEngine) -> Result<()> {
    if out_engine.is_null() {
        return Err(Error::invalid_argument(DETAIL_NULL_OUTPUT));
    }
    let pointer = Box::into_raw(Box::new(PqverifyEngine::new()));
    // SAFETY: out_engine is non-null and valid for one pointer write per contract.
    unsafe { out_engine.write(pointer) };
    Ok(())
}

unsafe fn reset_impl(engine_pointer: *mut PqverifyEngine) -> Result<()> {
    // SAFETY: engine_pointer is valid or null per caller contract and checked here.
    let engine = unsafe { engine_mut(engine_pointer) }?;
    engine.reset();
    Ok(())
}

unsafe fn push_impl(
    engine_pointer: *mut PqverifyEngine,
    expected_pointer: *const PqverifyCheckpoint,
    observed_pointer: *const PqverifyCheckpoint,
    outcome_out: *mut u32,
) -> Result<()> {
    // SAFETY: engine_pointer is valid or null per caller contract and checked here.
    let engine = unsafe { engine_mut(engine_pointer) }?;
    if outcome_out.is_null() {
        return Err(Error::invalid_argument(DETAIL_NULL_OUTPUT));
    }
    // SAFETY: expected_pointer is valid or null per caller contract and checked here.
    let expected = unsafe { read_checkpoint(expected_pointer) }?;
    // SAFETY: observed_pointer is valid or null per caller contract and checked here.
    let observed = unsafe { read_checkpoint(observed_pointer) }?;
    let expected_core = expected.to_core()?;
    let observed_core = observed.to_core()?;
    let outcome = engine.push(expected_core, observed_core)?;
    // SAFETY: outcome_out is non-null and valid for one u32 write per contract.
    unsafe { outcome_out.write(outcome_code(outcome)) };
    Ok(())
}

unsafe fn finish_impl(
    engine_pointer: *mut PqverifyEngine,
    summary_out: *mut PqverifySummary,
) -> Result<()> {
    if summary_out.is_null() {
        return Err(Error::invalid_argument(DETAIL_NULL_OUTPUT));
    }
    // SAFETY: engine_pointer is valid or null per caller contract and checked here.
    let engine = unsafe { engine_mut(engine_pointer) }?;
    let summary = engine.finish()?;
    let ffi_summary = PqverifySummary::from_summary(&summary);
    // SAFETY: summary_out is non-null and valid for one summary write per contract.
    unsafe { summary_out.write(ffi_summary) };
    Ok(())
}

unsafe fn digest_impl(engine_pointer: *const PqverifyEngine, digest_out: *mut u8) -> Result<()> {
    if digest_out.is_null() {
        return Err(Error::invalid_argument(DETAIL_NULL_OUTPUT));
    }
    // SAFETY: engine_pointer is valid or null per caller contract and checked here.
    let engine = unsafe { engine_ref(engine_pointer) }?;
    let digest = engine.digest();
    // SAFETY: digest_out is non-null and valid for 32 bytes per contract.
    let output = unsafe { slice::from_raw_parts_mut(digest_out, PQVERIFY_CHECKPOINT_DIGEST_BYTES) };
    for (destination, source) in output.iter_mut().zip(digest.as_bytes().iter()) {
        *destination = *source;
    }
    Ok(())
}

unsafe fn sha3_impl(input: *const u8, input_len: usize, digest_out: *mut u8) -> Result<()> {
    if digest_out.is_null() {
        return Err(Error::invalid_argument(DETAIL_NULL_OUTPUT));
    }
    if input_len > usize::try_from(isize::MAX).unwrap_or(usize::MAX) {
        return Err(Error::invalid_argument(DETAIL_INPUT_TOO_LARGE));
    }
    if input_len != 0 && input.is_null() {
        return Err(Error::invalid_argument(DETAIL_NULL_INPUT));
    }
    let data: &[u8] = if input_len == 0 {
        &[]
    } else {
        // SAFETY: input is non-null and valid for input_len bytes per contract.
        unsafe { slice::from_raw_parts(input, input_len) }
    };
    let mut digest = [0_u8; PQVERIFY_CHECKPOINT_DIGEST_BYTES];
    sha3_256(data, &mut digest)?;
    // SAFETY: digest_out is non-null and valid for 32 bytes per contract.
    let output = unsafe { slice::from_raw_parts_mut(digest_out, PQVERIFY_CHECKPOINT_DIGEST_BYTES) };
    for (destination, source) in output.iter_mut().zip(digest.iter()) {
        *destination = *source;
    }
    Ok(())
}

unsafe fn engine_mut<'a>(pointer: *mut PqverifyEngine) -> Result<&'a mut Engine> {
    if pointer.is_null() {
        return Err(Error::invalid_argument(DETAIL_NULL_ENGINE));
    }
    // SAFETY: pointer is non-null, live, and exclusively borrowed for this call per contract.
    let handle = unsafe { &mut *pointer };
    Ok(&mut handle.inner)
}

unsafe fn engine_ref<'a>(pointer: *const PqverifyEngine) -> Result<&'a Engine> {
    if pointer.is_null() {
        return Err(Error::invalid_argument(DETAIL_NULL_ENGINE));
    }
    // SAFETY: pointer is non-null and live for this shared observation per contract.
    let handle = unsafe { &*pointer };
    Ok(&handle.inner)
}

unsafe fn read_checkpoint(pointer: *const PqverifyCheckpoint) -> Result<PqverifyCheckpoint> {
    if pointer.is_null() {
        return Err(Error::invalid_argument(DETAIL_NULL_INPUT));
    }
    // SAFETY: pointer is non-null and valid for one checkpoint read per contract.
    let checkpoint = unsafe { pointer.read() };
    Ok(checkpoint)
}

unsafe fn finish_status(out_error: *mut PqverifyError, result: Result<()>) -> i32 {
    match result {
        Ok(()) => {
            if !out_error.is_null() {
                // SAFETY: out_error is non-null and valid for one error write per contract.
                unsafe { out_error.write(PqverifyError::ok()) };
            }
            PQVERIFY_STATUS_OK
        }
        Err(error) => {
            if !out_error.is_null() {
                // SAFETY: out_error is non-null and valid for one error write per contract.
                unsafe { out_error.write(PqverifyError::from_error(error)) };
            }
            error.status()
        }
    }
}
