//! Bounded trace-line ABI tests: explicit length, no NUL scan, no over-read.

use pqverify_ffi::{
    PQVERIFY_CHECKPOINT_DIGEST_BYTES, PQVERIFY_STATUS_INVALID_ARGUMENT, PQVERIFY_STATUS_OK,
    PqverifyEngine, PqverifyError, PqverifyTraceState, pqverify_engine_create,
    pqverify_engine_destroy, pqverify_engine_push_trace_line, pqverify_engine_push_trace_line_n,
};

const DETAIL_NULL_OUTPUT: u32 = 0x0702;
const DETAIL_NULL_INPUT: u32 = 0x0703;
const DETAIL_INVALID_TRACE_LINE: u32 = 0x0706;
const DETAIL_TRACE_LINE_TOO_LONG: u32 = 0x0707;

const GOLDEN: &str =
    "0002 00000002 07 2222222222222222222222222222222222222222222222222222222222222222";
const OBSERVED: &str =
    "0002 00000002 07 3333333333333333333333333333333333333333333333333333333333333333";
const BOGUS: &str = "bogus";

fn empty_state() -> PqverifyTraceState {
    PqverifyTraceState {
        pair_count: 0,
        has_mismatch: 0,
        mismatch_kind: 0,
        reserved0: 0,
        mismatch_index: 0,
        pending: 0,
        reserved1: [0; 3],
        transcript_digest: [0; PQVERIFY_CHECKPOINT_DIGEST_BYTES],
    }
}

fn create() -> *mut PqverifyEngine {
    let mut engine: *mut PqverifyEngine = core::ptr::null_mut();
    let mut error = PqverifyError::ok();
    // SAFETY: out pointers are valid stack locations for this call.
    let status = unsafe { pqverify_engine_create(&mut engine, &mut error) };
    assert_eq!(status, PQVERIFY_STATUS_OK);
    assert!(!engine.is_null());
    engine
}

fn terminated(line: &[u8]) -> Vec<u8> {
    let mut buffer = line.to_vec();
    buffer.push(0);
    buffer
}

fn push_old(engine: *mut PqverifyEngine, line: &[u8]) -> (i32, PqverifyError, PqverifyTraceState) {
    let buffer = terminated(line);
    let mut state = empty_state();
    let mut error = PqverifyError::ok();
    // SAFETY: engine is live, buffer is NUL-terminated, state and error are writable.
    let status = unsafe {
        pqverify_engine_push_trace_line(engine, buffer.as_ptr().cast(), &mut state, &mut error)
    };
    (status, error, state)
}

fn push_new(
    engine: *mut PqverifyEngine,
    buffer: &[u8],
    line_len: usize,
) -> (i32, PqverifyError, PqverifyTraceState) {
    let mut state = empty_state();
    let mut error = PqverifyError::ok();
    // SAFETY: engine is live, buffer is readable for line_len, state and error are writable.
    let status = unsafe {
        pqverify_engine_push_trace_line_n(
            engine,
            buffer.as_ptr().cast(),
            line_len,
            &mut state,
            &mut error,
        )
    };
    (status, error, state)
}

#[test]
fn bounded_api_matches_terminated_api() {
    let old_engine = create();
    let new_engine = create();
    for line in [GOLDEN.as_bytes(), OBSERVED.as_bytes(), BOGUS.as_bytes()] {
        let old = push_old(old_engine, line);
        let new = push_new(new_engine, line, line.len());
        assert_eq!(old, new);
    }
    // SAFETY: old_engine was created above and is destroyed exactly once.
    unsafe { pqverify_engine_destroy(old_engine) };
    // SAFETY: new_engine was created above and is destroyed exactly once.
    unsafe { pqverify_engine_destroy(new_engine) };
}

#[test]
fn exact_length_without_terminator_ignores_trailing_bytes() {
    let engine = create();
    let mut buffer = GOLDEN.as_bytes().to_vec();
    buffer.extend_from_slice(b"trailing garbage that is not part of the line");
    let (status, error, state) = push_new(engine, &buffer, GOLDEN.len());
    assert_eq!(status, PQVERIFY_STATUS_OK);
    assert_eq!(error, PqverifyError::ok());
    assert_eq!(state.pending, 1);
    assert_eq!(state.pair_count, 0);
    // SAFETY: engine was created above and is destroyed exactly once.
    unsafe { pqverify_engine_destroy(engine) };
}

#[test]
fn over_long_line_is_rejected_before_the_pointer_is_read() {
    let engine = create();
    let line = vec![b'0'; 4097];
    let (status, error, state) = push_new(engine, &line, line.len());
    assert_eq!(status, PQVERIFY_STATUS_INVALID_ARGUMENT);
    assert_eq!(error.detail, DETAIL_TRACE_LINE_TOO_LONG);
    assert_eq!(state, empty_state());
    let mut state = empty_state();
    let mut error = PqverifyError::ok();
    // SAFETY: a null pointer with an over-long length is explicitly tested; the
    // length check must reject it before any dereference.
    let status = unsafe {
        pqverify_engine_push_trace_line_n(engine, core::ptr::null(), 4097, &mut state, &mut error)
    };
    assert_eq!(status, PQVERIFY_STATUS_INVALID_ARGUMENT);
    assert_eq!(error.detail, DETAIL_TRACE_LINE_TOO_LONG);
    // SAFETY: engine was created above and is destroyed exactly once.
    unsafe { pqverify_engine_destroy(engine) };
}

#[test]
fn empty_line_is_rejected() {
    let engine = create();
    let (status, error, _) = push_new(engine, b"", 0);
    assert_eq!(status, PQVERIFY_STATUS_INVALID_ARGUMENT);
    assert_eq!(error.detail, DETAIL_INVALID_TRACE_LINE);
    let mut state = empty_state();
    let mut error = PqverifyError::ok();
    // SAFETY: engine is live; a null pointer with zero length is explicitly tested.
    let status = unsafe {
        pqverify_engine_push_trace_line_n(engine, core::ptr::null(), 0, &mut state, &mut error)
    };
    assert_eq!(status, PQVERIFY_STATUS_INVALID_ARGUMENT);
    assert_eq!(error.detail, DETAIL_INVALID_TRACE_LINE);
    // SAFETY: engine was created above and is destroyed exactly once.
    unsafe { pqverify_engine_destroy(engine) };
}

#[test]
fn embedded_nul_is_an_ordinary_byte() {
    let engine = create();
    let mut buffer = GOLDEN.as_bytes().to_vec();
    buffer.push(0);
    buffer.extend_from_slice(b"more");
    let len = buffer.len();
    let (status, error, _) = push_new(engine, &buffer, len);
    assert_eq!(status, PQVERIFY_STATUS_INVALID_ARGUMENT);
    assert_eq!(error.detail, DETAIL_INVALID_TRACE_LINE);
    // SAFETY: engine was created above and is destroyed exactly once.
    unsafe { pqverify_engine_destroy(engine) };
}

#[test]
fn null_pointer_with_nonzero_length_is_rejected() {
    let engine = create();
    let mut state = empty_state();
    let mut error = PqverifyError::ok();
    // SAFETY: a null pointer with nonzero length is explicitly part of the contract.
    let status = unsafe {
        pqverify_engine_push_trace_line_n(engine, core::ptr::null(), 8, &mut state, &mut error)
    };
    assert_eq!(status, PQVERIFY_STATUS_INVALID_ARGUMENT);
    assert_eq!(error.detail, DETAIL_NULL_INPUT);
    // SAFETY: engine was created above and is destroyed exactly once.
    unsafe { pqverify_engine_destroy(engine) };
}

#[test]
fn invalid_utf8_and_null_state_are_rejected() {
    let engine = create();
    let bytes = [0xFF_u8, 0xFE];
    let (status, error, _) = push_new(engine, &bytes, bytes.len());
    assert_eq!(status, PQVERIFY_STATUS_INVALID_ARGUMENT);
    assert_eq!(error.detail, DETAIL_INVALID_TRACE_LINE);
    let mut error = PqverifyError::ok();
    // SAFETY: a null state pointer is explicitly part of the tested contract.
    let status = unsafe {
        pqverify_engine_push_trace_line_n(
            engine,
            GOLDEN.as_ptr().cast(),
            GOLDEN.len(),
            core::ptr::null_mut(),
            &mut error,
        )
    };
    assert_eq!(status, PQVERIFY_STATUS_INVALID_ARGUMENT);
    assert_eq!(error.detail, DETAIL_NULL_OUTPUT);
    // SAFETY: engine was created above and is destroyed exactly once.
    unsafe { pqverify_engine_destroy(engine) };
}
