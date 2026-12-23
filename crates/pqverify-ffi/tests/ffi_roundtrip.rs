//! Integration tests for the C ABI engine and layout contract.

use pqverify_core::{Result, Transcript};
use pqverify_ffi::{
    PQVERIFY_CHECKPOINT_DIGEST_BYTES, PQVERIFY_MISMATCH_DIGEST, PQVERIFY_OUTCOME_MATCH,
    PQVERIFY_OUTCOME_STAGE, PQVERIFY_STATUS_INVALID_ARGUMENT, PQVERIFY_STATUS_INVALID_STATE,
    PQVERIFY_STATUS_OK, PqverifyCheckpoint, PqverifyEngine, PqverifyError, PqverifySummary,
    PqverifyTraceRecord, PqverifyTraceState, pqverify_abi_version, pqverify_engine_create,
    pqverify_engine_destroy, pqverify_engine_digest, pqverify_engine_finish, pqverify_engine_push,
    pqverify_engine_push_trace_line, pqverify_engine_push_trace_record, pqverify_engine_reset,
    pqverify_sha3_256,
};

const SHA3_256_ABC: [u8; 32] = [
    0x3A, 0x98, 0x5D, 0xA7, 0x4F, 0xE2, 0x25, 0xB2, 0x04, 0x5C, 0x17, 0x2D, 0x6B, 0xD3, 0x90, 0xBD,
    0x85, 0x5F, 0x08, 0x6E, 0x3E, 0x9D, 0x52, 0x5B, 0x46, 0xBF, 0xE2, 0x45, 0x11, 0x43, 0x15, 0x32,
];

fn checkpoint(stage: u16, sequence: u32, byte: u8) -> PqverifyCheckpoint {
    PqverifyCheckpoint {
        stage,
        reserved0: 0,
        sequence,
        digest: [byte; PQVERIFY_CHECKPOINT_DIGEST_BYTES],
    }
}

fn trace_record(stage: u16, sequence: u32, byte: u8) -> PqverifyTraceRecord {
    PqverifyTraceRecord {
        stage,
        reserved0: 0,
        sequence,
        kind: 7,
        reserved1: [0; 3],
        digest: [byte; PQVERIFY_CHECKPOINT_DIGEST_BYTES],
    }
}

fn empty_trace_state() -> PqverifyTraceState {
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

fn empty_summary() -> PqverifySummary {
    PqverifySummary {
        pair_count: 0,
        has_mismatch: 0,
        mismatch_kind: 0,
        reserved0: 0,
        mismatch_index: 0,
        expected_stage: 0,
        observed_stage: 0,
        expected_sequence: 0,
        observed_sequence: 0,
        expected_digest: [0; PQVERIFY_CHECKPOINT_DIGEST_BYTES],
        observed_digest: [0; PQVERIFY_CHECKPOINT_DIGEST_BYTES],
        transcript_digest: [0; PQVERIFY_CHECKPOINT_DIGEST_BYTES],
    }
}

#[test]
fn abi_layout_matches_compile_time_contract() {
    assert_eq!(pqverify_abi_version(), 1);
    assert_eq!(core::mem::size_of::<PqverifyError>(), 8);
    assert_eq!(core::mem::size_of::<PqverifyCheckpoint>(), 40);
    assert_eq!(core::mem::size_of::<PqverifySummary>(), 120);
    assert_eq!(PQVERIFY_OUTCOME_MATCH, 0);
    assert_eq!(PQVERIFY_MISMATCH_DIGEST, 3);
}

#[test]
fn engine_roundtrip_captures_first_mismatch_and_transcript() -> Result<()> {
    let mut engine: *mut PqverifyEngine = core::ptr::null_mut();
    let mut error = PqverifyError::ok();
    // SAFETY: out pointers are valid stack locations for this call.
    let status = unsafe { pqverify_engine_create(&mut engine, &mut error) };
    assert_eq!(status, PQVERIFY_STATUS_OK);
    assert_eq!(error, PqverifyError::ok());
    assert!(!engine.is_null());

    let boot = checkpoint(1, 0, 0x11);
    let expected_ntt = checkpoint(2, 1, 0x22);
    let observed_ntt = checkpoint(2, 1, 0x33);
    let expected_sign = checkpoint(3, 2, 0x44);
    let observed_sign = checkpoint(4, 2, 0x44);
    let mut outcome = u32::MAX;

    // SAFETY: engine is live and checkpoint/outcome pointers are valid stack values.
    let status = unsafe { pqverify_engine_push(engine, &boot, &boot, &mut outcome, &mut error) };
    assert_eq!(status, PQVERIFY_STATUS_OK);
    assert_eq!(outcome, PQVERIFY_OUTCOME_MATCH);

    // SAFETY: engine is live and checkpoint/outcome pointers are valid stack values.
    let status = unsafe {
        pqverify_engine_push(
            engine,
            &expected_ntt,
            &observed_ntt,
            &mut outcome,
            &mut error,
        )
    };
    assert_eq!(status, PQVERIFY_STATUS_OK);
    assert_eq!(outcome, u32::from(PQVERIFY_MISMATCH_DIGEST));

    // SAFETY: engine is live and checkpoint/outcome pointers are valid stack values.
    let status = unsafe {
        pqverify_engine_push(
            engine,
            &expected_sign,
            &observed_sign,
            &mut outcome,
            &mut error,
        )
    };
    assert_eq!(status, PQVERIFY_STATUS_OK);
    assert_eq!(outcome, PQVERIFY_OUTCOME_STAGE);

    let mut digest = [0_u8; PQVERIFY_CHECKPOINT_DIGEST_BYTES];
    // SAFETY: engine is live and digest points to a 32-byte writable array.
    let status = unsafe { pqverify_engine_digest(engine, digest.as_mut_ptr(), &mut error) };
    assert_eq!(status, PQVERIFY_STATUS_OK);

    let mut reference = Transcript::new();
    let _ = reference.append(boot.stage, boot.sequence, &boot.digest)?;
    let _ = reference.append(
        observed_ntt.stage,
        observed_ntt.sequence,
        &observed_ntt.digest,
    )?;
    let _ = reference.append(
        observed_sign.stage,
        observed_sign.sequence,
        &observed_sign.digest,
    )?;
    assert!(bool::from(
        reference
            .digest()
            .ct_eq(&pqverify_core::Digest::from_bytes(digest))
    ));

    let mut summary = PqverifySummary {
        pair_count: 0,
        has_mismatch: 0,
        mismatch_kind: 0,
        reserved0: 0,
        mismatch_index: 0,
        expected_stage: 0,
        observed_stage: 0,
        expected_sequence: 0,
        observed_sequence: 0,
        expected_digest: [0; PQVERIFY_CHECKPOINT_DIGEST_BYTES],
        observed_digest: [0; PQVERIFY_CHECKPOINT_DIGEST_BYTES],
        transcript_digest: [0; PQVERIFY_CHECKPOINT_DIGEST_BYTES],
    };
    // SAFETY: engine is live and summary/error pointers are valid stack values.
    let status = unsafe { pqverify_engine_finish(engine, &mut summary, &mut error) };
    assert_eq!(status, PQVERIFY_STATUS_OK);
    assert_eq!(summary.pair_count, 3);
    assert_eq!(summary.has_mismatch, 1);
    assert_eq!(summary.mismatch_kind, PQVERIFY_MISMATCH_DIGEST);
    assert_eq!(summary.mismatch_index, 1);
    assert_eq!(summary.expected_digest, [0x22; 32]);
    assert_eq!(summary.observed_digest, [0x33; 32]);
    assert_eq!(summary.transcript_digest, digest);

    // SAFETY: engine is live and checkpoint pointers are valid stack values.
    let status = unsafe { pqverify_engine_push(engine, &boot, &boot, &mut outcome, &mut error) };
    assert_eq!(status, PQVERIFY_STATUS_INVALID_STATE);
    assert_eq!(error.code, PQVERIFY_STATUS_INVALID_STATE);

    // SAFETY: engine is live and reset only writes the error output.
    let status = unsafe { pqverify_engine_reset(engine, &mut error) };
    assert_eq!(status, PQVERIFY_STATUS_OK);
    // SAFETY: engine was created by pqverify_engine_create and is destroyed once.
    unsafe { pqverify_engine_destroy(engine) };
    Ok(())
}

#[test]
fn sha3_256_matches_known_answer_and_validates_pointers() {
    let mut digest = [0_u8; 32];
    let mut error = PqverifyError::ok();
    // SAFETY: input slice is valid for three bytes and output is a 32-byte array.
    let status = unsafe { pqverify_sha3_256(b"abc".as_ptr(), 3, digest.as_mut_ptr(), &mut error) };
    assert_eq!(status, PQVERIFY_STATUS_OK);
    assert_eq!(digest, SHA3_256_ABC);

    // SAFETY: length zero permits a null input pointer; output is valid.
    let status =
        unsafe { pqverify_sha3_256(core::ptr::null(), 0, digest.as_mut_ptr(), &mut error) };
    assert_eq!(status, PQVERIFY_STATUS_OK);
    assert_ne!(digest, SHA3_256_ABC);

    // SAFETY: null output is explicitly checked by the FFI boundary.
    let status =
        unsafe { pqverify_sha3_256(b"abc".as_ptr(), 3, core::ptr::null_mut(), &mut error) };
    assert_eq!(status, PQVERIFY_STATUS_INVALID_ARGUMENT);
    assert_eq!(error.code, PQVERIFY_STATUS_INVALID_ARGUMENT);
}

#[test]
fn null_engine_and_reserved_fields_fail_without_changing_state() {
    let mut error = PqverifyError::ok();
    let mut outcome = 0_u32;
    let valid = checkpoint(1, 1, 0x01);
    let mut reserved = valid;
    reserved.reserved0 = 1;

    // SAFETY: every pointer is either null or a valid stack location.
    let status = unsafe {
        pqverify_engine_push(
            core::ptr::null_mut(),
            &valid,
            &valid,
            &mut outcome,
            &mut error,
        )
    };
    assert_eq!(status, PQVERIFY_STATUS_INVALID_ARGUMENT);

    let mut engine: *mut PqverifyEngine = core::ptr::null_mut();
    // SAFETY: out pointer is valid for one pointer write.
    let status = unsafe { pqverify_engine_create(&mut engine, &mut error) };
    assert_eq!(status, PQVERIFY_STATUS_OK);
    // SAFETY: engine is live and pointer arguments are valid stack values.
    let status =
        unsafe { pqverify_engine_push(engine, &reserved, &valid, &mut outcome, &mut error) };
    assert_eq!(status, PQVERIFY_STATUS_INVALID_ARGUMENT);
    assert_eq!(error.code, PQVERIFY_STATUS_INVALID_ARGUMENT);
    // SAFETY: engine was created above and is destroyed exactly once.
    unsafe { pqverify_engine_destroy(engine) };
}

#[test]
fn trace_record_and_line_pushes_report_the_first_mismatch() {
    let mut engine: *mut PqverifyEngine = core::ptr::null_mut();
    let mut error = PqverifyError::ok();
    // SAFETY: out pointers are valid stack locations for this call.
    let status = unsafe { pqverify_engine_create(&mut engine, &mut error) };
    assert_eq!(status, PQVERIFY_STATUS_OK);

    let golden = trace_record(2, 1, 0x22);
    let observed = trace_record(2, 1, 0x33);
    let mut state = empty_trace_state();

    // SAFETY: engine is live and every pointer is a valid stack location.
    let status =
        unsafe { pqverify_engine_push_trace_record(engine, &golden, &mut state, &mut error) };
    assert_eq!(status, PQVERIFY_STATUS_OK);
    assert_eq!(state.pending, 1);
    assert_eq!(state.pair_count, 0);
    assert_eq!(state.has_mismatch, 0);

    // SAFETY: engine is live and every pointer is a valid stack location.
    let status =
        unsafe { pqverify_engine_push_trace_record(engine, &observed, &mut state, &mut error) };
    assert_eq!(status, PQVERIFY_STATUS_OK);
    assert_eq!(state.pending, 0);
    assert_eq!(state.pair_count, 1);
    assert_eq!(state.has_mismatch, 1);
    assert_eq!(state.mismatch_kind, PQVERIFY_MISMATCH_DIGEST);
    assert_eq!(state.mismatch_index, 0);

    let line = c"0002 00000002 07 2222222222222222222222222222222222222222222222222222222222222222";
    // SAFETY: engine is live; the C string and output pointers are valid.
    let status =
        unsafe { pqverify_engine_push_trace_line(engine, line.as_ptr(), &mut state, &mut error) };
    assert_eq!(status, PQVERIFY_STATUS_OK);
    assert_eq!(state.pending, 1);
    // SAFETY: same contract; the matching peer keeps the latch.
    let status =
        unsafe { pqverify_engine_push_trace_line(engine, line.as_ptr(), &mut state, &mut error) };
    assert_eq!(status, PQVERIFY_STATUS_OK);
    assert_eq!(state.pending, 0);
    assert_eq!(state.pair_count, 2);
    assert_eq!(state.has_mismatch, 1);
    assert_eq!(state.mismatch_index, 0);

    // SAFETY: invalid inputs are explicitly checked at the FFI boundary.
    let status = unsafe {
        pqverify_engine_push_trace_line(engine, c"bogus".as_ptr(), &mut state, &mut error)
    };
    assert_eq!(status, PQVERIFY_STATUS_INVALID_ARGUMENT);
    // SAFETY: a null line is explicitly checked at the FFI boundary.
    let status = unsafe {
        pqverify_engine_push_trace_line(engine, core::ptr::null(), &mut state, &mut error)
    };
    assert_eq!(status, PQVERIFY_STATUS_INVALID_ARGUMENT);
    // SAFETY: a null record is explicitly checked at the FFI boundary.
    let status = unsafe {
        pqverify_engine_push_trace_record(engine, core::ptr::null(), &mut state, &mut error)
    };
    assert_eq!(status, PQVERIFY_STATUS_INVALID_ARGUMENT);
    // SAFETY: a null state output is explicitly checked at the FFI boundary.
    let status = unsafe {
        pqverify_engine_push_trace_record(engine, &golden, core::ptr::null_mut(), &mut error)
    };
    assert_eq!(status, PQVERIFY_STATUS_INVALID_ARGUMENT);

    // SAFETY: engine is live and every pointer is a valid stack location.
    let status =
        unsafe { pqverify_engine_push_trace_record(engine, &golden, &mut state, &mut error) };
    assert_eq!(status, PQVERIFY_STATUS_OK);
    assert_eq!(state.pending, 1);
    let mut summary = empty_summary();
    // SAFETY: engine is live and summary/error pointers are valid.
    let status = unsafe { pqverify_engine_finish(engine, &mut summary, &mut error) };
    assert_eq!(status, PQVERIFY_STATUS_INVALID_STATE);
    assert_eq!(error.code, PQVERIFY_STATUS_INVALID_STATE);

    // SAFETY: engine is live and reset only writes the error output.
    let status = unsafe { pqverify_engine_reset(engine, &mut error) };
    assert_eq!(status, PQVERIFY_STATUS_OK);
    // SAFETY: engine was created above and is destroyed exactly once.
    unsafe { pqverify_engine_destroy(engine) };
}
