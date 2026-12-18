//! Deterministic FFI boundary fuzz smoke tests.
//!
//! Exercises null pointers, oversized lengths, arbitrary reserved fields, and
//! pseudo-random checkpoint payloads across the exported C ABI. The test is
//! reproducible on stable Rust and complements `fuzz/fuzz_targets/ffi_buffers.rs`.

use pqverify_ffi::{
    PQVERIFY_CHECKPOINT_DIGEST_BYTES, PQVERIFY_OUTCOME_DIGEST, PQVERIFY_OUTCOME_MATCH,
    PQVERIFY_OUTCOME_SEQUENCE, PQVERIFY_OUTCOME_STAGE, PQVERIFY_STATUS_INVALID_ARGUMENT,
    PQVERIFY_STATUS_OK, PqverifyCheckpoint, PqverifyEngine, PqverifyError, PqverifySummary,
    pqverify_engine_create, pqverify_engine_destroy, pqverify_engine_finish, pqverify_engine_push,
    pqverify_engine_reset, pqverify_sha3_256,
};

struct XorShift64 {
    state: u64,
}

impl XorShift64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next(&mut self) -> u64 {
        let mut value = self.state;
        value ^= value << 13;
        value ^= value >> 7;
        value ^= value << 17;
        self.state = value;
        value
    }
}

fn fill_bytes(rng: &mut XorShift64, output: &mut [u8; PQVERIFY_CHECKPOINT_DIGEST_BYTES]) {
    for chunk in output.iter_mut() {
        *chunk = u8::try_from(rng.next() & 0xFF).unwrap_or(0);
    }
}

fn random_checkpoint(rng: &mut XorShift64) -> PqverifyCheckpoint {
    let mut digest = [0_u8; PQVERIFY_CHECKPOINT_DIGEST_BYTES];
    fill_bytes(rng, &mut digest);
    PqverifyCheckpoint {
        stage: u16::try_from(rng.next() & 0x0F).unwrap_or(0),
        reserved0: if rng.next().is_multiple_of(7) { 1 } else { 0 },
        sequence: u32::try_from(rng.next() & 0x3F).unwrap_or(0),
        digest,
    }
}

#[test]
fn sha3_boundary_handles_null_and_oversized_inputs() {
    let data: [u8; 64] = core::array::from_fn(|index| u8::try_from(index).unwrap_or(0));
    let mut digest = [0_u8; PQVERIFY_CHECKPOINT_DIGEST_BYTES];
    let mut error = PqverifyError::ok();

    for length in [0_usize, 1, 7, 31, 32, 33, 64] {
        let input = if length == 0 {
            core::ptr::null()
        } else {
            data.as_ptr()
        };
        // SAFETY: input is null only for zero length; digest_out is a 32-byte array.
        let status = unsafe { pqverify_sha3_256(input, length, digest.as_mut_ptr(), &mut error) };
        assert_eq!(status, PQVERIFY_STATUS_OK);
        // SAFETY: the boundary rejects a null output pointer before any write.
        let status = unsafe { pqverify_sha3_256(input, length, core::ptr::null_mut(), &mut error) };
        assert_eq!(status, PQVERIFY_STATUS_INVALID_ARGUMENT);
    }

    // SAFETY: oversized lengths are rejected before the input pointer is dereferenced.
    let status =
        unsafe { pqverify_sha3_256(data.as_ptr(), usize::MAX, digest.as_mut_ptr(), &mut error) };
    assert_eq!(status, PQVERIFY_STATUS_INVALID_ARGUMENT);

    // SAFETY: null input with non-zero length is rejected before dereference.
    let status =
        unsafe { pqverify_sha3_256(core::ptr::null(), 1, digest.as_mut_ptr(), &mut error) };
    assert_eq!(status, PQVERIFY_STATUS_INVALID_ARGUMENT);
}

#[test]
fn engine_boundary_handles_random_checkpoints_and_bad_pointers() {
    let mut engine: *mut PqverifyEngine = core::ptr::null_mut();
    let mut error = PqverifyError::ok();
    // SAFETY: out_engine is a valid stack pointer and error output is valid.
    let status = unsafe { pqverify_engine_create(&mut engine, &mut error) };
    assert_eq!(status, PQVERIFY_STATUS_OK);
    assert!(!engine.is_null());

    let mut rng = XorShift64::new(0xA24B_AED4_963E_E407);
    let valid = random_checkpoint(&mut rng);
    let mut outcome = u32::MAX;

    // SAFETY: engine is live; all other pointers are valid stack locations.
    let status = unsafe {
        pqverify_engine_push(engine, core::ptr::null(), &valid, &mut outcome, &mut error)
    };
    assert_eq!(status, PQVERIFY_STATUS_INVALID_ARGUMENT);
    // SAFETY: engine is live; all other pointers are valid stack locations.
    let status = unsafe {
        pqverify_engine_push(engine, &valid, core::ptr::null(), &mut outcome, &mut error)
    };
    assert_eq!(status, PQVERIFY_STATUS_INVALID_ARGUMENT);
    // SAFETY: engine is live; null outcome pointer is rejected before mutation.
    let status =
        unsafe { pqverify_engine_push(engine, &valid, &valid, core::ptr::null_mut(), &mut error) };
    assert_eq!(status, PQVERIFY_STATUS_INVALID_ARGUMENT);

    let mut accepted = 0_u32;
    for _ in 0..96 {
        let expected = random_checkpoint(&mut rng);
        let observed = random_checkpoint(&mut rng);
        let should_reject = expected.reserved0 != 0 || observed.reserved0 != 0;
        // SAFETY: engine is live and checkpoint/outcome pointers are valid stack values.
        let status =
            unsafe { pqverify_engine_push(engine, &expected, &observed, &mut outcome, &mut error) };
        if should_reject {
            assert_eq!(status, PQVERIFY_STATUS_INVALID_ARGUMENT);
        } else {
            assert_eq!(status, PQVERIFY_STATUS_OK);
            accepted += 1;
            assert!(matches!(
                outcome,
                PQVERIFY_OUTCOME_MATCH
                    | PQVERIFY_OUTCOME_STAGE
                    | PQVERIFY_OUTCOME_SEQUENCE
                    | PQVERIFY_OUTCOME_DIGEST
            ));
        }
    }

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
    // SAFETY: engine is live and summary_out is a valid stack location.
    let status = unsafe { pqverify_engine_finish(engine, &mut summary, &mut error) };
    assert_eq!(status, PQVERIFY_STATUS_OK);
    assert_eq!(summary.pair_count, accepted);

    // SAFETY: engine is live and reset only writes the error output.
    let status = unsafe { pqverify_engine_reset(engine, &mut error) };
    assert_eq!(status, PQVERIFY_STATUS_OK);
    // SAFETY: engine is live and summary_out is a valid stack location.
    let status = unsafe { pqverify_engine_finish(engine, &mut summary, &mut error) };
    assert_eq!(status, PQVERIFY_STATUS_OK);
    assert_eq!(summary.pair_count, 0);
    assert_eq!(summary.has_mismatch, 0);

    // SAFETY: null engine pointers are rejected before dereference.
    let status = unsafe { pqverify_engine_reset(core::ptr::null_mut(), &mut error) };
    assert_eq!(status, PQVERIFY_STATUS_INVALID_ARGUMENT);
    // SAFETY: null summary pointer is rejected before dereference.
    let status = unsafe { pqverify_engine_finish(engine, core::ptr::null_mut(), &mut error) };
    assert_eq!(status, PQVERIFY_STATUS_INVALID_ARGUMENT);

    // SAFETY: engine was created above and is destroyed exactly once.
    unsafe { pqverify_engine_destroy(engine) };
    // SAFETY: destroying a null handle is explicitly a no-op.
    unsafe { pqverify_engine_destroy(core::ptr::null_mut()) };
}
