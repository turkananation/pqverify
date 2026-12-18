#![no_main]

use libfuzzer_sys::fuzz_target;
use pqverify_ffi::{
    PQVERIFY_CHECKPOINT_DIGEST_BYTES, PqverifyCheckpoint, PqverifyEngine, PqverifyError,
    PqverifySummary, pqverify_engine_create, pqverify_engine_destroy, pqverify_engine_finish,
    pqverify_engine_push, pqverify_engine_reset, pqverify_sha3_256,
};

fn byte_at(data: &[u8], index: usize) -> u8 {
    data.get(index).copied().unwrap_or(0)
}

fn fill_digest(data: &[u8], offset: usize, digest: &mut [u8; PQVERIFY_CHECKPOINT_DIGEST_BYTES]) {
    for (index, slot) in digest.iter_mut().enumerate() {
        *slot = byte_at(data, offset + index);
    }
}

fn checkpoint_from(data: &[u8]) -> PqverifyCheckpoint {
    let mut digest = [0_u8; PQVERIFY_CHECKPOINT_DIGEST_BYTES];
    fill_digest(data, 8, &mut digest);
    PqverifyCheckpoint {
        stage: u16::from_le_bytes([byte_at(data, 0), byte_at(data, 1)]),
        reserved0: u16::from_le_bytes([byte_at(data, 2), byte_at(data, 3)]),
        sequence: u32::from_le_bytes([
            byte_at(data, 4),
            byte_at(data, 5),
            byte_at(data, 6),
            byte_at(data, 7),
        ]),
        digest,
    }
}

fuzz_target!(|data: &[u8]| {
    let mut error = PqverifyError::ok();

    let mut digest = [0_u8; PQVERIFY_CHECKPOINT_DIGEST_BYTES];
    let input = if data.is_empty() {
        core::ptr::null()
    } else {
        data.as_ptr()
    };
    // SAFETY: input is null only when data is empty; digest_out is a 32-byte array.
    let _ = unsafe { pqverify_sha3_256(input, data.len(), digest.as_mut_ptr(), &mut error) };

    let mut engine: *mut PqverifyEngine = core::ptr::null_mut();
    // SAFETY: out pointers are valid stack locations.
    let create_status = unsafe { pqverify_engine_create(&mut engine, &mut error) };
    if create_status != 0 || engine.is_null() {
        return;
    }

    let expected = checkpoint_from(data);
    let observed = checkpoint_from(data);
    let mut outcome = 0_u32;
    // SAFETY: engine was created above; checkpoint and outcome pointers are valid stack values.
    let _ = unsafe { pqverify_engine_push(engine, &expected, &observed, &mut outcome, &mut error) };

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
    let _ = unsafe { pqverify_engine_finish(engine, &mut summary, &mut error) };
    // SAFETY: engine is live and reset only writes the optional error payload.
    let _ = unsafe { pqverify_engine_reset(engine, &mut error) };
    // SAFETY: engine was created above and is destroyed exactly once.
    unsafe { pqverify_engine_destroy(engine) };
});
