//! Mandatory Kani harnesses for the verification-core layer.

use crate::digest::{DIGEST_BYTES, Digest};
use crate::frame::{FRAME_HEADER_BYTES, FrameHeader, MAX_PAYLOAD_BYTES};
use crate::session::{Checkpoint, MismatchKind, MismatchLatch, TraceSession, compare_checkpoints};
use crate::transcript::Transcript;
use pqverify_primitives::ErrorCode;

fn mismatch_kind(selector: u8) -> MismatchKind {
    match selector {
        0 => MismatchKind::Stage,
        1 => MismatchKind::Sequence,
        _ => MismatchKind::Digest,
    }
}

#[kani::proof]
#[kani::unwind(40)]
fn frame_header_codec_is_canonical() {
    let encoded: [u8; FRAME_HEADER_BYTES] = kani::any();
    if let Ok(header) = FrameHeader::decode(&encoded) {
        assert!(header.encode() == encoded);
    }

    let stage: u16 = kani::any();
    let sequence: u32 = kani::any();
    let payload_len: u16 = kani::any();
    if let Ok(header) = FrameHeader::from_parts(stage, sequence, payload_len) {
        let encoded = header.encode();
        let decoded = FrameHeader::decode(&encoded);
        assert!(decoded.is_ok());
        if let Ok(decoded) = decoded {
            assert!(decoded == header);
            assert!(decoded.stage() == stage);
            assert!(decoded.sequence() == sequence);
            assert!(decoded.payload_len() == usize::from(payload_len));
        }
    }
}

#[kani::proof]
#[kani::unwind(40)]
fn digest_ct_eq_matches_byte_equality() {
    let left_bytes: [u8; DIGEST_BYTES] = kani::any();
    let right_bytes: [u8; DIGEST_BYTES] = kani::any();
    let left = Digest::from_bytes(left_bytes);
    let right = Digest::from_bytes(right_bytes);
    let expected = left_bytes == right_bytes;
    let actual = bool::from(left.ct_eq(&right));
    assert!(actual == expected);
}

#[kani::proof]
#[kani::unwind(40)]
fn checkpoint_classification_is_exact() {
    let expected_stage: u16 = kani::any();
    let observed_stage: u16 = kani::any();
    let expected_sequence: u32 = kani::any();
    let observed_sequence: u32 = kani::any();
    let expected_digest_bytes: [u8; DIGEST_BYTES] = kani::any();
    let observed_digest_bytes: [u8; DIGEST_BYTES] = kani::any();

    let expected = Checkpoint::new(
        expected_stage,
        expected_sequence,
        Digest::from_bytes(expected_digest_bytes),
    );
    let observed = Checkpoint::new(
        observed_stage,
        observed_sequence,
        Digest::from_bytes(observed_digest_bytes),
    );

    let expected_outcome = if expected_stage != observed_stage {
        Some(MismatchKind::Stage)
    } else if expected_sequence != observed_sequence {
        Some(MismatchKind::Sequence)
    } else if expected_digest_bytes != observed_digest_bytes {
        Some(MismatchKind::Digest)
    } else {
        None
    };

    assert!(compare_checkpoints(&expected, &observed) == expected_outcome);
}

#[kani::proof]
#[kani::unwind(40)]
fn mismatch_latch_preserves_first_mismatch() {
    let first_index: u32 = kani::any();
    let second_index: u32 = kani::any();
    let first_selector: u8 = kani::any();
    let second_selector: u8 = kani::any();
    kani::assume(first_selector < 3);
    kani::assume(second_selector < 3);
    let first_kind = mismatch_kind(first_selector);
    let second_kind = mismatch_kind(second_selector);

    let expected_stage: u16 = kani::any();
    let observed_stage: u16 = kani::any();
    let expected_sequence: u32 = kani::any();
    let observed_sequence: u32 = kani::any();

    let first_expected = Checkpoint::new(
        expected_stage,
        expected_sequence,
        Digest::from_bytes([0x11; DIGEST_BYTES]),
    );
    let first_observed = Checkpoint::new(
        observed_stage,
        observed_sequence,
        Digest::from_bytes([0x22; DIGEST_BYTES]),
    );
    let second_expected = Checkpoint::new(
        0xAAAA,
        0xBBBB_BBBB,
        Digest::from_bytes([0x33; DIGEST_BYTES]),
    );
    let second_observed = Checkpoint::new(
        0xCCCC,
        0xDDDD_DDDD,
        Digest::from_bytes([0x44; DIGEST_BYTES]),
    );

    let mut latch = MismatchLatch::new();
    assert!(latch.first().is_none());
    latch.observe(first_index, first_kind, first_expected, first_observed);
    latch.observe(second_index, second_kind, second_expected, second_observed);

    let latched = latch.first();
    assert!(latched.is_some());
    if let Some(latched) = latched {
        assert!(latched.index() == first_index);
        assert!(latched.kind() == first_kind);
        assert!(latched.expected().stage() == expected_stage);
        assert!(latched.expected().sequence() == expected_sequence);
        assert!(latched.expected().digest().into_bytes() == [0x11; DIGEST_BYTES]);
        assert!(latched.observed().stage() == observed_stage);
        assert!(latched.observed().sequence() == observed_sequence);
        assert!(latched.observed().digest().into_bytes() == [0x22; DIGEST_BYTES]);
    }
}

#[kani::proof]
fn session_rejects_push_after_finish() {
    let stage: u16 = kani::any();
    let sequence: u32 = kani::any();
    let digest_bytes: [u8; DIGEST_BYTES] = kani::any();
    let checkpoint = Checkpoint::new(stage, sequence, Digest::from_bytes(digest_bytes));

    let mut session = TraceSession::new();
    let finish_result = session.finish();
    assert!(finish_result.is_ok());
    assert!(session.is_finished());

    let push_result = session.push(checkpoint, checkpoint);
    assert!(matches!(
        push_result,
        Err(error) if error.code() == ErrorCode::InvalidState
    ));
    let second_finish = session.finish();
    assert!(matches!(
        second_finish,
        Err(error) if error.code() == ErrorCode::InvalidState
    ));
    assert!(session.pair_count() == 0);
}

#[kani::proof]
#[kani::unwind(40)]
fn transcript_rejects_oversize_payload_without_mutation() {
    let stage: u16 = kani::any();
    let sequence: u32 = kani::any();
    let mut transcript = Transcript::new();
    let before = transcript.digest();
    let oversized = [0_u8; MAX_PAYLOAD_BYTES + 1];

    let result = transcript.append(stage, sequence, &oversized);
    assert!(matches!(
        result,
        Err(error) if error.code() == ErrorCode::InvalidArgument
    ));
    assert!(transcript.frame_count() == 0);
    assert!(bool::from(before.ct_eq(&transcript.digest())));
}
