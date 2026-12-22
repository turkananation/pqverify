//! Known-answer tests for the trace record codec, transcript chain, and
//! first-mismatch comparator.
//!
//! Every constant below was computed independently with Python's `hashlib`
//! (`sha3_256`), not with this crate.

use pqverify_trace::{
    Digest, MismatchKind, TraceComparator, TraceError, TraceRecord, TraceSink, TraceTranscript,
    compare_records,
};

/// SHA3-256("PQVERIFY/TRACE/V1\0" || 0^32).
const EMPTY_CHAIN: [u8; 32] = [
    0x1E, 0x8F, 0x6E, 0x87, 0x00, 0x94, 0xE5, 0x1D, 0xC2, 0xE7, 0xD6, 0xF9, 0x5D, 0xBE, 0x6D, 0xFE,
    0x13, 0x42, 0x73, 0x68, 0x15, 0x71, 0xB7, 0x70, 0x76, 0xD1, 0x59, 0x64, 0xAC, 0xE3, 0xB4, 0x00,
];

/// Canonical encoding of `record_a()`.
const ENCODED_A: [u8; 39] = [
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
    0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
    0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F,
];

/// Canonical encoding of `record_b()`.
const ENCODED_B: [u8; 39] = [
    0x00, 0x07, 0x00, 0x00, 0x00, 0x08, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
];

/// Chain after absorbing `record_a()` into an empty transcript.
const CHAIN_A: [u8; 32] = [
    0x23, 0xDC, 0x27, 0xEC, 0xA8, 0x8C, 0xC2, 0x82, 0x63, 0xF1, 0xC2, 0x4B, 0x76, 0x2B, 0x79, 0xF8,
    0x6F, 0xF3, 0xEB, 0xB3, 0x09, 0xA8, 0x61, 0x40, 0xD2, 0x7D, 0xE2, 0xEB, 0x80, 0x78, 0x46, 0x12,
];

/// Chain after absorbing `record_a()` then `record_b()`.
const CHAIN_AB: [u8; 32] = [
    0x97, 0x52, 0x52, 0x29, 0xB0, 0xC1, 0x4A, 0x1C, 0x07, 0xF4, 0xA9, 0xE2, 0x54, 0x60, 0xD3, 0x94,
    0x08, 0xBB, 0x8E, 0xE9, 0x72, 0x18, 0x06, 0x3A, 0x17, 0x8E, 0xF6, 0x83, 0x0F, 0x38, 0xB6, 0x5F,
];

/// Chain after absorbing `record_b()` first.
const CHAIN_B_FIRST: [u8; 32] = [
    0x0A, 0x03, 0x33, 0x9D, 0x9D, 0x61, 0xFD, 0xDA, 0x15, 0x09, 0xEC, 0x58, 0xB1, 0xB1, 0x36, 0xFC,
    0xA4, 0x50, 0x6F, 0x42, 0x75, 0x8E, 0x9D, 0xBF, 0x2B, 0xB7, 0x08, 0x05, 0xFE, 0xE9, 0x57, 0x2C,
];

/// Chain after absorbing `record_a()`, `record_b()`, then `record_a()`.
const CHAIN_ABA: [u8; 32] = [
    0x5C, 0x5D, 0xBA, 0xCE, 0xC1, 0x61, 0xA2, 0xD7, 0x58, 0xE0, 0x30, 0x75, 0x06, 0x09, 0x90, 0x04,
    0xDB, 0xC3, 0xCF, 0xB5, 0xF7, 0x4E, 0xAC, 0xB1, 0x84, 0xA4, 0xDA, 0x64, 0x11, 0xAD, 0x72, 0x71,
];

fn record_a() -> TraceRecord {
    let digest = [
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E,
        0x1F, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D,
        0x2E, 0x2F,
    ];
    TraceRecord::new(0x0102, 0x0304_0506, 0x07, Digest::from_bytes(digest))
}

fn record_b() -> TraceRecord {
    TraceRecord::new(0x0007, 8, 0x00, Digest::from_bytes([0xFF; 32]))
}

#[test]
fn record_encoding_matches_known_answers() {
    assert_eq!(record_a().encode(), ENCODED_A);
    assert_eq!(record_b().encode(), ENCODED_B);
}

#[test]
fn record_decoding_round_trips() {
    for record in [record_a(), record_b()] {
        assert_eq!(TraceRecord::decode(&record.encode()), Ok(record));
    }
}

#[test]
fn accessors_preserve_fields() {
    let record = record_a();
    assert_eq!(record.stage(), 0x0102);
    assert_eq!(record.sequence(), 0x0304_0506);
    assert_eq!(record.kind(), 0x07);
    assert_eq!(record.digest().into_bytes()[0], 0x10);
}

#[test]
fn truncated_record_is_rejected() {
    let encoded = record_a().encode();
    for length in [0_usize, 1, 6, 7, 38] {
        let Some(prefix) = encoded.get(..length) else {
            continue;
        };
        assert_eq!(
            TraceRecord::decode(prefix),
            Err(TraceError::Truncated { actual: length })
        );
    }
}

#[test]
fn trailing_bytes_are_rejected() {
    let encoded = record_a().encode();
    let mut longer = [0_u8; 40];
    for (slot, byte) in longer.iter_mut().zip(encoded) {
        *slot = byte;
    }
    assert_eq!(
        TraceRecord::decode(&longer),
        Err(TraceError::Trailing { extra: 1 })
    );
}

#[test]
fn empty_transcript_matches_known_answer() {
    let transcript = TraceTranscript::new();
    assert_eq!(transcript.digest().into_bytes(), EMPTY_CHAIN);
    assert_eq!(transcript.record_count(), 0);
}

#[test]
fn record_chain_matches_known_answers() {
    let mut transcript = TraceTranscript::new();
    assert_eq!(
        transcript.absorb(&record_a()).map(Digest::into_bytes),
        Ok(CHAIN_A)
    );
    assert_eq!(transcript.record_count(), 1);
    assert_eq!(
        transcript.absorb(&record_b()).map(Digest::into_bytes),
        Ok(CHAIN_AB)
    );
    assert_eq!(transcript.record_count(), 2);
    assert_eq!(transcript.digest().into_bytes(), CHAIN_AB);
}

#[test]
fn record_order_changes_the_chain() {
    let mut transcript = TraceTranscript::new();
    assert_eq!(
        transcript.absorb(&record_b()).map(Digest::into_bytes),
        Ok(CHAIN_B_FIRST)
    );
    assert_ne!(CHAIN_B_FIRST, CHAIN_AB);
}

#[test]
fn reset_restores_the_empty_chain() {
    let mut transcript = TraceTranscript::new();
    assert!(transcript.absorb(&record_a()).is_ok());
    transcript.reset();
    assert_eq!(transcript.record_count(), 0);
    assert_eq!(transcript.digest().into_bytes(), EMPTY_CHAIN);
}

#[test]
fn each_field_is_reported_in_priority_order() {
    let base = record_a();
    assert_eq!(compare_records(&base, &base), None);

    let stage = TraceRecord::new(0xFFFF, base.sequence(), base.kind(), base.digest());
    assert_eq!(compare_records(&base, &stage), Some(MismatchKind::Stage));

    let sequence = TraceRecord::new(base.stage(), 0xFFFF_FFFF, base.kind(), base.digest());
    assert_eq!(
        compare_records(&base, &sequence),
        Some(MismatchKind::Sequence)
    );

    let kind = TraceRecord::new(base.stage(), base.sequence(), 0xFF, base.digest());
    assert_eq!(compare_records(&base, &kind), Some(MismatchKind::Kind));

    let digest = TraceRecord::new(
        base.stage(),
        base.sequence(),
        base.kind(),
        Digest::from_bytes([0x00; 32]),
    );
    assert_eq!(compare_records(&base, &digest), Some(MismatchKind::Digest));
}

#[test]
fn deliberate_mismatch_latches_the_first_one() {
    let mut comparator = TraceComparator::new();
    assert!(
        comparator
            .observe(record_a(), record_a())
            .is_ok_and(|outcome| outcome.is_match())
    );
    assert!(matches!(
        comparator.observe(record_a(), record_b()),
        Ok(pqverify_trace::PairOutcome::Mismatch(MismatchKind::Stage))
    ));
    assert!(matches!(
        comparator.observe(record_b(), record_a()),
        Ok(pqverify_trace::PairOutcome::Mismatch(MismatchKind::Stage))
    ));

    let summary = comparator.finish();
    assert_eq!(summary.compared(), 3);
    assert!(!summary.is_match());
    let Some(mismatch) = summary.first_mismatch() else {
        return;
    };
    assert_eq!(mismatch.index(), 1);
    assert_eq!(mismatch.kind(), MismatchKind::Stage);
    assert_eq!(mismatch.expected(), record_a());
    assert_eq!(mismatch.observed(), record_b());
    assert_eq!(summary.transcript_digest().into_bytes(), CHAIN_ABA);
}

#[test]
fn digest_mismatch_is_reported_after_matching_metadata() {
    let expected = record_a();
    let observed = TraceRecord::new(
        expected.stage(),
        expected.sequence(),
        expected.kind(),
        Digest::from_bytes([0xAA; 32]),
    );
    let mut comparator = TraceComparator::new();
    assert!(matches!(
        comparator.observe(expected, observed),
        Ok(pqverify_trace::PairOutcome::Mismatch(MismatchKind::Digest))
    ));
}

#[test]
fn trace_sink_accepts_transcripts_and_mutable_references() {
    let mut transcript = TraceTranscript::new();
    assert!(transcript.record(record_a()).is_ok());
    assert_eq!(transcript.digest().into_bytes(), CHAIN_A);

    let mut other = TraceTranscript::new();
    let mut sink = &mut other;
    assert!(TraceSink::record(&mut sink, record_b()).is_ok());
    assert_eq!(other.record_count(), 1);
}
