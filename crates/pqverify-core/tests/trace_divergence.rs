//! Divergence-scan integration test for the core trace session.

use pqverify_core::{Checkpoint, Digest, MismatchKind, PairOutcome, TraceSession, Transcript};
use pqverify_primitives::Result;
use pqverify_primitives::keccak::sha3_256;

fn digest_of(label: &[u8]) -> Result<Digest> {
    let mut bytes = [0_u8; 32];
    sha3_256(label, &mut bytes)?;
    Ok(Digest::from_bytes(bytes))
}

#[test]
fn trace_divergence_latches_first_mismatch_and_preserves_transcript() -> Result<()> {
    let golden_boot = digest_of(b"golden-boot")?;
    let golden_ntt = digest_of(b"golden-ntt")?;
    let golden_sign = digest_of(b"golden-sign")?;
    let observed_ntt = digest_of(b"observed-ntt")?;
    let observed_sign = digest_of(b"observed-sign")?;

    let boot_expected = Checkpoint::new(1, 0, golden_boot);
    let boot_observed = Checkpoint::new(1, 0, golden_boot);
    let ntt_expected = Checkpoint::new(2, 1, golden_ntt);
    let ntt_observed = Checkpoint::new(2, 1, observed_ntt);
    let sign_expected = Checkpoint::new(3, 2, golden_sign);
    let sign_observed = Checkpoint::new(3, 2, observed_sign);

    let mut session = TraceSession::new();
    assert_eq!(
        session.push(boot_expected, boot_observed)?,
        PairOutcome::Match
    );
    assert_eq!(
        session.push(ntt_expected, ntt_observed)?,
        PairOutcome::Mismatch(MismatchKind::Digest)
    );
    assert_eq!(
        session.push(sign_expected, sign_observed)?,
        PairOutcome::Mismatch(MismatchKind::Digest)
    );

    let summary = session.finish()?;
    assert_eq!(summary.pair_count(), 3);
    assert!(!summary.is_match());
    let first = summary
        .first_mismatch()
        .ok_or_else(|| pqverify_primitives::Error::internal(1))?;
    assert_eq!(first.index(), 1);
    assert_eq!(first.kind(), MismatchKind::Digest);
    assert_eq!(first.expected(), ntt_expected);
    assert_eq!(first.observed(), ntt_observed);

    let mut expected_chain = Transcript::new();
    let _ = expected_chain.append(1, 0, boot_observed.digest().as_bytes());
    let _ = expected_chain.append(2, 1, ntt_observed.digest().as_bytes());
    let _ = expected_chain.append(3, 2, sign_observed.digest().as_bytes());
    assert!(bool::from(
        summary.transcript_digest().ct_eq(&expected_chain.digest())
    ));
    Ok(())
}
