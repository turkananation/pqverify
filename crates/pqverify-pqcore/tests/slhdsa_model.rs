//! Cross-checks the SLH-DSA golden model against PQCore's public API.
//!
//! PQCore's WOTS+, FORS, XMSS, and hypertree modules are private, so the
//! comparison is made at the public boundaries: deterministic key generation
//! for every SHAKE parameter set plus SLH-DSA-SHA2-128f, PQCore verification
//! of PQVerify signatures for every compared set, and full deterministic
//! signature equality on SLH-DSA-SHAKE-128f (PQCore's signing is two orders of magnitude slower, so
//! exact equality is bounded to one set; exact signatures for every set are
//! covered by the ACVP corpus test). No PQCore internal is copied.

use pqcore_secret::SecretBytes;
use pqcore_slhdsa::{
    PublicKey, SignatureBytes, SlhDsaSha2_128f, SlhDsaShake128f, SlhDsaShake128s, SlhDsaShake192f,
    SlhDsaShake192s, SlhDsaShake256f, SlhDsaShake256s,
};
use pqverify_slhdsa::{Parameters, keygen, sign_deterministic, verify};

fn seeds(length: usize, seed: u8) -> Vec<u8> {
    (0..length)
        .map(|index| {
            let mixed = index.wrapping_mul(37).wrapping_add(usize::from(seed));
            u8::try_from(mixed % 251).unwrap_or(0)
        })
        .collect()
}

macro_rules! set_case {
    ($name:ident, $set:ty, $model:expr, $n:expr, $pk:expr, $sk:expr, $sig:expr, $exact:expr) => {
        #[test]
        fn $name() -> Result<(), Box<dyn std::error::Error>> {
            let params: Parameters = $model;
            let n: usize = $n;
            let pk_len: usize = $pk;
            let sk_len: usize = $sk;
            let sig_len: usize = $sig;

            let xi = seeds(n.checked_mul(3).ok_or("seed length")?, 1);
            let mut sk = vec![0_u8; sk_len];
            let mut pk = vec![0_u8; pk_len];
            keygen(
                params,
                xi.get(..n).ok_or("xi")?,
                xi.get(n..n.checked_mul(2).ok_or("xi")?).ok_or("xi")?,
                xi.get(n.checked_mul(2).ok_or("xi")?..).ok_or("xi")?,
                &mut sk,
                &mut pk,
            )?;

            let xi_array: [u8; _] = xi.as_slice().try_into()?;
            let (pq_pk, pq_sk) = <$set>::keygen_derand(&xi_array)?;
            assert_eq!(pk, pq_pk.as_bytes());
            assert_eq!(sk, pq_sk.as_secret_slice());

            let message = b"pqverify slhdsa cross check";
            let context = b"pqverify";
            let mut signature = vec![0_u8; sig_len];
            sign_deterministic(params, &sk, message, context, &mut signature)?;
            assert!(verify(params, &pk, message, context, &signature)?);

            // PQCore must accept the PQVerify signature.
            let public = PublicKey::from_bytes(&pk)?;
            let pq_signature = SignatureBytes::<$sig>::from_bytes(signature.as_slice())
                .map_err(|_| "signature length")?;
            assert!(
                <$set>::verify(&public, message, context, &pq_signature).is_ok(),
                "PQCore rejected the PQVerify signature"
            );

            if $exact {
                let sk_array: [u8; _] = sk.as_slice().try_into()?;
                let secret = SecretBytes::from_array(sk_array);
                let mut pq_signature = SignatureBytes::<$sig>::zeroed();
                <$set>::sign_deterministic(&secret, message, context, &mut pq_signature)?;
                let mismatch = signature
                    .iter()
                    .zip(pq_signature.as_bytes().iter())
                    .position(|(left, right)| left != right);
                assert!(
                    mismatch.is_none(),
                    "first signature mismatch at {mismatch:?} (n = {n})"
                );
                assert!(verify(
                    params,
                    &pk,
                    message,
                    context,
                    pq_signature.as_bytes()
                )?);
            }
            Ok(())
        }
    };
}

set_case!(
    shake_128s_keygen_and_pqcore_verify_match,
    SlhDsaShake128s,
    Parameters::SLH_DSA_SHAKE_128S,
    16,
    32,
    64,
    7856,
    false
);
set_case!(
    shake_128f_keygen_sign_verify_matches_pqcore,
    SlhDsaShake128f,
    Parameters::SLH_DSA_SHAKE_128F,
    16,
    32,
    64,
    17088,
    true
);
set_case!(
    shake_192s_keygen_and_pqcore_verify_match,
    SlhDsaShake192s,
    Parameters::SLH_DSA_SHAKE_192S,
    24,
    48,
    96,
    16224,
    false
);
set_case!(
    shake_192f_keygen_and_pqcore_verify_match,
    SlhDsaShake192f,
    Parameters::SLH_DSA_SHAKE_192F,
    24,
    48,
    96,
    35664,
    false
);
set_case!(
    shake_256s_keygen_and_pqcore_verify_match,
    SlhDsaShake256s,
    Parameters::SLH_DSA_SHAKE_256S,
    32,
    64,
    128,
    29792,
    false
);
set_case!(
    shake_256f_keygen_and_pqcore_verify_match,
    SlhDsaShake256f,
    Parameters::SLH_DSA_SHAKE_256F,
    32,
    64,
    128,
    49856,
    false
);

set_case!(
    sha2_128f_keygen_and_pqcore_verify_match,
    SlhDsaSha2_128f,
    Parameters::SLH_DSA_SHA2_128F,
    16,
    32,
    64,
    17088,
    false
);
