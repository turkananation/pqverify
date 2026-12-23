//! K-PKE, the IND-CPA public-key encryption scheme inside ML-KEM
//! (FIPS 203 Algorithms 13, 14, and 15).

use pqverify_primitives::ntt::ml_kem::{N, intt};
use pqverify_primitives::{Error, Result};

use crate::encoding::{compress, decode, decompress, encode};
use crate::hash::sha3_512_parts;
use crate::params::{MAX_RANK, Parameters};
use crate::poly::{
    Poly, add_assign, dot_product, matrix_transpose_vector_mul, matrix_vector_mul,
    polyvec_add_assign, polyvec_intt, polyvec_ntt, sample_poly_cbd, sub_assign,
};

fn invalid() -> Error {
    Error::invalid_argument(0x0401)
}

fn internal() -> Error {
    Error::internal(0x0402)
}

fn copy_into(source: &[u8], destination: &mut [u8]) -> Result<()> {
    if source.len() != destination.len() {
        return Err(invalid());
    }
    for (destination, source) in destination.iter_mut().zip(source.iter()) {
        *destination = *source;
    }
    Ok(())
}

fn encode_compressed(poly: &Poly, bits: usize, out: &mut [u8]) -> Result<()> {
    let mut compressed = [0_u16; N];
    for (slot, coefficient) in compressed.iter_mut().zip(poly.iter()) {
        *slot = compress(*coefficient, bits)?;
    }
    encode(&compressed, bits, out)
}

fn decode_decompressed(bytes: &[u8], bits: usize) -> Result<Poly> {
    let decoded = decode(bytes, bits)?;
    let mut poly = [0_u16; N];
    for (slot, value) in poly.iter_mut().zip(decoded.iter()) {
        *slot = decompress(*value, bits)?;
    }
    Ok(poly)
}

fn message_to_poly(message: &[u8; 32]) -> Result<Poly> {
    let bits = decode(message, 1)?;
    let mut poly = [0_u16; N];
    for (slot, bit) in poly.iter_mut().zip(bits.iter()) {
        *slot = decompress(*bit, 1)?;
    }
    Ok(poly)
}

/// FIPS 203 `K-PKE.KeyGen(d)`: writes `ek` and the `dkPKE` part of the
/// decapsulation key.
pub(crate) fn keygen(
    params: Parameters,
    d: &[u8; 32],
    ek: &mut [u8],
    dk_pke: &mut [u8],
) -> Result<()> {
    let rank = params.rank();
    if ek.len() != params.encapsulation_key_bytes()
        || dk_pke.len() != params.kpke_secret_key_bytes()
    {
        return Err(invalid());
    }

    let rank_byte = u8::try_from(rank).map_err(|_| internal())?;
    let mut expanded = [0_u8; 64];
    sha3_512_parts(&[d, &[rank_byte]], &mut expanded)?;
    let (rho_bytes, sigma_bytes) = expanded.split_at_checked(32).ok_or_else(internal)?;
    let mut rho = [0_u8; 32];
    let mut sigma = [0_u8; 32];
    copy_into(rho_bytes, &mut rho)?;
    copy_into(sigma_bytes, &mut sigma)?;

    let mut secret = [[0_u16; N]; MAX_RANK];
    let mut error = [[0_u16; N]; MAX_RANK];
    let mut nonce = 0_u8;
    for poly in secret.iter_mut().take(rank) {
        *poly = sample_poly_cbd(params.eta1(), &sigma, nonce)?;
        nonce = nonce.checked_add(1).ok_or_else(internal)?;
    }
    for poly in error.iter_mut().take(rank) {
        *poly = sample_poly_cbd(params.eta1(), &sigma, nonce)?;
        nonce = nonce.checked_add(1).ok_or_else(internal)?;
    }

    polyvec_ntt(secret.get_mut(..rank).ok_or_else(internal)?)?;
    polyvec_ntt(error.get_mut(..rank).ok_or_else(internal)?)?;

    let mut public = [[0_u16; N]; MAX_RANK];
    matrix_vector_mul(
        &rho,
        secret.get(..rank).ok_or_else(internal)?,
        public.get_mut(..rank).ok_or_else(internal)?,
    )?;
    polyvec_add_assign(
        public.get_mut(..rank).ok_or_else(internal)?,
        error.get(..rank).ok_or_else(internal)?,
    )?;

    for (poly, chunk) in public.iter().take(rank).zip(ek.chunks_mut(384)) {
        encode(poly, 12, chunk)?;
    }
    let rho_offset = 384 * rank;
    let rho_end = rho_offset.checked_add(32).ok_or_else(internal)?;
    copy_into(&rho, ek.get_mut(rho_offset..rho_end).ok_or_else(internal)?)?;

    for (poly, chunk) in secret.iter().take(rank).zip(dk_pke.chunks_mut(384)) {
        encode(poly, 12, chunk)?;
    }
    Ok(())
}

/// FIPS 203 `K-PKE.Encrypt(ek, m, r)`.
pub(crate) fn encrypt(
    params: Parameters,
    ek: &[u8],
    message: &[u8; 32],
    randomness: &[u8; 32],
    ciphertext: &mut [u8],
) -> Result<()> {
    let rank = params.rank();
    if ek.len() != params.encapsulation_key_bytes() || ciphertext.len() != params.ciphertext_bytes()
    {
        return Err(invalid());
    }

    let mut t_hat = [[0_u16; N]; MAX_RANK];
    for (poly, chunk) in t_hat.iter_mut().take(rank).zip(ek.chunks(384)) {
        *poly = decode(chunk, 12)?;
    }
    let rho_offset = 384 * rank;
    let rho_end = rho_offset.checked_add(32).ok_or_else(internal)?;
    let rho_bytes = ek.get(rho_offset..rho_end).ok_or_else(internal)?;
    let rho: &[u8; 32] = rho_bytes.try_into().map_err(|_| internal())?;

    let mut y = [[0_u16; N]; MAX_RANK];
    let mut e1 = [[0_u16; N]; MAX_RANK];
    let mut nonce = 0_u8;
    for poly in y.iter_mut().take(rank) {
        *poly = sample_poly_cbd(params.eta1(), randomness, nonce)?;
        nonce = nonce.checked_add(1).ok_or_else(internal)?;
    }
    for poly in e1.iter_mut().take(rank) {
        *poly = sample_poly_cbd(params.eta2(), randomness, nonce)?;
        nonce = nonce.checked_add(1).ok_or_else(internal)?;
    }
    let e2 = sample_poly_cbd(params.eta2(), randomness, nonce)?;

    let mut y_hat = y;
    polyvec_ntt(y_hat.get_mut(..rank).ok_or_else(internal)?)?;

    let mut u = [[0_u16; N]; MAX_RANK];
    matrix_transpose_vector_mul(
        rho,
        y_hat.get(..rank).ok_or_else(internal)?,
        u.get_mut(..rank).ok_or_else(internal)?,
    )?;
    polyvec_intt(u.get_mut(..rank).ok_or_else(internal)?)?;
    polyvec_add_assign(
        u.get_mut(..rank).ok_or_else(internal)?,
        e1.get(..rank).ok_or_else(internal)?,
    )?;

    let mut v = dot_product(
        t_hat.get(..rank).ok_or_else(internal)?,
        y_hat.get(..rank).ok_or_else(internal)?,
    )?;
    v = intt(&v)?;
    add_assign(&mut v, &e2)?;
    add_assign(&mut v, &message_to_poly(message)?)?;

    for (poly, chunk) in u
        .iter()
        .take(rank)
        .zip(ciphertext.chunks_mut(32 * params.du()))
    {
        encode_compressed(poly, params.du(), chunk)?;
    }
    let c2_offset = 32 * params.du() * rank;
    let c2 = ciphertext.get_mut(c2_offset..).ok_or_else(internal)?;
    encode_compressed(&v, params.dv(), c2)
}

/// FIPS 203 `K-PKE.Decrypt(dkPKE, c)`.
pub(crate) fn decrypt(
    params: Parameters,
    dk_pke: &[u8],
    ciphertext: &[u8],
    message: &mut [u8; 32],
) -> Result<()> {
    let rank = params.rank();
    if dk_pke.len() != params.kpke_secret_key_bytes()
        || ciphertext.len() != params.ciphertext_bytes()
    {
        return Err(invalid());
    }

    let mut u = [[0_u16; N]; MAX_RANK];
    for (poly, chunk) in u
        .iter_mut()
        .take(rank)
        .zip(ciphertext.chunks(32 * params.du()))
    {
        *poly = decode_decompressed(chunk, params.du())?;
    }
    let v_offset = 32 * params.du() * rank;
    let v_bytes = ciphertext.get(v_offset..).ok_or_else(internal)?;
    let mut v = decode_decompressed(v_bytes, params.dv())?;

    let mut s_hat = [[0_u16; N]; MAX_RANK];
    for (poly, chunk) in s_hat.iter_mut().take(rank).zip(dk_pke.chunks(384)) {
        *poly = decode(chunk, 12)?;
    }

    polyvec_ntt(u.get_mut(..rank).ok_or_else(internal)?)?;
    let mut w = dot_product(
        s_hat.get(..rank).ok_or_else(internal)?,
        u.get(..rank).ok_or_else(internal)?,
    )?;
    w = intt(&w)?;
    sub_assign(&mut v, &w)?;

    let mut compressed = [0_u16; N];
    for (slot, coefficient) in compressed.iter_mut().zip(v.iter()) {
        *slot = compress(*coefficient, 1)?;
    }
    encode(&compressed, 1, message)
}

#[cfg(test)]
mod tests {
    use super::{decrypt, encrypt, keygen};
    use crate::params::Parameters;
    use pqverify_primitives::Result;

    #[test]
    fn kpke_round_trips_a_message() -> Result<()> {
        let params = Parameters::ML_KEM_512;
        let d = [0x11_u8; 32];
        let randomness = [0x22_u8; 32];
        let message = [0x33_u8; 32];

        let mut ek = [0_u8; 800];
        let mut dk_pke = [0_u8; 768];
        keygen(params, &d, &mut ek, &mut dk_pke)?;

        let mut ciphertext = [0_u8; 768];
        encrypt(params, &ek, &message, &randomness, &mut ciphertext)?;

        let mut recovered = [0_u8; 32];
        decrypt(params, &dk_pke, &ciphertext, &mut recovered)?;
        assert_eq!(recovered, message);
        Ok(())
    }
}
