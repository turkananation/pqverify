//! ML-DSA primitive reference/KAT adapter.

use pqverify_primitives::ntt::ml_dsa::{N, intt, ntt};
use pqverify_primitives::sampling::ml_dsa::rej_ntt_poly;

use crate::adapters::{required_str, required_u8};
use crate::error::{DETAIL_UNSUPPORTED_OPERATION, Result, unsupported};
use crate::hex::{decode_exact, decode_u32_le};
use crate::schema::TestCase;

const OPERATION_NTT: &str = "ML-DSA-NTT";
const OPERATION_INTT: &str = "ML-DSA-INTT";
const OPERATION_REJ_NTT_POLY: &str = "ML-DSA-RejNTTPoly";
const RHO_BYTES: usize = 32;

pub(crate) fn supports(operation: &str) -> bool {
    matches!(
        operation,
        OPERATION_NTT | OPERATION_INTT | OPERATION_REJ_NTT_POLY
    )
}

pub(crate) fn run_case(operation: &str, case: &TestCase) -> Result<bool> {
    match operation {
        OPERATION_NTT => run_transform(case, false),
        OPERATION_INTT => run_transform(case, true),
        OPERATION_REJ_NTT_POLY => run_rej_ntt_poly(case),
        _ => Err(unsupported(DETAIL_UNSUPPORTED_OPERATION)),
    }
}

fn run_transform(case: &TestCase, inverse: bool) -> Result<bool> {
    let input = decode_u32_le::<N>(required_str(case, "input")?)?;
    let expected = decode_u32_le::<N>(required_str(case, "output")?)?;
    let actual = if inverse { intt(&input)? } else { ntt(&input)? };
    Ok(actual == expected)
}

fn run_rej_ntt_poly(case: &TestCase) -> Result<bool> {
    let rho = decode_exact::<RHO_BYTES>(required_str(case, "rho")?)?;
    let s = required_u8(case, "s")?;
    let r = required_u8(case, "r")?;
    let expected = decode_u32_le::<N>(required_str(case, "output")?)?;
    let actual = rej_ntt_poly(&rho, s, r)?;
    Ok(actual == expected)
}
