//! ML-KEM primitive reference/KAT adapter.

use pqverify_primitives::ntt::ml_kem::{N, intt, ntt};
use pqverify_primitives::sampling::ml_kem::sample_ntt;

use crate::adapters::{required_str, required_u8};
use crate::error::{DETAIL_UNSUPPORTED_OPERATION, Result, unsupported};
use crate::hex::{decode_exact, decode_u16_le};
use crate::schema::TestCase;

const OPERATION_NTT: &str = "ML-KEM-NTT";
const OPERATION_INTT: &str = "ML-KEM-INTT";
const OPERATION_SAMPLE_NTT: &str = "ML-KEM-SampleNTT";
const RHO_BYTES: usize = 32;

pub(crate) fn supports(operation: &str) -> bool {
    matches!(
        operation,
        OPERATION_NTT | OPERATION_INTT | OPERATION_SAMPLE_NTT
    )
}

pub(crate) fn run_case(operation: &str, case: &TestCase) -> Result<bool> {
    match operation {
        OPERATION_NTT => run_transform(case, false),
        OPERATION_INTT => run_transform(case, true),
        OPERATION_SAMPLE_NTT => run_sample(case),
        _ => Err(unsupported(DETAIL_UNSUPPORTED_OPERATION)),
    }
}

fn run_transform(case: &TestCase, inverse: bool) -> Result<bool> {
    let input = decode_u16_le::<N>(required_str(case, "input")?)?;
    let expected = decode_u16_le::<N>(required_str(case, "output")?)?;
    let actual = if inverse { intt(&input)? } else { ntt(&input)? };
    Ok(actual == expected)
}

fn run_sample(case: &TestCase) -> Result<bool> {
    let rho = decode_exact::<RHO_BYTES>(required_str(case, "rho")?)?;
    let j = required_u8(case, "j")?;
    let i = required_u8(case, "i")?;
    let expected = decode_u16_le::<N>(required_str(case, "output")?)?;
    let actual = sample_ntt(&rho, j, i)?;
    Ok(actual == expected)
}
