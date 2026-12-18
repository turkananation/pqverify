//! Generic vector-set runner and feature-aware adapter dispatch.

use crate::adapters;
use crate::report::{CaseReport, CaseStatus, GroupReport, RunReport};
use crate::schema::{AlgorithmFamily, TestGroup, VectorSet};
use pqverify_primitives::ErrorCode;

/// Runs every test group in a parsed vector set.
///
/// Unsupported families and operations are reported per test case rather than
/// aborting the run. Malformed operation-specific fields produce a typed
/// [`CaseStatus::Error`] entry.
#[must_use]
pub fn run_vector_set(set: &VectorSet) -> RunReport {
    let groups = set
        .test_groups()
        .iter()
        .map(|group| run_group(set.algorithm(), group))
        .collect();
    RunReport::new(set.algorithm(), groups)
}

fn run_group(family: AlgorithmFamily, group: &TestGroup) -> GroupReport {
    let operation = group.operation();
    let supported = adapters::supports(family, operation);
    let cases = group
        .tests()
        .iter()
        .map(|case| {
            let status = if supported {
                classify(adapters::run_case(family, operation, case))
            } else {
                CaseStatus::Unsupported
            };
            CaseReport::new(case.tc_id(), status)
        })
        .collect();
    GroupReport::new(group.tg_id(), operation.to_owned(), cases)
}

fn classify(result: crate::error::Result<bool>) -> CaseStatus {
    match result {
        Ok(true) => CaseStatus::Pass,
        Ok(false) => CaseStatus::Fail,
        Err(error) if error.code() == ErrorCode::Unsupported => CaseStatus::Unsupported,
        Err(error) => CaseStatus::Error(error),
    }
}
