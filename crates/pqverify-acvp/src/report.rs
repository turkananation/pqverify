//! Machine-readable ACVP/KAT execution reports.

use serde_json::{Map, Value};

use crate::error::{DETAIL_REPORT_SERIALIZATION, Error, Result, internal};
use crate::schema::AlgorithmFamily;

/// Outcome of one test case.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CaseStatus {
    /// The adapter produced the expected output.
    Pass,
    /// The adapter produced output that differed from the vector.
    Fail,
    /// No adapter supports the family or operation in this build.
    Unsupported,
    /// The vector was malformed or execution returned a typed error.
    Error(Error),
}

impl CaseStatus {
    /// Returns the stable lowercase status label used in reports.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Unsupported => "unsupported",
            Self::Error(_) => "error",
        }
    }

    /// Returns `true` only for [`Self::Pass`].
    #[must_use]
    pub const fn is_pass(self) -> bool {
        matches!(self, Self::Pass)
    }
}

/// Result of one test case.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CaseReport {
    tc_id: u32,
    status: CaseStatus,
}

impl CaseReport {
    pub(crate) const fn new(tc_id: u32, status: CaseStatus) -> Self {
        Self { tc_id, status }
    }

    /// Returns the test case identifier.
    #[must_use]
    pub const fn tc_id(&self) -> u32 {
        self.tc_id
    }

    /// Returns the test case status.
    #[must_use]
    pub const fn status(&self) -> CaseStatus {
        self.status
    }
}

/// Results for one test group.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GroupReport {
    tg_id: u32,
    operation: String,
    cases: Vec<CaseReport>,
}

impl GroupReport {
    pub(crate) fn new(tg_id: u32, operation: String, cases: Vec<CaseReport>) -> Self {
        Self {
            tg_id,
            operation,
            cases,
        }
    }

    /// Returns the test group identifier.
    #[must_use]
    pub const fn tg_id(&self) -> u32 {
        self.tg_id
    }

    /// Returns the operation name.
    #[must_use]
    pub fn operation(&self) -> &str {
        &self.operation
    }

    /// Returns the test case reports.
    #[must_use]
    pub fn cases(&self) -> &[CaseReport] {
        &self.cases
    }
}

/// Results for one vector set.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RunReport {
    algorithm: AlgorithmFamily,
    groups: Vec<GroupReport>,
}

impl RunReport {
    pub(crate) fn new(algorithm: AlgorithmFamily, groups: Vec<GroupReport>) -> Self {
        Self { algorithm, groups }
    }

    /// Returns the algorithm family.
    #[must_use]
    pub const fn algorithm(&self) -> AlgorithmFamily {
        self.algorithm
    }

    /// Returns the group reports.
    #[must_use]
    pub fn groups(&self) -> &[GroupReport] {
        &self.groups
    }

    /// Returns the total number of test cases.
    #[must_use]
    pub fn total(&self) -> usize {
        self.count(|_| true)
    }

    /// Returns the number of passing test cases.
    #[must_use]
    pub fn passed(&self) -> usize {
        self.count(|status| matches!(status, CaseStatus::Pass))
    }

    /// Returns the number of failing test cases.
    #[must_use]
    pub fn failed(&self) -> usize {
        self.count(|status| matches!(status, CaseStatus::Fail))
    }

    /// Returns the number of unsupported test cases.
    #[must_use]
    pub fn unsupported(&self) -> usize {
        self.count(|status| matches!(status, CaseStatus::Unsupported))
    }

    /// Returns the number of test cases that produced typed errors.
    #[must_use]
    pub fn errors(&self) -> usize {
        self.count(|status| matches!(status, CaseStatus::Error(_)))
    }

    /// Returns `true` when every test case passed.
    #[must_use]
    pub fn is_success(&self) -> bool {
        let total = self.total();
        total > 0 && self.passed() == total
    }

    /// Renders the report as pretty-printed JSON.
    pub fn to_json(&self) -> Result<String> {
        let value = self.to_value();
        serde_json::to_string_pretty(&value).map_err(|_| internal(DETAIL_REPORT_SERIALIZATION))
    }

    fn count<F: Fn(CaseStatus) -> bool>(&self, predicate: F) -> usize {
        self.groups
            .iter()
            .flat_map(|group| group.cases.iter())
            .filter(|case| predicate(case.status()))
            .count()
    }

    fn to_value(&self) -> Value {
        let mut root = Map::new();
        root.insert(
            "algorithm".to_owned(),
            Value::String(self.algorithm.as_str().to_owned()),
        );
        root.insert("total".to_owned(), count_value(self.total()));
        root.insert("passed".to_owned(), count_value(self.passed()));
        root.insert("failed".to_owned(), count_value(self.failed()));
        root.insert("unsupported".to_owned(), count_value(self.unsupported()));
        root.insert("errors".to_owned(), count_value(self.errors()));
        let groups: Vec<Value> = self.groups.iter().map(GroupReport::to_value).collect();
        root.insert("groups".to_owned(), Value::Array(groups));
        Value::Object(root)
    }
}

impl GroupReport {
    fn to_value(&self) -> Value {
        let mut object = Map::new();
        object.insert("tgId".to_owned(), Value::from(u64::from(self.tg_id)));
        object.insert(
            "operation".to_owned(),
            Value::String(self.operation.clone()),
        );
        let cases: Vec<Value> = self.cases.iter().map(|case| case.to_value()).collect();
        object.insert("tests".to_owned(), Value::Array(cases));
        Value::Object(object)
    }
}

impl CaseReport {
    fn to_value(self) -> Value {
        let mut object = Map::new();
        object.insert("tcId".to_owned(), Value::from(u64::from(self.tc_id)));
        object.insert(
            "status".to_owned(),
            Value::String(self.status.label().to_owned()),
        );
        if let CaseStatus::Error(error) = self.status {
            object.insert(
                "error_code".to_owned(),
                Value::from(i64::from(error.status())),
            );
            object.insert(
                "error_detail".to_owned(),
                Value::from(u64::from(error.detail())),
            );
        }
        Value::Object(object)
    }
}

fn count_value(count: usize) -> Value {
    Value::from(u64::try_from(count).unwrap_or(u64::MAX))
}
