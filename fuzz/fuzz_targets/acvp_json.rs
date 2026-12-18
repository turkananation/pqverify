#![no_main]

use libfuzzer_sys::fuzz_target;
use pqverify_acvp::{parse_vector_set, run_vector_set};

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    if let Ok(set) = parse_vector_set(&text) {
        let report = run_vector_set(&set);
        let _ = report.to_json();
    }
});
