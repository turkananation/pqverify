#![no_main]

//! Fuzzes the host-side pqtrace JSONL reader in `pqverify-cosim`.

use std::io::Cursor;

use libfuzzer_sys::fuzz_target;
use pqverify_cosim::PqTraceReader;

fuzz_target!(|data: &[u8]| {
    let mut reader = PqTraceReader::new(Cursor::new(data));
    // Each event consumes input, so the input length bounds the loop; the
    // extra allowance covers sequence anomalies surfaced before an envelope.
    for _ in 0..data.len().saturating_add(2) {
        match reader.next_event() {
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => break,
        }
    }
});
