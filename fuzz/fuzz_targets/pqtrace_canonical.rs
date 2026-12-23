#![no_main]

//! Fuzzes the canonical `no_std` pqtrace v1 decoder in `pqverify-trace`.

use libfuzzer_sys::fuzz_target;
use pqverify_trace::{
    decode_checkpoint, decode_checkpoint_fields, decode_envelope, fields_contain_secret_names,
};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let _ = decode_envelope(text);
    let _ = decode_checkpoint(text);
    if let Ok(envelope) = decode_envelope(text) {
        let fields = envelope.fields();
        let _ = decode_checkpoint_fields(fields);
        let _ = fields_contain_secret_names(fields);
    }
});
