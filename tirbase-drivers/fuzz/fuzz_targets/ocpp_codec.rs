// SPDX-License-Identifier: AGPL-3.0-only

#![no_main]

use libfuzzer_sys::fuzz_target;
use tirbase_driver_api::ocpp_codec::{
    decode_call, decode_call_error, decode_call_result, decode_message, encode_call,
    encode_call_error, encode_call_result, OcppAction,
};

fuzz_target!(|data: &[u8]| {
    // Interpret fuzz input as a (possibly invalid) UTF-8 string.
    let text = String::from_utf8_lossy(data);

    // Decoding must never panic.
    let _ = decode_message(&text);
    let _ = decode_call(&text);
    let _ = decode_call_result(&text);
    let _ = decode_call_error(&text);

    // Exercise action parsing for every prefix of the input.
    for n in 0..=data.len().min(64) {
        let prefix = &data[..n];
        if let Ok(s) = std::str::from_utf8(prefix) {
            let _ = OcppAction::from_str(s);
        }
    }

    // Round-trip encode/decode with a small payload derived from the input.
    let payload: serde_json::Value = serde_json::from_str("{}").unwrap();
    let id = String::from_utf8_lossy(data).to_string();
    if let Ok(s) = encode_call(&id, "Heartbeat", &payload) {
        let _ = decode_call(&s);
    }
    let _ = encode_call_result(&id, &payload);
    let _ = encode_call_error(&id, "GenericError", "msg", &payload);
});
