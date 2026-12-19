// SPDX-License-Identifier: AGPL-3.0-only

#![no_main]

use libfuzzer_sys::fuzz_target;
use tirbase_driver_api::iec61850_codec::{decode_message, encode_message, Iec61850Message};

fuzz_target!(|data: &[u8]| {
    let _ = decode_message(data);

    if data.len() >= 9 {
        let _ = encode_message(&Iec61850Message::ReadRequest {
            request_id: u32::from_le_bytes([data[0], data[1], data[2], data[3]]),
            object_refs: vec![],
        });
    }

    for n in 0..=data.len().min(16) {
        let _ = decode_message(&data[..n]);
    }
});
