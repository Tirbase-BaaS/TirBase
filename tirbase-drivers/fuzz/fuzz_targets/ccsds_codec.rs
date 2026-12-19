// SPDX-License-Identifier: AGPL-3.0-only

#![no_main]

use libfuzzer_sys::fuzz_target;
use tirbase_driver_api::ccsds_codec::{crc16_ccsds, decode_frame, encode_frame, CcsdsTelecommand};

fuzz_target!(|data: &[u8]| {
    let _ = decode_frame(data);
    let _ = crc16_ccsds(data);

    if data.len() >= 4 {
        let cmd = CcsdsTelecommand {
            message_type: data[0].max(1).min(6),
            command_id: u32::from_be_bytes([data[1], data[2], data[3], data.get(4).copied().unwrap_or(0)]),
            operator_id: 0,
            role: 0,
            sequence: 0,
            payload: data[5..].to_vec(),
        };
        if let Ok(frame) = encode_frame(&cmd) {
            let _ = decode_frame(&frame);
        }
    }

    for n in 0..=data.len().min(16) {
        let _ = decode_frame(&data[..n]);
    }
});
