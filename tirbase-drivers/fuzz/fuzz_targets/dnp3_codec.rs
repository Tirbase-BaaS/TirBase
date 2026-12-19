// SPDX-License-Identifier: AGPL-3.0-only

#![no_main]

use libfuzzer_sys::fuzz_target;
use tirbase_driver_api::dnp3_codec::{crc16_dnp, encode_frame, parse_frame};

fuzz_target!(|data: &[u8]| {
    // Decoding must never panic.
    let _ = parse_frame(data);

    // CRC must never panic.
    let _ = crc16_dnp(data);

    // Exercise encode/decode round-trip with a frame derived from input.
    if data.len() >= 6 {
        let dest = u16::from_le_bytes([data[0], data[1]]);
        let src = u16::from_le_bytes([data[2], data[3]]);
        let control = data[4];
        let payload = &data[5..];
        let frame = encode_frame(dest, src, control, payload);
        let _ = parse_frame(&frame);
    }

    // Short frames.
    for n in 0..=data.len().min(16) {
        let _ = parse_frame(&data[..n]);
    }
});
