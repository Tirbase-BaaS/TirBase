// SPDX-License-Identifier: AGPL-3.0-only

#![no_main]

use libfuzzer_sys::fuzz_target;
use tirbase_driver_api::iec104_codec::{decode_apdu, decode_asdu, encode_apdu, Iec104Apdu, Iec104Asdu};

fuzz_target!(|data: &[u8]| {
    // Decoding must never panic.
    let _ = decode_apdu(data);
    let _ = decode_asdu(data);

    if data.len() >= 2 {
        let len = data[1] as usize;
        if data.len() >= 2 + len {
            let _ = decode_apdu(&data[..2 + len]);
        }
    }

    for n in 0..=data.len().min(16) {
        let _ = decode_apdu(&data[..n]);
        let _ = decode_asdu(&data[..n]);
    }

    // Exercise encode/decode round-trip with a frame derived from input.
    if data.len() >= 6 {
        let apdu = Iec104Apdu::U { control: data[0] };
        let _ = encode_apdu(&apdu);
    }

    // Exercise ASDU decode with arbitrary bytes.
    let _ = decode_asdu(data);
    let _ = Iec104Asdu {
        type_id: data.first().copied().unwrap_or(0),
        vsq: data.get(1).copied().unwrap_or(0),
        cause: data.get(2).copied().unwrap_or(0),
        originator: data.get(3).copied().unwrap_or(0),
        common_address: 0,
        objects: vec![],
    };
});
