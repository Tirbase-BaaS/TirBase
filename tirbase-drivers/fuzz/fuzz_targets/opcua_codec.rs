// SPDX-License-Identifier: AGPL-3.0-only

#![no_main]

use libfuzzer_sys::fuzz_target;
use tirbase_driver_api::opcua_codec::{
    decode_message, decode_read_request, decode_read_response, encode_message, encode_read_request,
    encode_read_response, OpcUaMessage, OpcUaValue, DataValue, NodeId,
};

fuzz_target!(|data: &[u8]| {
    // Decoding must never panic.
    let _ = decode_message(data);
    let _ = decode_read_request(data);
    let _ = decode_read_response(data);

    // Encode a read request from a derived node id.
    let nodes = vec![NodeId::numeric(0, data.len() as u32)];
    if let Ok(frame) = encode_read_request(1, &nodes) {
        let _ = decode_read_request(&frame);
    }

    // Encode a read response with a value derived from input.
    let results = vec![DataValue {
        status: 0,
        value: OpcUaValue::Int32(data.first().copied().unwrap_or(0) as i32),
    }];
    if let Ok(frame) = encode_read_response(2, &results) {
        let _ = decode_read_response(&frame);
    }

    // Exercise encode_message with a message built from input.
    let msg = OpcUaMessage::ReadRequest {
        request_id: data.len() as u32,
        nodes: vec![],
    };
    if let Ok(frame) = encode_message(&msg) {
        let _ = decode_message(&frame);
    }
});
