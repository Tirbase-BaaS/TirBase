// SPDX-License-Identifier: AGPL-3.0-only

#![no_main]

use libfuzzer_sys::fuzz_target;
use tirbase_driver_api::mavlink_codec::{
    encode_frame, parse_frame, MavlinkMessage, MSG_ID_HEARTBEAT,
};

fuzz_target!(|data: &[u8]| {
    let _ = parse_frame(data);

    if let Ok(frame) = parse_frame(data) {
        let bytes = encode_frame(&frame);
        if let Ok(frame2) = parse_frame(&bytes) {
            assert_eq!(frame, frame2);
        }
    }

    let _ = MavlinkMessage::decode(MSG_ID_HEARTBEAT, data);
    if let Ok(msg) = MavlinkMessage::decode(MSG_ID_HEARTBEAT, data) {
        let _ = msg.encode_payload();
    }
});
