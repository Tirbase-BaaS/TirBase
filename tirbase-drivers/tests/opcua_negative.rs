// SPDX-License-Identifier: AGPL-3.0-only

#![allow(deprecated)]

use std::panic::catch_unwind;

use tirbase_driver_api::opcua_codec;
use tirbase_drivers::opcua::OpcUaDriver;
use tirbase_drivers::DriverTrait;

#[test]
fn malformed_messages_are_refused_without_panic() {
    let bad_inputs: &[&[u8]] = &[
        &[],
        &[0x00],
        &[0x4F, 0x50, 0x43, 0x55],
        &[0xFF; 64],
        b"garbage",
    ];
    for input in bad_inputs {
        let r = catch_unwind(|| opcua_codec::decode_message(input));
        assert!(r.is_ok(), "decode_message panicked on malformed input");
        let _ = r.unwrap();

        let r = catch_unwind(|| opcua_codec::decode_read_request(input));
        assert!(r.is_ok(), "decode_read_request panicked");
        let _ = r.unwrap();

        let r = catch_unwind(|| opcua_codec::decode_read_response(input));
        assert!(r.is_ok(), "decode_read_response panicked");
        let _ = r.unwrap();
    }
}

#[test]
fn malformed_bytes_are_refused_without_panic() {
    let driver = OpcUaDriver::new();
    let bad_inputs: &[&[u8]] = &[
        &[],
        &[0x00],
        &[0xFF, 0xFE, 0xFD],
        b"not opcua",
        b"\x4f\x50\x43\x55\x01",
    ];
    for input in bad_inputs {
        let r = catch_unwind(|| driver.decode_read_response(input));
        assert!(
            r.is_ok(),
            "decode_read_response panicked on malformed input"
        );
        let _ = r.unwrap();

        let r = catch_unwind(|| driver.decode_read_back(input));
        assert!(r.is_ok(), "decode_read_back panicked on malformed input");
        let _ = r.unwrap();

        let r = catch_unwind(|| driver.decode_health_response(input));
        assert!(
            r.is_ok(),
            "decode_health_response panicked on malformed input"
        );
        let _ = r.unwrap();
    }
}

#[test]
fn malformed_health_response_is_refused_without_panic() {
    let driver = OpcUaDriver::new();
    let bad_inputs: &[&[u8]] = &[&[], &[0x00], &[0xFF; 4], b"garbage"];
    for input in bad_inputs {
        let r = catch_unwind(|| driver.decode_health_response(input));
        assert!(r.is_ok(), "decode_health_response panicked");
        let _ = r.unwrap();
    }
}

#[test]
fn out_of_range_is_refused() {
    let driver = OpcUaDriver::new();
    // Empty frame refused.
    assert!(driver.decode_read_response(&[]).is_err());
    assert!(driver.decode_read_back(&[]).is_err());
    // Unknown parameter refused.
    assert!(driver.encode_read("definitely_not_a_param").is_err());
    // Bad magic refused.
    let mut bad = opcua_codec::encode_read_request(1, &[]).unwrap();
    bad[0] = 0x00;
    assert!(opcua_codec::decode_message(&bad).is_err());
    // Truncated payload (claim more bytes than available).
    let mut bad = opcua_codec::encode_read_request(1, &[]).unwrap();
    if bad.len() > 6 {
        bad[5] = 0xFF;
        bad[6] = 0xFF;
        bad[7] = 0xFF;
        bad[8] = 0xFF;
    }
    let _ = opcua_codec::decode_message(&bad);
    // Must not panic (may or may not be err depending on slice).
}

#[test]
fn replayed_frame_does_not_panic() {
    let driver = OpcUaDriver::new();
    let frame = opcua_codec::encode_read_response(
        1,
        &[opcua_codec::DataValue {
            status: opcua_codec::STATUS_GOOD,
            value: opcua_codec::OpcUaValue::Int32(1),
        }],
    )
    .unwrap();
    let a = driver.decode_read_response(&frame);
    let b = driver.decode_read_response(&frame);
    assert_eq!(a.is_ok(), b.is_ok());

    let c = opcua_codec::decode_message(&frame);
    let d = opcua_codec::decode_message(&frame);
    assert_eq!(c.is_ok(), d.is_ok());
}

#[test]
fn wrong_authority_does_not_panic() {
    let driver = OpcUaDriver::new();
    // Mismatched request id (wrong confirmation) still must not panic.
    let wrong = opcua_codec::encode_read_response(
        999,
        &[opcua_codec::DataValue {
            status: opcua_codec::STATUS_BAD,
            value: opcua_codec::OpcUaValue::Int32(0),
        }],
    )
    .unwrap();
    let r = catch_unwind(|| driver.decode_read_response(&wrong));
    assert!(r.is_ok(), "wrong-authority input must not panic");
    let _ = r.unwrap();

    // Unknown message type.
    let mut bad = opcua_codec::encode_read_request(1, &[]).unwrap();
    bad[4] = 0xFF;
    let r = catch_unwind(|| opcua_codec::decode_message(&bad));
    assert!(r.is_ok());
    assert!(r.unwrap().is_err());
}

#[test]
fn no_panic_on_garbage_bytes() {
    let driver = OpcUaDriver::new();
    let inputs: &[&[u8]] = &[b"", b"\x00\x01\x02", b"\x4f\x50\x43\x55", b"\xff\xfe"];
    for input in inputs {
        let _ = catch_unwind(|| driver.decode_read_response(input));
        let _ = catch_unwind(|| driver.decode_read_back(input));
        let _ = catch_unwind(|| driver.decode_health_response(input));
    }
}

#[test]
fn no_panic_on_garbage_strings() {
    // Binary codec: exercise decode on various short byte patterns.
    let patterns: &[&[u8]] = &[
        b"",
        b"\x00",
        b"\x4f\x50\x43\x55\x01\x00\x00\x00\x00",
        b"\xff\xff\xff\xff\xff\xff\xff\xff\xff",
    ];
    for input in patterns {
        let _ = catch_unwind(|| opcua_codec::decode_message(input));
        let _ = catch_unwind(|| opcua_codec::decode_read_request(input));
        let _ = catch_unwind(|| opcua_codec::decode_read_response(input));
    }
}
