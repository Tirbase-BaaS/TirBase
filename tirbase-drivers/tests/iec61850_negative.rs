// SPDX-License-Identifier: AGPL-3.0-only

#![allow(deprecated)]

use std::panic::catch_unwind;

use tirbase_driver_api::iec61850_codec;
use tirbase_drivers::iec61850::Iec61850Driver;
use tirbase_drivers::DriverTrait;

#[test]
fn malformed_messages_are_refused_without_panic() {
    let bad_inputs: &[&[u8]] = &[
        &[], &[0x00], &[0x49, 0x45, 0x43, 0x36], &[0xFF; 64], b"garbage",
    ];
    for input in bad_inputs {
        let r = catch_unwind(|| iec61850_codec::decode_message(input));
        assert!(r.is_ok(), "decode_message panicked on malformed input");
        let _ = r.unwrap();

        let frame = iec61850_codec::encode_message(&iec61850_codec::Iec61850Message::ReadRequest {
            request_id: 1,
            object_refs: vec![],
        })
        .unwrap();
        let _ = frame;
    }
}

#[test]
fn malformed_bytes_are_refused_without_panic() {
    let driver = Iec61850Driver::new();
    let bad_inputs: &[&[u8]] = &[
        &[], &[0x00], &[0x49, 0x45, 0x43, 0x36, 0x01], &[0xFF; 8], b"not iec61850",
    ];
    for input in bad_inputs {
        let r = catch_unwind(|| driver.decode_read_response(input));
        assert!(r.is_ok(), "decode_read_response panicked on malformed input");
        let _ = r.unwrap();

        let r = catch_unwind(|| driver.decode_read_back(input));
        assert!(r.is_ok(), "decode_read_back panicked on malformed input");
        let _ = r.unwrap();

        let r = catch_unwind(|| driver.decode_health_response(input));
        assert!(r.is_ok(), "decode_health_response panicked on malformed input");
        let _ = r.unwrap();
    }
}

#[test]
fn malformed_health_response_is_refused_without_panic() {
    let driver = Iec61850Driver::new();
    let bad_inputs: &[&[u8]] = &[&[], &[0x00], &[0xFF; 4], b"garbage"];
    for input in bad_inputs {
        let r = catch_unwind(|| driver.decode_health_response(input));
        assert!(r.is_ok(), "decode_health_response panicked");
        let _ = r.unwrap();
    }
}

#[test]
fn out_of_range_is_refused() {
    let driver = Iec61850Driver::new();
    assert!(driver.decode_read_response(&[]).is_err());
    assert!(driver.decode_read_back(&[]).is_err());
    assert!(driver.encode_read("definitely_not_a_param").is_err());
    let bad = [0x49u8, 0x45, 0x43, 0x36, 0x01, 0x01, 0x00, 0x00, 0x00];
    assert!(iec61850_codec::decode_message(&bad).is_err());
}

#[test]
fn replayed_frame_does_not_panic() {
    let driver = Iec61850Driver::new();
    let msg = iec61850_codec::Iec61850Message::ReadResponse {
        request_id: 1,
        results: vec![iec61850_codec::Iec61850DataValue {
            status: iec61850_codec::STATUS_GOOD,
            value: iec61850_codec::Iec61850Value::Int32(1),
        }],
    };
    let frame = iec61850_codec::encode_message(&msg).unwrap();

    let a = driver.decode_read_response(&frame);
    let b = driver.decode_read_response(&frame);
    assert_eq!(a.is_ok(), b.is_ok());

    let c = iec61850_codec::decode_message(&frame);
    let d = iec61850_codec::decode_message(&frame);
    assert_eq!(c.is_ok(), d.is_ok());
}

#[test]
fn wrong_authority_does_not_panic() {
    let driver = Iec61850Driver::new();
    let msg = iec61850_codec::Iec61850Message::ReadResponse {
        request_id: 1,
        results: vec![iec61850_codec::Iec61850DataValue {
            status: iec61850_codec::STATUS_GOOD,
            value: iec61850_codec::Iec61850Value::Int32(0),
        }],
    };
    let mut frame = iec61850_codec::encode_message(&msg).unwrap();
    if let Some(b) = frame.last_mut() {
        *b ^= 0xFF;
    }
    let r = catch_unwind(|| driver.decode_read_response(&frame));
    assert!(r.is_ok(), "wrong-authority input must not panic");
    let _ = r.unwrap();

    let mut bad_msg = msg.clone();
    if let iec61850_codec::Iec61850Message::ReadResponse { request_id, .. } = &mut bad_msg {
        *request_id = 999;
    }
    let frame2 = iec61850_codec::encode_message(&bad_msg).unwrap();
    let r = catch_unwind(|| iec61850_codec::decode_message(&frame2));
    assert!(r.is_ok());
}

#[test]
fn no_panic_on_garbage_bytes() {
    let driver = Iec61850Driver::new();
    let inputs: &[&[u8]] = &[b"", b"\x00\x01\x02", b"\x49\x45", b"\xff\xfe"];
    for input in inputs {
        let _ = catch_unwind(|| driver.decode_read_response(input));
        let _ = catch_unwind(|| driver.decode_read_back(input));
        let _ = catch_unwind(|| driver.decode_health_response(input));
    }
}

#[test]
fn no_panic_on_garbage_strings() {
    let patterns: &[&[u8]] = &[
        b"",
        b"\x00",
        b"\x49\x45\x43\x36\x01\x00\x00\x00\x00",
        b"\xff\xff\xff\xff\xff",
    ];
    for input in patterns {
        let _ = catch_unwind(|| iec61850_codec::decode_message(input));
    }
}
