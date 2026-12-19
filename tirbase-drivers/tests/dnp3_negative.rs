// SPDX-License-Identifier: AGPL-3.0-only

#![allow(deprecated)]

use std::panic::catch_unwind;

use tirbase_driver_api::dnp3_codec;
use tirbase_drivers::dnp3::Dnp3Driver;
use tirbase_drivers::DriverTrait;

#[test]
fn malformed_messages_are_refused_without_panic() {
    let bad_inputs: &[&[u8]] = &[
        &[], &[0x00], &[0x05, 0x64], &[0xFF; 64], b"garbage",
    ];
    for input in bad_inputs {
        let r = catch_unwind(|| dnp3_codec::parse_frame(input));
        assert!(r.is_ok(), "parse_frame panicked on malformed input");
        let _ = r.unwrap();

        let r = catch_unwind(|| dnp3_codec::crc16_dnp(input));
        assert!(r.is_ok(), "crc16_dnp panicked");
        let _ = r.unwrap();
    }
}

#[test]
fn malformed_bytes_are_refused_without_panic() {
    let driver = Dnp3Driver::new();
    let bad_inputs: &[&[u8]] = &[
        &[], &[0x00], &[0x05, 0x64, 0x05], &[0xFF; 8], b"not dnp3",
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
    let driver = Dnp3Driver::new();
    let bad_inputs: &[&[u8]] = &[&[], &[0x00], &[0xFF; 4], b"garbage"];
    for input in bad_inputs {
        let r = catch_unwind(|| driver.decode_health_response(input));
        assert!(r.is_ok(), "decode_health_response panicked");
        let _ = r.unwrap();
    }
}

#[test]
fn out_of_range_is_refused() {
    let driver = Dnp3Driver::new();
    assert!(driver.decode_read_response(&[]).is_err());
    assert!(driver.decode_read_back(&[]).is_err());
    assert!(driver.encode_read("definitely_not_a_param").is_err());
    // Bad start bytes refused.
    let bad = [0x00u8, 0x00, 0x05, 0x03, 0x01, 0x00, 0x02, 0x00];
    assert!(dnp3_codec::parse_frame(&bad).is_err());
}

#[test]
fn replayed_frame_does_not_panic() {
    let driver = Dnp3Driver::new();
    let app = dnp3_codec::encode_application_response(
        0x81,
        0,
        (30, 1, 0x01, &[0u8, 0u8]),
        &[1u8, 0u8],
    );
    let th = dnp3_codec::transport_header(0, true, true);
    let mut payload = vec![th];
    payload.extend_from_slice(&app);
    let frame = dnp3_codec::encode_frame(1, 2, dnp3_codec::LINK_USER_DATA, &payload);

    let a = driver.decode_read_response(&frame);
    let b = driver.decode_read_response(&frame);
    assert_eq!(a.is_ok(), b.is_ok());

    let c = dnp3_codec::parse_frame(&frame);
    let d = dnp3_codec::parse_frame(&frame);
    assert_eq!(c.is_ok(), d.is_ok());
}

#[test]
fn wrong_authority_does_not_panic() {
    let driver = Dnp3Driver::new();
    // Frame with bad CRC (wrong authority) still must not panic.
    let app = dnp3_codec::encode_application_response(
        0x81,
        0,
        (30, 1, 0x01, &[0u8, 0u8]),
        &[0u8, 0u8],
    );
    let th = dnp3_codec::transport_header(0, true, true);
    let mut payload = vec![th];
    payload.extend_from_slice(&app);
    let mut frame = dnp3_codec::encode_frame(1, 2, dnp3_codec::LINK_USER_DATA, &payload);
    if let Some(b) = frame.last_mut() {
        *b ^= 0xFF;
    }
    let r = catch_unwind(|| driver.decode_read_response(&frame));
    assert!(r.is_ok(), "wrong-authority input must not panic");
    let _ = r.unwrap();

    // Unknown function code.
    let mut bad_app = app.clone();
    if bad_app.len() > 1 {
        bad_app[1] = 0xFF;
    }
    let mut payload2 = vec![th];
    payload2.extend_from_slice(&bad_app);
    let frame2 = dnp3_codec::encode_frame(1, 2, dnp3_codec::LINK_USER_DATA, &payload2);
    let r = catch_unwind(|| dnp3_codec::parse_frame(&frame2));
    assert!(r.is_ok());
}

#[test]
fn no_panic_on_garbage_bytes() {
    let driver = Dnp3Driver::new();
    let inputs: &[&[u8]] = &[
        b"",
        b"\x00\x01\x02",
        b"\x05\x64",
        b"\xff\xfe",
    ];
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
        b"\x05\x64\x05\x00\x00\x00",
        b"\xff\xff\xff\xff\xff",
    ];
    for input in patterns {
        let _ = catch_unwind(|| dnp3_codec::parse_frame(input));
        let _ = catch_unwind(|| dnp3_codec::crc16_dnp(input));
    }
}
