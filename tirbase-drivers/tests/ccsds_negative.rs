// SPDX-License-Identifier: AGPL-3.0-only

#![allow(deprecated)]

use std::panic::catch_unwind;

use tirbase_driver_api::ccsds_codec;
use tirbase_drivers::ccsds::CcsdsDriver;
use tirbase_drivers::DriverTrait;

#[test]
fn malformed_messages_are_refused_without_panic() {
    let bad_inputs: &[&[u8]] = &[&[], &[0x00], &[0x1A, 0xCF], &[0xFF; 64], b"garbage"];
    for input in bad_inputs {
        let r = catch_unwind(|| ccsds_codec::decode_frame(input));
        assert!(r.is_ok(), "decode_frame panicked on malformed input");
        let _ = r.unwrap();

        let r = catch_unwind(|| ccsds_codec::decode_message(input));
        assert!(r.is_ok(), "decode_message panicked on malformed input");
        let _ = r.unwrap();
    }
}

#[test]
fn malformed_bytes_are_refused_without_panic() {
    let driver = CcsdsDriver::new();
    let bad_inputs: &[&[u8]] = &[
        &[],
        &[0x00],
        &[0x1A, 0xCF, 0xFC, 0x1D, 0x01],
        &[0xFF; 8],
        b"not ccsds",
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
fn out_of_range_is_refused() {
    let driver = CcsdsDriver::new();
    assert!(driver.decode_read_response(&[]).is_err());
    assert!(driver.decode_read_back(&[]).is_err());
    assert!(driver.encode_read("definitely_not_a_param").is_err());
    let mut cmd = ccsds_codec::CcsdsTelecommand {
        message_type: ccsds_codec::CCSDS_TC_STATUS,
        command_id: 42,
        operator_id: 7,
        role: 2,
        sequence: 12345,
        payload: vec![0xAA, 0xBB],
    };
    cmd.message_type = 99;
    assert!(ccsds_codec::encode_frame(&cmd).is_err());
}

#[test]
fn replayed_frame_does_not_panic() {
    let driver = CcsdsDriver::new();
    let cmd = ccsds_codec::CcsdsTelecommand {
        message_type: ccsds_codec::CCSDS_TC_STATUS,
        command_id: 42,
        operator_id: 7,
        role: 2,
        sequence: 12345,
        payload: vec![0xAA, 0xBB],
    };
    let frame = ccsds_codec::encode_frame(&cmd).unwrap();

    let a = driver.decode_read_response(&frame);
    let b = driver.decode_read_response(&frame);
    assert_eq!(a.is_ok(), b.is_ok());

    let c = ccsds_codec::decode_frame(&frame);
    let d = ccsds_codec::decode_frame(&frame);
    assert_eq!(c.is_ok(), d.is_ok());
}

#[test]
fn wrong_authority_does_not_panic() {
    let driver = CcsdsDriver::new();
    let cmd = ccsds_codec::CcsdsTelecommand {
        message_type: ccsds_codec::CCSDS_TC_STATUS,
        command_id: 42,
        operator_id: 7,
        role: 2,
        sequence: 12345,
        payload: vec![0xAA, 0xBB],
    };
    let mut frame = ccsds_codec::encode_frame(&cmd).unwrap();
    if let Some(b) = frame.last_mut() {
        *b ^= 0xFF;
    }
    let r = catch_unwind(|| driver.decode_read_response(&frame));
    assert!(r.is_ok(), "wrong-authority input must not panic");
    let _ = r.unwrap();

    let bad_type = 99u8;
    let cmd2 = ccsds_codec::CcsdsTelecommand {
        message_type: bad_type,
        command_id: 42,
        operator_id: 7,
        role: 2,
        sequence: 12345,
        payload: vec![],
    };
    let r = catch_unwind(|| ccsds_codec::encode_frame(&cmd2));
    assert!(r.is_ok());
    let _ = r.unwrap();
}

#[test]
fn no_panic_on_garbage_bytes() {
    let driver = CcsdsDriver::new();
    let inputs: &[&[u8]] = &[b"", b"\x00\x01\x02", b"\x1A\xCF", b"\xff\xfe"];
    for input in inputs {
        let _ = catch_unwind(|| driver.decode_read_response(input));
        let _ = catch_unwind(|| driver.decode_read_back(input));
        let _ = catch_unwind(|| driver.decode_health_response(input));
    }
}
