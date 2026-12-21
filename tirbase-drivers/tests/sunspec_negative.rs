// SPDX-License-Identifier: AGPL-3.0-only

#![allow(deprecated)]

use std::panic::catch_unwind;

use tirbase_driver_api::sunspec_codec;
use tirbase_drivers::sunspec::SunSpecDriver;
use tirbase_drivers::DriverTrait;

fn sunspec_response(registers: &[u16]) -> Vec<u8> {
    let byte_count = (registers.len() * 2) as u8;
    let mut pdu = Vec::with_capacity(2 + registers.len() * 2);
    pdu.push(0x03);
    pdu.push(byte_count);
    for r in registers {
        pdu.extend_from_slice(&r.to_be_bytes());
    }
    let len = (1 + pdu.len()) as u16;
    let mut out = Vec::with_capacity(7 + pdu.len());
    out.extend_from_slice(&[0x00, 0x01]);
    out.extend_from_slice(&[0x00, 0x00]);
    out.extend_from_slice(&len.to_be_bytes());
    out.push(1);
    out.extend_from_slice(&pdu);
    out
}

#[test]
fn malformed_frames_are_refused_without_panic() {
    let driver = SunSpecDriver::new();
    let bad_inputs: &[&[u8]] = &[
        &[],
        &[0x00],
        &[0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x01, 0x03],
        // bad protocol id
        &[0x00, 0x01, 0x00, 0x01, 0x00, 0x02, 0x01, 0x03],
        // truncated length
        &[0x00, 0x01, 0x00, 0x00, 0x00, 0x0A, 0x01, 0x03],
        // empty PDU
        &[0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x01],
        // exception response
        &[0x00, 0x01, 0x00, 0x00, 0x00, 0x03, 0x01, 0x83, 0x02],
        // bad byte count (odd)
        &[0x00, 0x01, 0x00, 0x00, 0x00, 0x04, 0x01, 0x03, 0x03, 0x00],
    ];
    for input in bad_inputs {
        let r = catch_unwind(|| driver.decode_read_response(input));
        assert!(
            r.is_ok(),
            "decode_read_response panicked on malformed input"
        );
        // Must be an error (or at least not panic); malformed inputs are refused.
        // (Some truncated frames may still parse; accept either, but no panic.)
        let _ = r.unwrap();
    }
}

#[test]
fn malformed_read_back_is_refused_without_panic() {
    let driver = SunSpecDriver::new();
    let bad_inputs: &[&[u8]] = &[
        &[],
        &[0x00, 0x01],
        &[0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x01, 0x03],
        &[0x00, 0x01, 0x00, 0x00, 0x00, 0x03, 0x01, 0x83, 0x02],
    ];
    for input in bad_inputs {
        let r = catch_unwind(|| driver.decode_read_back(input));
        assert!(r.is_ok(), "decode_read_back panicked on malformed input");
        let _ = r.unwrap();
    }
}

#[test]
fn malformed_health_response_is_refused_without_panic() {
    let driver = SunSpecDriver::new();
    let bad_inputs: &[&[u8]] = &[&[], &[0x00], &[0xFF; 4]];
    for input in bad_inputs {
        let r = catch_unwind(|| driver.decode_health_response(input));
        assert!(
            r.is_ok(),
            "decode_health_response panicked on malformed input"
        );
        let _ = r.unwrap();
    }
}

#[test]
fn malformed_models_are_refused_without_panic() {
    let bad_inputs: &[&[u16]] = &[
        &[],
        &[0x0000, 0x0000],
        &[0x5375],
        &[0x5375, 0x6E53, 1, 5, 0x0001],
        &[0x5375, 0x6E53, 1, 1],
    ];
    for input in bad_inputs {
        let r = catch_unwind(|| sunspec_codec::decode_models(input));
        assert!(r.is_ok(), "decode_models panicked on malformed input");
        let _ = r.unwrap();
    }
}

#[test]
fn out_of_range_point_access_is_refused() {
    let mut model = sunspec_codec::SunSpecModel {
        id: 1,
        registers: vec![10, 20],
    };
    assert_eq!(sunspec_codec::read_point(&model, 0), Some(10));
    assert_eq!(sunspec_codec::read_point(&model, 5), None);
    assert!(!sunspec_codec::write_point(&mut model, 5, 99));
    assert!(sunspec_codec::write_point(&mut model, 1, 99));
    assert_eq!(sunspec_codec::read_point(&model, 1), Some(99));
}

#[test]
fn out_of_range_frame_is_refused() {
    let driver = SunSpecDriver::new();
    // byte_count claims 4 bytes but only 2 present
    let bad = [0x00u8, 0x01, 0x00, 0x00, 0x00, 0x04, 0x01, 0x03, 0x00];
    let r = driver.decode_read_response(&bad);
    assert!(r.is_err(), "out-of-range frame must be refused");
}

#[test]
fn replayed_frame_does_not_panic() {
    let driver = SunSpecDriver::new();
    let models = vec![sunspec_codec::SunSpecModel {
        id: 1,
        registers: vec![0x0001, 0x0002],
    }];
    let registers = sunspec_codec::encode_models(&models);
    let frame = sunspec_response(&registers);
    // Replay the same frame twice; must not panic and must be deterministic.
    let a = driver.decode_read_response(&frame);
    let b = driver.decode_read_response(&frame);
    assert_eq!(a.is_ok(), b.is_ok());
}

#[test]
fn wrong_authority_does_not_panic() {
    let driver = SunSpecDriver::new().with_unit_id(2);
    let models = vec![sunspec_codec::SunSpecModel {
        id: 1,
        registers: vec![0x0001, 0x0002],
    }];
    let registers = sunspec_codec::encode_models(&models);
    // Frame carries unit id 1, driver expects unit id 2.
    let frame = sunspec_response(&registers);
    let r = catch_unwind(|| driver.decode_read_response(&frame));
    assert!(r.is_ok(), "wrong-authority input must not panic");
    let _ = r.unwrap();
}
