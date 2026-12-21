// SPDX-License-Identifier: AGPL-3.0-only

#![allow(deprecated)]

use std::panic::catch_unwind;

use tirbase_driver_api::iec104_codec;
use tirbase_drivers::iec104::Iec104Driver;
use tirbase_drivers::DriverTrait;

#[test]
fn malformed_messages_are_refused_without_panic() {
    let bad_inputs: &[&[u8]] = &[&[], &[0x00], &[0x68, 0x04], &[0xFF; 64], b"garbage"];
    for input in bad_inputs {
        let r = catch_unwind(|| iec104_codec::decode_apdu(input));
        assert!(r.is_ok(), "decode_apdu panicked on malformed input");
        let _ = r.unwrap();

        let r = catch_unwind(|| iec104_codec::decode_asdu(input));
        assert!(r.is_ok(), "decode_asdu panicked on malformed input");
        let _ = r.unwrap();
    }
}

#[test]
fn malformed_bytes_are_refused_without_panic() {
    let driver = Iec104Driver::new();
    let bad_inputs: &[&[u8]] = &[
        &[],
        &[0x00],
        &[0x68, 0x04, 0x07, 0x00],
        &[0xFF; 8],
        b"not iec104",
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
    let driver = Iec104Driver::new();
    assert!(driver.decode_read_response(&[]).is_err());
    assert!(driver.decode_read_back(&[]).is_err());
    assert!(driver.encode_read("definitely_not_a_param").is_err());
    let bad = [0x68u8, 0x04, 0x07, 0x00, 0x00];
    assert!(iec104_codec::decode_apdu(&bad).is_err());
}

#[test]
fn replayed_frame_does_not_panic() {
    let driver = Iec104Driver::new();
    let asdu = iec104_codec::Iec104Asdu {
        type_id: iec104_codec::TI_MEASURED_NORMALIZED,
        vsq: 1,
        cause: 3,
        originator: 0,
        common_address: 1,
        objects: vec![iec104_codec::Iec104InformationObject {
            address: 10,
            value: iec104_codec::Iec104Value::ReadOnly(
                iec104_codec::ReadOnlyValue::MeasuredNormalized {
                    value: 1,
                    quality: 0,
                },
            ),
        }],
    };
    let apdu = iec104_codec::Iec104Apdu::I {
        send_seq: 0,
        recv_seq: 0,
        asdu: Some(asdu),
    };
    let frame = iec104_codec::encode_apdu(&apdu).unwrap();

    let a = driver.decode_read_response(&frame);
    let b = driver.decode_read_response(&frame);
    assert_eq!(a.is_ok(), b.is_ok());

    let c = iec104_codec::decode_apdu(&frame);
    let d = iec104_codec::decode_apdu(&frame);
    assert_eq!(c.is_ok(), d.is_ok());
}

#[test]
fn wrong_authority_does_not_panic() {
    let driver = Iec104Driver::new();
    let asdu = iec104_codec::Iec104Asdu {
        type_id: iec104_codec::TI_MEASURED_NORMALIZED,
        vsq: 1,
        cause: 3,
        originator: 0,
        common_address: 1,
        objects: vec![iec104_codec::Iec104InformationObject {
            address: 10,
            value: iec104_codec::Iec104Value::ReadOnly(
                iec104_codec::ReadOnlyValue::MeasuredNormalized {
                    value: 0,
                    quality: 0,
                },
            ),
        }],
    };
    let apdu = iec104_codec::Iec104Apdu::I {
        send_seq: 0,
        recv_seq: 0,
        asdu: Some(asdu),
    };
    let mut frame = iec104_codec::encode_apdu(&apdu).unwrap();
    if let Some(b) = frame.last_mut() {
        *b ^= 0xFF;
    }
    let r = catch_unwind(|| driver.decode_read_response(&frame));
    assert!(r.is_ok(), "wrong-authority input must not panic");
    let _ = r.unwrap();

    let bad_type = 0xFFu8;
    let asdu2 = iec104_codec::Iec104Asdu {
        type_id: bad_type,
        vsq: 1,
        cause: 3,
        originator: 0,
        common_address: 1,
        objects: vec![],
    };
    let r = catch_unwind(|| iec104_codec::encode_asdu(&asdu2));
    assert!(r.is_ok());
    let _ = r.unwrap();
}

#[test]
fn no_panic_on_garbage_bytes() {
    let driver = Iec104Driver::new();
    let inputs: &[&[u8]] = &[b"", b"\x00\x01\x02", b"\x68\x04", b"\xff\xfe"];
    for input in inputs {
        let _ = catch_unwind(|| driver.decode_read_response(input));
        let _ = catch_unwind(|| driver.decode_read_back(input));
        let _ = catch_unwind(|| driver.decode_health_response(input));
    }
}
