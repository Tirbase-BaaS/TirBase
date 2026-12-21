// SPDX-License-Identifier: AGPL-3.0-only

#![allow(deprecated)]

use tirbase_driver_api::conformance::{run_conformance, CodecCase, SourceFile};
use tirbase_driver_api::iec104_codec;
use tirbase_drivers::iec104::Iec104Driver;
use tirbase_drivers::ActuationPermitRef;
use tirbase_drivers::DriverTrait;
use tirbase_types::{FixedPointValue, TargetId};

fn wall_clock() -> impl Fn() -> u64 {
    let start = std::time::Instant::now();
    move || start.elapsed().as_millis() as u64
}

#[test]
fn iec104_driver_passes_conformance() {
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
                    value: 42,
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

    let cases = vec![CodecCase {
        name: "value".into(),
        parameter: "value".into(),
        read_response: frame.clone(),
        expected_read: FixedPointValue::new(42, 0, 0),
        read_back_frame: frame.clone(),
        expected_read_back: FixedPointValue::new(42, 0, 0),
        actuation: ActuationPermitRef {
            target_id: TargetId::new("iec104-1"),
            param: "control".into(),
            value: FixedPointValue::new(1, 0, 0),
            entry_id: [4u8; 16],
        },
        expected_actuation: None,
        health_response: frame.clone(),
        expected_healthy: true,
    }];

    let sources = [SourceFile {
        path: "src/iec104.rs",
        contents: include_str!("../src/iec104.rs"),
    }];
    let map = tirbase_driver_api::register_map::ModbusRegisterMap {
        device_class: "iec104".into(),
        registers: vec![tirbase_driver_api::register_map::RegisterDef {
            name: "value".into(),
            register: 0,
            function: 3,
            data_type: "i16".into(),
            scale_mantissa: 1,
            scale_exponent: 0,
            offset_mantissa: 0,
            offset_exponent: 0,
            word_order: tirbase_driver_api::register_map::RegisterWordOrder::BigEndian,
            unit_id: 0,
            writable: true,
            quantity: 1,
        }],
    };
    let report = run_conformance(&driver, &cases, &map, &sources, &wall_clock());
    report.assert_ok();
}

#[test]
fn iec104_missing_confirmation_is_not_complete() {
    let driver = Iec104Driver::new();
    let res = driver.decode_read_back(&[]);
    assert!(
        res.is_err(),
        "missing confirmation must not be reported as Complete"
    );
}
