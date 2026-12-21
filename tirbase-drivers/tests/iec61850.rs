// SPDX-License-Identifier: AGPL-3.0-only

#![allow(deprecated)]

use tirbase_driver_api::conformance::{run_conformance, CodecCase, SourceFile};
use tirbase_driver_api::iec61850_codec;
use tirbase_drivers::iec61850::Iec61850Driver;
use tirbase_drivers::ActuationPermitRef;
use tirbase_drivers::DriverTrait;
use tirbase_types::{FixedPointValue, TargetId};

fn wall_clock() -> impl Fn() -> u64 {
    let start = std::time::Instant::now();
    move || start.elapsed().as_millis() as u64
}

#[test]
fn iec61850_driver_passes_conformance() {
    let driver = Iec61850Driver::new();
    let dv = iec61850_codec::Iec61850DataValue {
        status: iec61850_codec::STATUS_GOOD,
        value: iec61850_codec::Iec61850Value::Int32(42),
    };
    let frame = iec61850_codec::encode_read_response(1, &[dv]).unwrap();

    let cases = vec![CodecCase {
        name: "value".into(),
        parameter: "value".into(),
        read_response: frame.clone(),
        expected_read: FixedPointValue::new(42, 0, 0),
        read_back_frame: frame.clone(),
        expected_read_back: FixedPointValue::new(42, 0, 0),
        actuation: ActuationPermitRef {
            target_id: TargetId::new("iec61850-1"),
            param: "control".into(),
            value: FixedPointValue::new(1, 0, 0),
            entry_id: [4u8; 16],
        },
        expected_actuation: None,
        health_response: frame.clone(),
        expected_healthy: true,
    }];

    let sources = [SourceFile {
        path: "src/iec61850.rs",
        contents: include_str!("../src/iec61850.rs"),
    }];
    let map = tirbase_driver_api::register_map::ModbusRegisterMap {
        device_class: "iec61850".into(),
        registers: vec![tirbase_driver_api::register_map::RegisterDef {
            name: "value".into(),
            register: 0,
            function: 3,
            data_type: "i32".into(),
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
fn iec61850_missing_confirmation_is_not_complete() {
    let driver = Iec61850Driver::new();
    let res = driver.decode_read_back(&[]);
    assert!(
        res.is_err(),
        "missing confirmation must not be reported as Complete"
    );
}
