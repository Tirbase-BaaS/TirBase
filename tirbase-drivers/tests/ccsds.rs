// SPDX-License-Identifier: AGPL-3.0-only

#![allow(deprecated)]

use tirbase_driver_api::ccsds_codec;
use tirbase_driver_api::conformance::{run_conformance, CodecCase, SourceFile};
use tirbase_drivers::ccsds::CcsdsDriver;
use tirbase_drivers::ActuationPermitRef;
use tirbase_drivers::DriverTrait;
use tirbase_types::{FixedPointValue, TargetId};

fn wall_clock() -> impl Fn() -> u64 {
    let start = std::time::Instant::now();
    move || start.elapsed().as_millis() as u64
}

#[test]
fn ccsds_driver_passes_conformance() {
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

    let cases = vec![CodecCase {
        name: "value".into(),
        parameter: "value".into(),
        read_response: frame.clone(),
        expected_read: FixedPointValue::new(42, 0, 0),
        read_back_frame: frame.clone(),
        expected_read_back: FixedPointValue::new(42, 0, 0),
        actuation: ActuationPermitRef {
            target_id: TargetId::new("ccsds-1"),
            param: "command".into(),
            value: FixedPointValue::new(1, 0, 0),
            entry_id: [4u8; 16],
        },
        expected_actuation: None,
        health_response: frame.clone(),
        expected_healthy: true,
    }];

    let sources = [SourceFile {
        path: "src/ccsds.rs",
        contents: include_str!("../src/ccsds.rs"),
    }];
    let map = tirbase_driver_api::register_map::ModbusRegisterMap {
        device_class: "ccsds".into(),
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
fn ccsds_missing_confirmation_is_not_complete() {
    let driver = CcsdsDriver::new();
    let res = driver.decode_read_back(&[]);
    assert!(
        res.is_err(),
        "missing confirmation must not be reported as Complete"
    );
}
