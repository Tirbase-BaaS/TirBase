// SPDX-License-Identifier: AGPL-3.0-only

#![allow(deprecated)]

use tirbase_drivers::dnp3::Dnp3Driver;
use tirbase_drivers::{ActuationPermitRef, DriverTrait};
use tirbase_driver_api::conformance::{run_conformance, CodecCase, SourceFile};
use tirbase_driver_api::dnp3_codec;
use tirbase_types::{FixedPointValue, TargetId};

fn wall_clock() -> impl Fn() -> u64 {
    let start = std::time::Instant::now();
    move || start.elapsed().as_millis() as u64
}

#[test]
fn dnp3_driver_passes_conformance() {
    let driver = Dnp3Driver::new();
    let app = dnp3_codec::encode_application_response(
        0x81,
        0,
        (30, 1, 0x01, &[0u8, 0u8]),
        &[42u8, 0u8],
    );
    let th = dnp3_codec::transport_header(0, true, true);
    let mut payload = vec![th];
    payload.extend_from_slice(&app);
    let frame = dnp3_codec::encode_frame(1, 2, dnp3_codec::LINK_USER_DATA, &payload);

    let cases = vec![CodecCase {
        name: "value".into(),
        parameter: "value".into(),
        read_response: frame.clone(),
        expected_read: FixedPointValue::new(42, 0, 0),
        read_back_frame: frame.clone(),
        expected_read_back: FixedPointValue::new(42, 0, 0),
        actuation: ActuationPermitRef {
            target_id: TargetId::new("dnp3-1"),
            param: "value".into(),
            value: FixedPointValue::new(0, 0, 0),
            entry_id: [4u8; 16],
        },
        expected_actuation: None,
        health_response: frame.clone(),
        expected_healthy: true,
    }];

    let sources = [SourceFile {
        path: "src/dnp3.rs",
        contents: include_str!("../src/dnp3.rs"),
    }];
    let map = tirbase_driver_api::register_map::ModbusRegisterMap {
        device_class: "dnp3".into(),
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
fn dnp3_missing_confirmation_is_not_complete() {
    let driver = Dnp3Driver::new();
    let res = driver.decode_read_back(&[]);
    assert!(res.is_err(), "missing confirmation must not be reported as Complete");
}
