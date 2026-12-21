// SPDX-License-Identifier: AGPL-3.0-only

#![allow(deprecated)]

use tirbase_driver_api::conformance::{run_conformance, CodecCase, SourceFile};
use tirbase_driver_api::opcua_codec::{self, OpcUaValue, STATUS_GOOD};
use tirbase_drivers::opcua::OpcUaDriver;
use tirbase_drivers::{ActuationPermitRef, DriverTrait};
use tirbase_types::{FixedPointValue, TargetId};

fn wall_clock() -> impl Fn() -> u64 {
    let start = std::time::Instant::now();
    move || start.elapsed().as_millis() as u64
}

#[test]
fn opcua_driver_passes_conformance() {
    let driver = OpcUaDriver::new();
    // Golden ReadResponse frame: request_id 1, one result Int32(1).
    let frame = opcua_codec::encode_read_response(
        1,
        &[tirbase_driver_api::opcua_codec::DataValue {
            status: STATUS_GOOD,
            value: OpcUaValue::Int32(1),
        }],
    )
    .unwrap();

    let cases = vec![CodecCase {
        name: "value".into(),
        parameter: "value".into(),
        read_response: frame.clone(),
        expected_read: FixedPointValue::new(1, 0, 0),
        read_back_frame: frame.clone(),
        expected_read_back: FixedPointValue::new(1, 0, 0),
        actuation: ActuationPermitRef {
            target_id: TargetId::new("opcua-1"),
            param: "value".into(),
            value: FixedPointValue::new(0, 0, 0),
            entry_id: [4u8; 16],
        },
        expected_actuation: None,
        health_response: frame.clone(),
        expected_healthy: true,
    }];

    let sources = [SourceFile {
        path: "src/opcua.rs",
        contents: include_str!("../src/opcua.rs"),
    }];
    let map = tirbase_driver_api::register_map::ModbusRegisterMap {
        device_class: "opcua".into(),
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
fn opcua_missing_confirmation_is_not_complete() {
    let driver = OpcUaDriver::new();
    let res = driver.decode_read_back(&[]);
    assert!(
        res.is_err(),
        "missing confirmation must not be reported as Complete"
    );
}

#[test]
fn opcua_message_round_trip() {
    use tirbase_driver_api::opcua_codec;
    let frame = opcua_codec::encode_read_request(1, &[opcua_codec::NodeId::numeric(2, 5)]).unwrap();
    let (id, nodes) = opcua_codec::decode_read_request(&frame).unwrap();
    assert_eq!(id, 1);
    assert_eq!(nodes.len(), 1);
}
