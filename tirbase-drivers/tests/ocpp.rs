// SPDX-License-Identifier: AGPL-3.0-only

#![allow(deprecated)]

use tirbase_driver_api::conformance::{run_conformance, CodecCase, SourceFile};
use tirbase_driver_api::ocpp_codec;
use tirbase_drivers::ocpp::OcppDriver;
use tirbase_drivers::{ActuationPermitRef, DriverTrait};
use tirbase_types::{FixedPointValue, TargetId};

fn ocpp_frame(json: &str) -> Vec<u8> {
    json.as_bytes().to_vec()
}

fn wall_clock() -> impl Fn() -> u64 {
    let start = std::time::Instant::now();
    move || start.elapsed().as_millis() as u64
}

#[test]
fn ocpp_driver_passes_conformance() {
    let driver = OcppDriver::new();
    let frame = ocpp_frame(r#"[3,"1",{"status":"Accepted"}]"#);

    let cases = vec![CodecCase {
        name: "reset".into(),
        parameter: "reset".into(),
        read_response: frame.clone(),
        expected_read: FixedPointValue::new(1, 0, 0),
        read_back_frame: frame.clone(),
        expected_read_back: FixedPointValue::new(1, 0, 0),
        actuation: ActuationPermitRef {
            target_id: TargetId::new("ocpp-1"),
            param: "reset".into(),
            value: FixedPointValue::new(0, 0, 0),
            entry_id: [3u8; 16],
        },
        expected_actuation: None,
        health_response: ocpp_frame(r#"[3,"2",{}]"#),
        expected_healthy: true,
    }];

    let sources = [SourceFile {
        path: "src/ocpp.rs",
        contents: include_str!("../src/ocpp.rs"),
    }];
    let map = tirbase_driver_api::register_map::ModbusRegisterMap {
        device_class: "ocpp".into(),
        registers: vec![tirbase_driver_api::register_map::RegisterDef {
            name: "status".into(),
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
fn ocpp_missing_confirmation_is_not_complete() {
    let driver = OcppDriver::new();
    let res = driver.decode_read_back(&[]);
    assert!(
        res.is_err(),
        "missing confirmation must not be reported as Complete"
    );
}

#[test]
fn ocpp_message_round_trip() {
    // Sanity: framing works.
    let s = ocpp_codec::encode_call("1", "Heartbeat", &serde_json::json!({})).unwrap();
    let (id, action, payload) = ocpp_codec::decode_call(&s).unwrap();
    assert_eq!(id, "1");
    assert_eq!(action, "Heartbeat");
    assert_eq!(payload, serde_json::json!({}));
}
