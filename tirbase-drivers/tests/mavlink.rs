// SPDX-License-Identifier: AGPL-3.0-only

#![allow(deprecated)]

use tirbase_driver_api::conformance::{run_conformance, CodecCase, SourceFile};
use tirbase_driver_api::mavlink_codec::{build_frame, encode_frame, Heartbeat, MavlinkMessage};
use tirbase_drivers::mavlink::MavlinkDriver;
use tirbase_drivers::{ActuationPermitRef, DriverTrait};
use tirbase_types::{FixedPointValue, TargetId};

fn heartbeat_frame(system_status: u8) -> Vec<u8> {
    let hb = Heartbeat {
        custom_mode: 0,
        mav_type: 6,
        autopilot: 3,
        base_mode: 0,
        system_status,
        mavlink_version: 3,
    };
    let msg = MavlinkMessage::Heartbeat(hb);
    let frame = build_frame(&msg, 0, 1, 1, None);
    encode_frame(&frame)
}

fn wall_clock() -> impl Fn() -> u64 {
    let start = std::time::Instant::now();
    move || start.elapsed().as_millis() as u64
}

#[test]
fn mavlink_driver_passes_conformance() {
    let driver = MavlinkDriver::new(1, 1, 1, 1);
    let hb = heartbeat_frame(4);
    let cases = vec![CodecCase {
        name: "heartbeat".into(),
        parameter: "heartbeat_status".into(),
        read_response: hb.clone(),
        expected_read: FixedPointValue::new(4, 0, 0),
        read_back_frame: hb.clone(),
        expected_read_back: FixedPointValue::new(4, 0, 0),
        actuation: ActuationPermitRef {
            target_id: TargetId::new("vehicle-1"),
            param: "arm".into(),
            value: FixedPointValue::new(1, 0, 0),
            entry_id: [1u8; 16],
        },
        expected_actuation: None,
        health_response: hb,
        expected_healthy: true,
    }];
    let sources = [SourceFile {
        path: "src/mavlink.rs",
        contents: include_str!("../src/mavlink.rs"),
    }];
    let map = tirbase_driver_api::register_map::ModbusRegisterMap {
        device_class: "mavlink".into(),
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
            writable: false,
            quantity: 1,
        }],
    };
    let report = run_conformance(&driver, &cases, &map, &sources, &wall_clock());
    // ModbusRegisterMap may not have default_empty; if compile fails, adjust.
    report.assert_ok();
}

#[test]
fn unacknowledged_command_is_not_complete() {
    let driver = MavlinkDriver::new(1, 1, 1, 1);
    // missing ack -> decode_read_back must fail (never Ok/Complete)
    let res = driver.decode_read_back(&[]);
    assert!(res.is_err(), "missing ack must not be reported as Complete");
}
