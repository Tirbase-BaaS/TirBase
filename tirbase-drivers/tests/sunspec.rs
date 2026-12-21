// SPDX-License-Identifier: AGPL-3.0-only

#![allow(deprecated)]

use tirbase_driver_api::conformance::{run_conformance, CodecCase, SourceFile};
use tirbase_driver_api::sunspec_codec;
use tirbase_drivers::sunspec::SunSpecDriver;
use tirbase_drivers::{ActuationPermitRef, DriverTrait};
use tirbase_types::{FixedPointValue, TargetId};

fn sunspec_response(registers: &[u16]) -> Vec<u8> {
    // Build a Modbus TCP FC03 response carrying the SunSpec register slice.
    let byte_count = (registers.len() * 2) as u8;
    let mut pdu = Vec::with_capacity(2 + registers.len() * 2);
    pdu.push(0x03);
    pdu.push(byte_count);
    for r in registers {
        pdu.extend_from_slice(&r.to_be_bytes());
    }
    let len = (1 + pdu.len()) as u16;
    let mut out = Vec::with_capacity(7 + pdu.len());
    out.extend_from_slice(&[0x00, 0x01]); // transaction id
    out.extend_from_slice(&[0x00, 0x00]); // protocol id
    out.extend_from_slice(&len.to_be_bytes());
    out.push(1); // unit id
    out.extend_from_slice(&pdu);
    out
}

fn wall_clock() -> impl Fn() -> u64 {
    let start = std::time::Instant::now();
    move || start.elapsed().as_millis() as u64
}

#[test]
fn sunspec_driver_passes_conformance() {
    let driver = SunSpecDriver::new();
    // SunSpec golden: header + common model (id 1, len 2) + end marker.
    let models = vec![sunspec_codec::SunSpecModel {
        id: 1,
        registers: vec![0x0001, 0x0002],
    }];
    let registers = sunspec_codec::encode_models(&models);
    let frame = sunspec_response(&registers);

    let cases = vec![CodecCase {
        name: "sunspec_model".into(),
        parameter: "sunspec_model".into(),
        read_response: frame.clone(),
        expected_read: FixedPointValue::new(0x0001, 0, 0),
        read_back_frame: frame.clone(),
        expected_read_back: FixedPointValue::new(0x0001, 0, 0),
        actuation: ActuationPermitRef {
            target_id: TargetId::new("sunspec-1"),
            param: "holding".into(),
            value: FixedPointValue::new(42, -1, 0),
            entry_id: [2u8; 16],
        },
        expected_actuation: None,
        health_response: frame,
        expected_healthy: true,
    }];

    let sources = [SourceFile {
        path: "src/sunspec.rs",
        contents: include_str!("../src/sunspec.rs"),
    }];
    // Build a register map with at least one register for scaling/word-order checks.
    let map = tirbase_driver_api::register_map::ModbusRegisterMap {
        device_class: "sunspec".into(),
        registers: vec![tirbase_driver_api::register_map::RegisterDef {
            name: "holding".into(),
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
fn sunspec_missing_confirmation_is_not_complete() {
    let driver = SunSpecDriver::new();
    // Missing/empty read-back must not be reported as Complete.
    let res = driver.decode_read_back(&[]);
    assert!(
        res.is_err(),
        "missing confirmation must not be reported as Complete"
    );
}

#[test]
fn sunspec_models_round_trip() {
    let models = vec![sunspec_codec::SunSpecModel {
        id: 1,
        registers: vec![0x0001, 0x0002],
    }];
    let encoded = sunspec_codec::encode_models(&models);
    let decoded = sunspec_codec::decode_models(&encoded).unwrap();
    assert_eq!(decoded, models);
}
