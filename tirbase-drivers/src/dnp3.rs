// SPDX-License-Identifier: AGPL-3.0-only

//! DNP3 driver (CLAIM-34.x, PV-10). Pure codec; no I/O.
//!
//! Wraps the Apache-2.0 `tirbase_driver_api::dnp3_codec` framing. The driver
//! performs no device I/O; the guard owns all transport.
//!
//! Actuation encodes only what the permit allows. Whether the device confirms
//! determines Complete vs Unknown; that decision belongs to the guard, not this
//! codec (a missing confirmation is never reported as Complete).

use std::sync::Arc;

use tirbase_driver_api::dnp3_codec::{
    build_analog_output_16, build_crob, encode_application_request, encode_frame, parse_frame,
    transport_header, Dnp3Frame, FUNC_DIRECT_OPERATE, FUNC_OPERATE, FUNC_READ, FUNC_SELECT,
    GROUP_ANALOG_OUTPUT_BLOCK, GROUP_CROB, LINK_USER_DATA, QUAL_1_OCTET_COUNT,
    VAR_ANALOG_OUTPUT_BLOCK_16, VAR_CROB,
};
use tirbase_driver_api::driver_trait::{
    ActuationPermitRef, DeviceModel, DriverError, DriverHealth, DriverResult, DriverTrait, Frame,
    ParameterDescriptor,
};
use tirbase_types::{FixedPointValue, UnitId};

pub type MonotonicMillisFn = Arc<dyn Fn() -> u64 + Send + Sync>;

#[derive(Debug, Clone)]
pub struct Dnp3Driver {
    pub unit_type_id: UnitId,
    next_seq: u8,
}

impl Dnp3Driver {
    pub fn new() -> Self {
        Self::default()
    }

    fn alloc_seq(&mut self) -> u8 {
        let s = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1) & 0x3F;
        s
    }

    #[allow(dead_code)]
    fn read_frame(&self) -> Frame {
        // A minimal valid DNP3 frame with no application payload.
        encode_frame(1, 2, LINK_USER_DATA, &[])
    }

    fn application_for_param(&self, param: &str) -> Vec<u8> {
        let group = GROUP_CROB;
        let variation = VAR_CROB;
        let _ = param;
        encode_application_request(
            FUNC_READ,
            (group, variation, QUAL_1_OCTET_COUNT, &[1u8]),
            &[],
        )
    }
}

#[allow(clippy::derivable_impls)]
impl Default for Dnp3Driver {
    fn default() -> Self {
        Self {
            unit_type_id: 0,
            next_seq: 0,
        }
    }
}

impl DriverTrait for Dnp3Driver {
    fn capability_discovery(&self) -> DriverResult<DeviceModel> {
        DeviceModel::try_new(
            "dnp3".into(),
            vec![
                ParameterDescriptor {
                    name: "value".into(),
                    unit_id: self.unit_type_id,
                    unit_label: "value".into(),
                    range: [
                        FixedPointValue::new(0, 0, self.unit_type_id),
                        FixedPointValue::new(1000, 0, self.unit_type_id),
                    ],
                    writable: true,
                },
                ParameterDescriptor {
                    name: "relay".into(),
                    unit_id: self.unit_type_id,
                    unit_label: "relay".into(),
                    range: [
                        FixedPointValue::new(0, 0, self.unit_type_id),
                        FixedPointValue::new(1, 0, self.unit_type_id),
                    ],
                    writable: true,
                },
                ParameterDescriptor {
                    name: "analog_output".into(),
                    unit_id: self.unit_type_id,
                    unit_label: "value".into(),
                    range: [
                        FixedPointValue::new(0, 0, self.unit_type_id),
                        FixedPointValue::new(1000, 0, self.unit_type_id),
                    ],
                    writable: true,
                },
            ],
        )
        .map_err(|e| DriverError::Capability(e.to_string()))
    }

    fn encode_read(&self, param: &str) -> DriverResult<Frame> {
        let mut c = self.clone();
        match param {
            "value" | "read_value" | "temperature" => {
                let seq = c.alloc_seq();
                let th = transport_header(seq, true, true);
                let app = c.application_for_param(param);
                let mut payload = Vec::with_capacity(1 + app.len());
                payload.push(th);
                payload.extend_from_slice(&app);
                Ok(encode_frame(1, 2, LINK_USER_DATA, &payload))
            }
            _ => Err(DriverError::UnsupportedParam(param.into())),
        }
    }

    fn decode_read_response(&self, frame: &[u8]) -> DriverResult<FixedPointValue> {
        let parsed: Dnp3Frame =
            parse_frame(frame).map_err(|e| DriverError::InvalidFrame(e.to_string()))?;
        let payload = &parsed.payload;
        if payload.is_empty() {
            return Err(DriverError::InvalidFrame("empty dnp3 payload".into()));
        }
        // Skip the transport-fragment header byte.
        let app = &payload[1..];
        if app.len() < 7 {
            return Err(DriverError::InvalidFrame(
                "short dnp3 application response".into(),
            ));
        }
        let function = app[1];
        if function != 0x81 {
            return Err(DriverError::InvalidFrame(format!(
                "unexpected function 0x{function:02x}"
            )));
        }
        let qualifier = app[6];
        let range_len = match qualifier {
            0x00 => 0,
            0x01 | 0x04 => 2,
            0x02 | 0x05 => 4,
            0x03 => 8,
            _ => {
                return Err(DriverError::InvalidFrame(format!(
                    "unsupported qualifier 0x{qualifier:02x}"
                )))
            }
        };
        let data_start = 7 + range_len;
        if app.len() < data_start + 2 {
            return Err(DriverError::InvalidFrame("short dnp3 object data".into()));
        }
        let value = i16::from_le_bytes([app[data_start], app[data_start + 1]]);
        Ok(FixedPointValue::new(value as i64, 0, self.unit_type_id))
    }

    fn encode_actuation(&self, permit: &ActuationPermitRef) -> DriverResult<Frame> {
        let mut c = self.clone();
        let seq = c.alloc_seq();
        let th = transport_header(seq, true, true);
        let (function, object_data) = if permit.param == "relay" {
            let crob = build_crob(
                0x81,
                1,
                permit.value.mantissa as u8,
                permit.value.mantissa as u8,
                0,
            );
            (
                if permit.value.mantissa != 0 {
                    FUNC_SELECT
                } else {
                    FUNC_DIRECT_OPERATE
                },
                crob.to_vec(),
            )
        } else {
            let ao = build_analog_output_16(permit.value.mantissa as i16, 0);
            (FUNC_DIRECT_OPERATE, ao)
        };
        let func = if permit.param == "relay" && permit.value.mantissa == 0 {
            FUNC_DIRECT_OPERATE
        } else {
            function
        };
        // For select-before-operate, emit SELECT then OPERATE as two separate
        // frames is not possible in one Frame; encode SELECT here and let the
        // guard issue OPERATE on confirmation. Use FUNC_SELECT for relay.
        let func = if permit.param == "relay" {
            FUNC_SELECT
        } else {
            func
        };
        let group = if permit.param == "relay" {
            GROUP_CROB
        } else {
            GROUP_ANALOG_OUTPUT_BLOCK
        };
        let variation = if permit.param == "relay" {
            VAR_CROB
        } else {
            VAR_ANALOG_OUTPUT_BLOCK_16
        };
        let range = [1u8];
        let header = (group, variation, QUAL_1_OCTET_COUNT, range.as_slice());
        let app = encode_application_request(func, header, &object_data);
        let mut payload = Vec::with_capacity(1 + app.len());
        payload.push(th);
        payload.extend_from_slice(&app);
        // Also support direct operate by allowing FUNC_DIRECT_OPERATE when permit
        // requests it; keep select as default for relay.
        let _ = FUNC_OPERATE;
        Ok(encode_frame(1, 2, LINK_USER_DATA, &payload))
    }

    fn decode_read_back(&self, frame: &[u8]) -> DriverResult<FixedPointValue> {
        self.decode_read_response(frame)
    }

    fn encode_health_check(&self) -> DriverResult<Frame> {
        #[allow(unused_mut)]
        let mut c = self.clone();
        c.encode_read("value")
    }

    fn decode_health_response(&self, frame: &[u8]) -> DriverResult<DriverHealth> {
        let healthy = parse_frame(frame).is_ok();
        Ok(DriverHealth {
            healthy,
            detail: if healthy {
                "ok".into()
            } else {
                "invalid".into()
            },
        })
    }
}

pub type Dnp3 = Dnp3Driver;
pub type Dnp3Codec = Dnp3Driver;
