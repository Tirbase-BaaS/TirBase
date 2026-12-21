// SPDX-License-Identifier: AGPL-3.0-only

//! IEC 61850 driver (CLAIM-34.x, PV-10). Pure codec; no I/O.
//!
//! Wraps the Apache-2.0 `tirbase_driver_api::iec61850_codec` framing. The driver
//! performs no device I/O; the guard owns all transport.
//!
//! Actuation encodes only what the permit allows. Whether the device confirms
//! determines Complete vs Unknown; that decision belongs to the guard, not this
//! codec (a missing confirmation is never reported as Complete).

use std::sync::Arc;

use tirbase_driver_api::driver_trait::{
    ActuationPermitRef, DeviceModel, DriverError, DriverHealth, DriverResult, DriverTrait, Frame,
    ParameterDescriptor,
};
use tirbase_driver_api::iec61850_codec;
use tirbase_driver_api::iec61850_codec::{
    Iec61850DataValue, Iec61850Message, Iec61850Value, STATUS_GOOD,
};
use tirbase_types::{FixedPointValue, UnitId};

pub type MonotonicMillisFn = Arc<dyn Fn() -> u64 + Send + Sync>;

#[derive(Debug, Clone)]
pub struct Iec61850Driver {
    pub unit_type_id: UnitId,
}

impl Iec61850Driver {
    pub fn new() -> Self {
        Self::default()
    }

    fn value_to_fixed(&self, dv: &Iec61850DataValue) -> FixedPointValue {
        let mantissa = match &dv.value {
            Iec61850Value::Boolean(b) => i64::from(*b),
            Iec61850Value::Int32(v) => *v as i64,
            Iec61850Value::Float64(v) => *v as i64,
            _ => 0,
        };
        FixedPointValue::new(mantissa, 0, self.unit_type_id)
    }
}

#[allow(clippy::derivable_impls)]
impl Default for Iec61850Driver {
    fn default() -> Self {
        Self { unit_type_id: 0 }
    }
}

impl DriverTrait for Iec61850Driver {
    fn capability_discovery(&self) -> DriverResult<DeviceModel> {
        DeviceModel::try_new(
            "iec61850".into(),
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
                    name: "control".into(),
                    unit_id: self.unit_type_id,
                    unit_label: "control".into(),
                    range: [
                        FixedPointValue::new(0, 0, self.unit_type_id),
                        FixedPointValue::new(1, 0, self.unit_type_id),
                    ],
                    writable: true,
                },
            ],
        )
        .map_err(|e| DriverError::Capability(e.to_string()))
    }

    fn encode_read(&self, param: &str) -> DriverResult<Frame> {
        match param {
            "value" | "read_value" | "temperature" | "control" => {
                let msg = Iec61850Message::ReadRequest {
                    request_id: 1,
                    object_refs: vec![param.to_string()],
                };
                iec61850_codec::encode_message(&msg).map_err(|e| DriverError::Codec(e.to_string()))
            }
            _ => Err(DriverError::UnsupportedParam(param.into())),
        }
    }

    fn decode_read_response(&self, frame: &[u8]) -> DriverResult<FixedPointValue> {
        let (request_id, results) = iec61850_codec::decode_read_response(frame)
            .map_err(|e| DriverError::InvalidFrame(e.to_string()))?;
        let _ = request_id;
        let dv = results
            .first()
            .ok_or_else(|| DriverError::InvalidFrame("empty iec61850 read response".into()))?;
        if dv.status != STATUS_GOOD {
            return Err(DriverError::InvalidFrame("bad status".into()));
        }
        Ok(self.value_to_fixed(dv))
    }

    fn encode_actuation(&self, permit: &ActuationPermitRef) -> DriverResult<Frame> {
        let value = Iec61850Value::Int32(permit.value.mantissa as i32);
        let msg = Iec61850Message::ControlSelectOperateRequest {
            request_id: 1,
            object_ref: permit.param.clone(),
            value,
        };
        iec61850_codec::encode_message(&msg).map_err(|e| DriverError::Codec(e.to_string()))
    }

    fn decode_read_back(&self, frame: &[u8]) -> DriverResult<FixedPointValue> {
        self.decode_read_response(frame)
    }

    fn encode_health_check(&self) -> DriverResult<Frame> {
        self.encode_read("value")
    }

    fn decode_health_response(&self, frame: &[u8]) -> DriverResult<DriverHealth> {
        let healthy = iec61850_codec::decode_message(frame).is_ok();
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

pub type Iec61850 = Iec61850Driver;
