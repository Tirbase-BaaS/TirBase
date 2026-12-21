// SPDX-License-Identifier: AGPL-3.0-only

//! CCSDS telecommand driver (CLAIM-34.x, PV-10). Pure codec; no I/O.
//!
//! Wraps the Apache-2.0 `tirbase_driver_api::ccsds_codec` framing. The driver
//! performs no device I/O; the guard owns all transport.
//!
//! Actuation encodes only what the permit allows. Whether the device confirms
//! determines Complete vs Unknown; that decision belongs to the guard, not this
//! codec (a missing confirmation is never reported as Complete).

use std::sync::Arc;

use tirbase_driver_api::ccsds_codec;
use tirbase_driver_api::ccsds_codec::{CcsdsTelecommand, CCSDS_TC_DISPATCH, CCSDS_TC_STATUS};
use tirbase_driver_api::driver_trait::{
    ActuationPermitRef, DeviceModel, DriverError, DriverHealth, DriverResult, DriverTrait, Frame,
    ParameterDescriptor,
};
use tirbase_types::{FixedPointValue, UnitId};

pub type MonotonicMillisFn = Arc<dyn Fn() -> u64 + Send + Sync>;

#[derive(Debug, Clone)]
pub struct CcsdsDriver {
    pub unit_type_id: UnitId,
}

impl CcsdsDriver {
    pub fn new() -> Self {
        Self::default()
    }

    fn fixed_from_frame(&self, frame: &CcsdsTelecommand) -> FixedPointValue {
        FixedPointValue::new(frame.command_id as i64, 0, self.unit_type_id)
    }
}

#[allow(clippy::derivable_impls)]
impl Default for CcsdsDriver {
    fn default() -> Self {
        Self { unit_type_id: 0 }
    }
}

impl DriverTrait for CcsdsDriver {
    fn capability_discovery(&self) -> DriverResult<DeviceModel> {
        DeviceModel::try_new(
            "ccsds".into(),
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
                    name: "command".into(),
                    unit_id: self.unit_type_id,
                    unit_label: "command".into(),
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
            "value" | "read_value" | "command" | "command_status" | "command_id" => {
                let cmd = CcsdsTelecommand {
                    message_type: CCSDS_TC_STATUS,
                    command_id: 0,
                    operator_id: 0,
                    role: 0,
                    sequence: 0,
                    payload: Vec::new(),
                };
                ccsds_codec::encode_frame(&cmd).map_err(|e| DriverError::Codec(e.to_string()))
            }
            _ => Err(DriverError::UnsupportedParam(param.into())),
        }
    }

    fn decode_read_response(&self, frame: &[u8]) -> DriverResult<FixedPointValue> {
        let cmd = ccsds_codec::decode_frame(frame)
            .map_err(|e| DriverError::InvalidFrame(e.to_string()))?;
        Ok(self.fixed_from_frame(&cmd))
    }

    fn encode_actuation(&self, permit: &ActuationPermitRef) -> DriverResult<Frame> {
        let cmd = CcsdsTelecommand {
            message_type: CCSDS_TC_DISPATCH,
            command_id: 0,
            operator_id: 0,
            role: 0,
            sequence: permit.value.mantissa as u64,
            payload: permit.value.mantissa.to_be_bytes().to_vec(),
        };
        ccsds_codec::encode_frame(&cmd).map_err(|e| DriverError::Codec(e.to_string()))
    }

    fn decode_read_back(&self, frame: &[u8]) -> DriverResult<FixedPointValue> {
        self.decode_read_response(frame)
    }

    fn encode_health_check(&self) -> DriverResult<Frame> {
        self.encode_read("value")
    }

    fn decode_health_response(&self, frame: &[u8]) -> DriverResult<DriverHealth> {
        let healthy = ccsds_codec::decode_frame(frame).is_ok();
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

pub type Ccsds = CcsdsDriver;
pub type CcsdsDriverAlias = CcsdsDriver;
pub type CcsdsCodec = CcsdsDriver;
