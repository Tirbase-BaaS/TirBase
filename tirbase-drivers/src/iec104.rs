// SPDX-License-Identifier: AGPL-3.0-only

//! IEC 60870-5-104 driver (CLAIM-34.x, PV-10). Pure codec; no I/O.
//!
//! Wraps the Apache-2.0 `tirbase_driver_api::iec104_codec` framing. The driver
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
use tirbase_driver_api::iec104_codec;
use tirbase_driver_api::iec104_codec::{
    DoubleCommand, Iec104Apdu, Iec104Asdu, Iec104InformationObject, Iec104Value, ReadOnlyValue,
    SetpointCommand, SetpointValue, SingleCommand, TI_DOUBLE_COMMAND, TI_INTERROGATION,
    TI_MEASURED_NORMALIZED, TI_MEASURED_SCALED, TI_SETPOINT_NORMALIZED, TI_SINGLE_COMMAND,
};
use tirbase_types::{FixedPointValue, UnitId};

pub type MonotonicMillisFn = Arc<dyn Fn() -> u64 + Send + Sync>;

#[derive(Debug, Clone)]
pub struct Iec104Driver {
    pub unit_type_id: UnitId,
}

impl Iec104Driver {
    pub fn new() -> Self {
        Self::default()
    }

    fn fixed_from_value(&self, value: &Iec104Value) -> FixedPointValue {
        let mantissa = match value {
            Iec104Value::ReadOnly(ReadOnlyValue::MeasuredNormalized { value, .. }) => *value as i64,
            Iec104Value::ReadOnly(ReadOnlyValue::MeasuredScaled { value, .. }) => *value as i64,
            Iec104Value::ReadOnly(ReadOnlyValue::SinglePoint { value, .. }) => i64::from(*value),
            Iec104Value::ReadOnly(ReadOnlyValue::DoublePoint { value, .. }) => *value as i64,
            Iec104Value::ReadOnly(ReadOnlyValue::Interrogation { .. }) => 0,
            Iec104Value::SingleCommand(cmd) => i64::from(cmd.state),
            Iec104Value::DoubleCommand(cmd) => cmd.state as i64,
            Iec104Value::Setpoint(cmd) => match &cmd.value {
                SetpointValue::Normalized(v) => *v as i64,
                SetpointValue::Scaled(v) => *v as i64,
                SetpointValue::Float(v) => *v as i64,
            },
        };
        FixedPointValue::new(mantissa, 0, self.unit_type_id)
    }
}

impl Default for Iec104Driver {
    fn default() -> Self {
        Self { unit_type_id: 0 }
    }
}

impl DriverTrait for Iec104Driver {
    fn capability_discovery(&self) -> DriverResult<DeviceModel> {
        DeviceModel::try_new(
            "iec104".into(),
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
                let asdu = Iec104Asdu {
                    type_id: TI_INTERROGATION,
                    vsq: 1,
                    cause: 6,
                    originator: 0,
                    common_address: 1,
                    objects: vec![Iec104InformationObject {
                        address: 0,
                        value: Iec104Value::ReadOnly(ReadOnlyValue::Interrogation { qoi: 20 }),
                    }],
                };
                let apdu = Iec104Apdu::I {
                    send_seq: 0,
                    recv_seq: 0,
                    asdu: Some(asdu),
                };
                iec104_codec::encode_apdu(&apdu).map_err(|e| DriverError::Codec(e.to_string()))
            }
            _ => Err(DriverError::UnsupportedParam(param.into())),
        }
    }

    fn decode_read_response(&self, frame: &[u8]) -> DriverResult<FixedPointValue> {
        let apdu = iec104_codec::decode_apdu(frame)
            .map_err(|e| DriverError::InvalidFrame(e.to_string()))?;
        let asdu = match apdu {
            Iec104Apdu::I { asdu: Some(a), .. } => a,
            _ => return Err(DriverError::InvalidFrame("not an I frame with asdu".into())),
        };
        let obj = asdu
            .objects
            .first()
            .ok_or_else(|| DriverError::InvalidFrame("empty iec104 asdu".into()))?;
        Ok(self.fixed_from_value(&obj.value))
    }

    fn encode_actuation(&self, permit: &ActuationPermitRef) -> DriverResult<Frame> {
        let asdu = if permit.param == "control" || permit.param.contains("double") {
            if permit.param.contains("double") {
                Iec104Asdu {
                    type_id: TI_DOUBLE_COMMAND,
                    vsq: 1,
                    cause: 6,
                    originator: 0,
                    common_address: 1,
                    objects: vec![Iec104InformationObject {
                        address: 0,
                        value: Iec104Value::DoubleCommand(DoubleCommand {
                            state: (permit.value.mantissa as u8) & 0x03,
                            select: true,
                            qualifier: 0,
                        }),
                    }],
                }
            } else if permit.param.contains("setpoint") {
                Iec104Asdu {
                    type_id: TI_SETPOINT_NORMALIZED,
                    vsq: 1,
                    cause: 6,
                    originator: 0,
                    common_address: 1,
                    objects: vec![Iec104InformationObject {
                        address: 0,
                        value: Iec104Value::Setpoint(SetpointCommand {
                            value: SetpointValue::Normalized(permit.value.mantissa as i16),
                            select: true,
                            qualifier: 0,
                        }),
                    }],
                }
            } else {
                Iec104Asdu {
                    type_id: TI_SINGLE_COMMAND,
                    vsq: 1,
                    cause: 6,
                    originator: 0,
                    common_address: 1,
                    objects: vec![Iec104InformationObject {
                        address: 0,
                        value: Iec104Value::SingleCommand(SingleCommand {
                            state: permit.value.mantissa != 0,
                            select: true,
                            qualifier: 0,
                        }),
                    }],
                }
            }
        } else if permit.param.contains("setpoint") {
            Iec104Asdu {
                type_id: TI_SETPOINT_NORMALIZED,
                vsq: 1,
                cause: 6,
                originator: 0,
                common_address: 1,
                objects: vec![Iec104InformationObject {
                    address: 0,
                    value: Iec104Value::Setpoint(SetpointCommand {
                        value: SetpointValue::Normalized(permit.value.mantissa as i16),
                        select: true,
                        qualifier: 0,
                    }),
                }],
            }
        } else {
            Iec104Asdu {
                type_id: TI_SINGLE_COMMAND,
                vsq: 1,
                cause: 6,
                originator: 0,
                common_address: 1,
                objects: vec![Iec104InformationObject {
                    address: 0,
                    value: Iec104Value::SingleCommand(SingleCommand {
                        state: permit.value.mantissa != 0,
                        select: true,
                        qualifier: 0,
                    }),
                }],
            }
        };
        let apdu = Iec104Apdu::I {
            send_seq: 0,
            recv_seq: 0,
            asdu: Some(asdu),
        };
        iec104_codec::encode_apdu(&apdu).map_err(|e| DriverError::Codec(e.to_string()))
    }

    fn decode_read_back(&self, frame: &[u8]) -> DriverResult<FixedPointValue> {
        self.decode_read_response(frame)
    }

    fn encode_health_check(&self) -> DriverResult<Frame> {
        self.encode_read("value")
    }

    fn decode_health_response(&self, frame: &[u8]) -> DriverResult<DriverHealth> {
        let healthy = iec104_codec::decode_apdu(frame).is_ok();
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

pub type Iec104 = Iec104Driver;
pub type Iec104Codec = Iec104Driver;
