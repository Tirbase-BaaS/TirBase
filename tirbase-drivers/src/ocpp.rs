// SPDX-License-Identifier: AGPL-3.0-only

//! OCPP charger-side driver codec (CLAIM-34.x). Pure codec; no I/O.
//!
//! Wraps the Apache-2.0 `tirbase_driver_api::ocpp_codec` JSON framing. The
//! driver performs no device I/O; the guard owns all transport.
//!
//! Actuation encodes only what the permit allows. Whether the device confirms
//! determines Complete vs Unknown; that decision belongs to the guard, not this
//! codec (a missing confirmation is never reported as Complete).

use std::sync::Arc;

use tirbase_driver_api::driver_trait::{
    ActuationPermitRef, DeviceModel, DriverError, DriverHealth, DriverResult, DriverTrait, Frame,
    ParameterDescriptor,
};
use tirbase_driver_api::ocpp_codec::{self, OcppAction};
use tirbase_types::{FixedPointValue, UnitId};

use serde_json;

pub type MonotonicMillisFn = Arc<dyn Fn() -> u64 + Send + Sync>;

#[derive(Debug, Clone)]
pub struct OcppDriver {
    pub unit_type_id: UnitId,
    next_id: u32,
}

impl OcppDriver {
    pub fn new() -> Self {
        Self::default()
    }

    fn alloc_id(&mut self) -> String {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        format!("tirbase-{id}")
    }

    fn action_for_param(param: &str) -> OcppAction {
        match param {
            "charging_profile" => OcppAction::SetChargingProfile,
            "remote_start" => OcppAction::RemoteStartTransaction,
            "remote_stop" => OcppAction::RemoteStopTransaction,
            "reset" => OcppAction::Reset,
            "firmware" | "update_firmware" => OcppAction::UpdateFirmware,
            _ => OcppAction::Heartbeat,
        }
    }

    fn build_call(&mut self, action: OcppAction, payload: serde_json::Value) -> Frame {
        let id = self.alloc_id();
        ocpp_codec::encode_call(&id, action.as_str(), &payload)
            .unwrap_or_default()
            .into_bytes()
    }
}

impl Default for OcppDriver {
    fn default() -> Self {
        Self {
            unit_type_id: 0,
            next_id: 1,
        }
    }
}

impl DriverTrait for OcppDriver {
    fn capability_discovery(&self) -> DriverResult<DeviceModel> {
        DeviceModel::try_new(
            "ocpp".into(),
            vec![
                ParameterDescriptor {
                    name: "heartbeat".into(),
                    unit_id: self.unit_type_id,
                    unit_label: "status".into(),
                    range: [
                        FixedPointValue::new(0, 0, self.unit_type_id),
                        FixedPointValue::new(1, 0, self.unit_type_id),
                    ],
                    writable: false,
                },
                ParameterDescriptor {
                    name: "reset".into(),
                    unit_id: self.unit_type_id,
                    unit_label: "reset".into(),
                    range: [
                        FixedPointValue::new(0, 0, self.unit_type_id),
                        FixedPointValue::new(1, 0, self.unit_type_id),
                    ],
                    writable: true,
                },
                ParameterDescriptor {
                    name: "charging_profile".into(),
                    unit_id: self.unit_type_id,
                    unit_label: "limit".into(),
                    range: [
                        FixedPointValue::new(0, 0, self.unit_type_id),
                        FixedPointValue::new(100, 0, self.unit_type_id),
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
            "heartbeat" | "status" | "meter" => {
                let payload = serde_json::json!({});
                Ok(c.build_call(OcppAction::Heartbeat, payload))
            }
            "reset" => {
                let payload = serde_json::json!({});
                Ok(c.build_call(OcppAction::Heartbeat, payload))
            }
            "charging_profile" => {
                let payload = serde_json::json!({});
                Ok(c.build_call(OcppAction::Heartbeat, payload))
            }
            _ => Err(DriverError::UnsupportedParam(param.into())),
        }
    }

    fn decode_read_response(&self, frame: &[u8]) -> DriverResult<FixedPointValue> {
        let text =
            std::str::from_utf8(frame).map_err(|e| DriverError::InvalidFrame(e.to_string()))?;
        // Accept any well-formed OCPP message.
        if ocpp_codec::decode_message(text).is_ok() {
            return Ok(FixedPointValue::new(1, 0, self.unit_type_id));
        }
        // Also accept empty-ish not; empty is invalid.
        Err(DriverError::InvalidFrame("not a valid OCPP message".into()))
    }

    fn encode_actuation(&self, permit: &ActuationPermitRef) -> DriverResult<Frame> {
        let mut c = self.clone();
        let action = Self::action_for_param(&permit.param);
        let payload = match action {
            OcppAction::SetChargingProfile => {
                serde_json::json!({
                    "connectorId": 0,
                    "csChargingProfiles": {
                        "chargingProfileId": permit.value.mantissa
                    }
                })
            }
            OcppAction::RemoteStartTransaction => {
                serde_json::json!({
                    "connectorId": 0,
                    "idTag": format!("permit-{}", permit.value.mantissa)
                })
            }
            OcppAction::RemoteStopTransaction => {
                serde_json::json!({
                    "transactionId": permit.value.mantissa
                })
            }
            OcppAction::Reset => {
                let rt = if permit.value.mantissa != 0 {
                    "Hard"
                } else {
                    "Soft"
                };
                serde_json::json!({"type": rt})
            }
            OcppAction::UpdateFirmware => {
                serde_json::json!({"location": format!("permit-{}", permit.value.mantissa)})
            }
            _ => serde_json::json!({}),
        };
        Ok(c.build_call(action, payload))
    }

    fn decode_read_back(&self, frame: &[u8]) -> DriverResult<FixedPointValue> {
        let text =
            std::str::from_utf8(frame).map_err(|e| DriverError::InvalidFrame(e.to_string()))?;
        if ocpp_codec::decode_message(text).is_ok() {
            return Ok(FixedPointValue::new(1, 0, self.unit_type_id));
        }
        Err(DriverError::InvalidFrame("not a valid OCPP message".into()))
    }

    fn encode_health_check(&self) -> DriverResult<Frame> {
        let mut c = self.clone();
        let payload = serde_json::json!({});
        Ok(c.build_call(OcppAction::Heartbeat, payload))
    }

    fn decode_health_response(&self, frame: &[u8]) -> DriverResult<DriverHealth> {
        let text = match std::str::from_utf8(frame) {
            Ok(t) => t,
            Err(_) => {
                return Ok(DriverHealth {
                    healthy: false,
                    detail: "invalid utf8".into(),
                })
            }
        };
        let healthy = ocpp_codec::decode_message(text).is_ok();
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

// Type aliases for naming flexibility.
pub type OcppCodec = OcppDriver;
pub type Ocpp = OcppDriver;
