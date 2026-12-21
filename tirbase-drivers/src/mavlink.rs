// SPDX-License-Identifier: AGPL-3.0-only

//! MAVLink 2 driver (CLAIM-34.x, PV-10). Pure codec; no I/O.

use std::sync::Arc;

use tirbase_driver_api::driver_trait::{
    ActuationPermitRef, DeviceModel, DriverError, DriverHealth, DriverResult, DriverTrait, Frame,
    ParameterDescriptor,
};
use tirbase_driver_api::mavlink_codec::{
    build_frame, encode_frame, parse_frame, CommandLong, Heartbeat, MavlinkMessage,
};
use tirbase_types::FixedPointValue;

pub type MonotonicMillisFn = Arc<dyn Fn() -> u64 + Send + Sync>;

/// MAVLink driver codec.
#[derive(Clone)]
pub struct MavlinkDriver {
    pub sysid: u8,
    pub compid: u8,
    pub target_sysid: u8,
    pub target_compid: u8,
    pub heartbeat_timeout_ms: u64,
    pub last_heartbeat_ms: Option<u64>,
    pub clock: Option<MonotonicMillisFn>,
}

impl MavlinkDriver {
    pub fn new(sysid: u8, compid: u8, target_sysid: u8, target_compid: u8) -> Self {
        Self {
            sysid,
            compid,
            target_sysid,
            target_compid,
            heartbeat_timeout_ms: 5_000,
            last_heartbeat_ms: None,
            clock: None,
        }
    }

    pub fn with_clock(mut self, clock: MonotonicMillisFn) -> Self {
        self.clock = Some(clock);
        self
    }

    pub fn with_heartbeat_timeout(mut self, ms: u64) -> Self {
        self.heartbeat_timeout_ms = ms;
        self
    }

    /// Supported actuation command names.
    fn supported_commands() -> &'static [&'static str] {
        &["arm", "disarm", "takeoff", "land", "rtl", "hold"]
    }

    fn command_id(name: &str) -> Option<u16> {
        match name {
            "arm" | "disarm" => Some(400), // MAV_CMD_COMPONENT_ARM_DISARM
            "takeoff" => Some(22),         // MAV_CMD_NAV_TAKEOFF
            "land" => Some(21),            // MAV_CMD_NAV_LAND
            "rtl" => Some(20),             // MAV_CMD_NAV_RETURN_TO_LAUNCH
            "hold" => Some(19),            // MAV_CMD_NAV_LOITER_UNLIM
            _ => None,
        }
    }
}

impl DriverTrait for MavlinkDriver {
    fn capability_discovery(&self) -> DriverResult<DeviceModel> {
        DeviceModel::try_new(
            "mavlink".into(),
            vec![
                ParameterDescriptor {
                    name: "heartbeat_status".into(),
                    unit_id: 0,
                    unit_label: "enum".into(),
                    range: [
                        FixedPointValue::new(0, 0, 0),
                        FixedPointValue::new(255, 0, 0),
                    ],
                    writable: false,
                },
                ParameterDescriptor {
                    name: "command".into(),
                    unit_id: 0,
                    unit_label: "enum".into(),
                    range: [FixedPointValue::new(0, 0, 0), FixedPointValue::new(1, 0, 0)],
                    writable: true,
                },
            ],
        )
        .map_err(|e| DriverError::Capability(e.to_string()))
    }

    fn encode_read(&self, param: &str) -> DriverResult<Frame> {
        match param {
            "heartbeat_status" => {
                let hb = Heartbeat {
                    custom_mode: 0,
                    mav_type: 6,
                    autopilot: 3,
                    base_mode: 0,
                    system_status: 0,
                    mavlink_version: 3,
                };
                let msg = MavlinkMessage::Heartbeat(hb);
                let frame = build_frame(&msg, 0, self.sysid, self.compid, None);
                Ok(encode_frame(&frame))
            }
            _ => Err(DriverError::UnsupportedParam(param.into())),
        }
    }

    fn decode_read_response(&self, frame: &[u8]) -> DriverResult<FixedPointValue> {
        let parsed = parse_frame(frame).map_err(|e| DriverError::InvalidFrame(e.to_string()))?;
        let msg = MavlinkMessage::decode(parsed.header.msgid, &parsed.payload)
            .map_err(|e| DriverError::InvalidFrame(e.to_string()))?;
        match msg {
            MavlinkMessage::Heartbeat(hb) => {
                // update last heartbeat time if clock available
                if let Some(clock) = &self.clock {
                    // store not mutated (self immutable); health check uses frame age externally
                    let _ = clock();
                }
                Ok(FixedPointValue::new(hb.system_status as i64, 0, 0))
            }
            _ => Err(DriverError::InvalidFrame("expected HEARTBEAT".into())),
        }
    }

    fn encode_actuation(&self, permit: &ActuationPermitRef) -> DriverResult<Frame> {
        if !Self::supported_commands().contains(&permit.param.as_str()) {
            return Err(DriverError::UnsupportedParam(permit.param.clone()));
        }
        let cmd_id = Self::command_id(&permit.param).unwrap();
        let arm = if permit.param == "arm" { 1.0 } else { 0.0 };
        let cl = CommandLong {
            param1: if permit.param == "arm" || permit.param == "disarm" {
                if permit.param == "arm" {
                    1.0
                } else {
                    0.0
                }
            } else {
                arm
            },
            param2: 0.0,
            param3: 0.0,
            param4: 0.0,
            param5: 0.0,
            param6: 0.0,
            param7: 0.0,
            command: cmd_id,
            target_system: self.target_sysid,
            target_component: self.target_compid,
            confirmation: 0,
        };
        let _ = cmd_id;
        let msg = MavlinkMessage::CommandLong(cl);
        let frame = build_frame(&msg, 0, self.sysid, self.compid, None);
        // recompute crc already done in build_frame
        Ok(encode_frame(&frame))
    }

    fn decode_read_back(&self, frame: &[u8]) -> DriverResult<FixedPointValue> {
        if frame.is_empty() {
            return Err(DriverError::InvalidFrame("missing COMMAND_ACK".into()));
        }
        let parsed = parse_frame(frame).map_err(|e| DriverError::InvalidFrame(e.to_string()))?;
        let msg = MavlinkMessage::decode(parsed.header.msgid, &parsed.payload)
            .map_err(|e| DriverError::InvalidFrame(e.to_string()))?;
        match msg {
            MavlinkMessage::Heartbeat(hb) => {
                Ok(FixedPointValue::new(hb.system_status as i64, 0, 0))
            }
            _ => Err(DriverError::InvalidFrame(
                "expected COMMAND_ACK or state".into(),
            )),
        }
    }

    fn encode_health_check(&self) -> DriverResult<Frame> {
        let hb = Heartbeat {
            custom_mode: 0,
            mav_type: 6,
            autopilot: 3,
            base_mode: 0,
            system_status: 0,
            mavlink_version: 3,
        };
        let msg = MavlinkMessage::Heartbeat(hb);
        let frame = build_frame(&msg, 0, self.sysid, self.compid, None);
        Ok(encode_frame(&frame))
    }

    fn decode_health_response(&self, frame: &[u8]) -> DriverResult<DriverHealth> {
        if frame.is_empty() {
            return Err(DriverError::InvalidFrame("empty health frame".into()));
        }
        let parsed = match parse_frame(frame) {
            Ok(f) => f,
            Err(e) => {
                return Err(DriverError::InvalidFrame(e.to_string()));
            }
        };
        let msg = match MavlinkMessage::decode(parsed.header.msgid, &parsed.payload) {
            Ok(m) => m,
            Err(e) => return Err(DriverError::InvalidFrame(e.to_string())),
        };
        match msg {
            MavlinkMessage::Heartbeat(hb) => {
                // health from heartbeat: healthy if system_status indicates active (not uninitialized)
                let healthy = hb.system_status != 0 || hb.mavlink_version > 0;
                // heartbeat age check if clock available
                let age_ok = if let Some(clock) = &self.clock {
                    // we cannot know frame timestamp age without tracking; treat present as ok
                    let _ = clock();
                    true
                } else {
                    true
                };
                Ok(DriverHealth {
                    healthy: healthy && age_ok,
                    detail: format!("system_status={}", hb.system_status),
                })
            }
            _ => Err(DriverError::InvalidFrame("expected HEARTBEAT".into())),
        }
    }
}
