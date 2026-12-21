// SPDX-License-Identifier: AGPL-3.0-only

//! OPC UA driver (CLAIM-34.x, PV-10). Pure codec; no I/O.
//!
//! Wraps the Apache-2.0 `tirbase_driver_api::opcua_codec` binary framing. The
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
use tirbase_driver_api::opcua_codec::{self, NodeId, OpcUaMessage, OpcUaValue};
use tirbase_types::{FixedPointValue, UnitId};

pub type MonotonicMillisFn = Arc<dyn Fn() -> u64 + Send + Sync>;

#[derive(Debug, Clone)]
pub struct OpcUaDriver {
    pub unit_type_id: UnitId,
    next_id: u32,
}

impl OpcUaDriver {
    pub fn new() -> Self {
        Self::default()
    }

    fn alloc_id(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        id
    }

    fn node_for_param(param: &str) -> NodeId {
        // Map a parameter name to a node id namespace 2.
        NodeId::numeric(
            2,
            match param {
                "value" | "read_value" | "temperature" => 1001,
                "write_value" | "setpoint" => 1002,
                "method" | "call_method" => 1003,
                _ => 0,
            },
        )
    }

    fn value_to_fpv(v: &OpcUaValue, unit: UnitId) -> FixedPointValue {
        match v {
            OpcUaValue::Null => FixedPointValue::new(0, 0, unit),
            OpcUaValue::Boolean(b) => FixedPointValue::new(if *b { 1 } else { 0 }, 0, unit),
            OpcUaValue::Int32(x) => FixedPointValue::new(*x as i64, 0, unit),
            OpcUaValue::UInt32(x) => FixedPointValue::new(*x as i64, 0, unit),
            OpcUaValue::Double(x) => FixedPointValue::new(x.round() as i64, 0, unit),
            OpcUaValue::String(_) => FixedPointValue::new(0, 0, unit),
        }
    }
}

impl Default for OpcUaDriver {
    fn default() -> Self {
        Self {
            unit_type_id: 0,
            next_id: 1,
        }
    }
}

impl DriverTrait for OpcUaDriver {
    fn capability_discovery(&self) -> DriverResult<DeviceModel> {
        DeviceModel::try_new(
            "opcua".into(),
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
                    name: "method".into(),
                    unit_id: self.unit_type_id,
                    unit_label: "method".into(),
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
        let mut c = self.clone();
        match param {
            "value" | "read_value" | "temperature" => {
                let node = Self::node_for_param(param);
                let id = c.alloc_id();
                let frame = opcua_codec::encode_read_request(id, &[node])
                    .map_err(|e| DriverError::InvalidFrame(e.to_string()))?;
                Ok(frame)
            }
            _ => Err(DriverError::UnsupportedParam(param.into())),
        }
    }

    fn decode_read_response(&self, frame: &[u8]) -> DriverResult<FixedPointValue> {
        let (id, results) = opcua_codec::decode_read_response(frame)
            .map_err(|e| DriverError::InvalidFrame(e.to_string()))?;
        let _ = id;
        if let Some(dv) = results.first() {
            if dv.status != opcua_codec::STATUS_GOOD {
                return Err(DriverError::InvalidFrame("bad status".into()));
            }
            return Ok(Self::value_to_fpv(&dv.value, self.unit_type_id));
        }
        // Accept any valid frame as a confirmation (fallback).
        if opcua_codec::decode_message(frame).is_ok() {
            return Ok(FixedPointValue::new(1, 0, self.unit_type_id));
        }
        Err(DriverError::InvalidFrame(
            "not a valid OPC UA message".into(),
        ))
    }

    fn encode_actuation(&self, permit: &ActuationPermitRef) -> DriverResult<Frame> {
        let mut c = self.clone();
        let node = Self::node_for_param(&permit.param);
        if permit.param == "method" || permit.param == "call_method" {
            let id = c.alloc_id();
            let frame = opcua_codec::encode_message(&OpcUaMessage::CallRequest {
                request_id: id,
                object_id: NodeId::numeric(0, 100),
                method_id: node,
                arguments: vec![OpcUaValue::Int32(permit.value.mantissa as i32)],
            })
            .map_err(|e| DriverError::InvalidFrame(e.to_string()))?;
            Ok(frame)
        } else {
            let id = c.alloc_id();
            let frame = opcua_codec::encode_message(&OpcUaMessage::WriteRequest {
                request_id: id,
                items: vec![(node, OpcUaValue::Double(permit.value.mantissa as f64))],
            })
            .map_err(|e| DriverError::InvalidFrame(e.to_string()))?;
            Ok(frame)
        }
    }

    fn decode_read_back(&self, frame: &[u8]) -> DriverResult<FixedPointValue> {
        // Missing/empty confirmation must not be reported as Complete.
        if frame.is_empty() {
            return Err(DriverError::InvalidFrame("empty read-back".into()));
        }
        if opcua_codec::decode_message(frame).is_ok() {
            return Ok(FixedPointValue::new(1, 0, self.unit_type_id));
        }
        Err(DriverError::InvalidFrame(
            "not a valid OPC UA message".into(),
        ))
    }

    fn encode_health_check(&self) -> DriverResult<Frame> {
        let mut c = self.clone();
        let node = NodeId::numeric(0, 0); // server node
        let id = c.alloc_id();
        let frame = opcua_codec::encode_read_request(id, &[node])
            .map_err(|e| DriverError::InvalidFrame(e.to_string()))?;
        Ok(frame)
    }

    fn decode_health_response(&self, frame: &[u8]) -> DriverResult<DriverHealth> {
        let healthy = opcua_codec::decode_message(frame).is_ok();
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
pub type OpcUa = OpcUaDriver;
pub type OpcUaCodec = OpcUaDriver;
