// SPDX-License-Identifier: Apache-2.0

//! Pure OCPP 1.6J / 2.0.1 JSON-over-WebSocket codec (subset).
//!
//! OCPP (Open Charge Point Protocol) carries JSON messages over WebSocket
//! between a charger and a central system. This module encodes and decodes the
//! OCPP-J framing and the actuating-action payloads listed in
//! `docs/design-notes/ocpp-driver.md`. It performs no I/O and has no dependency
//! on `tirbase-core`.
//!
//! UNVERIFIED: exact field names, payload shapes, and confirmation messages for
//! each action against the official OCPP 1.6J / 2.0.1 specifications. The
//! structs here model the documented subset and may need adjustment once
//! validated against a real charger or CSMS.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::driver_trait::DriverError;

/// OCPP-J message type number for CALL.
pub const OCPP_CALL: u8 = 2;
/// OCPP-J message type number for CALLRESULT.
pub const OCPP_CALLRESULT: u8 = 3;
/// OCPP-J message type number for CALLERROR.
pub const OCPP_CALLERROR: u8 = 4;

/// Errors returned by the OCPP codec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OcppError {
    /// The frame is not a valid JSON array or has the wrong shape.
    InvalidFrame(String),
    /// The message type number is unknown.
    BadMessageType(u8),
    /// The action name is not in the supported subset.
    UnsupportedAction(String),
    /// A required field is missing or has the wrong type.
    MissingField(String),
    /// JSON (de)serialization failed.
    Codec(String),
}

impl std::fmt::Display for OcppError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidFrame(s) => write!(f, "invalid OCPP frame: {s}"),
            Self::BadMessageType(t) => write!(f, "unknown OCPP message type {t}"),
            Self::UnsupportedAction(a) => write!(f, "unsupported OCPP action {a}"),
            Self::MissingField(s) => write!(f, "missing OCPP field {s}"),
            Self::Codec(s) => write!(f, "OCPP codec error: {s}"),
        }
    }
}

impl std::error::Error for OcppError {}

impl From<OcppError> for DriverError {
    fn from(e: OcppError) -> Self {
        DriverError::InvalidFrame(e.to_string())
    }
}

/// A decoded OCPP-J message.
#[derive(Debug, Clone, PartialEq)]
pub enum OcppMessage {
    /// `[2, messageId, action, payload]`
    Call {
        id: String,
        action: String,
        payload: Value,
    },
    /// `[3, messageId, payload]`
    CallResult { id: String, payload: Value },
    /// `[4, messageId, errorCode, errorDescription, errorDetails]`
    CallError {
        id: String,
        code: String,
        description: String,
        details: Value,
    },
}

/// Decode a JSON string into an [`OcppMessage`].
pub fn decode_message(input: &str) -> Result<OcppMessage, OcppError> {
    let v: Value =
        serde_json::from_str(input).map_err(|e| OcppError::InvalidFrame(e.to_string()))?;
    let arr = v
        .as_array()
        .ok_or_else(|| OcppError::InvalidFrame("expected JSON array".into()))?;
    if arr.is_empty() {
        return Err(OcppError::InvalidFrame("empty OCPP array".into()));
    }
    let msg_type = arr[0]
        .as_u64()
        .ok_or_else(|| OcppError::InvalidFrame("message type must be a number".into()))?
        as u8;
    match msg_type {
        OCPP_CALL => {
            if arr.len() != 4 {
                return Err(OcppError::InvalidFrame("CALL must have 4 elements".into()));
            }
            let id = arr[1]
                .as_str()
                .ok_or_else(|| OcppError::MissingField("message id".into()))?
                .to_string();
            let action = arr[2]
                .as_str()
                .ok_or_else(|| OcppError::MissingField("action".into()))?
                .to_string();
            let payload = arr[3].clone();
            if !payload.is_object() {
                return Err(OcppError::InvalidFrame(
                    "CALL payload must be an object".into(),
                ));
            }
            Ok(OcppMessage::Call {
                id,
                action,
                payload,
            })
        }
        OCPP_CALLRESULT => {
            if arr.len() != 3 {
                return Err(OcppError::InvalidFrame(
                    "CALLRESULT must have 3 elements".into(),
                ));
            }
            let id = arr[1]
                .as_str()
                .ok_or_else(|| OcppError::MissingField("message id".into()))?
                .to_string();
            let payload = arr[2].clone();
            if !payload.is_object() {
                return Err(OcppError::InvalidFrame(
                    "CALLRESULT payload must be an object".into(),
                ));
            }
            Ok(OcppMessage::CallResult { id, payload })
        }
        OCPP_CALLERROR => {
            if arr.len() != 5 {
                return Err(OcppError::InvalidFrame(
                    "CALLERROR must have 5 elements".into(),
                ));
            }
            let id = arr[1]
                .as_str()
                .ok_or_else(|| OcppError::MissingField("message id".into()))?
                .to_string();
            let code = arr[2]
                .as_str()
                .ok_or_else(|| OcppError::MissingField("error code".into()))?
                .to_string();
            let description = arr[3]
                .as_str()
                .ok_or_else(|| OcppError::MissingField("error description".into()))?
                .to_string();
            let details = arr[4].clone();
            Ok(OcppMessage::CallError {
                id,
                code,
                description,
                details,
            })
        }
        other => Err(OcppError::BadMessageType(other)),
    }
}

/// Encode an [`OcppMessage`] into a JSON string.
pub fn encode_message(msg: &OcppMessage) -> Result<String, OcppError> {
    let v = match msg {
        OcppMessage::Call {
            id,
            action,
            payload,
        } => {
            if !payload.is_object() {
                return Err(OcppError::InvalidFrame(
                    "CALL payload must be an object".into(),
                ));
            }
            serde_json::json!([OCPP_CALL, id, action, payload])
        }
        OcppMessage::CallResult { id, payload } => {
            if !payload.is_object() {
                return Err(OcppError::InvalidFrame(
                    "CALLRESULT payload must be an object".into(),
                ));
            }
            serde_json::json!([OCPP_CALLRESULT, id, payload])
        }
        OcppMessage::CallError {
            id,
            code,
            description,
            details,
        } => serde_json::json!([OCPP_CALLERROR, id, code, description, details]),
    };
    serde_json::to_string(&v).map_err(|e| OcppError::Codec(e.to_string()))
}

/// Convenience: build a CALL message string.
pub fn encode_call(id: &str, action: &str, payload: &Value) -> Result<String, OcppError> {
    encode_message(&OcppMessage::Call {
        id: id.to_string(),
        action: action.to_string(),
        payload: payload.clone(),
    })
}

/// Decode a CALL message. Returns (id, action, payload).
pub fn decode_call(input: &str) -> Result<(String, String, Value), OcppError> {
    match decode_message(input)? {
        OcppMessage::Call {
            id,
            action,
            payload,
        } => Ok((id, action, payload)),
        _ => Err(OcppError::InvalidFrame("expected CALL message".into())),
    }
}

/// Convenience: build a CALLRESULT message string.
pub fn encode_call_result(id: &str, payload: &Value) -> Result<String, OcppError> {
    encode_message(&OcppMessage::CallResult {
        id: id.to_string(),
        payload: payload.clone(),
    })
}

/// Decode a CALLRESULT message. Returns (id, payload).
pub fn decode_call_result(input: &str) -> Result<(String, Value), OcppError> {
    match decode_message(input)? {
        OcppMessage::CallResult { id, payload } => Ok((id, payload)),
        _ => Err(OcppError::InvalidFrame(
            "expected CALLRESULT message".into(),
        )),
    }
}

/// Convenience: build a CALLERROR message string.
pub fn encode_call_error(
    id: &str,
    code: &str,
    description: &str,
    details: &Value,
) -> Result<String, OcppError> {
    encode_message(&OcppMessage::CallError {
        id: id.to_string(),
        code: code.to_string(),
        description: description.to_string(),
        details: details.clone(),
    })
}

/// Decode a CALLERROR message.
pub fn decode_call_error(input: &str) -> Result<(String, String, String, Value), OcppError> {
    match decode_message(input)? {
        OcppMessage::CallError {
            id,
            code,
            description,
            details,
        } => Ok((id, code, description, details)),
        _ => Err(OcppError::InvalidFrame("expected CALLERROR message".into())),
    }
}

// ---- Supported actions ----

/// OCPP action names in the supported subset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OcppAction {
    SetChargingProfile,
    RemoteStartTransaction,
    RemoteStopTransaction,
    Reset,
    UpdateFirmware,
    BootNotification,
    Heartbeat,
    StatusNotification,
    MeterValues,
    Authorize,
}

impl OcppAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SetChargingProfile => "SetChargingProfile",
            Self::RemoteStartTransaction => "RemoteStartTransaction",
            Self::RemoteStopTransaction => "RemoteStopTransaction",
            Self::Reset => "Reset",
            Self::UpdateFirmware => "UpdateFirmware",
            Self::BootNotification => "BootNotification",
            Self::Heartbeat => "Heartbeat",
            Self::StatusNotification => "StatusNotification",
            Self::MeterValues => "MeterValues",
            Self::Authorize => "Authorize",
        }
    }

    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "SetChargingProfile" => Some(Self::SetChargingProfile),
            "RemoteStartTransaction" => Some(Self::RemoteStartTransaction),
            "RemoteStopTransaction" => Some(Self::RemoteStopTransaction),
            "Reset" => Some(Self::Reset),
            "UpdateFirmware" => Some(Self::UpdateFirmware),
            "BootNotification" => Some(Self::BootNotification),
            "Heartbeat" => Some(Self::Heartbeat),
            "StatusNotification" => Some(Self::StatusNotification),
            "MeterValues" => Some(Self::MeterValues),
            "Authorize" => Some(Self::Authorize),
            _ => None,
        }
    }

    /// Whether the action actuates (requires a guard permit).
    pub fn actuates(self) -> bool {
        matches!(
            self,
            Self::SetChargingProfile
                | Self::RemoteStartTransaction
                | Self::RemoteStopTransaction
                | Self::Reset
                | Self::UpdateFirmware
        )
    }
}

// ---- Actuating payload structs ----

/// SetChargingProfile request (charger-side actuation: charging limit).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SetChargingProfileRequest {
    #[serde(rename = "connectorId")]
    pub connector_id: i32,
    #[serde(rename = "csChargingProfiles")]
    pub cs_charging_profiles: Value,
}

/// SetChargingProfile response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SetChargingProfileResponse {
    pub status: String,
}

/// RemoteStartTransaction request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RemoteStartTransactionRequest {
    #[serde(rename = "connectorId")]
    pub connector_id: i32,
    #[serde(rename = "idTag", default)]
    pub id_tag: Option<String>,
}

/// RemoteStartTransaction response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RemoteStartTransactionResponse {
    pub status: String,
}

/// RemoteStopTransaction request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RemoteStopTransactionRequest {
    #[serde(rename = "transactionId")]
    pub transaction_id: i64,
}

/// RemoteStopTransaction response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RemoteStopTransactionResponse {
    pub status: String,
}

/// Reset request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResetRequest {
    #[serde(rename = "type")]
    pub reset_type: String,
}

/// Reset response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResetResponse {
    pub status: String,
}

/// UpdateFirmware request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpdateFirmwareRequest {
    pub location: String,
    #[serde(rename = "retrieveDate", default)]
    pub retrieve_date: Option<String>,
}

/// UpdateFirmware response is an empty object in 1.6J.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct UpdateFirmwareResponse {}

// ---- Typed encode/decode helpers ----

fn to_value<T: Serialize>(v: &T) -> Result<Value, OcppError> {
    serde_json::to_value(v).map_err(|e| OcppError::Codec(e.to_string()))
}

fn from_value<T: for<'de> Deserialize<'de>>(v: &Value) -> Result<T, OcppError> {
    serde_json::from_value(v.clone()).map_err(|e| OcppError::Codec(e.to_string()))
}

pub fn encode_set_charging_profile_request(
    req: &SetChargingProfileRequest,
) -> Result<Value, OcppError> {
    to_value(req)
}

pub fn decode_set_charging_profile_request(
    v: &Value,
) -> Result<SetChargingProfileRequest, OcppError> {
    from_value(v)
}

pub fn encode_set_charging_profile_response(
    resp: &SetChargingProfileResponse,
) -> Result<Value, OcppError> {
    to_value(resp)
}

pub fn decode_set_charging_profile_response(
    v: &Value,
) -> Result<SetChargingProfileResponse, OcppError> {
    from_value(v)
}

pub fn encode_remote_start_transaction_request(
    req: &RemoteStartTransactionRequest,
) -> Result<Value, OcppError> {
    to_value(req)
}

pub fn decode_remote_start_transaction_request(
    v: &Value,
) -> Result<RemoteStartTransactionRequest, OcppError> {
    from_value(v)
}

pub fn encode_remote_start_transaction_response(
    resp: &RemoteStartTransactionResponse,
) -> Result<Value, OcppError> {
    to_value(resp)
}

pub fn decode_remote_start_transaction_response(
    v: &Value,
) -> Result<RemoteStartTransactionResponse, OcppError> {
    from_value(v)
}

pub fn encode_remote_stop_transaction_request(
    req: &RemoteStopTransactionRequest,
) -> Result<Value, OcppError> {
    to_value(req)
}

pub fn decode_remote_stop_transaction_request(
    v: &Value,
) -> Result<RemoteStopTransactionRequest, OcppError> {
    from_value(v)
}

pub fn encode_remote_stop_transaction_response(
    resp: &RemoteStopTransactionResponse,
) -> Result<Value, OcppError> {
    to_value(resp)
}

pub fn decode_remote_stop_transaction_response(
    v: &Value,
) -> Result<RemoteStopTransactionResponse, OcppError> {
    from_value(v)
}

pub fn encode_reset_request(req: &ResetRequest) -> Result<Value, OcppError> {
    to_value(req)
}

pub fn decode_reset_request(v: &Value) -> Result<ResetRequest, OcppError> {
    from_value(v)
}

pub fn encode_reset_response(resp: &ResetResponse) -> Result<Value, OcppError> {
    to_value(resp)
}

pub fn decode_reset_response(v: &Value) -> Result<ResetResponse, OcppError> {
    from_value(v)
}

pub fn encode_update_firmware_request(req: &UpdateFirmwareRequest) -> Result<Value, OcppError> {
    to_value(req)
}

pub fn decode_update_firmware_request(v: &Value) -> Result<UpdateFirmwareRequest, OcppError> {
    from_value(v)
}

pub fn encode_update_firmware_response(resp: &UpdateFirmwareResponse) -> Result<Value, OcppError> {
    to_value(resp)
}

pub fn decode_update_firmware_response(v: &Value) -> Result<UpdateFirmwareResponse, OcppError> {
    from_value(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn call_round_trip() {
        let payload = json!({"connectorId": 1, "csChargingProfiles": {"chargingProfileId": 1}});
        let s = encode_call("msg-1", "SetChargingProfile", &payload).unwrap();
        let (id, action, p) = decode_call(&s).unwrap();
        assert_eq!(id, "msg-1");
        assert_eq!(action, "SetChargingProfile");
        assert_eq!(p, payload);
    }

    #[test]
    fn call_result_round_trip() {
        let payload = json!({"status": "Accepted"});
        let s = encode_call_result("msg-2", &payload).unwrap();
        let (id, p) = decode_call_result(&s).unwrap();
        assert_eq!(id, "msg-2");
        assert_eq!(p, payload);
    }

    #[test]
    fn call_error_round_trip() {
        let details = json!({});
        let s = encode_call_error("msg-3", "NotImplemented", "no", &details).unwrap();
        let (id, code, desc, d) = decode_call_error(&s).unwrap();
        assert_eq!(id, "msg-3");
        assert_eq!(code, "NotImplemented");
        assert_eq!(desc, "no");
        assert_eq!(d, details);
    }

    #[test]
    fn message_enum_round_trip() {
        let msg = OcppMessage::Call {
            id: "x".into(),
            action: "Heartbeat".into(),
            payload: json!({}),
        };
        let s = encode_message(&msg).unwrap();
        let dec = decode_message(&s).unwrap();
        assert_eq!(dec, msg);
    }

    #[test]
    fn malformed_inputs_refused() {
        assert!(decode_message("").is_err());
        assert!(decode_message("not json").is_err());
        assert!(decode_message("[]").is_err());
        assert!(decode_message("[2, \"id\"]").is_err());
        assert!(decode_message("[9, \"id\", {}]").is_err()); // bad type
        assert!(decode_message("[2, 123, \"A\", {}]").is_err()); // id not string
        assert!(decode_message("[2, \"id\", \"A\", 42]").is_err()); // payload not object
        assert!(decode_message("[3, \"id\", 42]").is_err());
        assert!(decode_message("[4, \"id\", \"c\", \"d\"]").is_err()); // missing details
    }

    #[test]
    fn no_panic_on_garbage() {
        for input in [
            "", "null", "42", "\"str\"", "[]", "[", "{", "]]]", "\x00\x01",
        ] {
            let _ = decode_message(input);
        }
    }

    #[test]
    fn action_round_trip() {
        for name in [
            "SetChargingProfile",
            "RemoteStartTransaction",
            "RemoteStopTransaction",
            "Reset",
            "UpdateFirmware",
            "BootNotification",
            "Heartbeat",
        ] {
            let a = OcppAction::from_str(name).unwrap();
            assert_eq!(a.as_str(), name);
        }
        assert!(OcppAction::from_str("FooBar").is_none());
        assert!(OcppAction::SetChargingProfile.actuates());
        assert!(!OcppAction::Heartbeat.actuates());
    }

    #[test]
    fn typed_payload_round_trip() {
        let req = SetChargingProfileRequest {
            connector_id: 1,
            cs_charging_profiles: json!({"chargingProfileId": 7}),
        };
        let v = encode_set_charging_profile_request(&req).unwrap();
        let dec = decode_set_charging_profile_request(&v).unwrap();
        assert_eq!(dec, req);

        let resp = SetChargingProfileResponse {
            status: "Accepted".into(),
        };
        let v = encode_set_charging_profile_response(&resp).unwrap();
        assert_eq!(decode_set_charging_profile_response(&v).unwrap(), resp);

        let req = RemoteStartTransactionRequest {
            connector_id: 2,
            id_tag: Some("RFID-1".into()),
        };
        let v = encode_remote_start_transaction_request(&req).unwrap();
        assert_eq!(decode_remote_start_transaction_request(&v).unwrap(), req);

        let resp = RemoteStartTransactionResponse {
            status: "Accepted".into(),
        };
        let v = encode_remote_start_transaction_response(&resp).unwrap();
        assert_eq!(decode_remote_start_transaction_response(&v).unwrap(), resp);

        let req = RemoteStopTransactionRequest { transaction_id: 42 };
        let v = encode_remote_stop_transaction_request(&req).unwrap();
        assert_eq!(decode_remote_stop_transaction_request(&v).unwrap(), req);

        let resp = RemoteStopTransactionResponse {
            status: "Accepted".into(),
        };
        let v = encode_remote_stop_transaction_response(&resp).unwrap();
        assert_eq!(decode_remote_stop_transaction_response(&v).unwrap(), resp);

        let req = ResetRequest {
            reset_type: "Soft".into(),
        };
        let v = encode_reset_request(&req).unwrap();
        assert_eq!(decode_reset_request(&v).unwrap(), req);

        let resp = ResetResponse {
            status: "Accepted".into(),
        };
        let v = encode_reset_response(&resp).unwrap();
        assert_eq!(decode_reset_response(&v).unwrap(), resp);

        let req = UpdateFirmwareRequest {
            location: "https://example.com/fw.bin".into(),
            retrieve_date: Some("2026-01-01T00:00:00Z".into()),
        };
        let v = encode_update_firmware_request(&req).unwrap();
        assert_eq!(decode_update_firmware_request(&v).unwrap(), req);

        let resp = UpdateFirmwareResponse::default();
        let v = encode_update_firmware_response(&resp).unwrap();
        assert_eq!(decode_update_firmware_response(&v).unwrap(), resp);
    }

    #[test]
    fn golden_call_frame_shape() {
        // Golden OCPP-J CALL frame for a Heartbeat.
        let s = r#"[2,"12345","Heartbeat",{}]"#;
        let (id, action, payload) = decode_call(s).unwrap();
        assert_eq!(id, "12345");
        assert_eq!(action, "Heartbeat");
        assert_eq!(payload, json!({}));
        // Re-encode preserves the canonical shape.
        let out = encode_call(&id, &action, &payload).unwrap();
        let dec = decode_call(&out).unwrap();
        assert_eq!(dec, (id, action, payload));
    }
}
