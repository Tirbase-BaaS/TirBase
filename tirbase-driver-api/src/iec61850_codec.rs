// SPDX-License-Identifier: Apache-2.0

//! Pure IEC 61850 codec (subset).
//!
//! IEC 61850 is a power-system communication standard. This module encodes and
//! decodes a minimal binary framing for the subset listed in
//! `docs/design-notes/iec-61850-driver.md`: MMS client association, directory
//! and read access, and the control model operations (select, operate,
//! select-before-operate, cancel, enhanced-security operate) on non-protection
//! control objects. GOOSE, Sampled Values, protection functions, and file
//! services are out of scope.
//!
//! The framing here is a self-consistent, documented subset used by the in-repo
//! driver and simulator; it is not a claim of wire compatibility with a real
//! IEC 61850 IED. All protocol details must be confirmed against the official
//! standards before claiming compatibility. Unverified details are marked
//! UNVERIFIED in the design note.

use core::fmt;

use crate::driver_trait::DriverError;

/// Magic bytes identifying an IEC 61850 codec frame.
pub const IEC61850_MAGIC: [u8; 4] = [0x49, 0x45, 0x43, 0x36]; // "IEC6"

/// Message type codes.
pub const MSG_READ_REQUEST: u8 = 0x01;
pub const MSG_READ_RESPONSE: u8 = 0x02;
pub const MSG_CONTROL_SELECT_REQUEST: u8 = 0x03;
pub const MSG_CONTROL_SELECT_RESPONSE: u8 = 0x04;
pub const MSG_CONTROL_OPERATE_REQUEST: u8 = 0x05;
pub const MSG_CONTROL_OPERATE_RESPONSE: u8 = 0x06;
pub const MSG_CONTROL_CANCEL_REQUEST: u8 = 0x07;
pub const MSG_CONTROL_CANCEL_RESPONSE: u8 = 0x08;
pub const MSG_CONTROL_SELECT_OPERATE_REQUEST: u8 = 0x09;
pub const MSG_CONTROL_SELECT_OPERATE_RESPONSE: u8 = 0x0A;
pub const MSG_CONTROL_ENHANCED_OPERATE_REQUEST: u8 = 0x0B;
pub const MSG_CONTROL_ENHANCED_OPERATE_RESPONSE: u8 = 0x0C;

/// Status codes (subset).
pub const STATUS_GOOD: u32 = 0x0000_0000;
pub const STATUS_BAD: u32 = 0x8000_0000;

/// Errors returned by the IEC 61850 codec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Iec61850Error {
    /// Frame is too short or truncated.
    Truncated,
    /// Magic bytes are wrong.
    BadMagic,
    /// Unknown message type.
    BadMessageType(u8),
    /// A length field exceeds the available bytes.
    BadLength { declared: usize, available: usize },
    /// A field has the wrong type or value.
    InvalidField(String),
    /// UTF-8 decoding failed.
    BadUtf8,
}

impl fmt::Display for Iec61850Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => write!(f, "iec61850 frame truncated"),
            Self::BadMagic => write!(f, "iec61850 bad magic"),
            Self::BadMessageType(t) => write!(f, "iec61850 unknown message type 0x{t:02x}"),
            Self::BadLength {
                declared,
                available,
            } => write!(f, "iec61850 bad length {declared} > {available}"),
            Self::InvalidField(s) => write!(f, "iec61850 invalid field: {s}"),
            Self::BadUtf8 => write!(f, "iec61850 invalid utf-8"),
        }
    }
}

impl std::error::Error for Iec61850Error {}

impl From<Iec61850Error> for DriverError {
    fn from(e: Iec61850Error) -> Self {
        DriverError::InvalidFrame(e.to_string())
    }
}

/// An IEC 61850 value (subset).
#[derive(Debug, Clone, PartialEq)]
pub enum Iec61850Value {
    Null,
    Boolean(bool),
    Int32(i32),
    Float64(f64),
    String(String),
}

/// A decoded data value with status code.
#[derive(Debug, Clone, PartialEq)]
pub struct Iec61850DataValue {
    pub status: u32,
    pub value: Iec61850Value,
}

/// An IEC 61850 codec message.
#[derive(Debug, Clone, PartialEq)]
pub enum Iec61850Message {
    ReadRequest {
        request_id: u32,
        object_refs: Vec<String>,
    },
    ReadResponse {
        request_id: u32,
        results: Vec<Iec61850DataValue>,
    },
    ControlSelectRequest {
        request_id: u32,
        object_ref: String,
    },
    ControlSelectResponse {
        request_id: u32,
        status: u32,
    },
    ControlOperateRequest {
        request_id: u32,
        object_ref: String,
        value: Iec61850Value,
    },
    ControlOperateResponse {
        request_id: u32,
        status: u32,
    },
    ControlCancelRequest {
        request_id: u32,
        object_ref: String,
    },
    ControlCancelResponse {
        request_id: u32,
        status: u32,
    },
    ControlSelectOperateRequest {
        request_id: u32,
        object_ref: String,
        value: Iec61850Value,
    },
    ControlSelectOperateResponse {
        request_id: u32,
        status: u32,
    },
    ControlEnhancedOperateRequest {
        request_id: u32,
        object_ref: String,
        value: Iec61850Value,
        token: Vec<u8>,
    },
    ControlEnhancedOperateResponse {
        request_id: u32,
        status: u32,
    },
}

// ---- helpers ----

fn write_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn read_u32(input: &[u8], pos: &mut usize) -> Result<u32, Iec61850Error> {
    if *pos + 4 > input.len() {
        return Err(Iec61850Error::Truncated);
    }
    let v = u32::from_le_bytes([
        input[*pos],
        input[*pos + 1],
        input[*pos + 2],
        input[*pos + 3],
    ]);
    *pos += 4;
    Ok(v)
}

fn encode_string(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
}

fn decode_string(input: &[u8], pos: &mut usize) -> Result<String, Iec61850Error> {
    let len = read_u32(input, pos)? as usize;
    if *pos + len > input.len() {
        return Err(Iec61850Error::BadLength {
            declared: len,
            available: input.len() - *pos,
        });
    }
    let s = std::str::from_utf8(&input[*pos..*pos + len]).map_err(|_| Iec61850Error::BadUtf8)?;
    *pos += len;
    Ok(s.to_string())
}

fn encode_value(out: &mut Vec<u8>, value: &Iec61850Value) {
    match value {
        Iec61850Value::Null => out.push(0x00),
        Iec61850Value::Boolean(b) => {
            out.push(0x01);
            out.push(u8::from(*b));
        }
        Iec61850Value::Int32(v) => {
            out.push(0x02);
            out.extend_from_slice(&v.to_le_bytes());
        }
        Iec61850Value::Float64(v) => {
            out.push(0x03);
            out.extend_from_slice(&v.to_le_bytes());
        }
        Iec61850Value::String(s) => {
            out.push(0x04);
            encode_string(out, s);
        }
    }
}

fn decode_value(input: &[u8], pos: &mut usize) -> Result<Iec61850Value, Iec61850Error> {
    if *pos >= input.len() {
        return Err(Iec61850Error::Truncated);
    }
    let tag = input[*pos];
    *pos += 1;
    match tag {
        0x00 => Ok(Iec61850Value::Null),
        0x01 => {
            if *pos >= input.len() {
                return Err(Iec61850Error::Truncated);
            }
            let b = input[*pos] != 0;
            *pos += 1;
            Ok(Iec61850Value::Boolean(b))
        }
        0x02 => {
            if *pos + 4 > input.len() {
                return Err(Iec61850Error::Truncated);
            }
            let v = i32::from_le_bytes([
                input[*pos],
                input[*pos + 1],
                input[*pos + 2],
                input[*pos + 3],
            ]);
            *pos += 4;
            Ok(Iec61850Value::Int32(v))
        }
        0x03 => {
            if *pos + 8 > input.len() {
                return Err(Iec61850Error::Truncated);
            }
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(&input[*pos..*pos + 8]);
            *pos += 8;
            Ok(Iec61850Value::Float64(f64::from_le_bytes(bytes)))
        }
        0x04 => {
            let s = decode_string(input, pos)?;
            Ok(Iec61850Value::String(s))
        }
        other => Err(Iec61850Error::InvalidField(format!(
            "unsupported value tag {other}"
        ))),
    }
}

// ---- encode/decode message ----

pub fn encode_message(msg: &Iec61850Message) -> Result<Vec<u8>, Iec61850Error> {
    let mut payload = Vec::new();
    let msg_type = match msg {
        Iec61850Message::ReadRequest {
            request_id,
            object_refs,
        } => {
            payload.extend_from_slice(&request_id.to_le_bytes());
            payload.extend_from_slice(&(object_refs.len() as u32).to_le_bytes());
            for r in object_refs {
                encode_string(&mut payload, r);
            }
            MSG_READ_REQUEST
        }
        Iec61850Message::ReadResponse {
            request_id,
            results,
        } => {
            payload.extend_from_slice(&request_id.to_le_bytes());
            payload.extend_from_slice(&(results.len() as u32).to_le_bytes());
            for dv in results {
                payload.extend_from_slice(&dv.status.to_le_bytes());
                encode_value(&mut payload, &dv.value);
            }
            MSG_READ_RESPONSE
        }
        Iec61850Message::ControlSelectRequest {
            request_id,
            object_ref,
        } => {
            payload.extend_from_slice(&request_id.to_le_bytes());
            encode_string(&mut payload, object_ref);
            MSG_CONTROL_SELECT_REQUEST
        }
        Iec61850Message::ControlSelectResponse { request_id, status } => {
            payload.extend_from_slice(&request_id.to_le_bytes());
            payload.extend_from_slice(&status.to_le_bytes());
            MSG_CONTROL_SELECT_RESPONSE
        }
        Iec61850Message::ControlOperateRequest {
            request_id,
            object_ref,
            value,
        } => {
            payload.extend_from_slice(&request_id.to_le_bytes());
            encode_string(&mut payload, object_ref);
            encode_value(&mut payload, value);
            MSG_CONTROL_OPERATE_REQUEST
        }
        Iec61850Message::ControlOperateResponse { request_id, status } => {
            payload.extend_from_slice(&request_id.to_le_bytes());
            payload.extend_from_slice(&status.to_le_bytes());
            MSG_CONTROL_OPERATE_RESPONSE
        }
        Iec61850Message::ControlCancelRequest {
            request_id,
            object_ref,
        } => {
            payload.extend_from_slice(&request_id.to_le_bytes());
            encode_string(&mut payload, object_ref);
            MSG_CONTROL_CANCEL_REQUEST
        }
        Iec61850Message::ControlCancelResponse { request_id, status } => {
            payload.extend_from_slice(&request_id.to_le_bytes());
            payload.extend_from_slice(&status.to_le_bytes());
            MSG_CONTROL_CANCEL_RESPONSE
        }
        Iec61850Message::ControlSelectOperateRequest {
            request_id,
            object_ref,
            value,
        } => {
            payload.extend_from_slice(&request_id.to_le_bytes());
            encode_string(&mut payload, object_ref);
            encode_value(&mut payload, value);
            MSG_CONTROL_SELECT_OPERATE_REQUEST
        }
        Iec61850Message::ControlSelectOperateResponse { request_id, status } => {
            payload.extend_from_slice(&request_id.to_le_bytes());
            payload.extend_from_slice(&status.to_le_bytes());
            MSG_CONTROL_SELECT_OPERATE_RESPONSE
        }
        Iec61850Message::ControlEnhancedOperateRequest {
            request_id,
            object_ref,
            value,
            token,
        } => {
            payload.extend_from_slice(&request_id.to_le_bytes());
            encode_string(&mut payload, object_ref);
            encode_value(&mut payload, value);
            payload.extend_from_slice(&(token.len() as u32).to_le_bytes());
            payload.extend_from_slice(token);
            MSG_CONTROL_ENHANCED_OPERATE_REQUEST
        }
        Iec61850Message::ControlEnhancedOperateResponse { request_id, status } => {
            payload.extend_from_slice(&request_id.to_le_bytes());
            payload.extend_from_slice(&status.to_le_bytes());
            MSG_CONTROL_ENHANCED_OPERATE_RESPONSE
        }
    };

    let mut out = Vec::with_capacity(4 + 1 + 4 + payload.len());
    out.extend_from_slice(&IEC61850_MAGIC);
    out.push(msg_type);
    write_u32(&mut out, payload.len() as u32);
    out.extend_from_slice(&payload);
    Ok(out)
}

pub fn decode_message(input: &[u8]) -> Result<Iec61850Message, Iec61850Error> {
    if input.len() < 4 + 1 + 4 {
        return Err(Iec61850Error::Truncated);
    }
    if input[0..4] != IEC61850_MAGIC {
        return Err(Iec61850Error::BadMagic);
    }
    let msg_type = input[4];
    let declared_len = u32::from_le_bytes([input[5], input[6], input[7], input[8]]) as usize;
    let available = input.len() - 9;
    if declared_len > available {
        return Err(Iec61850Error::BadLength {
            declared: declared_len,
            available,
        });
    }
    let payload = &input[9..9 + declared_len];
    let mut pos = 0usize;
    let msg = match msg_type {
        MSG_READ_REQUEST => {
            let request_id = read_u32(payload, &mut pos)?;
            let count = read_u32(payload, &mut pos)? as usize;
            let mut object_refs = Vec::with_capacity(count);
            for _ in 0..count {
                object_refs.push(decode_string(payload, &mut pos)?);
            }
            if pos != payload.len() {
                return Err(Iec61850Error::InvalidField("trailing bytes".into()));
            }
            Iec61850Message::ReadRequest {
                request_id,
                object_refs,
            }
        }
        MSG_READ_RESPONSE => {
            let request_id = read_u32(payload, &mut pos)?;
            let count = read_u32(payload, &mut pos)? as usize;
            let mut results = Vec::with_capacity(count);
            for _ in 0..count {
                let status = read_u32(payload, &mut pos)?;
                let value = decode_value(payload, &mut pos)?;
                results.push(Iec61850DataValue { status, value });
            }
            if pos != payload.len() {
                return Err(Iec61850Error::InvalidField("trailing bytes".into()));
            }
            Iec61850Message::ReadResponse {
                request_id,
                results,
            }
        }
        MSG_CONTROL_SELECT_REQUEST => {
            let request_id = read_u32(payload, &mut pos)?;
            let object_ref = decode_string(payload, &mut pos)?;
            if pos != payload.len() {
                return Err(Iec61850Error::InvalidField("trailing bytes".into()));
            }
            Iec61850Message::ControlSelectRequest {
                request_id,
                object_ref,
            }
        }
        MSG_CONTROL_SELECT_RESPONSE => {
            let request_id = read_u32(payload, &mut pos)?;
            let status = read_u32(payload, &mut pos)?;
            if pos != payload.len() {
                return Err(Iec61850Error::InvalidField("trailing bytes".into()));
            }
            Iec61850Message::ControlSelectResponse { request_id, status }
        }
        MSG_CONTROL_OPERATE_REQUEST => {
            let request_id = read_u32(payload, &mut pos)?;
            let object_ref = decode_string(payload, &mut pos)?;
            let value = decode_value(payload, &mut pos)?;
            if pos != payload.len() {
                return Err(Iec61850Error::InvalidField("trailing bytes".into()));
            }
            Iec61850Message::ControlOperateRequest {
                request_id,
                object_ref,
                value,
            }
        }
        MSG_CONTROL_OPERATE_RESPONSE => {
            let request_id = read_u32(payload, &mut pos)?;
            let status = read_u32(payload, &mut pos)?;
            if pos != payload.len() {
                return Err(Iec61850Error::InvalidField("trailing bytes".into()));
            }
            Iec61850Message::ControlOperateResponse { request_id, status }
        }
        MSG_CONTROL_CANCEL_REQUEST => {
            let request_id = read_u32(payload, &mut pos)?;
            let object_ref = decode_string(payload, &mut pos)?;
            if pos != payload.len() {
                return Err(Iec61850Error::InvalidField("trailing bytes".into()));
            }
            Iec61850Message::ControlCancelRequest {
                request_id,
                object_ref,
            }
        }
        MSG_CONTROL_CANCEL_RESPONSE => {
            let request_id = read_u32(payload, &mut pos)?;
            let status = read_u32(payload, &mut pos)?;
            if pos != payload.len() {
                return Err(Iec61850Error::InvalidField("trailing bytes".into()));
            }
            Iec61850Message::ControlCancelResponse { request_id, status }
        }
        MSG_CONTROL_SELECT_OPERATE_REQUEST => {
            let request_id = read_u32(payload, &mut pos)?;
            let object_ref = decode_string(payload, &mut pos)?;
            let value = decode_value(payload, &mut pos)?;
            if pos != payload.len() {
                return Err(Iec61850Error::InvalidField("trailing bytes".into()));
            }
            Iec61850Message::ControlSelectOperateRequest {
                request_id,
                object_ref,
                value,
            }
        }
        MSG_CONTROL_SELECT_OPERATE_RESPONSE => {
            let request_id = read_u32(payload, &mut pos)?;
            let status = read_u32(payload, &mut pos)?;
            if pos != payload.len() {
                return Err(Iec61850Error::InvalidField("trailing bytes".into()));
            }
            Iec61850Message::ControlSelectOperateResponse { request_id, status }
        }
        MSG_CONTROL_ENHANCED_OPERATE_REQUEST => {
            let request_id = read_u32(payload, &mut pos)?;
            let object_ref = decode_string(payload, &mut pos)?;
            let value = decode_value(payload, &mut pos)?;
            let token_len = read_u32(payload, &mut pos)? as usize;
            if pos + token_len > payload.len() {
                return Err(Iec61850Error::BadLength {
                    declared: token_len,
                    available: payload.len() - pos,
                });
            }
            let token = payload[pos..pos + token_len].to_vec();
            pos += token_len;
            if pos != payload.len() {
                return Err(Iec61850Error::InvalidField("trailing bytes".into()));
            }
            Iec61850Message::ControlEnhancedOperateRequest {
                request_id,
                object_ref,
                value,
                token,
            }
        }
        MSG_CONTROL_ENHANCED_OPERATE_RESPONSE => {
            let request_id = read_u32(payload, &mut pos)?;
            let status = read_u32(payload, &mut pos)?;
            if pos != payload.len() {
                return Err(Iec61850Error::InvalidField("trailing bytes".into()));
            }
            Iec61850Message::ControlEnhancedOperateResponse { request_id, status }
        }
        other => return Err(Iec61850Error::BadMessageType(other)),
    };
    Ok(msg)
}

// ---- convenience helpers ----

pub fn encode_read_request(
    request_id: u32,
    object_refs: &[String],
) -> Result<Vec<u8>, Iec61850Error> {
    encode_message(&Iec61850Message::ReadRequest {
        request_id,
        object_refs: object_refs.to_vec(),
    })
}

pub fn decode_read_request(input: &[u8]) -> Result<(u32, Vec<String>), Iec61850Error> {
    match decode_message(input)? {
        Iec61850Message::ReadRequest {
            request_id,
            object_refs,
        } => Ok((request_id, object_refs)),
        _ => Err(Iec61850Error::InvalidField("not a read request".into())),
    }
}

pub fn encode_read_response(
    request_id: u32,
    results: &[Iec61850DataValue],
) -> Result<Vec<u8>, Iec61850Error> {
    encode_message(&Iec61850Message::ReadResponse {
        request_id,
        results: results.to_vec(),
    })
}

pub fn decode_read_response(input: &[u8]) -> Result<(u32, Vec<Iec61850DataValue>), Iec61850Error> {
    match decode_message(input)? {
        Iec61850Message::ReadResponse {
            request_id,
            results,
        } => Ok((request_id, results)),
        _ => Err(Iec61850Error::InvalidField("not a read response".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_read() {
        let msg = Iec61850Message::ReadRequest {
            request_id: 7,
            object_refs: vec!["IED1/LLN0.Mod.stVal".into()],
        };
        let frame = encode_message(&msg).unwrap();
        assert_eq!(decode_message(&frame).unwrap(), msg);
    }

    #[test]
    fn round_trip_control() {
        let msg = Iec61850Message::ControlSelectOperateRequest {
            request_id: 9,
            object_ref: "IED1/CSWI1.Pos".into(),
            value: Iec61850Value::Boolean(true),
        };
        let frame = encode_message(&msg).unwrap();
        assert_eq!(decode_message(&frame).unwrap(), msg);
    }

    #[test]
    fn malformed_refused() {
        assert!(decode_message(&[]).is_err());
        assert!(decode_message(b"garbage").is_err());
        let mut bad = encode_message(&Iec61850Message::ReadRequest {
            request_id: 1,
            object_refs: vec![],
        })
        .unwrap();
        bad[0] ^= 0xFF;
        assert!(decode_message(&bad).is_err());
    }

    #[test]
    fn no_panic_on_garbage() {
        for input in [
            b"".as_slice(),
            b"\x00",
            b"\x49\x45\x43\x36",
            b"\xff".repeat(64).as_slice(),
        ] {
            let _ = decode_message(input);
            let _ = Iec61850Error::Truncated.to_string();
        }
    }
}
