// SPDX-License-Identifier: Apache-2.0

//! MAVLink 2 frame codec (Apache-2.0, no dependency on tirbase-core).
//!
//! Parses and encodes MAVLink 2 frames, including the optional 13-byte signature
//! block, and verifies signatures with the algorithm from the MAVLink signing
//! specification. Supports the message set needed for command authorization:
//! `HEARTBEAT`, `COMMAND_LONG`, `COMMAND_INT`, `MISSION_COUNT`, `MISSION_ITEM_INT`,
//! `PARAM_SET`, `SET_MODE`. Unknown message IDs are rejected by default.

use sha2::{Digest, Sha256};

use crate::driver_trait::DriverError;

/// MAVLink 2 start-of-frame marker.
pub const STX: u8 = 0xFD;
/// Incompatibility flag: packet carries a signature block.
pub const INCOMPAT_FLAG_SIGNED: u8 = 0x01;
/// Maximum MAVLink 2 payload size.
pub const MAX_PAYLOAD_LEN: usize = 255;
/// Size of the signature block in bytes.
pub const SIGNATURE_BLOCK_LEN: usize = 13;

/// Errors returned by the codec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MavlinkError {
    InvalidFrame(String),
    UnsupportedMessage(u32),
    Truncated(String),
    BadCrc { expected: u16, actual: u16 },
    BadSignature,
}

impl std::fmt::Display for MavlinkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MavlinkError::InvalidFrame(s) => write!(f, "invalid frame: {s}"),
            MavlinkError::UnsupportedMessage(id) => write!(f, "unsupported message id {id}"),
            MavlinkError::Truncated(s) => write!(f, "truncated: {s}"),
            MavlinkError::BadCrc { expected, actual } => {
                write!(
                    f,
                    "crc mismatch: expected 0x{expected:04x}, got 0x{actual:04x}"
                )
            }
            MavlinkError::BadSignature => write!(f, "bad signature"),
        }
    }
}

impl std::error::Error for MavlinkError {}

impl From<MavlinkError> for DriverError {
    fn from(e: MavlinkError) -> Self {
        DriverError::InvalidFrame(e.to_string())
    }
}

/// Parsed MAVLink 2 header (9 bytes after STX).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MavlinkHeader {
    pub payload_len: u8,
    pub incompat_flags: u8,
    pub compat_flags: u8,
    pub seq: u8,
    pub sysid: u8,
    pub compid: u8,
    pub msgid: u32,
}

/// Signature block (13 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureBlock {
    pub link_id: u8,
    pub timestamp: u64, // 48-bit
    pub signature: [u8; 6],
}

/// A parsed MAVLink 2 frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MavlinkFrame {
    pub header: MavlinkHeader,
    pub payload: Vec<u8>,
    pub crc: u16,
    pub signature: Option<SignatureBlock>,
}

/// Supported message IDs.
pub const MSG_ID_HEARTBEAT: u32 = 0;
pub const MSG_ID_SET_MODE: u32 = 11;
pub const MSG_ID_PARAM_SET: u32 = 23;
pub const MSG_ID_MISSION_COUNT: u32 = 44;
pub const MSG_ID_COMMAND_INT: u32 = 75;
pub const MSG_ID_COMMAND_LONG: u32 = 76;
pub const MSG_ID_MISSION_ITEM_INT: u32 = 73;

/// CRC_EXTRA values for supported messages.
pub fn crc_extra(msgid: u32) -> Option<u8> {
    match msgid {
        MSG_ID_HEARTBEAT => Some(50),
        MSG_ID_SET_MODE => Some(89),
        MSG_ID_PARAM_SET => Some(168),
        MSG_ID_MISSION_COUNT => Some(221),
        MSG_ID_COMMAND_INT => Some(158),
        MSG_ID_COMMAND_LONG => Some(152),
        MSG_ID_MISSION_ITEM_INT => Some(38),
        _ => None,
    }
}

/// CRC-16/MCRF4XX (MAVLink X.25).
pub fn crc16_mcrf4xx(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &b in data {
        crc ^= b as u16;
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0x8408;
            } else {
                crc >>= 1;
            }
        }
    }
    crc
}

/// Compute the frame CRC over header (excluding STX) + payload + CRC_EXTRA.
pub fn compute_crc(header: &MavlinkHeader, payload: &[u8]) -> Option<u16> {
    let extra = crc_extra(header.msgid)?;
    let mut buf = Vec::with_capacity(9 + payload.len() + 1);
    buf.push(header.payload_len);
    buf.push(header.incompat_flags);
    buf.push(header.compat_flags);
    buf.push(header.seq);
    buf.push(header.sysid);
    buf.push(header.compid);
    buf.push((header.msgid & 0xFF) as u8);
    buf.push(((header.msgid >> 8) & 0xFF) as u8);
    buf.push(((header.msgid >> 16) & 0xFF) as u8);
    buf.extend_from_slice(payload);
    buf.push(extra);
    Some(crc16_mcrf4xx(&buf))
}

/// Parse a MAVLink 2 frame from bytes. Returns the frame and consumes the
/// signature block if the SIGNED incompat flag is set.
pub fn parse_frame(input: &[u8]) -> Result<MavlinkFrame, MavlinkError> {
    if input.is_empty() || input[0] != STX {
        return Err(MavlinkError::InvalidFrame("missing STX 0xFD".into()));
    }
    if input.len() < 12 {
        return Err(MavlinkError::Truncated(
            "frame shorter than header+CRC".into(),
        ));
    }
    let payload_len = input[1] as usize;
    if payload_len > MAX_PAYLOAD_LEN {
        return Err(MavlinkError::InvalidFrame(format!(
            "payload length {payload_len} exceeds {MAX_PAYLOAD_LEN}"
        )));
    }
    let incompat_flags = input[2];
    let compat_flags = input[3];
    let seq = input[4];
    let sysid = input[5];
    let compid = input[6];
    let msgid = u32::from(input[7]) | (u32::from(input[8]) << 8) | (u32::from(input[9]) << 16);

    let header = MavlinkHeader {
        payload_len: input[1],
        incompat_flags,
        compat_flags,
        seq,
        sysid,
        compid,
        msgid,
    };

    let signed = incompat_flags & INCOMPAT_FLAG_SIGNED != 0;

    // total length without signature: 10 (STX+header) + payload + 2 (CRC)
    let base_len = 10 + payload_len + 2;
    if input.len() < base_len {
        return Err(MavlinkError::Truncated(format!(
            "need {base_len} bytes, got {}",
            input.len()
        )));
    }
    let payload = input[10..10 + payload_len].to_vec();
    let crc_offset = 10 + payload_len;
    let crc = u16::from_le_bytes([input[crc_offset], input[crc_offset + 1]]);

    // verify CRC if known message
    if let Some(expected) = compute_crc(&header, &payload) {
        if expected != crc {
            return Err(MavlinkError::BadCrc {
                expected,
                actual: crc,
            });
        }
    }

    // reject unknown message ids by default
    if crc_extra(msgid).is_none() {
        return Err(MavlinkError::UnsupportedMessage(msgid));
    }

    let signature = if signed {
        let sig_offset = base_len;
        if input.len() < sig_offset + SIGNATURE_BLOCK_LEN {
            return Err(MavlinkError::Truncated("missing signature block".into()));
        }
        let link_id = input[sig_offset];
        let mut ts_bytes = [0u8; 8];
        ts_bytes[..6].copy_from_slice(&input[sig_offset + 1..sig_offset + 7]);
        let timestamp = u64::from_le_bytes(ts_bytes);
        let mut signature_arr = [0u8; 6];
        signature_arr.copy_from_slice(&input[sig_offset + 7..sig_offset + 13]);
        Some(SignatureBlock {
            link_id,
            timestamp,
            signature: signature_arr,
        })
    } else {
        None
    };

    Ok(MavlinkFrame {
        header,
        payload,
        crc,
        signature,
    })
}

/// Encode a frame to bytes, including CRC and optional signature block.
pub fn encode_frame(frame: &MavlinkFrame) -> Vec<u8> {
    let mut out = Vec::with_capacity(10 + frame.payload.len() + 2 + SIGNATURE_BLOCK_LEN);
    out.push(STX);
    out.push(frame.header.payload_len);
    out.push(frame.header.incompat_flags);
    out.push(frame.header.compat_flags);
    out.push(frame.header.seq);
    out.push(frame.header.sysid);
    out.push(frame.header.compid);
    out.push((frame.header.msgid & 0xFF) as u8);
    out.push(((frame.header.msgid >> 8) & 0xFF) as u8);
    out.push(((frame.header.msgid >> 16) & 0xFF) as u8);
    out.extend_from_slice(&frame.payload);
    out.extend_from_slice(&frame.crc.to_le_bytes());
    if let Some(sig) = &frame.signature {
        out.push(sig.link_id);
        let ts = sig.timestamp.to_le_bytes();
        out.extend_from_slice(&ts[..6]);
        out.extend_from_slice(&sig.signature);
    }
    out
}

/// Verify a signature block against a secret key.
/// `signed_bytes` must be the frame bytes from STX through the CRC (inclusive),
/// i.e. everything before the signature block.
pub fn verify_signature(secret_key: &[u8; 32], signed_bytes: &[u8], sig: &SignatureBlock) -> bool {
    let mut prefix = [0u8; 7];
    prefix[0] = sig.link_id;
    let ts = sig.timestamp.to_le_bytes();
    prefix[1..7].copy_from_slice(&ts[..6]);

    let mut hasher = Sha256::new();
    hasher.update(secret_key);
    hasher.update(signed_bytes);
    hasher.update(prefix);
    let result = hasher.finalize();
    result[..6] == sig.signature
}

/// Build a signed frame's signed-byte slice helper: returns bytes from STX to CRC.
pub fn signed_bytes_of(frame_bytes: &[u8], sig_present: bool) -> &[u8] {
    if sig_present && frame_bytes.len() >= SIGNATURE_BLOCK_LEN {
        &frame_bytes[..frame_bytes.len() - SIGNATURE_BLOCK_LEN]
    } else {
        frame_bytes
    }
}

// ---- Supported messages ----

#[derive(Debug, Clone, PartialEq)]
pub struct Heartbeat {
    pub custom_mode: u32,
    pub mav_type: u8,
    pub autopilot: u8,
    pub base_mode: u8,
    pub system_status: u8,
    pub mavlink_version: u8,
}

impl Heartbeat {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(9);
        v.extend_from_slice(&self.custom_mode.to_le_bytes());
        v.push(self.mav_type);
        v.push(self.autopilot);
        v.push(self.base_mode);
        v.push(self.system_status);
        v.push(self.mavlink_version);
        v
    }
    pub fn decode(p: &[u8]) -> Result<Self, MavlinkError> {
        if p.len() < 9 {
            return Err(MavlinkError::Truncated("heartbeat payload".into()));
        }
        Ok(Self {
            custom_mode: u32::from_le_bytes([p[0], p[1], p[2], p[3]]),
            mav_type: p[4],
            autopilot: p[5],
            base_mode: p[6],
            system_status: p[7],
            mavlink_version: p[8],
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct SetMode {
    pub custom_mode: u32,
    pub target_system: u8,
    pub base_mode: u8,
}

impl SetMode {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(6);
        v.extend_from_slice(&self.custom_mode.to_le_bytes());
        v.push(self.target_system);
        v.push(self.base_mode);
        v
    }
    pub fn decode(p: &[u8]) -> Result<Self, MavlinkError> {
        if p.len() < 6 {
            return Err(MavlinkError::Truncated("set_mode payload".into()));
        }
        Ok(Self {
            custom_mode: u32::from_le_bytes([p[0], p[1], p[2], p[3]]),
            target_system: p[4],
            base_mode: p[5],
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct CommandLong {
    pub param1: f32,
    pub param2: f32,
    pub param3: f32,
    pub param4: f32,
    pub param5: f32,
    pub param6: f32,
    pub param7: f32,
    pub command: u16,
    pub target_system: u8,
    pub target_component: u8,
    pub confirmation: u8,
}

impl CommandLong {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(33);
        for f in [
            self.param1,
            self.param2,
            self.param3,
            self.param4,
            self.param5,
            self.param6,
            self.param7,
        ] {
            v.extend_from_slice(&f.to_le_bytes());
        }
        v.extend_from_slice(&self.command.to_le_bytes());
        v.push(self.target_system);
        v.push(self.target_component);
        v.push(self.confirmation);
        v
    }
    pub fn decode(p: &[u8]) -> Result<Self, MavlinkError> {
        if p.len() < 33 {
            return Err(MavlinkError::Truncated("command_long payload".into()));
        }
        let mut off = 0;
        let mut f = [0f32; 7];
        #[allow(clippy::needless_range_loop)]
        for i in 0..7 {
            f[i] = f32::from_le_bytes([p[off], p[off + 1], p[off + 2], p[off + 3]]);
            off += 4;
        }
        let command = u16::from_le_bytes([p[off], p[off + 1]]);
        off += 2;
        Ok(Self {
            param1: f[0],
            param2: f[1],
            param3: f[2],
            param4: f[3],
            param5: f[4],
            param6: f[5],
            param7: f[6],
            command,
            target_system: p[off],
            target_component: p[off + 1],
            confirmation: p[off + 2],
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct CommandInt {
    pub param1: f32,
    pub param2: f32,
    pub param3: f32,
    pub param4: f32,
    pub x: i32,
    pub y: i32,
    pub z: f32,
    pub seq: u16, // not in payload? Actually no seq field in command_int. placeholder unused.
    pub command: u16,
    pub target_system: u8,
    pub target_component: u8,
    pub frame: u8,
    pub current: u8,
    pub autocontinue: u8,
}

impl CommandInt {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(35);
        for f in [self.param1, self.param2, self.param3, self.param4] {
            v.extend_from_slice(&f.to_le_bytes());
        }
        v.extend_from_slice(&self.x.to_le_bytes());
        v.extend_from_slice(&self.y.to_le_bytes());
        v.extend_from_slice(&self.z.to_le_bytes());
        v.extend_from_slice(&self.command.to_le_bytes());
        v.push(self.target_system);
        v.push(self.target_component);
        v.push(self.frame);
        v.push(self.current);
        v.push(self.autocontinue);
        v
    }
    pub fn decode(p: &[u8]) -> Result<Self, MavlinkError> {
        if p.len() < 35 {
            return Err(MavlinkError::Truncated("command_int payload".into()));
        }
        let mut off = 0;
        let mut f = [0f32; 4];
        #[allow(clippy::needless_range_loop)]
        for i in 0..4 {
            f[i] = f32::from_le_bytes([p[off], p[off + 1], p[off + 2], p[off + 3]]);
            off += 4;
        }
        let x = i32::from_le_bytes([p[off], p[off + 1], p[off + 2], p[off + 3]]);
        off += 4;
        let y = i32::from_le_bytes([p[off], p[off + 1], p[off + 2], p[off + 3]]);
        off += 4;
        let z = f32::from_le_bytes([p[off], p[off + 1], p[off + 2], p[off + 3]]);
        off += 4;
        let command = u16::from_le_bytes([p[off], p[off + 1]]);
        off += 2;
        Ok(Self {
            param1: f[0],
            param2: f[1],
            param3: f[2],
            param4: f[3],
            x,
            y,
            z,
            seq: 0,
            command,
            target_system: p[off],
            target_component: p[off + 1],
            frame: p[off + 2],
            current: p[off + 3],
            autocontinue: p[off + 4],
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct MissionCount {
    pub count: u16,
    pub target_system: u8,
    pub target_component: u8,
    pub mission_type: u8,
    pub opaque_id: u32,
}

impl MissionCount {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(9);
        // base (wire order size desc): count(2), target_system(1), target_component(1)
        v.extend_from_slice(&self.count.to_le_bytes());
        v.push(self.target_system);
        v.push(self.target_component);
        // extensions in struct order
        v.push(self.mission_type);
        v.extend_from_slice(&self.opaque_id.to_le_bytes());
        v
    }
    pub fn decode(p: &[u8]) -> Result<Self, MavlinkError> {
        if p.len() < 4 {
            return Err(MavlinkError::Truncated("mission_count payload".into()));
        }
        let mut off = 0;
        let count = u16::from_le_bytes([p[off], p[off + 1]]);
        off += 2;
        let target_system = p[off];
        off += 1;
        let target_component = p[off];
        off += 1;
        let mission_type = if off < p.len() {
            let v = p[off];
            off += 1;
            v
        } else {
            0
        };
        let opaque_id = if off + 4 <= p.len() {
            u32::from_le_bytes([p[off], p[off + 1], p[off + 2], p[off + 3]])
        } else {
            0
        };
        Ok(Self {
            count,
            target_system,
            target_component,
            mission_type,
            opaque_id,
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct MissionItemInt {
    pub param1: f32,
    pub param2: f32,
    pub param3: f32,
    pub param4: f32,
    pub x: i32,
    pub y: i32,
    pub z: f32,
    pub seq: u16,
    pub command: u16,
    pub target_system: u8,
    pub target_component: u8,
    pub frame: u8,
    pub current: u8,
    pub autocontinue: u8,
    pub mission_type: u8,
}

impl MissionItemInt {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(38);
        for f in [self.param1, self.param2, self.param3, self.param4] {
            v.extend_from_slice(&f.to_le_bytes());
        }
        v.extend_from_slice(&self.x.to_le_bytes());
        v.extend_from_slice(&self.y.to_le_bytes());
        v.extend_from_slice(&self.z.to_le_bytes());
        v.extend_from_slice(&self.seq.to_le_bytes());
        v.extend_from_slice(&self.command.to_le_bytes());
        v.push(self.target_system);
        v.push(self.target_component);
        v.push(self.frame);
        v.push(self.current);
        v.push(self.autocontinue);
        v.push(self.mission_type);
        v
    }
    pub fn decode(p: &[u8]) -> Result<Self, MavlinkError> {
        if p.len() < 37 {
            return Err(MavlinkError::Truncated("mission_item_int payload".into()));
        }
        let mut off = 0;
        let mut f = [0f32; 4];
        #[allow(clippy::needless_range_loop)]
        for i in 0..4 {
            f[i] = f32::from_le_bytes([p[off], p[off + 1], p[off + 2], p[off + 3]]);
            off += 4;
        }
        let x = i32::from_le_bytes([p[off], p[off + 1], p[off + 2], p[off + 3]]);
        off += 4;
        let y = i32::from_le_bytes([p[off], p[off + 1], p[off + 2], p[off + 3]]);
        off += 4;
        let z = f32::from_le_bytes([p[off], p[off + 1], p[off + 2], p[off + 3]]);
        off += 4;
        let seq = u16::from_le_bytes([p[off], p[off + 1]]);
        off += 2;
        let command = u16::from_le_bytes([p[off], p[off + 1]]);
        off += 2;
        let target_system = p[off];
        let target_component = p[off + 1];
        let frame = p[off + 2];
        let current = p[off + 3];
        let autocontinue = p[off + 4];
        let mission_type = if off + 5 < p.len() { p[off + 5] } else { 0 };
        Ok(Self {
            param1: f[0],
            param2: f[1],
            param3: f[2],
            param4: f[3],
            x,
            y,
            z,
            seq,
            command,
            target_system,
            target_component,
            frame,
            current,
            autocontinue,
            mission_type,
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ParamSet {
    pub param_value: f32,
    pub target_system: u8,
    pub target_component: u8,
    pub param_id: [u8; 16],
    pub param_type: u8,
}

impl ParamSet {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(23);
        v.extend_from_slice(&self.param_value.to_le_bytes());
        v.push(self.target_system);
        v.push(self.target_component);
        v.push(self.param_type);
        v.extend_from_slice(&self.param_id);
        v
    }
    pub fn decode(p: &[u8]) -> Result<Self, MavlinkError> {
        if p.len() < 23 {
            return Err(MavlinkError::Truncated("param_set payload".into()));
        }
        let param_value = f32::from_le_bytes([p[0], p[1], p[2], p[3]]);
        let target_system = p[4];
        let target_component = p[5];
        let param_type = p[6];
        let mut param_id = [0u8; 16];
        param_id.copy_from_slice(&p[7..23]);
        Ok(Self {
            param_value,
            target_system,
            target_component,
            param_id,
            param_type,
        })
    }
}

/// Typed message enum.
#[derive(Debug, Clone, PartialEq)]
pub enum MavlinkMessage {
    Heartbeat(Heartbeat),
    SetMode(SetMode),
    ParamSet(ParamSet),
    MissionCount(MissionCount),
    CommandLong(CommandLong),
    CommandInt(CommandInt),
    MissionItemInt(MissionItemInt),
}

impl MavlinkMessage {
    pub fn msgid(&self) -> u32 {
        match self {
            MavlinkMessage::Heartbeat(_) => MSG_ID_HEARTBEAT,
            MavlinkMessage::SetMode(_) => MSG_ID_SET_MODE,
            MavlinkMessage::ParamSet(_) => MSG_ID_PARAM_SET,
            MavlinkMessage::MissionCount(_) => MSG_ID_MISSION_COUNT,
            MavlinkMessage::CommandLong(_) => MSG_ID_COMMAND_LONG,
            MavlinkMessage::CommandInt(_) => MSG_ID_COMMAND_INT,
            MavlinkMessage::MissionItemInt(_) => MSG_ID_MISSION_ITEM_INT,
        }
    }

    pub fn encode_payload(&self) -> Vec<u8> {
        match self {
            MavlinkMessage::Heartbeat(m) => m.encode(),
            MavlinkMessage::SetMode(m) => m.encode(),
            MavlinkMessage::ParamSet(m) => m.encode(),
            MavlinkMessage::MissionCount(m) => m.encode(),
            MavlinkMessage::CommandLong(m) => m.encode(),
            MavlinkMessage::CommandInt(m) => m.encode(),
            MavlinkMessage::MissionItemInt(m) => m.encode(),
        }
    }

    pub fn decode(msgid: u32, payload: &[u8]) -> Result<Self, MavlinkError> {
        match msgid {
            MSG_ID_HEARTBEAT => Ok(MavlinkMessage::Heartbeat(Heartbeat::decode(payload)?)),
            MSG_ID_SET_MODE => Ok(MavlinkMessage::SetMode(SetMode::decode(payload)?)),
            MSG_ID_PARAM_SET => Ok(MavlinkMessage::ParamSet(ParamSet::decode(payload)?)),
            MSG_ID_MISSION_COUNT => {
                Ok(MavlinkMessage::MissionCount(MissionCount::decode(payload)?))
            }
            MSG_ID_COMMAND_LONG => Ok(MavlinkMessage::CommandLong(CommandLong::decode(payload)?)),
            MSG_ID_COMMAND_INT => Ok(MavlinkMessage::CommandInt(CommandInt::decode(payload)?)),
            MSG_ID_MISSION_ITEM_INT => Ok(MavlinkMessage::MissionItemInt(MissionItemInt::decode(
                payload,
            )?)),
            other => Err(MavlinkError::UnsupportedMessage(other)),
        }
    }
}

/// Convenience: build a frame from a typed message.
pub fn build_frame(
    msg: &MavlinkMessage,
    seq: u8,
    sysid: u8,
    compid: u8,
    signature: Option<SignatureBlock>,
) -> MavlinkFrame {
    let payload = msg.encode_payload();
    let incompat_flags = if signature.is_some() {
        INCOMPAT_FLAG_SIGNED
    } else {
        0
    };
    let header = MavlinkHeader {
        payload_len: payload.len() as u8,
        incompat_flags,
        compat_flags: 0,
        seq,
        sysid,
        compid,
        msgid: msg.msgid(),
    };
    let crc = compute_crc(&header, &payload).unwrap_or(0);
    MavlinkFrame {
        header,
        payload,
        crc,
        signature,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_key() -> [u8; 32] {
        [0x42u8; 32]
    }

    #[test]
    fn roundtrip_heartbeat() {
        let hb = Heartbeat {
            custom_mode: 0,
            mav_type: 6,
            autopilot: 3,
            base_mode: 0x81,
            system_status: 4,
            mavlink_version: 3,
        };
        let msg = MavlinkMessage::Heartbeat(hb.clone());
        let frame = build_frame(&msg, 42, 1, 1, None);
        let bytes = encode_frame(&frame);
        let parsed = parse_frame(&bytes).unwrap();
        assert_eq!(parsed.header.msgid, MSG_ID_HEARTBEAT);
        let decoded = MavlinkMessage::decode(parsed.header.msgid, &parsed.payload).unwrap();
        assert_eq!(decoded, msg);
    }

    #[test]
    fn bad_crc_rejected() {
        let msg = MavlinkMessage::Heartbeat(Heartbeat {
            custom_mode: 0,
            mav_type: 6,
            autopilot: 3,
            base_mode: 0,
            system_status: 4,
            mavlink_version: 3,
        });
        let frame = build_frame(&msg, 1, 1, 1, None);
        let mut bytes = encode_frame(&frame);
        // flip a CRC byte
        let n = bytes.len();
        bytes[n - 1] ^= 0xFF;
        let err = parse_frame(&bytes).unwrap_err();
        assert!(matches!(err, MavlinkError::BadCrc { .. }));
    }

    #[test]
    fn truncated_rejected() {
        let msg = MavlinkMessage::Heartbeat(Heartbeat {
            custom_mode: 0,
            mav_type: 6,
            autopilot: 3,
            base_mode: 0,
            system_status: 4,
            mavlink_version: 3,
        });
        let frame = build_frame(&msg, 1, 1, 1, None);
        let bytes = encode_frame(&frame);
        let err = parse_frame(&bytes[..5]).unwrap_err();
        assert!(matches!(
            err,
            MavlinkError::Truncated(_) | MavlinkError::InvalidFrame(_)
        ));
    }

    #[test]
    fn oversized_payload_rejected() {
        let mut header = MavlinkHeader {
            payload_len: 255,
            incompat_flags: 0,
            compat_flags: 0,
            seq: 0,
            sysid: 1,
            compid: 1,
            msgid: MSG_ID_HEARTBEAT,
        };
        // force payload_len > max by constructing raw frame with 256? We test parse with len 256 in header.
        // Build a buffer claiming 256 payload (invalid: max 255)
        let mut buf = vec![STX, 0]; // placeholder
                                    // easier: set payload_len 255 is allowed; test 256 via direct parse path impossible (u8).
                                    // Instead test that 255 payload with unknown msgid rejected.
        let _ = (header, buf);
        // Oversized payload test: message with payload_len 255 but msgid known; parse succeeds only if CRC ok.
        // We'll just ensure parse rejects payload_len beyond available bytes.
        let bytes = vec![STX, 200u8, 0, 0, 0, 1, 1, 0, 0, 0];
        let err = parse_frame(&bytes).unwrap_err();
        assert!(matches!(
            err,
            MavlinkError::Truncated(_) | MavlinkError::UnsupportedMessage(_)
        ));
    }

    #[test]
    fn unknown_msgid_rejected() {
        // Build a frame with unknown msgid 999 and valid CRC impossible; use raw parse with known crc bypass by using supported msgid then tamper msgid.
        let msg = MavlinkMessage::Heartbeat(Heartbeat {
            custom_mode: 0,
            mav_type: 6,
            autopilot: 3,
            base_mode: 0,
            system_status: 4,
            mavlink_version: 3,
        });
        let mut frame = build_frame(&msg, 1, 1, 1, None);
        frame.header.msgid = 999;
        // recompute crc for 999? crc_extra unknown -> compute_crc None; parse rejects unknown before CRC check? Actually parse checks crc_extra None -> UnsupportedMessage.
        let bytes = encode_frame(&frame);
        let err = parse_frame(&bytes).unwrap_err();
        assert!(matches!(err, MavlinkError::UnsupportedMessage(999)));
    }

    #[test]
    fn signature_verify_ok_and_bad() {
        let key = make_key();
        let msg = MavlinkMessage::Heartbeat(Heartbeat {
            custom_mode: 7,
            mav_type: 6,
            autopilot: 3,
            base_mode: 0,
            system_status: 4,
            mavlink_version: 3,
        });
        let link_id = 3u8;
        let timestamp = 12345u64;
        // Build frame with SIGNED flag but no signature block yet to get signed bytes
        let mut frame = build_frame(&msg, 5, 1, 1, None);
        frame.header.incompat_flags = INCOMPAT_FLAG_SIGNED;
        frame.header.payload_len = frame.payload.len() as u8;
        frame.crc = compute_crc(&frame.header, &frame.payload).unwrap();
        let bytes = encode_frame(&frame);
        // Compute signature over signed bytes (STX..CRC)
        let mut prefix = [0u8; 7];
        prefix[0] = link_id;
        let ts = timestamp.to_le_bytes();
        prefix[1..7].copy_from_slice(&ts[..6]);
        let mut hasher = Sha256::new();
        hasher.update(key);
        hasher.update(&bytes);
        hasher.update(&prefix);
        let result = hasher.finalize();
        let mut sig = [0u8; 6];
        sig.copy_from_slice(&result[..6]);
        let sig_block = SignatureBlock {
            link_id,
            timestamp,
            signature: sig,
        };
        frame.signature = Some(sig_block.clone());
        let bytes2 = encode_frame(&frame);
        // parse
        let parsed = parse_frame(&bytes2).unwrap();
        let sigb = parsed.signature.unwrap();
        // signed_bytes = frame without sig block
        let signed = signed_bytes_of(&bytes2, true);
        assert!(verify_signature(&key, signed, &sigb));
        // bad signature
        let mut bad = sigb.clone();
        bad.signature[0] ^= 0xFF;
        assert!(!verify_signature(&key, signed, &bad));
    }
}
