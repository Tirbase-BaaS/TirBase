// SPDX-License-Identifier: Apache-2.0

//! Pure IEC 60870-5-104 codec (subset).
//!
//! IEC 60870-5-104 (IEC 104) is a telecontrol protocol for electric power
//! systems. This module encodes and decodes a minimal binary framing for the
//! subset listed in `docs/design-notes/iec-60870-5-104-driver.md`: APDU
//! (I/S/U format), ASDU headers, and the information objects needed for single
//! commands, double commands, and setpoint commands, plus basic read-only
//! observation (single point, double point, measured values, interrogation).
//! It performs no I/O and has no dependency on `tirbase-core`.
//!
//! UNVERIFIED: every protocol detail here (APDU control fields, ASDU type
//! identification numbers, variable structure qualifier, cause of transmission,
//! address sizes and endianness, information object layouts) must be confirmed
//! against IEC 60870-5-104 before claiming wire compatibility with a real
//! controlled station. The framing is a self-consistent, documented subset used
//! by the in-repo driver and simulator.

use core::fmt;

use crate::driver_trait::DriverError;

/// APDU start byte.
pub const IEC104_START: u8 = 0x68;

/// ASDU type identification numbers (subset, UNVERIFIED exact values).
pub const TI_SINGLE_POINT: u8 = 1;
pub const TI_DOUBLE_POINT: u8 = 3;
pub const TI_MEASURED_NORMALIZED: u8 = 9;
pub const TI_MEASURED_SCALED: u8 = 11;
pub const TI_SINGLE_COMMAND: u8 = 45;
pub const TI_DOUBLE_COMMAND: u8 = 46;
pub const TI_SETPOINT_NORMALIZED: u8 = 48;
pub const TI_SETPOINT_SCALED: u8 = 49;
pub const TI_SETPOINT_FLOAT: u8 = 50;
pub const TI_INTERROGATION: u8 = 100;

/// U-format control field codes (subset).
pub const U_STARTDT_ACT: u8 = 0x07;
pub const U_STARTDT_CON: u8 = 0x0B;
pub const U_STOPDT_ACT: u8 = 0x13;
pub const U_STOPDT_CON: u8 = 0x23;
pub const U_TESTFR_ACT: u8 = 0x43;
pub const U_TESTFR_CON: u8 = 0x83;

/// Errors returned by the IEC 104 codec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Iec104Error {
    Truncated,
    BadStart,
    BadLength { declared: usize, available: usize },
    BadFormat,
    BadTypeId(u8),
    InvalidField(String),
    BadUtf8,
}

impl fmt::Display for Iec104Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => write!(f, "iec104 frame truncated"),
            Self::BadStart => write!(f, "iec104 bad start byte"),
            Self::BadLength { declared, available } => {
                write!(f, "iec104 bad length {declared} > {available}")
            }
            Self::BadFormat => write!(f, "iec104 bad apdu format"),
            Self::BadTypeId(t) => write!(f, "iec104 unknown type id {t}"),
            Self::InvalidField(s) => write!(f, "iec104 invalid field: {s}"),
            Self::BadUtf8 => write!(f, "iec104 invalid utf-8"),
        }
    }
}

impl std::error::Error for Iec104Error {}

impl From<Iec104Error> for DriverError {
    fn from(e: Iec104Error) -> Self {
        DriverError::InvalidFrame(e.to_string())
    }
}

/// A single command on/off state with select/execute qualifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SingleCommand {
    pub state: bool,
    pub select: bool,
    pub qualifier: u8,
}

/// A double command state (0..=3) with select/execute qualifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoubleCommand {
    pub state: u8,
    pub select: bool,
    pub qualifier: u8,
}

/// Setpoint value variants.
#[derive(Debug, Clone, PartialEq)]
pub enum SetpointValue {
    Normalized(i16),
    Scaled(i16),
    Float(f32),
}

/// A setpoint command with select/execute qualifier.
#[derive(Debug, Clone, PartialEq)]
pub struct SetpointCommand {
    pub value: SetpointValue,
    pub select: bool,
    pub qualifier: u8,
}

/// Read-only information object values.
#[derive(Debug, Clone, PartialEq)]
pub enum ReadOnlyValue {
    SinglePoint { value: bool, quality: u8 },
    DoublePoint { value: u8, quality: u8 },
    MeasuredNormalized { value: i16, quality: u8 },
    MeasuredScaled { value: i16, quality: u8 },
    Interrogation { qoi: u8 },
}

/// A value carried by an information object.
#[derive(Debug, Clone, PartialEq)]
pub enum Iec104Value {
    SingleCommand(SingleCommand),
    DoubleCommand(DoubleCommand),
    Setpoint(SetpointCommand),
    ReadOnly(ReadOnlyValue),
}

/// An IEC 104 information object.
#[derive(Debug, Clone, PartialEq)]
pub struct Iec104InformationObject {
    pub address: u32,
    pub value: Iec104Value,
}

/// An IEC 104 ASDU.
#[derive(Debug, Clone, PartialEq)]
pub struct Iec104Asdu {
    pub type_id: u8,
    pub vsq: u8,
    pub cause: u8,
    pub originator: u8,
    pub common_address: u16,
    pub objects: Vec<Iec104InformationObject>,
}

/// An IEC 104 APDU.
#[derive(Debug, Clone, PartialEq)]
pub enum Iec104Apdu {
    I {
        send_seq: u16,
        recv_seq: u16,
        asdu: Option<Iec104Asdu>,
    },
    S {
        recv_seq: u16,
    },
    U {
        control: u8,
    },
}

// ---- helpers ----

fn write_u16_le(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn read_u16_le(input: &[u8], pos: &mut usize) -> Result<u16, Iec104Error> {
    if *pos + 2 > input.len() {
        return Err(Iec104Error::Truncated);
    }
    let v = u16::from_le_bytes([input[*pos], input[*pos + 1]]);
    *pos += 2;
    Ok(v)
}

fn write_u24_le(out: &mut Vec<u8>, v: u32) {
    out.push((v & 0xFF) as u8);
    out.push(((v >> 8) & 0xFF) as u8);
    out.push(((v >> 16) & 0xFF) as u8);
}

fn read_u24_le(input: &[u8], pos: &mut usize) -> Result<u32, Iec104Error> {
    if *pos + 3 > input.len() {
        return Err(Iec104Error::Truncated);
    }
    let v = u32::from(input[*pos])
        | (u32::from(input[*pos + 1]) << 8)
        | (u32::from(input[*pos + 2]) << 16);
    *pos += 3;
    Ok(v)
}

fn seq_to_wire(seq: u16) -> u16 {
    (seq & 0x7FFF) << 1
}

fn wire_to_seq(wire: u16) -> u16 {
    (wire >> 1) & 0x7FFF
}

// ---- value encode/decode ----

fn encode_sco(cmd: &SingleCommand) -> u8 {
    let mut b = if cmd.state { 0x01 } else { 0x00 };
    if cmd.select {
        b |= 0x80;
    }
    b |= cmd.qualifier & 0x7E;
    b
}

fn decode_sco(b: u8) -> SingleCommand {
    SingleCommand {
        state: (b & 0x01) != 0,
        select: (b & 0x80) != 0,
        qualifier: b & 0x7E,
    }
}

fn encode_dco(cmd: &DoubleCommand) -> u8 {
    let mut b = cmd.state & 0x03;
    if cmd.select {
        b |= 0x80;
    }
    b |= cmd.qualifier & 0x7C;
    b
}

fn decode_dco(b: u8) -> DoubleCommand {
    DoubleCommand {
        state: b & 0x03,
        select: (b & 0x80) != 0,
        qualifier: b & 0x7C,
    }
}

fn encode_value(out: &mut Vec<u8>, type_id: u8, value: &Iec104Value) -> Result<(), Iec104Error> {
    match (type_id, value) {
        (TI_SINGLE_COMMAND, Iec104Value::SingleCommand(cmd)) => {
            out.push(encode_sco(cmd));
            Ok(())
        }
        (TI_DOUBLE_COMMAND, Iec104Value::DoubleCommand(cmd)) => {
            out.push(encode_dco(cmd));
            Ok(())
        }
        (TI_SETPOINT_NORMALIZED, Iec104Value::Setpoint(cmd)) => {
            match &cmd.value {
                SetpointValue::Normalized(v) => {
                    out.extend_from_slice(&v.to_le_bytes());
                    let mut qos = cmd.qualifier & 0x7F;
                    if cmd.select {
                        qos |= 0x80;
                    }
                    out.push(qos);
                    Ok(())
                }
                _ => Err(Iec104Error::InvalidField("expected normalized setpoint".into())),
            }
        }
        (TI_SETPOINT_SCALED, Iec104Value::Setpoint(cmd)) => {
            match &cmd.value {
                SetpointValue::Scaled(v) => {
                    out.extend_from_slice(&v.to_le_bytes());
                    let mut qos = cmd.qualifier & 0x7F;
                    if cmd.select {
                        qos |= 0x80;
                    }
                    out.push(qos);
                    Ok(())
                }
                _ => Err(Iec104Error::InvalidField("expected scaled setpoint".into())),
            }
        }
        (TI_SETPOINT_FLOAT, Iec104Value::Setpoint(cmd)) => {
            match &cmd.value {
                SetpointValue::Float(v) => {
                    out.extend_from_slice(&v.to_le_bytes());
                    let mut qos = cmd.qualifier & 0x7F;
                    if cmd.select {
                        qos |= 0x80;
                    }
                    out.push(qos);
                    Ok(())
                }
                _ => Err(Iec104Error::InvalidField("expected float setpoint".into())),
            }
        }
        (TI_SINGLE_POINT, Iec104Value::ReadOnly(ReadOnlyValue::SinglePoint { value, quality })) => {
            let mut b = if *value { 0x01 } else { 0x00 };
            b |= quality & 0xFE;
            out.push(b);
            Ok(())
        }
        (TI_DOUBLE_POINT, Iec104Value::ReadOnly(ReadOnlyValue::DoublePoint { value, quality })) => {
            let mut b = *value & 0x03;
            b |= quality & 0xFC;
            out.push(b);
            Ok(())
        }
        (TI_MEASURED_NORMALIZED, Iec104Value::ReadOnly(ReadOnlyValue::MeasuredNormalized { value, quality })) => {
            out.extend_from_slice(&value.to_le_bytes());
            out.push(*quality);
            Ok(())
        }
        (TI_MEASURED_SCALED, Iec104Value::ReadOnly(ReadOnlyValue::MeasuredScaled { value, quality })) => {
            out.extend_from_slice(&value.to_le_bytes());
            out.push(*quality);
            Ok(())
        }
        (TI_INTERROGATION, Iec104Value::ReadOnly(ReadOnlyValue::Interrogation { qoi })) => {
            out.push(*qoi);
            Ok(())
        }
        (ti, _) => Err(Iec104Error::BadTypeId(ti)),
    }
}

fn decode_value(type_id: u8, input: &[u8], pos: &mut usize) -> Result<Iec104Value, Iec104Error> {
    match type_id {
        TI_SINGLE_COMMAND => {
            if *pos >= input.len() {
                return Err(Iec104Error::Truncated);
            }
            let b = input[*pos];
            *pos += 1;
            Ok(Iec104Value::SingleCommand(decode_sco(b)))
        }
        TI_DOUBLE_COMMAND => {
            if *pos >= input.len() {
                return Err(Iec104Error::Truncated);
            }
            let b = input[*pos];
            *pos += 1;
            Ok(Iec104Value::DoubleCommand(decode_dco(b)))
        }
        TI_SETPOINT_NORMALIZED => {
            if *pos + 3 > input.len() {
                return Err(Iec104Error::Truncated);
            }
            let v = i16::from_le_bytes([input[*pos], input[*pos + 1]]);
            *pos += 2;
            let qos = input[*pos];
            *pos += 1;
            Ok(Iec104Value::Setpoint(SetpointCommand {
                value: SetpointValue::Normalized(v),
                select: (qos & 0x80) != 0,
                qualifier: qos & 0x7F,
            }))
        }
        TI_SETPOINT_SCALED => {
            if *pos + 3 > input.len() {
                return Err(Iec104Error::Truncated);
            }
            let v = i16::from_le_bytes([input[*pos], input[*pos + 1]]);
            *pos += 2;
            let qos = input[*pos];
            *pos += 1;
            Ok(Iec104Value::Setpoint(SetpointCommand {
                value: SetpointValue::Scaled(v),
                select: (qos & 0x80) != 0,
                qualifier: qos & 0x7F,
            }))
        }
        TI_SETPOINT_FLOAT => {
            if *pos + 5 > input.len() {
                return Err(Iec104Error::Truncated);
            }
            let mut bytes = [0u8; 4];
            bytes.copy_from_slice(&input[*pos..*pos + 4]);
            *pos += 4;
            let v = f32::from_le_bytes(bytes);
            let qos = input[*pos];
            *pos += 1;
            Ok(Iec104Value::Setpoint(SetpointCommand {
                value: SetpointValue::Float(v),
                select: (qos & 0x80) != 0,
                qualifier: qos & 0x7F,
            }))
        }
        TI_SINGLE_POINT => {
            if *pos >= input.len() {
                return Err(Iec104Error::Truncated);
            }
            let b = input[*pos];
            *pos += 1;
            Ok(Iec104Value::ReadOnly(ReadOnlyValue::SinglePoint {
                value: (b & 0x01) != 0,
                quality: b & 0xFE,
            }))
        }
        TI_DOUBLE_POINT => {
            if *pos >= input.len() {
                return Err(Iec104Error::Truncated);
            }
            let b = input[*pos];
            *pos += 1;
            Ok(Iec104Value::ReadOnly(ReadOnlyValue::DoublePoint {
                value: b & 0x03,
                quality: b & 0xFC,
            }))
        }
        TI_MEASURED_NORMALIZED => {
            if *pos + 3 > input.len() {
                return Err(Iec104Error::Truncated);
            }
            let v = i16::from_le_bytes([input[*pos], input[*pos + 1]]);
            *pos += 2;
            let q = input[*pos];
            *pos += 1;
            Ok(Iec104Value::ReadOnly(ReadOnlyValue::MeasuredNormalized {
                value: v,
                quality: q,
            }))
        }
        TI_MEASURED_SCALED => {
            if *pos + 3 > input.len() {
                return Err(Iec104Error::Truncated);
            }
            let v = i16::from_le_bytes([input[*pos], input[*pos + 1]]);
            *pos += 2;
            let q = input[*pos];
            *pos += 1;
            Ok(Iec104Value::ReadOnly(ReadOnlyValue::MeasuredScaled {
                value: v,
                quality: q,
            }))
        }
        TI_INTERROGATION => {
            if *pos >= input.len() {
                return Err(Iec104Error::Truncated);
            }
            let qoi = input[*pos];
            *pos += 1;
            Ok(Iec104Value::ReadOnly(ReadOnlyValue::Interrogation { qoi }))
        }
        other => Err(Iec104Error::BadTypeId(other)),
    }
}

// ---- ASDU encode/decode ----

pub fn encode_asdu(asdu: &Iec104Asdu) -> Result<Vec<u8>, Iec104Error> {
    let mut out = Vec::new();
    out.push(asdu.type_id);
    let sq: u8 = if asdu.objects.len() > 1 { 0 } else { 0 }; // addressed objects
    let count = asdu.objects.len().min(127) as u8;
    out.push(sq | count);
    out.push(asdu.cause);
    out.push(asdu.originator);
    write_u16_le(&mut out, asdu.common_address);
    for obj in &asdu.objects {
        write_u24_le(&mut out, obj.address);
        encode_value(&mut out, asdu.type_id, &obj.value)?;
    }
    Ok(out)
}

pub fn decode_asdu(input: &[u8]) -> Result<Iec104Asdu, Iec104Error> {
    if input.len() < 6 {
        return Err(Iec104Error::Truncated);
    }
    let type_id = input[0];
    let vsq = input[1];
    let cause = input[2];
    let originator = input[3];
    let common_address = u16::from_le_bytes([input[4], input[5]]);
    let count = (vsq & 0x7F) as usize;
    let _sq = (vsq & 0x80) != 0;
    let mut pos = 6usize;
    let mut objects = Vec::with_capacity(count);
    for _ in 0..count {
        let address = read_u24_le(input, &mut pos)?;
        let value = decode_value(type_id, input, &mut pos)?;
        objects.push(Iec104InformationObject { address, value });
    }
    if pos != input.len() {
        return Err(Iec104Error::InvalidField("trailing bytes in asdu".into()));
    }
    Ok(Iec104Asdu {
        type_id,
        vsq,
        cause,
        originator,
        common_address,
        objects,
    })
}

// ---- APDU encode/decode ----

pub fn encode_apdu(apdu: &Iec104Apdu) -> Result<Vec<u8>, Iec104Error> {
    match apdu {
        Iec104Apdu::I {
            send_seq,
            recv_seq,
            asdu,
        } => {
            let asdu_bytes = match asdu {
                Some(a) => encode_asdu(a)?,
                None => Vec::new(),
            };
            let len = 4 + asdu_bytes.len();
            if len > 253 {
                return Err(Iec104Error::BadLength {
                    declared: len,
                    available: 253,
                });
            }
            let mut out = Vec::with_capacity(2 + len);
            out.push(IEC104_START);
            out.push(len as u8);
            let sw = seq_to_wire(*send_seq);
            let rw = seq_to_wire(*recv_seq);
            out.extend_from_slice(&sw.to_le_bytes());
            out.extend_from_slice(&rw.to_le_bytes());
            out.extend_from_slice(&asdu_bytes);
            Ok(out)
        }
        Iec104Apdu::S { recv_seq } => {
            let rw = seq_to_wire(*recv_seq);
            let mut out = Vec::with_capacity(6);
            out.push(IEC104_START);
            out.push(4);
            out.push(0x01);
            out.push(0x00);
            out.extend_from_slice(&rw.to_le_bytes());
            Ok(out)
        }
        Iec104Apdu::U { control } => {
            let mut out = Vec::with_capacity(6);
            out.push(IEC104_START);
            out.push(4);
            out.push(*control);
            out.push(0x00);
            out.push(0x00);
            out.push(0x00);
            Ok(out)
        }
    }
}

pub fn decode_apdu(input: &[u8]) -> Result<Iec104Apdu, Iec104Error> {
    if input.len() < 2 {
        return Err(Iec104Error::Truncated);
    }
    if input[0] != IEC104_START {
        return Err(Iec104Error::BadStart);
    }
    let len = input[1] as usize;
    if input.len() < 2 + len {
        return Err(Iec104Error::Truncated);
    }
    if input.len() != 2 + len {
        return Err(Iec104Error::InvalidField("trailing bytes".into()));
    }
    if len < 4 {
        return Err(Iec104Error::BadLength {
            declared: len,
            available: input.len() - 2,
        });
    }
    let cf0 = input[2];
    let format = cf0 & 0x03;
    match format {
        0 => {
            // I format
            let sw = u16::from_le_bytes([input[2], input[3]]);
            let rw = u16::from_le_bytes([input[4], input[5]]);
            let send_seq = wire_to_seq(sw);
            let recv_seq = wire_to_seq(rw);
            let asdu_bytes = &input[6..2 + len];
            let asdu = if asdu_bytes.is_empty() {
                None
            } else {
                Some(decode_asdu(asdu_bytes)?)
            };
            Ok(Iec104Apdu::I {
                send_seq,
                recv_seq,
                asdu,
            })
        }
        1 => {
            // S format
            let rw = u16::from_le_bytes([input[4], input[5]]);
            let recv_seq = wire_to_seq(rw);
            Ok(Iec104Apdu::S { recv_seq })
        }
        3 => {
            // U format
            Ok(Iec104Apdu::U { control: cf0 })
        }
        _ => Err(Iec104Error::BadFormat),
    }
}

// ---- aliases ----

pub fn encode_frame(apdu: &Iec104Apdu) -> Result<Vec<u8>, Iec104Error> {
    encode_apdu(apdu)
}

pub fn parse_frame(input: &[u8]) -> Result<Iec104Apdu, Iec104Error> {
    decode_apdu(input)
}

pub fn decode_frame(input: &[u8]) -> Result<Iec104Apdu, Iec104Error> {
    decode_apdu(input)
}

pub fn encode_message(asdu: &Iec104Asdu) -> Result<Vec<u8>, Iec104Error> {
    encode_asdu(asdu)
}

pub fn decode_message(input: &[u8]) -> Result<Iec104Asdu, Iec104Error> {
    decode_asdu(input)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn u_frame_round_trip() {
        let apdu = Iec104Apdu::U { control: U_STARTDT_ACT };
        let frame = encode_apdu(&apdu).unwrap();
        assert_eq!(frame, vec![0x68, 0x04, 0x07, 0x00, 0x00, 0x00]);
        let parsed = decode_apdu(&frame).unwrap();
        assert_eq!(parsed, apdu);
    }

    #[test]
    fn s_frame_round_trip() {
        let apdu = Iec104Apdu::S { recv_seq: 5 };
        let frame = encode_apdu(&apdu).unwrap();
        let parsed = decode_apdu(&frame).unwrap();
        assert_eq!(parsed, apdu);
    }

    #[test]
    fn i_frame_asdu_round_trip() {
        let asdu = Iec104Asdu {
            type_id: TI_SINGLE_COMMAND,
            vsq: 1,
            cause: 6,
            originator: 0,
            common_address: 1,
            objects: vec![Iec104InformationObject {
                address: 10,
                value: Iec104Value::SingleCommand(SingleCommand {
                    state: true,
                    select: true,
                    qualifier: 0,
                }),
            }],
        };
        let apdu = Iec104Apdu::I {
            send_seq: 0,
            recv_seq: 0,
            asdu: Some(asdu.clone()),
        };
        let frame = encode_apdu(&apdu).unwrap();
        let parsed = decode_apdu(&frame).unwrap();
        match parsed {
            Iec104Apdu::I { asdu: Some(a), .. } => assert_eq!(a, asdu),
            _ => panic!("expected I frame with asdu"),
        }
    }

    #[test]
    fn single_double_setpoint_round_trip() {
        for asdu in [
            Iec104Asdu {
                type_id: TI_SINGLE_COMMAND,
                vsq: 1,
                cause: 6,
                originator: 0,
                common_address: 1,
                objects: vec![Iec104InformationObject {
                    address: 1,
                    value: Iec104Value::SingleCommand(SingleCommand {
                        state: false,
                        select: false,
                        qualifier: 0,
                    }),
                }],
            },
            Iec104Asdu {
                type_id: TI_DOUBLE_COMMAND,
                vsq: 1,
                cause: 6,
                originator: 0,
                common_address: 1,
                objects: vec![Iec104InformationObject {
                    address: 2,
                    value: Iec104Value::DoubleCommand(DoubleCommand {
                        state: 2,
                        select: true,
                        qualifier: 0,
                    }),
                }],
            },
            Iec104Asdu {
                type_id: TI_SETPOINT_NORMALIZED,
                vsq: 1,
                cause: 6,
                originator: 0,
                common_address: 1,
                objects: vec![Iec104InformationObject {
                    address: 3,
                    value: Iec104Value::Setpoint(SetpointCommand {
                        value: SetpointValue::Normalized(1000),
                        select: false,
                        qualifier: 0,
                    }),
                }],
            },
            Iec104Asdu {
                type_id: TI_SETPOINT_FLOAT,
                vsq: 1,
                cause: 6,
                originator: 0,
                common_address: 1,
                objects: vec![Iec104InformationObject {
                    address: 4,
                    value: Iec104Value::Setpoint(SetpointCommand {
                        value: SetpointValue::Float(3.5),
                        select: true,
                        qualifier: 0,
                    }),
                }],
            },
        ] {
            let bytes = encode_asdu(&asdu).unwrap();
            let decoded = decode_asdu(&bytes).unwrap();
            assert_eq!(decoded, asdu);
        }
    }

    #[test]
    fn malformed_refused() {
        assert!(decode_apdu(&[]).is_err());
        assert!(decode_apdu(b"garbage").is_err());
        assert!(decode_apdu(&[0x68, 0x04, 0x07, 0x00, 0x00]).is_err());
        let mut bad = encode_apdu(&Iec104Apdu::U { control: U_STARTDT_ACT }).unwrap();
        bad[0] ^= 0xFF;
        assert!(decode_apdu(&bad).is_err());
    }

    #[test]
    fn no_panic_on_garbage() {
        let repeated = b"\xff".repeat(64);
        let inputs: [&[u8]; 4] = [b"", b"\x00", b"\x68\x04", repeated.as_slice()];
        for input in inputs {
            let _ = decode_apdu(input);
            let _ = decode_asdu(input);
        }
    }

    #[test]
    fn bad_type_id_refused() {
        let asdu_bytes = [99u8, 1, 6, 0, 1, 0, 1, 2, 3];
        assert!(decode_asdu(&asdu_bytes).is_err());
    }
}
