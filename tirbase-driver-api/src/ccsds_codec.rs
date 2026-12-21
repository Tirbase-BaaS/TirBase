// SPDX-License-Identifier: Apache-2.0

//! Pure CCSDS telecommand codec (subset, ground-segment authorization and audit).
//!
//! This module encodes and decodes a minimal binary framing for the subset
//! listed in `docs/design-notes/ccsds-telecommand-driver.md`: command
//! authorization, operator role checks, replay windows, audit records, and
//! uplink dispatch. It performs no I/O and has no dependency on `tirbase-core`.
//!
//! UNVERIFIED: every protocol detail here (sync marker, field sizes and
//! endianness, message type codes, CRC polynomial) must be confirmed against
//! CCSDS Space Data Link Security before claiming wire compatibility with a
//! real ground station. The framing is a self-consistent, documented subset
//! used by the in-repo driver and simulator.

use core::fmt;

use crate::driver_trait::DriverError;

/// Sync marker for a telecommand frame (UNVERIFIED).
pub const CCSDS_TC_SYNC: [u8; 4] = [0x1A, 0xCF, 0xFC, 0x1D];

/// Message type codes (subset, UNVERIFIED exact values).
pub const CCSDS_TC_AUTHORIZE: u8 = 1;
pub const CCSDS_TC_CHECK_ROLE: u8 = 2;
pub const CCSDS_TC_REPLAY_WINDOW: u8 = 3;
pub const CCSDS_TC_AUDIT: u8 = 4;
pub const CCSDS_TC_DISPATCH: u8 = 5;
pub const CCSDS_TC_STATUS: u8 = 6;

/// Errors returned by the CCSDS codec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CcsdsError {
    Truncated,
    BadSync,
    BadLength { declared: usize, available: usize },
    BadCrc { expected: u16, found: u16 },
    BadMessageType(u8),
    InvalidField(String),
}

impl fmt::Display for CcsdsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => write!(f, "ccsds frame truncated"),
            Self::BadSync => write!(f, "ccsds bad sync marker"),
            Self::BadLength {
                declared,
                available,
            } => {
                write!(f, "ccsds bad length {declared} > {available}")
            }
            Self::BadCrc { expected, found } => {
                write!(
                    f,
                    "ccsds crc mismatch expected {expected:#06x} found {found:#06x}"
                )
            }
            Self::BadMessageType(t) => write!(f, "ccsds unknown message type {t}"),
            Self::InvalidField(s) => write!(f, "ccsds invalid field: {s}"),
        }
    }
}

impl std::error::Error for CcsdsError {}

impl From<CcsdsError> for DriverError {
    fn from(e: CcsdsError) -> Self {
        DriverError::InvalidFrame(e.to_string())
    }
}

/// A CCSDS telecommand frame (subset).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CcsdsTelecommand {
    pub message_type: u8,
    pub command_id: u32,
    pub operator_id: u32,
    pub role: u8,
    pub sequence: u64,
    pub payload: Vec<u8>,
}

/// CRC-16/CCITT-FALSE (UNVERIFIED polynomial for the target mission).
pub fn crc16_ccsds(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &byte in data {
        crc ^= u16::from(byte) << 8;
        for _ in 0..8 {
            if crc & 0x8000 != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

fn write_u16_be(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn write_u32_be(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn write_u64_be(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn read_u16_be(input: &[u8], pos: &mut usize) -> Result<u16, CcsdsError> {
    if *pos + 2 > input.len() {
        return Err(CcsdsError::Truncated);
    }
    let v = u16::from_be_bytes([input[*pos], input[*pos + 1]]);
    *pos += 2;
    Ok(v)
}

fn read_u32_be(input: &[u8], pos: &mut usize) -> Result<u32, CcsdsError> {
    if *pos + 4 > input.len() {
        return Err(CcsdsError::Truncated);
    }
    let v = u32::from_be_bytes([
        input[*pos],
        input[*pos + 1],
        input[*pos + 2],
        input[*pos + 3],
    ]);
    *pos += 4;
    Ok(v)
}

fn read_u64_be(input: &[u8], pos: &mut usize) -> Result<u64, CcsdsError> {
    if *pos + 8 > input.len() {
        return Err(CcsdsError::Truncated);
    }
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&input[*pos..*pos + 8]);
    *pos += 8;
    Ok(u64::from_be_bytes(bytes))
}

fn validate_type(t: u8) -> Result<(), CcsdsError> {
    match t {
        CCSDS_TC_AUTHORIZE
        | CCSDS_TC_CHECK_ROLE
        | CCSDS_TC_REPLAY_WINDOW
        | CCSDS_TC_AUDIT
        | CCSDS_TC_DISPATCH
        | CCSDS_TC_STATUS => Ok(()),
        other => Err(CcsdsError::BadMessageType(other)),
    }
}

pub fn encode_frame(cmd: &CcsdsTelecommand) -> Result<Vec<u8>, CcsdsError> {
    validate_type(cmd.message_type)?;
    let mut out = Vec::new();
    out.extend_from_slice(&CCSDS_TC_SYNC);
    out.push(cmd.message_type);
    write_u32_be(&mut out, cmd.command_id);
    write_u32_be(&mut out, cmd.operator_id);
    out.push(cmd.role);
    write_u64_be(&mut out, cmd.sequence);
    let payload_len = cmd.payload.len();
    if payload_len > u16::MAX as usize {
        return Err(CcsdsError::InvalidField("payload too long".into()));
    }
    write_u16_be(&mut out, payload_len as u16);
    out.extend_from_slice(&cmd.payload);
    let crc = crc16_ccsds(&out);
    write_u16_be(&mut out, crc);
    Ok(out)
}

pub fn decode_frame(input: &[u8]) -> Result<CcsdsTelecommand, CcsdsError> {
    if input.len() < CCSDS_TC_SYNC.len() + 1 + 4 + 4 + 1 + 8 + 2 + 2 {
        return Err(CcsdsError::Truncated);
    }
    if input[..CCSDS_TC_SYNC.len()] != CCSDS_TC_SYNC {
        return Err(CcsdsError::BadSync);
    }
    let mut pos = CCSDS_TC_SYNC.len();
    let message_type = input[pos];
    pos += 1;
    validate_type(message_type)?;
    let command_id = read_u32_be(input, &mut pos)?;
    let operator_id = read_u32_be(input, &mut pos)?;
    if pos >= input.len() {
        return Err(CcsdsError::Truncated);
    }
    let role = input[pos];
    pos += 1;
    let sequence = read_u64_be(input, &mut pos)?;
    let payload_len = read_u16_be(input, &mut pos)? as usize;
    if pos + payload_len + 2 > input.len() {
        return Err(CcsdsError::BadLength {
            declared: payload_len,
            available: input.len().saturating_sub(pos),
        });
    }
    let payload = input[pos..pos + payload_len].to_vec();
    pos += payload_len;
    let found_crc = read_u16_be(input, &mut pos)?;
    if pos != input.len() {
        return Err(CcsdsError::InvalidField("trailing bytes".into()));
    }
    let expected_crc = crc16_ccsds(&input[..input.len() - 2]);
    if expected_crc != found_crc {
        return Err(CcsdsError::BadCrc {
            expected: expected_crc,
            found: found_crc,
        });
    }
    Ok(CcsdsTelecommand {
        message_type,
        command_id,
        operator_id,
        role,
        sequence,
        payload,
    })
}

// ---- aliases ----

pub fn encode_message(cmd: &CcsdsTelecommand) -> Result<Vec<u8>, CcsdsError> {
    encode_frame(cmd)
}

pub fn decode_message(input: &[u8]) -> Result<CcsdsTelecommand, CcsdsError> {
    decode_frame(input)
}

pub fn parse_frame(input: &[u8]) -> Result<CcsdsTelecommand, CcsdsError> {
    decode_frame(input)
}

pub fn parse_message(input: &[u8]) -> Result<CcsdsTelecommand, CcsdsError> {
    decode_frame(input)
}

// Type aliases for naming flexibility.
pub type CcsdsFrame = CcsdsTelecommand;
pub type CcsdsTelecommandFrame = CcsdsTelecommand;
pub type CcsdsErrorAlias = CcsdsError;

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> CcsdsTelecommand {
        CcsdsTelecommand {
            message_type: CCSDS_TC_AUTHORIZE,
            command_id: 42,
            operator_id: 7,
            role: 2,
            sequence: 12345,
            payload: vec![0xAA, 0xBB],
        }
    }

    #[test]
    fn round_trip() {
        let cmd = sample();
        let frame = encode_frame(&cmd).unwrap();
        let parsed = decode_frame(&frame).unwrap();
        assert_eq!(parsed, cmd);
    }

    #[test]
    fn crc_mismatch_refused() {
        let mut frame = encode_frame(&sample()).unwrap();
        let last = frame.len() - 1;
        frame[last] ^= 0xFF;
        assert!(matches!(
            decode_frame(&frame),
            Err(CcsdsError::BadCrc { .. })
        ));
    }

    #[test]
    fn bad_sync_refused() {
        let mut frame = encode_frame(&sample()).unwrap();
        frame[0] ^= 0xFF;
        assert!(matches!(decode_frame(&frame), Err(CcsdsError::BadSync)));
    }

    #[test]
    fn truncated_refused() {
        assert!(decode_frame(&[]).is_err());
        let frame = encode_frame(&sample()).unwrap();
        assert!(decode_frame(&frame[..frame.len() - 3]).is_err());
    }

    #[test]
    fn trailing_bytes_refused() {
        let mut frame = encode_frame(&sample()).unwrap();
        frame.push(0x00);
        assert!(matches!(
            decode_frame(&frame),
            Err(CcsdsError::InvalidField(_))
        ));
    }

    #[test]
    fn bad_message_type_refused() {
        let mut cmd = sample();
        cmd.message_type = 99;
        assert!(matches!(
            encode_frame(&cmd),
            Err(CcsdsError::BadMessageType(_))
        ));
        let mut frame = encode_frame(&sample()).unwrap();
        frame[4] = 99;
        // recompute crc not needed; type check happens before crc
        assert!(decode_frame(&frame).is_err());
    }

    #[test]
    fn no_panic_on_garbage() {
        let garbage = vec![0xFFu8; 64];
        let inputs: [&[u8]; 4] = [b"", b"\x00", b"\x1A\xCF", garbage.as_slice()];
        for input in inputs {
            let _ = decode_frame(input);
            let _ = decode_message(input);
        }
    }
}
