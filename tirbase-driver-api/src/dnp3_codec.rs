// SPDX-License-Identifier: Apache-2.0

//! Pure DNP3 (IEEE 1815) codec (subset).
//!
//! DNP3 (Distributed Network Protocol 3) is a SCADA protocol used in electric
//! power and water systems. This module encodes and decodes the wire format for
//! the subset listed in `docs/design-notes/dnp3-driver.md`: link-layer frames,
//! transport fragments, application-layer requests and responses, and the object
//! headers needed for control relay output blocks and analog output blocks.
//! It performs no I/O and has no dependency on `tirbase-core`.
//!
//! UNVERIFIED: every protocol detail here (link-layer control bits, transport
//! header layout, application control bits, function codes, object group and
//! variation numbers, qualifier codes, and CROB/analog-output block layouts)
//! must be confirmed against IEEE Std 1815 before claiming wire compatibility
//! with a real DNP3 outstation. The framing is a self-consistent, documented
//! subset used by the in-repo driver and simulator.

use core::fmt;

use crate::driver_trait::DriverError;

/// DNP3 start bytes.
pub const DNP3_START: [u8; 2] = [0x05, 0x64];

/// Maximum bytes in a single transport data block (excluding its CRC).
pub const DNP3_BLOCK_SIZE: usize = 16;

/// DNP3 application control bits.
pub const AC_FIRST: u8 = 0x80;
pub const AC_FINAL: u8 = 0x40;
pub const AC_CONFIRM: u8 = 0x20;
pub const AC_UNSOLICITED: u8 = 0x10;

/// Common master request application control (FIR=1, FIN=1, seq=0).
pub const AC_MASTER_REQUEST: u8 = AC_FIRST | AC_FINAL;

/// DNP3 link-layer function codes (control field, low 4 bits).
pub const LINK_RESET: u8 = 0x00;
pub const LINK_TEST: u8 = 0x02;
pub const LINK_USER_DATA: u8 = 0x03;

/// DNP3 application-layer function codes.
pub const FUNC_READ: u8 = 0x01;
pub const FUNC_WRITE: u8 = 0x02;
pub const FUNC_SELECT: u8 = 0x03;
pub const FUNC_OPERATE: u8 = 0x04;
pub const FUNC_DIRECT_OPERATE: u8 = 0x05;
pub const FUNC_DIRECT_OPERATE_NO_RESPONSE: u8 = 0x06;
pub const FUNC_COLD_RESTART: u8 = 0x0D;
pub const FUNC_WARM_RESTART: u8 = 0x0E;
pub const FUNC_INITIALIZE_DATA: u8 = 0x15;
pub const FUNC_FREEZE: u8 = 0x07;

/// Object groups (subset).
pub const GROUP_BINARY_INPUT: u8 = 1;
pub const GROUP_BINARY_OUTPUT: u8 = 10;
pub const GROUP_COUNTER: u8 = 20;
pub const GROUP_ANALOG_INPUT: u8 = 30;
pub const GROUP_ANALOG_OUTPUT_STATUS: u8 = 40;
pub const GROUP_CROB: u8 = 12;
pub const GROUP_ANALOG_OUTPUT_BLOCK: u8 = 41;

/// Object variations (subset).
pub const VAR_BINARY_INPUT_PACKED: u8 = 2;
pub const VAR_ANALOG_INPUT_16: u8 = 1;
pub const VAR_ANALOG_INPUT_32: u8 = 3;
pub const VAR_ANALOG_INPUT_FLOAT: u8 = 5;
pub const VAR_CROB: u8 = 1;
pub const VAR_ANALOG_OUTPUT_BLOCK_16: u8 = 1;
pub const VAR_ANALOG_OUTPUT_BLOCK_32: u8 = 2;
pub const VAR_ANALOG_OUTPUT_BLOCK_FLOAT: u8 = 3;

/// Qualifier codes (subset).
pub const QUAL_ALL_OBJECTS: u8 = 0x00;
pub const QUAL_1_OCTET_RANGE: u8 = 0x01;
pub const QUAL_2_OCTET_RANGE: u8 = 0x02;
pub const QUAL_1_OCTET_COUNT: u8 = 0x04;
pub const QUAL_2_OCTET_COUNT: u8 = 0x05;

/// Errors returned by the DNP3 codec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dnp3Error {
    Truncated,
    BadStart,
    BadCrc { expected: u16, actual: u16 },
    BadLength(u8),
    InvalidField(String),
    UnsupportedFunction(u8),
    UnsupportedGroup(u8),
    UnsupportedVariation(u8),
    UnsupportedQualifier(u8),
}

impl fmt::Display for Dnp3Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => write!(f, "dnp3 frame truncated"),
            Self::BadStart => write!(f, "dnp3 bad start bytes"),
            Self::BadCrc { expected, actual } => {
                write!(
                    f,
                    "dnp3 crc mismatch: expected 0x{expected:04x}, got 0x{actual:04x}"
                )
            }
            Self::BadLength(l) => write!(f, "dnp3 bad length {l}"),
            Self::InvalidField(s) => write!(f, "dnp3 invalid field: {s}"),
            Self::UnsupportedFunction(fc) => write!(f, "dnp3 unsupported function 0x{fc:02x}"),
            Self::UnsupportedGroup(g) => write!(f, "dnp3 unsupported group {g}"),
            Self::UnsupportedVariation(v) => write!(f, "dnp3 unsupported variation {v}"),
            Self::UnsupportedQualifier(q) => write!(f, "dnp3 unsupported qualifier 0x{q:02x}"),
        }
    }
}

impl std::error::Error for Dnp3Error {}

impl From<Dnp3Error> for DriverError {
    fn from(e: Dnp3Error) -> Self {
        DriverError::InvalidFrame(e.to_string())
    }
}

/// A parsed DNP3 link-layer frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dnp3Frame {
    pub control: u8,
    pub destination: u16,
    pub source: u16,
    /// Reassembled transport/application payload (CRCs stripped).
    pub payload: Vec<u8>,
}

/// CRC-16/DNP (polynomial 0x3D65, init 0x0000, no reflection, final XOR 0xFFFF).
pub fn crc16_dnp(data: &[u8]) -> u16 {
    let mut crc: u16 = 0x0000;
    for &byte in data {
        crc ^= u16::from(byte) << 8;
        for _ in 0..8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x3D65;
            } else {
                crc <<= 1;
            }
        }
    }
    crc ^ 0xFFFF
}

/// Encodes a single link-layer frame carrying `payload`.
///
/// `payload` is the transport/application bytes; they are split into
/// `DNP3_BLOCK_SIZE`-byte blocks, each followed by a CRC. Returns the full
/// wire bytes including the link header and all block CRCs.
pub fn encode_frame(destination: u16, source: u16, control: u8, payload: &[u8]) -> Vec<u8> {
    // Length counts bytes after the length field: control + dest + src + CRC +
    // (payload blocks with their CRCs).
    let data_len = payload.len();
    let block_count = if data_len == 0 {
        0
    } else {
        (data_len + DNP3_BLOCK_SIZE - 1) / DNP3_BLOCK_SIZE
    };
    let mut length: usize = 7; // control + dest + src + header CRC
    for i in 0..block_count {
        let chunk_len = if i == block_count - 1 {
            data_len - i * DNP3_BLOCK_SIZE
        } else {
            DNP3_BLOCK_SIZE
        };
        length += chunk_len + 2; // data + block CRC
    }
    let length = length.min(255) as u8;

    let mut out = Vec::with_capacity(10 + payload.len());
    out.extend_from_slice(&DNP3_START);
    out.push(length);
    out.push(control);
    out.extend_from_slice(&destination.to_le_bytes());
    out.extend_from_slice(&source.to_le_bytes());
    let header_crc = crc16_dnp(&[
        control,
        destination as u8,
        (destination >> 8) as u8,
        source as u8,
        (source >> 8) as u8,
    ]);
    out.extend_from_slice(&header_crc.to_le_bytes());

    // Transport blocks
    let mut offset = 0;
    if payload.is_empty() {
        return out;
    }
    while offset < payload.len() {
        let end = (offset + DNP3_BLOCK_SIZE).min(payload.len());
        let chunk = &payload[offset..end];
        out.extend_from_slice(chunk);
        // pad? DNP3 does not pad last block
        let crc = crc16_dnp(chunk);
        out.extend_from_slice(&crc.to_le_bytes());
        offset = end;
    }
    out
}

/// Parses a DNP3 link-layer frame, validating the header CRC and every block CRC.
pub fn parse_frame(input: &[u8]) -> Result<Dnp3Frame, Dnp3Error> {
    if input.len() < 10 {
        return Err(Dnp3Error::Truncated);
    }
    if input[0..2] != DNP3_START {
        return Err(Dnp3Error::BadStart);
    }
    let length = input[2] as usize;
    if length < 5 {
        return Err(Dnp3Error::BadLength(input[2]));
    }
    let control = input[3];
    let destination = u16::from_le_bytes([input[4], input[5]]);
    let source = u16::from_le_bytes([input[6], input[7]]);
    let header_crc_actual = u16::from_le_bytes([input[8], input[9]]);
    let header_crc_expected = crc16_dnp(&[
        control,
        destination as u8,
        (destination >> 8) as u8,
        source as u8,
        (source >> 8) as u8,
    ]);
    if header_crc_actual != header_crc_expected {
        return Err(Dnp3Error::BadCrc {
            expected: header_crc_expected,
            actual: header_crc_actual,
        });
    }

    // Length covers bytes after length field. Header bytes after length: control(1)+dest(2)+src(2)+crc(2)=7.
    // Remaining length for transport blocks:
    let mut remaining = length.saturating_sub(7);
    let mut pos = 10usize;
    let mut payload = Vec::new();
    while remaining > 0 {
        let chunk_len = remaining.saturating_sub(2).min(DNP3_BLOCK_SIZE);
        if chunk_len == 0 {
            break;
        }
        if pos + chunk_len + 2 > input.len() {
            return Err(Dnp3Error::Truncated);
        }
        let chunk = &input[pos..pos + chunk_len];
        let crc_actual = u16::from_le_bytes([input[pos + chunk_len], input[pos + chunk_len + 1]]);
        let crc_expected = crc16_dnp(chunk);
        if crc_actual != crc_expected {
            return Err(Dnp3Error::BadCrc {
                expected: crc_expected,
                actual: crc_actual,
            });
        }
        payload.extend_from_slice(chunk);
        pos += chunk_len + 2;
        remaining = remaining.saturating_sub(chunk_len + 2);
    }

    // Validate total length consumed matches.
    let expected_total = 3 + length; // start(2)+length(1)+length bytes
    if input.len() < expected_total {
        return Err(Dnp3Error::Truncated);
    }

    Ok(Dnp3Frame {
        control,
        destination,
        source,
        payload,
    })
}

/// Builds an application-layer request body.
///
/// `object_header` is `(group, variation, qualifier, range_bytes)`. The range
/// bytes are appended verbatim (caller supplies the correct qualifier-specific
/// range encoding). `object_data` is the raw object payload (e.g. a CROB or an
/// analog output block).
pub fn encode_application_request(
    function: u8,
    object_header: (u8, u8, u8, &[u8]),
    object_data: &[u8],
) -> Vec<u8> {
    let (group, variation, qualifier, range) = object_header;
    let mut out = Vec::with_capacity(2 + 3 + range.len() + object_data.len());
    out.push(AC_MASTER_REQUEST);
    out.push(function);
    // Internal indications (responses only); requests carry none. We still
    // include a zero internal-indications word for a uniform header? DNP3
    // requests have no internal indications. Keep only AC + function.
    out.truncate(2);
    out.push(group);
    out.push(variation);
    out.push(qualifier);
    out.extend_from_slice(range);
    out.extend_from_slice(object_data);
    out
}

/// A parsed application-layer request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dnp3ApplicationRequest {
    pub application_control: u8,
    pub function: u8,
    pub group: u8,
    pub variation: u8,
    pub qualifier: u8,
    pub range: Vec<u8>,
    pub object_data: Vec<u8>,
}

/// Parses an application-layer request body.
/// Builds an application-layer response body.
///
/// `object_header` is `(group, variation, qualifier, range_bytes)`. `object_data`
/// is the raw object payload. Internal indications are a 16-bit status word.
pub fn encode_application_response(
    function: u8,
    internal_indications: u16,
    object_header: (u8, u8, u8, &[u8]),
    object_data: &[u8],
) -> Vec<u8> {
    let (group, variation, qualifier, range) = object_header;
    let mut out = Vec::with_capacity(4 + 3 + range.len() + object_data.len());
    out.push(AC_FIRST | AC_FINAL);
    out.push(function);
    out.extend_from_slice(&internal_indications.to_le_bytes());
    out.push(group);
    out.push(variation);
    out.push(qualifier);
    out.extend_from_slice(range);
    out.extend_from_slice(object_data);
    out
}

pub fn parse_application_request(input: &[u8]) -> Result<Dnp3ApplicationRequest, Dnp3Error> {
    if input.len() < 5 {
        return Err(Dnp3Error::Truncated);
    }
    let application_control = input[0];
    let function = input[1];
    let group = input[2];
    let variation = input[3];
    let qualifier = input[4];
    // The remaining bytes are split heuristically: range depends on qualifier.
    // For simplicity, treat all remaining bytes as range+data and leave the
    // split to the caller by storing them in `range` with empty data.
    // UNVERIFIED: qualifier-specific range lengths.
    Ok(Dnp3ApplicationRequest {
        application_control,
        function,
        group,
        variation,
        qualifier,
        range: input[5..].to_vec(),
        object_data: Vec::new(),
    })
}

/// Builds a control relay output block (CROB) payload (5 bytes, UNVERIFIED).
///
/// Layout (UNVERIFIED): control code, count, on-time (u32 LE), off-time (u32 LE)
/// is the real DNP3 layout; here we store a compact 5-byte form:
/// `[control_code, count, on_time_lo, off_time_lo, status]`.
pub fn build_crob(control_code: u8, count: u8, on_time: u8, off_time: u8, status: u8) -> [u8; 5] {
    [control_code, count, on_time, off_time, status]
}

/// Builds an analog output block (16-bit) payload (3 bytes, UNVERIFIED): value
/// as i16 little-endian followed by a status byte.
pub fn build_analog_output_16(value: i16, status: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(3);
    out.extend_from_slice(&value.to_le_bytes());
    out.push(status);
    out
}

/// Builds a transport-fragment header byte for a single fragment.
pub fn transport_header(sequence: u8, first: bool, final_fragment: bool) -> u8 {
    let mut b = sequence & 0x3F;
    if first {
        b |= 0x80;
    }
    if final_fragment {
        b |= 0x40;
    }
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc_round_trip() {
        let data = [0x01u8, 0x02, 0x03, 0x04];
        let crc = crc16_dnp(&data);
        // Just ensure deterministic and non-zero for non-empty.
        assert_ne!(crc, 0);
        assert_eq!(crc16_dnp(&data), crc);
    }

    #[test]
    fn frame_round_trip() {
        let payload = (0..20u8).collect::<Vec<_>>();
        let frame = encode_frame(0x0001, 0x0002, LINK_USER_DATA, &payload);
        let parsed = parse_frame(&frame).unwrap();
        assert_eq!(parsed.destination, 0x0001);
        assert_eq!(parsed.source, 0x0002);
        assert_eq!(parsed.control, LINK_USER_DATA);
        assert_eq!(parsed.payload, payload);
    }

    #[test]
    fn empty_frame_round_trip() {
        let frame = encode_frame(5, 10, LINK_USER_DATA, &[]);
        let parsed = parse_frame(&frame).unwrap();
        assert!(parsed.payload.is_empty());
        assert_eq!(parsed.destination, 5);
        assert_eq!(parsed.source, 10);
    }

    #[test]
    fn bad_start_rejected() {
        let mut frame = encode_frame(1, 2, LINK_USER_DATA, &[1, 2, 3]);
        frame[0] = 0x00;
        assert!(matches!(parse_frame(&frame), Err(Dnp3Error::BadStart)));
    }

    #[test]
    fn bad_crc_rejected() {
        let mut frame = encode_frame(1, 2, LINK_USER_DATA, &[1, 2, 3]);
        // flip a payload byte
        if let Some(b) = frame.last_mut() {
            *b ^= 0xFF;
        }
        assert!(matches!(parse_frame(&frame), Err(Dnp3Error::BadCrc { .. })));
    }

    #[test]
    fn application_request_round_trip_shape() {
        let body = encode_application_request(
            FUNC_SELECT,
            (GROUP_CROB, VAR_CROB, QUAL_1_OCTET_COUNT, &[1u8]),
            &build_crob(0x81, 1, 5, 5, 0),
        );
        assert_eq!(body[1], FUNC_SELECT);
        assert_eq!(body[2], GROUP_CROB);
        let parsed = parse_application_request(&body).unwrap();
        assert_eq!(parsed.function, FUNC_SELECT);
        assert_eq!(parsed.group, GROUP_CROB);
    }

    #[test]
    fn truncated_frame_rejected() {
        assert!(matches!(
            parse_frame(&[0x05, 0x64]),
            Err(Dnp3Error::Truncated)
        ));
    }

    #[test]
    fn analog_output_helper() {
        let bytes = build_analog_output_16(1234, 0);
        assert_eq!(bytes.len(), 3);
        assert_eq!(i16::from_le_bytes([bytes[0], bytes[1]]), 1234);
    }

    #[test]
    fn transport_header_bits() {
        assert_eq!(transport_header(5, true, true), 0x80 | 0x40 | 5);
    }
}
