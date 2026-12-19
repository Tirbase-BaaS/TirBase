// SPDX-License-Identifier: Apache-2.0

//! Pure SunSpec model codec (subset).
//!
//! SunSpec models are Modbus register maps with a discovery header. This module
//! decodes and encodes the model list only. It performs no I/O and has no
//! dependency on `tirbase-core`.
//!
//! The subset covers model discovery and the common, inverter, storage, and
//! controls models. Register offsets and field meanings are left to the caller;
//! this codec does not invent vendor-specific addresses.

/// SunSpec discovery header registers.
pub const SUNSPEC_HEADER: [u16; 2] = [0x5375, 0x6E53];

/// End-of-models marker.
pub const SUNSPEC_END_MODEL: u16 = 0xFFFF;

/// A decoded SunSpec model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SunSpecModel {
    /// Model identifier.
    pub id: u16,
    /// Model registers, excluding the id and length words.
    pub registers: Vec<u16>,
}

/// Errors returned by the SunSpec codec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SunSpecError {
    /// The frame is too short to contain a header.
    Truncated,
    /// The discovery header is missing or wrong.
    BadHeader,
    /// A model length exceeds the available registers.
    BadLength,
    /// The end marker is missing.
    MissingEnd,
}

impl std::fmt::Display for SunSpecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Truncated => write!(f, "sunspec frame truncated"),
            Self::BadHeader => write!(f, "sunspec header missing or invalid"),
            Self::BadLength => write!(f, "sunspec model length out of range"),
            Self::MissingEnd => write!(f, "sunspec end marker missing"),
        }
    }
}

impl std::error::Error for SunSpecError {}

/// Decode a SunSpec register map into models.
pub fn decode_models(registers: &[u16]) -> Result<Vec<SunSpecModel>, SunSpecError> {
    if registers.len() < 2 {
        return Err(SunSpecError::Truncated);
    }
    if registers[0] != SUNSPEC_HEADER[0] || registers[1] != SUNSPEC_HEADER[1] {
        return Err(SunSpecError::BadHeader);
    }

    let mut models = Vec::new();
    let mut i = 2usize;
    while i < registers.len() {
        if i + 2 > registers.len() {
            return Err(SunSpecError::Truncated);
        }
        let id = registers[i];
        let len = registers[i + 1] as usize;
        if id == SUNSPEC_END_MODEL {
            if len != 0 {
                return Err(SunSpecError::BadLength);
            }
            // End marker consumed.
            return Ok(models);
        }
        let start = i + 2;
        let end = start.checked_add(len).ok_or(SunSpecError::BadLength)?;
        if end > registers.len() {
            return Err(SunSpecError::BadLength);
        }
        models.push(SunSpecModel {
            id,
            registers: registers[start..end].to_vec(),
        });
        i = end;
    }
    Err(SunSpecError::MissingEnd)
}

/// Encode models into a SunSpec register map.
pub fn encode_models(models: &[SunSpecModel]) -> Vec<u16> {
    let mut out = Vec::new();
    out.extend_from_slice(&SUNSPEC_HEADER);
    for m in models {
        out.push(m.id);
        out.push(m.registers.len() as u16);
        out.extend_from_slice(&m.registers);
    }
    out.push(SUNSPEC_END_MODEL);
    out.push(0);
    out
}

/// Read a point from a model. Returns None if out of range.
pub fn read_point(model: &SunSpecModel, offset: usize) -> Option<u16> {
    model.registers.get(offset).copied()
}

/// Write a point in a model. Returns false if out of range.
pub fn write_point(model: &mut SunSpecModel, offset: usize, value: u16) -> bool {
    if let Some(slot) = model.registers.get_mut(offset) {
        *slot = value;
        true
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn golden_frame() -> Vec<u16> {
        // Header + common model (id 1, len 2) + end marker.
        vec![0x5375, 0x6E53, 1, 2, 0x0001, 0x0002, 0xFFFF, 0]
    }

    #[test]
    fn decode_golden_frame() {
        let models = decode_models(&golden_frame()).unwrap();
        assert_eq!(models.len(), 1);
        assert_eq!(models[0].id, 1);
        assert_eq!(models[0].registers, vec![0x0001, 0x0002]);
    }

    #[test]
    fn encode_round_trips() {
        let models = vec![SunSpecModel {
            id: 1,
            registers: vec![0x0001, 0x0002],
        }];
        let encoded = encode_models(&models);
        let decoded = decode_models(&encoded).unwrap();
        assert_eq!(decoded, models);
    }

    #[test]
    fn malformed_header_refused() {
        let bad = vec![0x0000, 0x0000, 0xFFFF, 0];
        assert_eq!(decode_models(&bad), Err(SunSpecError::BadHeader));
    }

    #[test]
    fn truncated_refused() {
        assert_eq!(decode_models(&[0x5375]), Err(SunSpecError::Truncated));
    }

    #[test]
    fn bad_length_refused() {
        let bad = vec![0x5375, 0x6E53, 1, 5, 0x0001, 0xFFFF, 0];
        assert_eq!(decode_models(&bad), Err(SunSpecError::BadLength));
    }

    #[test]
    fn missing_end_refused() {
        let bad = vec![0x5375, 0x6E53, 1, 1, 0x0001];
        assert_eq!(decode_models(&bad), Err(SunSpecError::MissingEnd));
    }

    #[test]
    fn point_access() {
        let mut m = SunSpecModel {
            id: 1,
            registers: vec![10, 20],
        };
        assert_eq!(read_point(&m, 0), Some(10));
        assert!(write_point(&mut m, 1, 99));
        assert_eq!(read_point(&m, 1), Some(99));
        assert!(!write_point(&mut m, 5, 1));
    }

    #[test]
    fn no_panic_on_empty() {
        let _ = decode_models(&[]);
    }
}
