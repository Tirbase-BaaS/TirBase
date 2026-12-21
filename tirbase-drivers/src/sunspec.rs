// SPDX-License-Identifier: AGPL-3.0-only

//! SunSpec driver (CLAIM-34.x, PV-10). Pure codec; no I/O.
//!
//! SunSpec models are Modbus register maps with a discovery header. This
//! driver reuses the Modbus TCP frame codec for transport framing and the
//! Apache-2.0 `tirbase_driver_api::sunspec_codec` for model discovery. It
//! performs no device I/O.
//!
//! Actuation encodes only what the permit allows (a write of a limit or
//! connect/disconnect). Whether the device confirms determines Complete vs
//! Unknown; that decision belongs to the guard, not this codec.

use std::sync::Arc;

use tirbase_driver_api::driver_trait::{
    ActuationPermitRef, DeviceModel, DriverError, DriverHealth, DriverResult, DriverTrait, Frame,
    ParameterDescriptor,
};
use tirbase_driver_api::modbus_codec::{
    decode_read_registers_response, decode_write_multiple_response, parse_exception, parse_tcp_adu,
};
use tirbase_driver_api::sunspec_codec::{self, SunSpecModel};
use tirbase_types::{FixedPointValue, UnitId};

pub type MonotonicMillisFn = Arc<dyn Fn() -> u64 + Send + Sync>;

/// SunSpec driver codec.
#[derive(Debug, Clone)]
pub struct SunSpecDriver {
    pub unit_id: u8,
    pub unit_type_id: UnitId,
    pub scale_mantissa: i64,
    pub scale_exponent: i8,
    pub holding_register: u16,
    pub input_register: u16,
    pub quantity: u16,
    next_transaction: u16,
}

impl SunSpecDriver {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_unit_id(mut self, unit_id: u8) -> Self {
        self.unit_id = unit_id;
        self
    }

    pub fn with_unit_type(mut self, unit_type_id: UnitId) -> Self {
        self.unit_type_id = unit_type_id;
        self
    }

    pub fn with_scale(mut self, scale_mantissa: i64, scale_exponent: i8) -> Self {
        self.scale_mantissa = scale_mantissa;
        self.scale_exponent = scale_exponent;
        self
    }

    pub fn with_registers(mut self, holding: u16, input: u16) -> Self {
        self.holding_register = holding;
        self.input_register = input;
        self
    }

    pub fn with_quantity(mut self, quantity: u16) -> Self {
        self.quantity = quantity;
        self
    }

    /// Decode SunSpec models from a Modbus TCP read response frame.
    pub fn decode_models_from_frame(&self, frame: &[u8]) -> DriverResult<Vec<SunSpecModel>> {
        let adu = parse_tcp_adu(frame)?;
        let fc = adu.pdu.first().copied().unwrap_or(0);
        let regs = decode_read_registers_response(&adu.pdu, fc)?;
        // Convert u16 registers to the SunSpec register slice (identity).
        sunspec_codec::decode_models(&regs).map_err(|e| DriverError::InvalidFrame(e.to_string()))
    }

    /// Encode SunSpec models into a Modbus TCP read response PDU (register slice).
    pub fn encode_models(&self, models: &[SunSpecModel]) -> Vec<u16> {
        sunspec_codec::encode_models(models)
    }

    fn alloc_tid(&mut self) -> u16 {
        let t = self.next_transaction;
        self.next_transaction = self.next_transaction.wrapping_add(1).max(1);
        t
    }

    fn mbap(&self, transaction_id: u16, pdu_len: u16) -> [u8; 7] {
        let len = pdu_len + 1;
        [
            (transaction_id >> 8) as u8,
            transaction_id as u8,
            0,
            0,
            (len >> 8) as u8,
            len as u8,
            self.unit_id,
        ]
    }

    fn raw_to_fpv(&self, raw: i16) -> FixedPointValue {
        FixedPointValue::new(
            (raw as i64).saturating_mul(self.scale_mantissa),
            self.scale_exponent,
            self.unit_type_id,
        )
    }

    fn fpv_to_raw(&self, value: &FixedPointValue) -> Result<i16, DriverError> {
        let mut mantissa = value.mantissa;
        let mut exponent = value.exponent;
        while exponent < self.scale_exponent {
            mantissa = mantissa.saturating_mul(10);
            exponent += 1;
        }
        while exponent > self.scale_exponent {
            mantissa /= 10;
            exponent -= 1;
        }
        let scaled = if self.scale_mantissa == 0 {
            0
        } else {
            mantissa / self.scale_mantissa
        };
        i16::try_from(scaled)
            .map_err(|_| DriverError::Codec(format!("value {mantissa} out of i16 register range")))
    }

    fn build_fc03(&mut self, address: u16, quantity: u16) -> Frame {
        let tid = self.alloc_tid();
        let pdu = [
            0x03,
            (address >> 8) as u8,
            address as u8,
            (quantity >> 8) as u8,
            quantity as u8,
        ];
        let mut out = Vec::with_capacity(12);
        out.extend_from_slice(&self.mbap(tid, pdu.len() as u16));
        out.extend_from_slice(&pdu);
        out
    }

    fn build_fc04(&mut self, address: u16, quantity: u16) -> Frame {
        let tid = self.alloc_tid();
        let pdu = [
            0x04,
            (address >> 8) as u8,
            address as u8,
            (quantity >> 8) as u8,
            quantity as u8,
        ];
        let mut out = Vec::with_capacity(12);
        out.extend_from_slice(&self.mbap(tid, pdu.len() as u16));
        out.extend_from_slice(&pdu);
        out
    }

    fn build_fc16(&mut self, address: u16, values: &[u16]) -> Frame {
        let tid = self.alloc_tid();
        let quantity = values.len() as u16;
        let byte_count = (values.len() * 2) as u8;
        let mut pdu = Vec::with_capacity(6 + values.len() * 2);
        pdu.push(0x10);
        pdu.push((address >> 8) as u8);
        pdu.push(address as u8);
        pdu.push((quantity >> 8) as u8);
        pdu.push(quantity as u8);
        pdu.push(byte_count);
        for v in values {
            pdu.extend_from_slice(&v.to_be_bytes());
        }
        let mut out = Vec::with_capacity(7 + pdu.len());
        out.extend_from_slice(&self.mbap(tid, pdu.len() as u16));
        out.extend_from_slice(&pdu);
        out
    }
}

impl Default for SunSpecDriver {
    fn default() -> Self {
        Self {
            unit_id: 1,
            unit_type_id: 0,
            scale_mantissa: 1,
            scale_exponent: -1,
            holding_register: 0,
            input_register: 0,
            quantity: 1,
            next_transaction: 1,
        }
    }
}

impl DriverTrait for SunSpecDriver {
    fn capability_discovery(&self) -> DriverResult<DeviceModel> {
        DeviceModel::try_new(
            "sunspec".into(),
            vec![
                ParameterDescriptor {
                    name: "holding".into(),
                    unit_id: self.unit_type_id,
                    unit_label: "register".into(),
                    range: [self.raw_to_fpv(i16::MIN), self.raw_to_fpv(i16::MAX)],
                    writable: true,
                },
                ParameterDescriptor {
                    name: "sunspec_model".into(),
                    unit_id: self.unit_type_id,
                    unit_label: "model".into(),
                    range: [
                        FixedPointValue::new(0, 0, self.unit_type_id),
                        FixedPointValue::new(65535, 0, self.unit_type_id),
                    ],
                    writable: false,
                },
            ],
        )
        .map_err(|e| DriverError::Capability(e.to_string()))
    }

    fn encode_read(&self, param: &str) -> DriverResult<Frame> {
        let mut c = self.clone();
        match param {
            "holding" => Ok(c.build_fc03(self.holding_register, self.quantity)),
            "input" => Ok(c.build_fc04(self.input_register, self.quantity)),
            "sunspec_model" | "sunspec" | "model" => {
                Ok(c.build_fc03(self.holding_register, self.quantity))
            }
            _ => Err(DriverError::UnsupportedParam(param.into())),
        }
    }

    fn decode_read_response(&self, frame: &[u8]) -> DriverResult<FixedPointValue> {
        let adu = parse_tcp_adu(frame)?;
        let fc = adu.pdu.first().copied().unwrap_or(0);
        let regs = decode_read_registers_response(&adu.pdu, fc)?;
        // Try SunSpec model discovery; fall back to raw first register.
        if let Ok(models) = sunspec_codec::decode_models(&regs) {
            if let Some(m) = models.first() {
                if let Some(v) = m.registers.first() {
                    return Ok(FixedPointValue::new(*v as i64, 0, self.unit_type_id));
                }
            }
        }
        let raw = regs.first().copied().unwrap_or(0) as i16;
        Ok(self.raw_to_fpv(raw))
    }

    fn encode_actuation(&self, permit: &ActuationPermitRef) -> DriverResult<Frame> {
        let mut c = self.clone();
        // Encode only what the permit allows: a write of the permitted value.
        let raw = self.fpv_to_raw(&permit.value)? as u16;
        Ok(c.build_fc16(self.holding_register, &[raw]))
    }

    fn decode_read_back(&self, frame: &[u8]) -> DriverResult<FixedPointValue> {
        let adu = parse_tcp_adu(frame)?;
        match adu.pdu.first().copied().unwrap_or(0) {
            0x03 | 0x04 => {
                let regs = decode_read_registers_response(&adu.pdu, adu.pdu[0])?;
                // Try SunSpec discovery first.
                if let Ok(models) = sunspec_codec::decode_models(&regs) {
                    if let Some(m) = models.first() {
                        if let Some(v) = m.registers.first() {
                            return Ok(FixedPointValue::new(*v as i64, 0, self.unit_type_id));
                        }
                    }
                }
                Ok(self.raw_to_fpv(regs.first().copied().unwrap_or(0) as i16))
            }
            0x06 => {
                if adu.pdu.len() < 5 {
                    return Err(DriverError::InvalidFrame("short FC06".into()));
                }
                let v = u16::from_be_bytes([adu.pdu[3], adu.pdu[4]]) as i16;
                Ok(self.raw_to_fpv(v))
            }
            0x10 => {
                decode_write_multiple_response(&adu.pdu, self.holding_register, self.quantity)?;
                Ok(self.raw_to_fpv(0))
            }
            fc => Err(DriverError::InvalidFrame(format!(
                "unexpected read-back FC 0x{fc:02x}"
            ))),
        }
    }

    fn encode_health_check(&self) -> DriverResult<Frame> {
        let mut c = self.clone();
        Ok(c.build_fc03(self.holding_register, 1))
    }

    fn decode_health_response(&self, frame: &[u8]) -> DriverResult<DriverHealth> {
        match parse_tcp_adu(frame) {
            Ok(adu) => {
                let healthy = parse_exception(&adu.pdu).is_none()
                    && matches!(adu.pdu.first().copied(), Some(0x03 | 0x04));
                Ok(DriverHealth {
                    healthy,
                    detail: format!("fc=0x{:02x}", adu.pdu.first().copied().unwrap_or(0)),
                })
            }
            Err(e) => Ok(DriverHealth {
                healthy: false,
                detail: e.to_string(),
            }),
        }
    }
}

// Type aliases for naming flexibility.
pub type SunSpecCodec = SunSpecDriver;
pub type SunSpec = SunSpecDriver;
