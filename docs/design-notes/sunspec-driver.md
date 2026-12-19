# SunSpec driver design note

## Scope

SunSpec models are Modbus register maps with a discovery header. This note
reuses the existing Modbus driver. It adds model discovery and the common
model plus inverter, storage and controls models.

No code is included.

## Subset supported

- Read and write of limits and connect/disconnect through controls models.
- Common model discovery.
- Inverter, storage and controls models.

## Unsupported features

- Other SunSpec models are not supported.
- Vendor-specific extensions are not supported.
- Firmware update and configuration beyond limits are not supported.

## Mapping to guard outcomes

- A read request is admitted by the guard and returns Complete when the
  device confirms the value.
- A write of a limit or connect/disconnect is admitted by the guard. It ends
  as Complete only when the device confirms. If the device does not confirm,
  it ends as Unknown.
- The guard permit is required before any actuation.

## Library choice

Prefer a pure-Rust implementation. A C library through FFI needs a written
justification. Licence compatibility: AGPL core, Apache-2.0 api crate. Any
external library must be compatible with both.

## SunSpec licence

Use of SunSpec model files must be checked against the SunSpec licence.
Status: UNVERIFIED.

## Simulator plan

Use a Modbus simulator with a discovery header and the common model plus
inverter, storage and controls models. Register addresses and message details
are UNVERIFIED.

## Unverified protocol details

- Register addresses: UNVERIFIED.
- Model discovery steps: UNVERIFIED.
- Vendor-specific fields: UNVERIFIED.
