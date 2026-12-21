# SunSpec Driver (simulator-only)

This document describes the SunSpec driver shipped in `tirbase-drivers` and the
simulator in `tirbase-sim`. All statements here are **simulator-only**: they are
validated against the in-repo simulator and fuzz targets, not against physical
SunSpec devices. Hardware validation is a separate future step.

## Supported subset

- Transport: Modbus TCP framing (MBAP + PDU) reused from
  `tirbase_driver_api::modbus_codec` (FC 03 read holding registers, FC 04 read
  input registers, FC 06 write single register, FC 16 write multiple registers).
- Model discovery: `tirbase_driver_api::sunspec_codec::decode_models` decodes a
  SunSpec register map (header `0x5375 0x6E53`, model id + length words, end
  marker `0xFFFF`). Supported models are the subset the caller passes in; the
  codec does not invent vendor-specific addresses or model layouts.
- Actuation: only what the permit allows (a write of a limit or
  connect/disconnect value). Whether the device confirms determines Complete vs
  Unknown; that decision belongs to the guard, not this codec.
- SunSpec device simulator: `tirbase_sim::SunSpecSimServer` wraps a Modbus TCP
  server with a preloaded SunSpec register bank and supports fault injection
  (dropped, delayed, duplicated, reordered, and wrong-confirmation responses).

## Limits

- No physical device I/O: the driver is a pure codec and performs no socket or
  serial operations.
- No vendor-specific model layouts: register offsets and field meanings are left
  to the caller.
- No hardware validation: behaviour is proven only against the in-repo simulator
  and the committed fuzz corpus.
- No certification or production-ready claim.
- The simulator's fault injection is a test aid; it is not a model of any real
  device's failure modes.

## How to test

- Unit and conformance tests:
  - `tirbase-drivers/tests/sunspec.rs` (conformance, 3 tests)
  - `tirbase-drivers/tests/sunspec_sim.rs` (simulator integration, 6 tests)
  - `tirbase-drivers/tests/sunspec_negative.rs` (malformed, out-of-range, replayed,
    wrong-authority messages; 8 tests)
- Fuzz target: `tirbase-drivers/fuzz/fuzz_targets/sunspec_codec.rs`, registered in
  `scripts/check-fuzz-targets.sh` as `tirbase-drivers:sunspec_codec`.
- Gates: `bash scripts/check-claims.sh CLAIMS.md`, `bash scripts/check-docs-claims.sh`,
  `bash scripts/check-northstar.sh`, `python3 scripts/check-commercial-boundary.py`.

## CLAIMS

See `CLAIMS.md` for the machine-readable registry. SunSpec-related claims are
marked simulator-only; hardware validation is a separate future step.
