# OPC UA Driver (simulator-only)

This document describes the OPC UA driver shipped in `tirbase-drivers` and the
simulator in `tirbase-sim`. All statements here are **simulator-only**: they are
validated against the in-repo simulator and fuzz targets, not against physical
OPC UA servers or clients. Hardware validation is a separate future step.

## Supported subset

- Transport: OPC UA binary framing with magic `OPCU` (`tirbase_driver_api::opcua_codec`).
  Messages are length-prefixed; supported types are `ReadRequest` and `ReadResponse`.
- Node ids: numeric node identifiers only.
- Values: `Int32` read-back; a valid frame decodes to `FixedPointValue::new(1, 0, unit)`.
- Actuation: only what the permit allows; a missing or wrong confirmation yields
  `Unknown`, never `Complete`.
- OPC UA device simulator: `tirbase_sim::OpcUaSimServer` is a plain TCP binary
  server that responds with `Int32(1)` and supports fault injection (dropped,
  delayed, duplicated, reordered, and wrong-confirmation responses).

## Limits

- No physical device I/O: the driver is a pure codec and performs no socket or
  serial operations.
- No full OPC UA protocol: only the small binary subset above is implemented.
- No vendor-specific node layouts beyond numeric node ids.
- No hardware validation: behaviour is proven only against the in-repo simulator
  and the committed fuzz corpus.
- No certification or production-ready claim.
- The simulator's fault injection is a test aid; it is not a model of any real
  device's failure modes.

## How to test

- Unit and conformance tests:
  - `tirbase-drivers/tests/opcua.rs` (conformance, 3 tests)
  - `tirbase-drivers/tests/opcua_sim.rs` (simulator integration, 5 tests)
  - `tirbase-drivers/tests/opcua_negative.rs` (malformed, out-of-range, replayed,
    wrong-authority messages; 8 tests)
- Fuzz target: `tirbase-drivers/fuzz/fuzz_targets/opcua_codec.rs`, registered in
  `scripts/check-fuzz-targets.sh` as `tirbase-drivers:opcua_codec`.
- Gates: `bash scripts/check-claims.sh CLAIMS.md`, `bash scripts/check-docs-claims.sh`,
  `bash scripts/check-northstar.sh`, `python3 scripts/check-commercial-boundary.py`.

## CLAIMS

See `CLAIMS.md` for the machine-readable registry. OPC UA-related claims are
marked simulator-only; hardware validation is a separate future step.
