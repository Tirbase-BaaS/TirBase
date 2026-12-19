# DNP3 Driver (simulator-only)

This document describes the DNP3 driver shipped in `tirbase-drivers` and the
simulator in `tirbase-sim`. All statements here are **simulator-only**: they are
validated against the in-repo simulator and fuzz targets, not against physical
DNP3 outstations. Hardware validation is a separate future step.

## Supported subset

- Transport: DNP3 link-layer frames with start bytes `05 64`, length, control,
  destination and source addresses, and CRC-16/DNP (`tirbase_driver_api::dnp3_codec`).
- Application layer: application control byte, function code, internal indications,
  object header (group, variation, qualifier, range) and object data.
- Read responses: analog input values are decoded from the object data as a
  16-bit little-endian integer and returned as `FixedPointValue`.
- Actuation: only what the permit allows; a missing or wrong confirmation yields
  `Unknown`, never `Complete`.
- DNP3 device simulator: `tirbase_sim::Dnp3SimServer` is a plain TCP server that
  responds with value `1` and supports fault injection (dropped, delayed,
  duplicated, reordered, and wrong-confirmation responses).

## Limits

- No physical device I/O: the driver is a pure codec and performs no socket or
  serial operations.
- No full DNP3 protocol: only the small subset above is implemented.
- No hardware validation: behaviour is proven only against the in-repo simulator
  and the committed fuzz corpus.
- No certification or production-ready claim.
- The simulator's fault injection is a test aid; it is not a model of any real
  device's failure modes.

## How to test

- Unit and conformance tests:
  - `tirbase-drivers/tests/dnp3.rs` (conformance, 2 tests)
  - `tirbase-drivers/tests/dnp3_sim.rs` (simulator integration, 5 tests)
  - `tirbase-drivers/tests/dnp3_negative.rs` (malformed, out-of-range, replayed,
    wrong-authority messages; 8 tests)
- Fuzz target: `tirbase-drivers/fuzz/fuzz_targets/dnp3_codec.rs`, registered in
  `scripts/check-fuzz-targets.sh` as `tirbase-drivers:dnp3_codec`.
- Gates: `bash scripts/check-claims.sh CLAIMS.md`, `bash scripts/check-docs-claims.sh`,
  `bash scripts/check-northstar.sh`, `python3 scripts/check-commercial-boundary.py`.

## CLAIMS

See `CLAIMS.md` for the machine-readable registry. DNP3-related claims are
marked simulator-only; hardware validation is a separate future step.
