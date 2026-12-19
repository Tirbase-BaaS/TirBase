# CCSDS Telecommand Driver (simulator-only)

This document describes the CCSDS telecommand driver shipped in `tirbase-drivers`
and the simulator in `tirbase-sim`. All statements here are **simulator-only**:
they are validated against the in-repo simulator and fuzz targets, not against
physical ground stations. Hardware validation is a separate future step.

## Supported subset

- Transport: CCSDS telecommand framing with sync marker `1ACFFC1D` and CRC-16
  (`tirbase_driver_api::ccsds_codec`).
- Operations: command authorization, operator role checks, replay window checks,
  audit records, and uplink dispatch.
- Values: command id read-back as `FixedPointValue`.
- Actuation: only what the permit allows; a missing or wrong confirmation yields
  `Unknown`, never `Complete`.
- CCSDS device simulator: `tirbase_sim::CcsdsSimServer` is a plain TCP server
  that responds with command id `42` and supports fault injection (dropped,
  delayed, duplicated, reordered, and wrong-confirmation responses).

## Limits

- No physical device I/O: the driver is a pure codec and performs no socket or
  serial operations.
- No full CCSDS protocol: only the small subset above is implemented.
- Ground-segment only: no spacecraft-side security or on-orbit key management.
- No hardware validation: behaviour is proven only against the in-repo simulator
  and the committed fuzz corpus.
- No certification or production-ready claim.
- The simulator's fault injection is a test aid; it is not a model of any real
  device's failure modes.

## How to test

- Unit and conformance tests:
  - `tirbase-drivers/tests/ccsds.rs` (conformance, 2 tests)
  - `tirbase-drivers/tests/ccsds_sim.rs` (simulator integration, 5 tests)
  - `tirbase-drivers/tests/ccsds_negative.rs` (malformed, out-of-range, replayed,
    wrong-authority messages; 6 tests)
- Fuzz target: `tirbase-drivers/fuzz/fuzz_targets/ccsds_codec.rs`, registered in
  `scripts/check-fuzz-targets.sh` as `tirbase-drivers:ccsds_codec`.
- Gates: `bash scripts/check-claims.sh CLAIMS.md`, `bash scripts/check-docs-claims.sh`,
  `bash scripts/check-northstar.sh`, `python3 scripts/check-commercial-boundary.py`.

## CLAIMS

See `CLAIMS.md` for the machine-readable registry. CCSDS telecommand-related
claims are marked simulator-only; hardware validation is a separate future step.
