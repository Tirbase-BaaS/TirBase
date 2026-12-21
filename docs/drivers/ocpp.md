# OCPP Driver (simulator-only)

This document describes the OCPP charger-side driver shipped in `tirbase-drivers`
and the simulator in `tirbase-sim`. All statements here are **simulator-only**: they
are validated against the in-repo simulator and fuzz targets, not against physical
chargers or central systems. Hardware validation is a separate future step.

## Supported subset

- Transport: OCPP-J (JSON over WebSocket) framing. The guard terminates the
  WebSocket on the charger side; this codec handles the JSON message framing
  only (`tirbase_driver_api::ocpp_codec`).
- Versions: OCPP 1.6J and 2.0.1 message shapes (UNVERIFIED against the official
  specifications).
- Message types: CALL (2), CALLRESULT (3), CALLERROR (4).
- Actuating operations: `SetChargingProfile`, `RemoteStartTransaction`,
  `RemoteStopTransaction`, `Reset`, `UpdateFirmware`.
- Read-only observation: `BootNotification`, `Heartbeat`, `StatusNotification`,
  `MeterValues`, `Authorize`.
- Actuation encodes only what the permit allows. A missing confirmation yields
  `Unknown`, never `Complete`.

## Limits

- No physical device I/O: the driver is a pure codec and performs no socket or
  WebSocket operations.
- No WebSocket transport in this crate: the guard owns all I/O.
- No vendor-specific extensions beyond the listed subset.
- No hardware validation: behaviour is proven only against the in-repo simulator
  and the committed fuzz corpus.
- No certification or production-ready claim.
- All protocol details are UNVERIFIED until checked against the official OCPP
  1.6J / 2.0.1 specifications.

## How to test

- Unit and conformance tests:
  - `tirbase-drivers/tests/ocpp.rs` (conformance, 3 tests)
  - `tirbase-drivers/tests/ocpp_sim.rs` (simulator integration, 5 tests)
  - `tirbase-drivers/tests/ocpp_negative.rs` (malformed, out-of-range, replayed,
    wrong-authority messages; 8 tests)
- Fuzz target: `tirbase-drivers/fuzz/fuzz_targets/ocpp_codec.rs`, registered in
  `scripts/check-fuzz-targets.sh` as `tirbase-drivers:ocpp_codec`.
- Gates: `bash scripts/check-claims.sh CLAIMS.md`, `bash scripts/check-docs-claims.sh`,
  `bash scripts/check-northstar.sh`, `python3 scripts/check-commercial-boundary.py`.

## CLAIMS

See `CLAIMS.md` for the machine-readable registry. OCPP-related claims are
marked simulator-only; hardware validation is a separate future step.
