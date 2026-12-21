# Design Note — OCPP Charger-Side Driver (UNVERIFIED DRAFT)

Status: design note only. No code. Every protocol detail that has not been verified
against the official Open Charge Alliance specification is marked `UNVERIFIED`.

## Context

OCPP (Open Charge Point Protocol) 1.6J and 2.0.1 carry JSON messages over WebSocket
between a charger (charge point) and a central system (CSMS). The guard must sit on
the charger side, either in a local controller or in a TirBase gateway running next
to the charger. This note designs for that placement.

UNVERIFIED: exact WebSocket sub-protocol names, message framing, and heartbeat
intervals for OCPP 1.6J and 2.0.1. UNVERIFIED: which OCPP messages are mandatory
versus optional for a minimal charge point.

## Proxying versus terminating

Two options for the guard's position:

- **Terminating (recommended).** The guard terminates the OCPP WebSocket on the
  charger side. It parses each message, applies admission, and re-issues an
  equivalent message to the upstream CSMS over a separate connection. The guard
  owns the charger-side session and can refuse or rewrite actuating commands before
  they reach the charger firmware.
- **Proxying.** The guard forwards bytes and inspects messages passively. This is
  simpler but cannot refuse an actuating command before it is executed by the
  charger, so it does not satisfy the guard's Complete/Unknown contract.

Recommendation: terminating. Proxying is acceptable only for monitoring, not for
admission.

UNVERIFIED: whether the CSMS tolerates a terminating intermediary that re-issues
messages under its own WebSocket connection (reconnection, transaction id
remapping).

## Supported subset (proposed)

Charger-side, read-only observation plus the five actuating operations below. All
other OCPP actions are out of scope for the first implementation.

### Operations that actuate

Each actuating operation maps to a guard `ActuationPermit` and produces `Complete`
only when the charger confirms; otherwise `Unknown`.

| OCPP action | Guard permit parameter | Complete when | Unknown when |
| --- | --- | --- | --- |
| `SetChargingProfile` | `charging_profile` limit write | Charger accepts the profile and the new limit is read back | No confirmation, timeout, or mismatched read-back |
| `RemoteStartTransaction` | `remote_start` (transaction start) | Charger confirms transaction started with a transaction id | No confirmation or timeout |
| `RemoteStopTransaction` | `remote_stop` (transaction stop) | Charger confirms transaction stopped | No confirmation or timeout |
| `Reset` | `reset` (soft/hard reset) | Charger reboots and re-registers | No re-registration within the timeout |
| `UpdateFirmware` | `firmware_update` (firmware URI) | Charger reports `FirmwareStatusNotification` `Installed` | Any other status or timeout |

UNVERIFIED: exact field names, payload shapes, and confirmation messages for each
action in OCPP 1.6J and 2.0.1. UNVERIFIED: timeout values and retry rules.

### Read-only observation (no permit)

Boot notification, status notification, meter values, heartbeat, and
authorization are observed and forwarded. They do not actuate and do not require a
permit. UNVERIFIED: the full list of read-only messages for a minimal charge point.

## Library choice and licence compatibility

Preferred: a pure-Rust implementation. A C library through FFI requires a written
justification.

Candidate libraries (licence verdict):

- `ocpp-kit` (hupe1980): pure Rust, sans-I/O protocol engine, OCPP 1.6J / 2.0.1 /
  2.1, `no_std` + `alloc`, licence MIT or Apache-2.0. **Compatible** with the
  AGPL-3.0-only core and the Apache-2.0 API crate. Recommended for the
  message types and framing layer.
- `ocpp_rs` (angelorodem): pure Rust, `no_std` + `alloc`, OCPP 1.6 and 2.1,
  licence MIT. **Compatible.** Alternative if `ocpp-kit` proves unsuitable.
- `rust-ocpp` (codelabsab): pure Rust, OCPP 1.6 / 2.0.1 / 2.1, licence not
  stated clearly in the available sources. **Verdict pending** — must be confirmed
  before use.
- `ocpp-client` (flowionab): pure Rust, licence Apache-2.0. **Compatible**, but
  focuses on client transport; less suited to a terminating intermediary.
- `ocpp-types` (flowionab): pure Rust, `no_std`, licence not stated clearly.
  **Verdict pending.**

Licence verdict: use `ocpp-kit` (MIT or Apache-2.0) as the primary candidate. It
is pure Rust, has no C dependency, and its licence is compatible with both the
AGPL-3.0-only core and the Apache-2.0 API crate. If a C library is ever needed,
a written justification must be added here first.

UNVERIFIED: the exact crate versions and API stability of `ocpp-kit`. UNVERIFIED:
whether `ocpp-kit`'s sans-I/O engine supports the terminating-intermediary pattern
or only end-to-end station/CSMS roles.

## Simulator plan

- A simulated charge point that speaks OCPP 1.6J and 2.0.1 over WebSocket to the
  guard's terminating endpoint.
- The simulator exposes the five actuating operations and reports Complete or
  Unknown outcomes for each.
- Fault injection: dropped messages, delayed responses, duplicated frames,
  reordered messages, and wrong confirmation payloads (mirroring the SunSpec
  simulator approach).
- The simulator must not require a real charger or CSMS.

UNVERIFIED: WebSocket server library choice for the simulator (tokio-tungstenite
licence and fit). UNVERIFIED: TLS handling for the simulator endpoint.

## Unsupported features (first implementation)

- OCPP-S (SOAP) transport.
- Smart charging schedules beyond a single limit profile.
- Firmware download over HTTP (only the URI is passed; download is the charger's
  responsibility).
- Multi-connector and multi-EVSE topologies.
- Reservation, local authorization list management, and diagnostics upload.
- OCPP 2.1.

## Notes

- The guard must not claim certification or production-readiness for OCPP.
- All protocol details marked `UNVERIFIED` must be confirmed against the official
  OCPP 1.6J and 2.0.1 specifications before implementation begins.
