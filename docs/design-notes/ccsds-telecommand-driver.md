# Design Note — CCSDS Telecommand Driver (UNVERIFIED DRAFT)

Status: design note only. No code. Every protocol detail that has not been
verified against the CCSDS Space Data Link Security (SDLS) standard is marked
`UNVERIFIED`.

## Context

This note covers ground-segment telecommand authorization and audit only: the
guard checks and logs commands before they go to the uplink chain. The guard
sits next to the uplink chain and owns the path to the ground station. It does
not fly on the spacecraft.

Scope is authorization and audit before uplink. It is not spacecraft-side
security, key management on orbit, or mission planning.

UNVERIFIED: exact CCSDS SDLS standard edition, section numbers, and field
layouts. UNVERIFIED: whether SDLS is the right standard for the target mission
or whether a mission-specific security layer applies.

## Proxying versus terminating

- **Terminating (recommended).** The guard terminates the telecommand session on
  the ground side, parses each command, applies authorization and audit, and
  re-issues an equivalent command to the uplink chain. The guard can refuse a
  command before it is uplinked.
- **Proxying.** The guard forwards bytes and inspects passively. It cannot
  refuse a command before uplink, so it does not satisfy the Complete/Unknown
  contract.

Recommendation: terminating. Proxying is acceptable only for monitoring.

UNVERIFIED: whether a terminating intermediary is tolerated by real ground
stations (reconnection, sequence handling, test procedures).

## Supported subset (proposed)

Transport: TCP or serial to the ground station, with TLS where available.
UNVERIFIED: exact transport, framing, and port.

Subset services:

- Command authorization before uplink.
- Operator role checks.
- Replay window checks.
- Audit record for every command attempt.
- Read-back of command status where available.

UNVERIFIED: exact telecommand frame format, command identifier layout, and
status reporting. UNVERIFIED: which commands a minimal ground station requires.

## Operations that actuate

Each actuating operation requires a guard `ActuationPermit` and ends as
`Complete` only when the uplink chain confirms; otherwise it ends as `Unknown`.

| Operation | Guard permit parameter | Complete when | Unknown when |
| --- | --- | --- | --- |
| Command authorization | `authorize_command` (command id + operator) | Authorization granted and logged | Denied or audit failure |
| Operator role check | `check_operator_role` (operator + role) | Role is allowed for the command | Role missing or not allowed |
| Replay window check | `check_replay_window` (command id + sequence) | Sequence is fresh and in window | Replay or outside window |
| Audit record | `audit_command` (command + outcome) | Audit persisted | Audit failure |
| Uplink dispatch | `dispatch_command` (command payload) | Uplink chain confirms | No confirmation or timeout |

Read-only operations (status read, telemetry) do not require a permit and do not
actuate. UNVERIFIED: exact authorization and audit rules. UNVERIFIED: timeout
and retry rules. UNVERIFIED: whether read-back is required to move from Unknown
to Complete.

## Library choice and licence compatibility

Preferred: a pure-Rust implementation. A C library through FFI requires a
written justification. The AGPL-3.0-only core and the Apache-2.0 API crate must
remain licence-compatible.

Candidate libraries (licence verdict):

- None identified yet for CCSDS SDLS telecommand authorization. UNVERIFIED:
  whether any pure-Rust crate implements SDLS or CCSDS telecommand security.

Licence verdict: implement the subset in pure Rust inside `tirbase-drivers` and
`tirbase-driver-api`. Any C or C++ library requires a written FFI justification
added to this note first. No dependency on a non-commercial or GPL-incompatible
crate is allowed.

UNVERIFIED: exact crate availability and API stability.

## Simulator plan

- A simulated ground station that speaks the subset above over TCP (or serial)
  to the guard's terminating endpoint.
- The simulator exposes command authorization, role checks, replay windows, and
  audit outcomes.
- Fault injection: dropped messages, delayed responses, duplicated frames,
  reordered messages, and wrong confirmation payloads (mirroring the SunSpec and
  OPC UA simulator approach).
- The simulator must not require real ground equipment.
- Spacecraft-side functions are not simulated.

UNVERIFIED: simulator library choices and transport handling.

## Unsupported features (first implementation)

- Spacecraft-side security and on-orbit key management.
- Full CCSDS SDLS beyond authorization and audit.
- Mission planning and scheduling.
- Telemetry processing beyond status read-back.
- Certification or production-ready claims.
- Any feature not listed in the supported subset.

## Notes

- The guard must not claim certification or production-readiness for CCSDS.
- All protocol details marked `UNVERIFIED` must be confirmed against the CCSDS
  SDLS standard before implementation begins.
- Ground-segment only: this note does not cover spacecraft software.
