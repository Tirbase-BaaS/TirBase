# Design Note — DNP3 (IEEE 1815) Driver (UNVERIFIED DRAFT)

Status: design note only. No code. Every protocol detail that has not been verified
against IEEE Std 1815 is marked `UNVERIFIED`.

## Context

DNP3 (IEEE 1815) is a SCADA protocol used in electric power and water systems.
It runs between a master and an outstation over serial, TCP, UDP, or TLS. The guard
sits on the master side next to the outstation: it owns the transport file
descriptor and passes it to the driver child. This note designs for that placement.

UNVERIFIED: exact link-layer, transport, and application-layer framing details.
UNVERIFIED: which DNP3 function codes and object groups a minimal outstation
requires.

## Proxying versus terminating

- **Terminating (recommended).** The guard terminates the DNP3 session on the
  master side, parses each request and response, applies admission, and re-issues
  an equivalent message to the outstation. The guard can refuse an actuating
  command before it is executed.
- **Proxying.** The guard forwards bytes and inspects passively. It cannot refuse
  an actuating command before execution, so it does not satisfy the
  Complete/Unknown contract.

Recommendation: terminating. Proxying is acceptable only for monitoring.

UNVERIFIED: whether a terminating intermediary is tolerated by real outstations
(reconnection, source/destination address remapping).

## Supported subset (proposed)

Transport: TCP (port 20000), TLS (port 19999), UDP, and serial. Secure
authentication is used where available: TLS (IEC 62351-3) for TCP links and
Secure Authentication version 5 (SAv5, IEEE 1815-2012 clause 7) for critical
functions. UNVERIFIED: exact TLS profile and SAv5 key-management steps.

Subset objects and functions:

- Binary inputs and analog inputs: read-only observation.
- Control relay output block (CROB): select-before-operate and direct operate.
- Analog output block: select-before-operate and direct operate.
- Time and date, device attributes: read-only where needed.

UNVERIFIED: exact object group and variation numbers for each. UNVERIFIED: which
function codes are mandatory for a minimal implementation.

## Operations that actuate

Each actuating operation requires a guard `ActuationPermit` and ends as `Complete`
only when the outstation confirms; otherwise it ends as `Unknown`.

| DNP3 operation | Guard permit parameter | Complete when | Unknown when |
| --- | --- | --- | --- |
| Select-before-operate (CROB) | `relay_select_operate` (point + on/off state) | Select succeeds, operate is issued, and the outstation confirms the operate | Select fails, operate is not confirmed, or timeout |
| Direct operate (CROB) | `relay_direct_operate` (point + on/off state) | Outstation confirms the operate | No confirmation or timeout |
| Select-before-operate (analog output) | `analog_select_operate` (point + value) | Select succeeds, operate is issued, and the outstation confirms the operate | Select fails, operate is not confirmed, or timeout |
| Direct operate (analog output) | `analog_direct_operate` (point + value) | Outstation confirms the operate | No confirmation or timeout |

Read-only operations (binary inputs, analog inputs, counters, events, time) do
not require a permit and do not actuate.

UNVERIFIED: exact operate confirmation and status codes. UNVERIFIED: timeout and
retry rules. UNVERIFIED: whether read-back is required to move from Unknown to
Complete.

## Library choice and licence compatibility

Preferred: a pure-Rust implementation. A C library through FFI requires a
written justification.

Candidate libraries (licence verdict):

- `stepfunc/dnp3`: pure Rust, IEEE 1815 master and outstation, TCP/UDP/serial/TLS,
  SAv5. Licence is non-commercial / non-production. **Incompatible with
  production use** in the AGPL-3.0-only core and the Apache-2.0 API crate without
  a paid commercial licence. Verdict: not usable for production; evaluation only.
- `opendnp3` (dnp3/opendnp3): C++, Apache-2.0 licence. **Licence-compatible**
  with both crates, but the project is end-of-life (archived 2022) and would
  require FFI. Verdict: usable only with a written FFI justification and an
  internal maintenance plan; not recommended.
- `go-dnp3` (otfabric): pure Go, MIT licence, includes SAv5. Licence-compatible
  but not Rust. Verdict: reference implementation and test oracle only; not a
  dependency.
- `rusty-dnp3-outstation`: Rust, MIT or Apache-2.0, very small (12 lines).
  Licence-compatible. Verdict: insufficient scope; useful as a starting point only.

Licence verdict: implement the subset in pure Rust inside `tirbase-drivers` and
`tirbase-driver-api`. No external DNP3 library is compatible and maintained
enough for production use. If a C or C++ library is ever needed, a written
justification must be added here first.

UNVERIFIED: exact Rust crate versions and API stability. UNVERIFIED: whether any
additional open-source Rust DNP3 crate exists with a compatible licence.

## Simulator plan

- A simulated outstation that speaks the subset above over TCP (and optionally
  TLS) to the guard's terminating endpoint.
- The simulator exposes control relay output blocks and analog output blocks and
  reports Complete or Unknown outcomes for each actuating operation.
- Fault injection: dropped messages, delayed responses, duplicated frames,
  reordered messages, and wrong confirmation payloads (mirroring the SunSpec and
  OPC UA simulator approach).
- The simulator must not require real field equipment.
- Secure authentication exercised where available: TLS link and SAv5 critical
  function authentication.

UNVERIFIED: simulator library choices and TLS handling.

## Unsupported features (first implementation)

- Full DNP3 object model beyond the subset above.
- Multi-drop serial with multiple outstations on one line.
- Firmware update and configuration beyond outputs.
- Event buffers and unsolicited responses beyond basic polling.
- DNP3-SL / AMP certificate-based security (successor to SAv5).
- All DNP3 function codes beyond read and the four operate variants above.

## Notes

- The guard must not claim certification or production-readiness for DNP3.
- All protocol details marked `UNVERIFIED` must be confirmed against IEEE Std 1815
  before implementation begins.
