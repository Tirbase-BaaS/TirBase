# Design Note — IEC 61850 Driver (UNVERIFIED DRAFT)

Status: design note only. No code. Every protocol detail that has not been
verified against IEC 61850 is marked `UNVERIFIED`.

## Context

IEC 61850 is a power-system communication standard. This note covers the MMS
client control model for non-protection control only: select-before-operate and
direct control with enhanced security. GOOSE and protection functions are out of
scope. The guard sits on the client side next to the intelligent electronic
device (IED): it owns the transport and passes it to the driver child.

UNVERIFIED: exact MMS service set and control model details. UNVERIFIED: which
control model operations a minimal IED requires.

## Proxying versus terminating

- **Terminating (recommended).** The guard terminates the MMS association on the
  client side, parses each request and response, applies admission, and re-issues
  an equivalent message to the IED. The guard can refuse an actuating command
  before it is executed.
- **Proxying.** The guard forwards bytes and inspects passively. It cannot refuse
  an actuating command before execution, so it does not satisfy the
  Complete/Unknown contract.

Recommendation: terminating. Proxying is acceptable only for monitoring.

UNVERIFIED: whether a terminating intermediary is tolerated by real IEDs
(reconnection, association handling).

## Supported subset (proposed)

Transport: TCP with TPKT/COTP/Session/Presentation/ACSE, and TLS where
available. UNVERIFIED: exact TLS profile and certificate handling.

Subset services:

- MMS association establishment and release.
- Directory browsing and object read for non-protection objects.
- Control model operations on non-protection control objects:
  select, operate, cancel, and (where available) enhanced-security variants.
- Read-back of the controlled object after an operation.

UNVERIFIED: exact ACSI service names and MMS mapping. UNVERIFIED: which object
models and functional constraints are required.

## Operations that actuate

Each actuating operation requires a guard `ActuationPermit` and ends as `Complete`
only when the IED confirms; otherwise it ends as `Unknown`.

| IEC 61850 operation | Guard permit parameter | Complete when | Unknown when |
| --- | --- | --- | --- |
| Select (control object) | `select` (object reference) | IED confirms selection | No confirmation or timeout |
| Operate (direct control) | `operate` (object reference + value) | IED confirms operation | No confirmation or timeout |
| Select-before-operate | `select_then_operate` (object reference + value) | Select and operate are both confirmed | Select fails, operate is not confirmed, or timeout |
| Cancel | `cancel` (object reference) | IED confirms cancellation | No confirmation or timeout |
| Enhanced-security operate | `operate_enhanced` (object reference + value + security token) | IED confirms the secured operation | No confirmation, security failure, or timeout |

Read-only operations (directory, read, reporting) do not require a permit and do
not actuate. UNVERIFIED: exact control model state machine and confirmation
codes. UNVERIFIED: timeout and retry rules. UNVERIFIED: whether read-back is
required to move from Unknown to Complete.

## Library choice and licence compatibility

Preferred: a pure-Rust implementation. A C library through FFI requires a
written justification. The AGPL-3.0-only core and the Apache-2.0 API crate must
remain licence-compatible.

Candidate libraries (licence verdict):

- `iec61850-kit` (hupe1980): pure Rust, MMS client/server, GOOSE, Sampled
  Values, SCL, no_std-capable, sans-IO cores. Licence MIT OR Apache-2.0.
  **Licence-compatible** with both crates. Verdict: preferred candidate for
  evaluation.
- `iec61850-rust` (csp0924): pure Rust, MMS stack, client/server, SCL.
  Licence MIT OR Apache-2.0. **Licence-compatible.** Verdict: strong second
  candidate.
- `iec61850` (mzaniolo): pure Rust, MMS client only. Licence MIT.
  **Licence-compatible.** Verdict: client-only; useful reference, limited scope.
- `openiec61850` (SergeiLitvinov): Rust with C SDK bindings. Licence
  Apache-2.0. **Licence-compatible for the Rust parts**, but uses FFI. Verdict:
  usable only with a written FFI justification; not preferred.
- `rs-iec61850` (dscsystems): pure Rust, full protocol family. Licence
  non-commercial. **Incompatible** with production use. Verdict: evaluation only.

Licence verdict: prefer a pure-Rust crate with MIT OR Apache-2.0 licence, most
likely `iec61850-kit` or `iec61850-rust`. If no candidate covers the required
control model subset, implement the subset in pure Rust inside
`tirbase-drivers` and `tirbase-driver-api`. Any C or C++ library requires a
written FFI justification added to this note first.

UNVERIFIED: exact crate versions, API stability, and control-model coverage of
each candidate. UNVERIFIED: whether any candidate supports enhanced security.

## Simulator plan

- A simulated IED that speaks the subset above over TCP (and optionally TLS) to
  the guard's terminating endpoint.
- The simulator exposes non-protection control objects and reports Complete or
  Unknown outcomes for each actuating operation.
- Fault injection: dropped messages, delayed responses, duplicated frames,
  reordered messages, and wrong confirmation payloads (mirroring the SunSpec and
  OPC UA simulator approach).
- The simulator must not require real field equipment.
- GOOSE and protection functions are not simulated.

UNVERIFIED: simulator library choices and TLS handling.

## Unsupported features (first implementation)

- GOOSE publishing and subscribing.
- Sampled Values.
- Protection functions and protection-related control objects.
- Full SCL engineering and runtime model instantiation beyond the subset.
- Report control blocks and logging beyond basic read.
- File services.
- Certificate-based ACSE authentication beyond the subset.
- All MMS services beyond association, directory, read, and control.

## Notes

- The guard must not claim certification or production-readiness for IEC 61850.
- All protocol details marked `UNVERIFIED` must be confirmed against the IEC 61850
  standards before implementation begins.
