# Design Note — OPC UA Driver (UNVERIFIED DRAFT)

Status: design note only. No code. Every protocol detail that has not been verified
against the official OPC Foundation specification is marked `UNVERIFIED`.

## Context

OPC UA (OPC Unified Architecture) is a client/server protocol for industrial
automation. The guard must sit on the client side, talking to an OPC UA server
on a device or gateway. This note designs for that placement.

UNVERIFIED: exact OPC UA Binary protocol message layout, security channel
handshake, and session establishment steps. UNVERIFIED: which OPC UA services are
mandatory for a minimal server.

## Proxying versus terminating

Two options for the guard's position:

- **Terminating (recommended).** The guard terminates the OPC UA session on the
  client side. It issues OPC UA service calls, applies admission, and translates
  results into guard outcomes. The guard owns the session and can refuse or
  rewrite actuating operations before they reach the server.
- **Proxying.** The guard forwards bytes and inspects messages passively. This is
  simpler but cannot refuse an actuating operation before it is executed by the
  server, so it does not satisfy the guard's Complete/Unknown contract.

Recommendation: terminating. Proxying is acceptable only for monitoring, not for
admission.

UNVERIFIED: whether the server tolerates a terminating intermediary that
re-issues service calls under its own session.

## Supported subset (proposed)

Client-side, read-only observation plus the two actuating operations below. All
other OPC UA services are out of scope for the first implementation.

Subset:

- Read (single and batch attribute reads).
- Write (single and batch attribute writes).
- Method call (call a method on an object node).
- Subscriptions for values (monitored items with data change notifications).

UNVERIFIED: exact service set and attribute list for a minimal client.
UNVERIFIED: subscription parameters (publishing interval, queue size, sampling
interval) and their limits.

### Operations that actuate

Each actuating operation maps to a guard `ActuationPermit` and produces `Complete`
only when the server confirms; otherwise `Unknown`.

| OPC UA operation | Guard permit parameter | Complete when | Unknown when |
| --- | --- | --- | --- |
| Write (variable value) | `write_value` (node id, value) | Server returns `Good` status and the written value is read back | Bad status, timeout, or mismatched read-back |
| Method call | `method_call` (object id, method id, arguments) | Server returns `Good` status and the expected output arguments | Bad status, timeout, or unexpected output |

UNVERIFIED: exact service request/response shapes, status codes, and argument
encoding for Write and Call in OPC UA Binary. UNVERIFIED: timeout values and
retry rules.

### Read-only observation (no permit)

Read, Browse, and subscription data changes are observed and forwarded. They do
not actuate and do not require a permit. UNVERIFIED: the full list of read-only
services for a minimal client.

## Security policies and certificate trust

Security must be explicit. The guard must not silently fall back to an unsecured
endpoint.

- Supported security policies: `None` (monitoring only, never for actuation),
  `Basic256Sha256`, `Aes128_Sha256_RsaOaep`, `Aes256_Sha256_RsaPss`.
  UNVERIFIED: which policies a target server supports.
- Message security mode: `Sign` or `SignAndEncrypt` for any actuating operation.
  `None` is permitted only for read-only observation.
- Certificate trust: the guard holds an approved server certificate (pinned leaf
  or trust list). A server certificate that is not in the trust list is rejected.
  The guard presents its own application certificate and private key.
- User identity: anonymous or username/password token, as configured per device.
  UNVERIFIED: token policy handling and secure channel renewal.
- Certificate rotation: out of scope for the first implementation; the trust list
  is updated by an operator action.

UNVERIFIED: certificate chain validation rules, revocation checking, and trust
list format. UNVERIFIED: secure channel renewal and session re-authentication.

## Library choice and licence compatibility

Preferred: a pure-Rust implementation. A C library through FFI requires a written
justification.

Candidate libraries (licence verdict):

- `opcua-kit` (hupe1980): pure Rust, OPC UA client/server/UADP, `no_std` +
  `alloc` for the UADP codec, features for client, control (Write/Method Call),
  server, subscriptions, licence MIT or Apache-2.0. **Compatible** with the
  AGPL-3.0-only core and the Apache-2.0 API crate. Recommended: it is pure Rust,
  has no C dependency, and its licence is compatible with both the AGPL-3.0-only
  core and the Apache-2.0 API crate. The `control` feature covers Write and
  Method Call; `client` covers Read and subscriptions.
- `locka99/opcua` (and its `async-opcua` fork): pure Rust, licence MPL-2.0.
  **Compatible** (MPL-2.0 is file-level copyleft and does not infect the
  AGPL core or the Apache-2.0 API crate when used as a dependency), but less
  active and larger. Alternative if `opcua-kit` proves unsuitable.
- `open62541` (C99, via Rust bindings): full OPC UA implementation, licence
  MPL-2.0. **Requires a written justification** before use, because it is a C
  library reached through FFI. Not recommended for the first implementation.
- OPC Foundation reference SDK: dual licence (RCL for members, GPL v2 for
  non-members). **Incompatible** with the AGPL core and the Apache-2.0 API crate.
  Do not use.

Licence verdict: use `opcua-kit` (MIT or Apache-2.0) as the primary candidate.
It is pure Rust, has no C dependency, and its licence is compatible with both the
AGPL-3.0-only core and the Apache-2.0 API crate. If a C library is ever needed,
a written justification must be added here first.

UNVERIFIED: the exact crate versions and API stability of `opcua-kit`.
UNVERIFIED: whether `opcua-kit` supports the terminating-intermediary pattern or
only end-to-end client/server roles. UNVERIFIED: security policy coverage in
`opcua-kit` (which policies and modes are implemented).

## Simulator plan

- A simulated OPC UA server that exposes a small address space with variables,
  methods, and monitored items.
- The simulator supports Read, Write, Method Call, and value subscriptions.
- The simulator exposes the two actuating operations and reports Complete or
  Unknown outcomes for each.
- Fault injection: dropped messages, delayed responses, duplicated frames,
  reordered messages, and wrong status codes (mirroring the SunSpec simulator
  approach).
- The simulator must not require a real device or OPC UA server.
- Security: the simulator supports `None` and at least one secured policy for
  testing certificate trust.

UNVERIFIED: OPC UA server library choice for the simulator (whether `opcua-kit`
server feature is sufficient, or whether a separate implementation is needed).
UNVERIFIED: TLS/certificate handling for the simulator endpoint.

## Unsupported features (first implementation)

- Historical access (HA) and historical events.
- Alarms and conditions beyond basic event subscriptions.
- Complex data types and structured arrays.
- Companion specifications and custom nodesets beyond a minimal address space.
- Multi-server and aggregation.
- OPC UA PubSub over MQTT/UDP (only UADP over a supplied transport is in scope
  via `opcua-kit`'s `pubsub` feature, and only if needed).
- Certificate rotation and trust list management beyond operator action.
- Anonymous-to-secured fallback.

## Notes

- The guard must not claim certification or production-readiness for OPC UA.
- All protocol details marked `UNVERIFIED` must be confirmed against the official
  OPC UA specification before implementation begins.
- Security policies and certificate trust must be explicit in every deployment.
