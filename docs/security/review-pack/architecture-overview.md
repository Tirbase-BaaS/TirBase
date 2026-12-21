# Architecture overview

## What TirBase is

Distributed trust and execution infrastructure for organizations operating across
disconnected, intermittently connected, and independently administered
environments. It sits beside existing databases, auth providers, brokers, and
devices. It does not replace them.

## Workspace layout

Crates (all under the repository root):

- `tirbase-core` — trust, identity, policy, execution, recovery, verification primitives.
- `tirbase-guard` — command guard, admission pipeline, freshness, time ratchet.
- `tirbase-types` — no_std core types (CommandMessage, FixedPointValue, Did, TargetId).
- `tirbase-gateway` — deployable runtime, persistence, comms, operator tooling.
- `tirbase-admin` — admin CLI.
- `tirbase-drivers` / `tirbase-driver-api` — device drivers and conformance kit.
- `tirbase-integrations` — connector primitives (Apache-2.0).
- `tirbase-sim` — simulator and HIL harness.
- `tirbase-sdk` — TypeScript SDK over WASM core.

## Command execution pipeline

```text
Command received -> Authenticate -> Authorize + admit -> Durably record ->
Dispatch to guard-owned driver -> Device confirmation -> Complete / Failed
                                 (timeout or missing confirmation) -> Unknown
```text

Admission is never reported as successful physical execution. An unconfirmed
outcome is `Unknown`, never `Complete`.

## Trust boundaries

1. Ingress boundary (guard): all commands converge on `CommandGuard::evaluate`.
2. Driver process boundary: guard owns device I/O; driver is sandboxed.
3. Local admin socket: SO_PEERCRED / mTLS.
4. Mesh transport: Noise handshake, delta signature verification.
5. Cloud API: mTLS, per-source token bucket before crypto.
6. WASM sandbox: fuel metering, deterministic profile validation.
7. SQLite persistence: WAL, synchronous=FULL, Actuating record first.

## Key mechanisms

- Identity: Ed25519 (default) or P-256 (TPM2) DIDs.
- Authorization: Biscuit capability tokens, scoped by role caveats.
- Policy: signed EnvelopeProfile per device (bounds, rate, dwell, cross-parameter constraints).
- Anti-replay: per (issuer, target) sliding bitmap.
- Authenticated time: TimeRatchet-backed `now_est`, not wall clock.
- Revocation: M-of-N accumulation, propagates over mesh.
- Durability: Applied_Effects_Ledger, two-tier receipts, group-commit fsync.
- Recovery: crash reconciliation, power-loss campaign tested.

## Cryptography

- Signatures: Ed25519 (64 bytes) or P-256 ECDSA (DER, variable).
- Hashing: SHA-256 for checkpoints and schema hashes.
- Transport: Noise XX (upgrade to Noise IK planned).
- Token format: Biscuit (Datalog).
- Key storage: `KeyStorage` trait with software backend; TPM/PKCS#11 stubs.

## Out of scope

See `docs/security/THREAT_MODEL.md` section 6. TirBase does not protect against
OS root compromise, physical attacks, bypass paths to legacy controllers, or
bugs within TirBase itself. External crypto review and pentest are pending.
