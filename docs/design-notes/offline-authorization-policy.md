# Decision Record — Offline Authorization and Revocation Policy (D-3)

**Decision ID:** D-3
**Status:** Accepted / Done
**Date:** 2026-12-15
**Owner:** Unassigned (core/auth maintainer)
**North Star:** §5.5 (explicit operational guarantees), §5.6 (offline-first, explicit revocation and risk policy)
**Blocks / unblocks:** NS-10.3 (dependency satisfied by this record)
**Related:** `docs/architecture/freshness-policy.md`, `docs/security/THREAT_MODEL.md` (RR-3),
`tirbase-core/src/auth/biscuit.rs`, `tirbase-core/src/auth/revocation.rs`,
`tirbase-core/src/api/mod.rs` (`DeploymentConfig.biscuit_ttl_secs`)

---

## 1. Context

Isolated devices keep a valid Biscuit token until its TTL expires. Revocation deltas and manager
roster updates arrive only when mesh connectivity is available, so `DeviceRevocationStatus` is
stale by design on an isolated node. There is no way to revoke a credential on a node that cannot
receive new information. The policy must therefore be explicit about (a) how long a credential may
be used offline, (b) what may be authorized when trust information is stale, and (c) what becomes
unavailable past a staleness threshold. This record does **not** promise instantaneous revocation
across a partition.

## 2. Decision

### (a) Bounded credential leases

A credential lease is the validity window of a Biscuit token (the `biscuit_ttl_secs` family of
values). Two lease classes are defined.

| Lease class | Config knob (new unless noted) | Default | Min | Max | Extended-risk override |
| --- | --- | --- | --- | --- | --- |
| Standard (non-critical operations) | `biscuit_ttl_secs` (existing) | 3600 s (1 h) | 3600 s | 86400 s (24 h) | Yes, up to `TTL_OVERRIDE_CEILING_SECS` (7 days) with the `EXTENDED_TTL` diagnostic and `extended_ttl_accepted_risk = true` |
| Critical commands | `critical_command_lease_ttl_secs` (new) | 3600 s (1 h) | 3600 s | 14400 s (4 h) | No — hard cap, no accepted-risk escape path |

Rules:

1. Every lease is bounded. No deployment may configure an unbounded or zero lease.
2. A critical-command lease must not exceed the standard lease configured for the same deployment:
   `critical_command_lease_ttl_secs <= min(biscuit_ttl_secs, 14400)`.
3. Critical commands are identified by `EnvelopeProfile.parameters[param].critical == true` and by
   the trust/policy mutation operations listed in section (c). They never use the extended-TTL
   accepted-risk path.
4. When a lease expires, authorization is unavailable until a new valid Biscuit token is presented
   or the device is re-enrolled. The device holds its last safe state; it does not fail open.

### (b) Offline authorization scope when trust information is stale

Trust information is the set of revocation deltas, the versioned authorized-manager roster, and the
trust root that a device has received. It is **stale** when no refresh has been received within
`trust_info_staleness_threshold_secs` (default 3600 s, mapped to the existing
`staleness_window_secs` / `time_staleness_window_secs`).

When trust information is stale but the credential lease is still valid:

1. The device may continue to act on its last-known trust state, which is **possibly stale**.
   `DeviceRevocationStatus.last_known_trust_level` and
   `last_revocation_delta_received_at` describe last-known state only. A missing or old timestamp
   is **unknown / stale**, never proof of non-revocation.
2. Non-critical commands follow the freshness policy in `docs/architecture/freshness-policy.md`
   (tolerance window `beacon_signal_loss_threshold_secs`, default 300 s) and are flagged
   `UNVERIFIED` via a `FreshnessUnverified` SecurityEvent.
3. Critical commands are rejected unless a valid challenge nonce is supplied (per the freshness
   policy, critical parameters always require a challenge nonce in `Unverified` state).
4. The device reports its trust state honestly in every response (stage-distinct fields:
   admitted / durably recorded / dispatched / device confirmed; `Unknown` is never reported as
   success).

### (c) Operations unavailable past the staleness threshold

Past `trust_info_staleness_threshold_secs` without a trust-info refresh, the following are
**unavailable** (rejected fail-closed) even if the credential lease is still valid:

1. Critical actuation commands (`EnvelopeProfile` parameters with `critical == true`).
2. Revocation, quarantine, saturate, and lockdown initiation or exit.
3. Policy bundle apply or loosen, key rotation, schema migration, and update apply.
4. Any command once the credential lease has expired.

The following remain **available** while trust information is stale:

1. Read-only status, diagnostics, and telemetry export.
2. Holding the last-safe state / per-target `safe_default` (no new actuation).
3. Non-critical commands within the freshness tolerance window, flagged `UNVERIFIED`.

Past credential-lease expiry, all authorization is unavailable until re-authentication.

## 3. Revocation honesty (no instantaneous revocation)

A revocation delta applies on receipt. An isolated node cannot receive it and may keep using a
non-revoked credential until the lease expires. Reconnection applies pending deltas and rechecks
authorization. Callers and operators must not interpret a successful offline operation as proof
that no revocation occurred elsewhere. This is consistent with North Star §5.6 and §5.5.

## 4. Defaults and configuration knobs

| Knob | Existing / new | Default | Notes |
| --- | --- | --- | --- |
| `biscuit_ttl_secs` | Existing (`DeploymentConfig`) | 3600 s | Standard credential lease TTL. |
| `extended_ttl_accepted_risk` | Existing | false | Gates leases above 24 h. |
| `critical_command_lease_ttl_secs` | New (NS-10.3) | 3600 s | Critical-command lease TTL; hard cap 14400 s; no extended override. |
| `staleness_window_secs` / `time_staleness_window_secs` | Existing | 3600 s | Trust-info staleness threshold. |
| `beacon_signal_loss_threshold_secs` | Existing | 300 s | Non-critical freshness tolerance after `Unverified`. |
| `degraded_timeout_secs` | Existing | 60 s | Comms-loss degraded mode trigger. |

Validation rule (NS-10.3): reject a configuration where
`critical_command_lease_ttl_secs > min(biscuit_ttl_secs, 14400)`.

## 5. Enforcement points (where NS-10.3 will enforce)

1. `tirbase-core/src/auth/biscuit.rs` — `TTL_MIN_SECS`, `TTL_MAX_SECS`, `TTL_OVERRIDE_CEILING_SECS`,
   `create_token`, `verify_token`: enforce standard and critical lease bounds.
2. `tirbase-core/src/auth/mod.rs` — `CapabilityManager::mint_token`, `verify_token`,
   `present_token`: apply the correct lease class and transition on expiry.
3. `tirbase-core/src/auth/revocation.rs` — `DeviceRevocationStatus`: expose
   `last_revocation_delta_received_at` as last-known/stale; add a staleness helper.
4. `tirbase-core/src/api/mod.rs` — `DeploymentConfig` (line ~6242): add
   `critical_command_lease_ttl_secs`, validate bounds at init, keep the `EXTENDED_TTL` diagnostic.
5. `tirbase-guard` time ratchet and freshness policy — `staleness_window_secs`,
   `beacon_signal_loss_threshold_secs`: trust-info staleness and degraded operation set.
6. Guard command pipeline Stage 3 (admission) and Stage 9 (freshness/challenge): reject critical
   commands and trust/policy mutations when trust info is stale.
7. Gateway config validation (`time_staleness_window_secs`) and command ingress
   (`mesh.rs`, `cloud.rs`, `local_admin.rs`): apply the policy at every ingress.
8. SDK / API responses: stage-distinct fields and honest `Unknown`/stale semantics.

## 6. Rationale

- A 1-hour default lease matches the existing Biscuit default and the freshness staleness window,
  keeping the policy consistent with deployed defaults.
- A 4-hour hard cap for critical commands limits the maximum window a partitioned or compromised
  device can hold critical-command authority, without requiring a shorter minimum than the existing
  1-hour Biscuit floor.
- Reusing the existing staleness window (3600 s) for trust information avoids a new, unrelated
  threshold and keeps operator configuration simple.
- Degrading critical operations first follows the freshness policy already adopted for critical
  parameters and the threat model's "never fail open" rule.
- No instantaneous revocation is promised; last-known state is reported honestly.

## 7. North Star wording update

`docs/programs/northstar.md` §5.6 is updated with one sentence stating that offline authorization
is bounded by a configured credential lease, that stale trust degrades to the documented operation
set, and that last-known trust state is reported as possibly stale. Doctrine is not weakened.

## 8. Follow-up

NS-10.3 implements and tests this policy in code/config. Until then, this record is the
authoritative definition and the runtime retains its current (permissive) behaviour
---

## 6. Partitioned device revocation bound (P024)

When a holder is revoked on the connected side of a partition, an isolated device
cannot receive the revocation delta. It keeps acting on its last-known trust state
until one of two events happens:

1. Connectivity returns and the pending revocation delta is applied, or
2. The credential lease expires (`now_est > lease_expiry`).

Until then, non-critical commands within the freshness tolerance window may still
be accepted and are flagged `UNVERIFIED`. Critical commands are rejected once trust
information is stale (section 2(c)), regardless of lease validity. Past lease
expiry, all authorization is unavailable until re-authentication, and the device
holds its last safe state (it does not fail open).

The bound is measured in authenticated time (`now_est`), not wall clock: a
wall-clock rollback cannot extend a lease. Scenario S36 (`tirbase-sim`) tests this
bound. Revocation is therefore not instantaneous across a partition; callers and
operators must not interpret a successful offline operation as proof that no
revocation occurred elsewhere (section 3).
