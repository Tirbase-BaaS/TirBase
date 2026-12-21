# TirBase Remediation Findings — Organized by Workstream

> Consolidated audit of integration defects, hardening gaps, and design vulnerabilities. Organized into three execution-oriented workstreams for remediation planning.

**Generated**: 2026-12-15  
**Scope**: `tirbase-gateway`, `tirbase-guard`, `tirbase-core` (TriBase monorepo)  
**Status**: All findings verified against current source

---

## Workstream Overview

| Workstream | Findings | Goal |
| --- | --- | --- |
| **Physical Execution** | Empty driver, empty mesh token, unbound frames | Make the command pipeline actually work safely — end-to-end from signed command to verified hardware effect |
| **Trust & Authorization** | Revocation roster, local time override, stale credentials | Make authorization consistent across every ingress; eliminate bypasses and clock attacks |
| **Distributed Correctness** | DAG cycles, dropped CCE errors, volatile outbox, audit checkpoints | Make failure and recovery behavior predictable; no silent data loss or partial state |

---

## Workstream 1 — Physical Execution

**Objective**: Connect the supervised driver to the production command pipeline and bind every hardware frame to the validated authorization permit.

| ID | Finding | File / Location | Required Fix |
| --- | --- | --- | --- |
| **P1-1** | Mesh command receiver passes empty Biscuit token (`Vec::new()`); Stage 3 admission explicitly rejects empty tokens | `tirbase-gateway/src/command_ingress/mesh.rs:118` + `tirbase-guard/src/admit.rs:704-714` | Carry the issuer's actual authorization token through mesh delivery; populate `AdmitRequest.token` from the mesh-delivered command's attached token |
| **P1-2** | All three production ingress paths (mesh, cloud, local-admin) construct `DriverProxy::new(Vec::new())` + `Cursor::new(Vec::new())` instead of the supervised driver socket; the supervised `SupervisedDriver` child is spawned but never wired to command dispatch | `mesh.rs:125,127`; `cloud.rs:594,596`; `local_admin.rs:174,176`; `main.rs:1358-1368` spawns driver but only passes `guard` + `stage16` to receivers | Connect all ingress paths to the same guard-owned `SupervisedDriver` socketpair end and real confirmation channel; pass the driver proxy/reader from `main.rs` through to `admit_and_dispatch_blocking` |
| **P1-4** | Cloud and local-admin protocols accept `frame_hex` separately from the signed `CommandMessage`; `DriverProxy::dispatch()` writes the supplied frame bytes without verifying they encode the validated command (target, parameter, value) | `cloud.rs:551-562`; `local_admin.rs:137-150`; `tirbase-guard/src/driver_proxy.rs:76-92` | **HARD RELEASE GATE**: Derive the physical frame inside a trusted driver adapter from the sealed `ActuationPermit`, or cryptographically bind a canonical frame hash into the signed command; reject any mismatch between validated intent and transmitted frame. Do NOT fix by merely connecting the real driver — the driver must only execute operations derived from the permit. |
| **P2-1** | Cloud response sets `accepted: true` when `status == "accepted"` even if `terminal_state == "Unknown"` (dispatch error or empty confirmation channel) | `cloud.rs:601-605`; `tirbase-guard/src/commit.rs:343-356` | Distinguish admission from confirmed execution in protocol responses: expose separate fields `admitted`, `durably_recorded`, `dispatched`, `device_confirmed`; cloud must never interpret `Unknown` physical outcome as successful actuation |

**Acceptance criteria for this workstream**:

- [ ] Mesh command with valid Biscuit token is admitted and dispatched to real driver
- [x] Cloud/local-admin command with `frame_hex` is rejected unless frame matches permit-derived frame
- [ ] `admit_and_dispatch_blocking` receives `SupervisedDriver` proxy/reader from `main.rs`
- [ ] `commit_dispatch_finalize` returns distinct status fields for each pipeline stage
- [ ] End-to-end test: signed command → permit → driver adapter → frame → device → confirmation → `Complete`

---

## Workstream 2 — Trust & Authorization

**Objective**: Make authorization consistent across every ingress; eliminate bypasses and clock attacks; define explicit policy for offline/revocation scenarios.

| ID | Finding | File / Location | Required Fix |
| --- | --- | --- | --- |
| **P1-3** | Local-admin command request accepts caller-supplied `now_est_secs: Option<i64>` which overrides the trusted TimeRatchet; listener only checks loopback IP (no `SO_PEERCRED` peer-credential authentication) | `tirbase-gateway/src/command_ingress/local_admin.rs:56, 154-160, 78` | Remove caller-controlled security time; always use the pipeline's TimeRatchet (`ratchet.now_est()`); require authenticated local clients via kernel peer credentials (match the admin Unix socket mechanism) |
| **P2-4** | Revocation verifies manager signatures via DID key resolution only — NO authorized-manager roster or versioned registry enforcement; any valid DID key can contribute | `tirbase-core/src/auth/revocation.rs:175-176` | Enforce one versioned authorized-manager registry at every ingress and revocation boundary; check manager role/DID against a signed roster before accepting signatures |
| **P2-8** | Isolated devices retain valid Biscuit tokens until TTL expiry (default 3600s); `DeviceRevocationStatus` is stale by design since revocation requires mesh connectivity | `revocation.rs:110-123`; `tirbase-core/src/api/mod.rs:6242` (`biscuit_ttl_secs` default) | **Fundamental distributed-systems tradeoff**: No instant revocation delivery to disconnected devices. Define explicit policy for: (a) bounded credential leases (shorter TTL for critical commands), (b) offline authorization scope (what operations are allowed when trust info is stale), (c) operations that become unavailable when trust info exceeds staleness threshold. This is a policy decision, not a code fix. |

**Acceptance criteria for this workstream**:

- [ ] Local-admin command with `now_est_secs` is rejected (400 Bad Request) or ignored
- [ ] Local-admin listener authenticates via `SO_PEERCRED` (uid/gid match)
- [ ] Revocation `add_signature` rejects managers not in versioned roster
- [ ] Documented offline/revocation policy: max credential TTL, stale-trust threshold, degraded operation set

---

## Workstream 3 — Distributed Correctness

**Objective**: Make failure and recovery behavior predictable; no silent data loss or partial state.

| ID | Finding | File / Location | Required Fix |
| --- | --- | --- | --- |
| **P2-2** | `CloudOutbox` is a bounded in-memory FIFO; drops oldest entries at capacity; no durability across restarts or queue overflow | `cloud.rs:76-128` (implementation); `cloud.rs:735-749` (test) | Persist important results/acknowledgements in a durable SQLite outbox; add explicit overflow policy and delivery confirmation |
| **P2-3** | Security-event log: per-event signatures NOT stored; only periodic checkpoints signed (every 100 events / 60 seconds) | `tirbase-gateway/src/security_log.rs:13, 424-425` | Add externally anchored checkpoints (cloud anchor, HSM), hardware-backed signing, and independent remote audit sink for high-assurance installations |
| **P2-5** | Causal Contamination Engine (`tag_contamination_root`) discards errors from `taint::append_tag` and `mark_row_contaminated` via `let _ = ...` | `tirbase-core/src/contamination/mod.rs:437, 458` | Propagate transaction failures; fail closed on contamination-tag write errors; add adversarial tests for partial tag application |
| **P2-6** | DAG `topological_sort` (both SQLite-backed and in-memory) runs Kahn's algorithm but never verifies `sorted.len() == all_ids.len()`; cycles yield partial `Ok(...)`; `add_node` inserts edges with `INSERT OR IGNORE` and no cycle check | `tirbase-core/src/crdt/dag.rs:388-479, 712-753, 176-187` | Reject cyclic graphs at insert (detect via ancestry check or post-insert cycle detection); `topological_sort` must return `Err` on incomplete ordering; add adversarial graph tests |
| **P2-7** | Spatial diversity degrades to flat K-of-N with warning; tags default to self-declared receipt tag (spoofable); beacon-attested mode is optional and verifies location claims against tokens, not hardware attestation | `tirbase-core/src/durability/quorum.rs:13-23, 45-46, 230-237` | Make degraded mode explicit with operator alert; require trusted location attestations (hardware-backed) for geographic guarantees; document Req 14.5 fallback behaviour |

**Acceptance criteria for this workstream**:

- [ ] `CloudOutbox` writes to SQLite; restart preserves unacknowledged results
- [ ] Security log checkpoints anchored externally (e.g., cloud anchor, HSM)
- [ ] CCE `tag_contamination_root` returns `Err` on any tag-write failure
- [ ] DAG `topological_sort` returns `Err` on cycles; `add_node` rejects back-edges
- [ ] Quorum tracker emits explicit alert on flat-K fallback; beacon mode required for production

---

## Superseded Earlier Audit Claims (NOT Current Defects)

| Earlier Claim | Current Status | Evidence |
| --- | --- | --- |
| SQLite missing `synchronous=FULL` | **Implemented** | `tirbase-gateway/src/guard.rs:43-46` — WAL + `synchronous=FULL` on primary.db |
| M-of-N manager authorization missing | **Implemented** | `tirbase-guard/src/admit.rs:1253-1329` — Stage 15 quorum with co-signatures + `pending_approvals` provider |
| No failpoint tests for effects-ledger write boundaries | **Claimed Proven** | CLAIMS.md CLAIM-19.6 (`claim_19_6_failpoint_kill_at_every_step_leaves_handled_ledger_states`) |
| Missing-parent dependency handling | **Implemented** | CLAIM-23.1 — bounded pending queue (`tirbase-core/src/crdt/pending_queue.rs`) with late-arrival retry |
| At-least-once semantics not documented | **Documented** | CLAIM-15.4/15.5, CLAIM-52.3 — `commit.rs` and HIL test docs describe at-least-once + `Unknown` state |

---

## Files Requiring Changes (by Workstream)

| Workstream | Files |
| --- | --- |
| **Physical Execution** | `tirbase-gateway/src/main.rs`, `tirbase-gateway/src/command_ingress/mesh.rs`, `tirbase-gateway/src/command_ingress/cloud.rs`, `tirbase-gateway/src/command_ingress/local_admin.rs`, `tirbase-guard/src/driver_proxy.rs`, `tirbase-guard/src/commit.rs` |
| **Trust & Authorization** | `tirbase-gateway/src/command_ingress/local_admin.rs`, `tirbase-core/src/auth/revocation.rs`, (policy doc for offline revocation) |
| **Distributed Correctness** | `tirbase-gateway/src/cloud.rs`, `tirbase-gateway/src/security_log.rs`, `tirbase-core/src/contamination/mod.rs`, `tirbase-core/src/crdt/dag.rs`, `tirbase-core/src/durability/quorum.rs` |

---

## Release Gates

| Gate | Requirement |
| --- | --- |
| **Gate 1 (Physical Execution)** | All three ingress paths dispatch to supervised driver; frames derived from `ActuationPermit`; mesh token validated; response semantics distinguish admission from device confirmation |
| **Gate 2 (Trust & Authorization)** | No caller-controlled security time; local-admin peer-cred auth; revocation enforces versioned manager roster; offline revocation policy documented |
| **Gate 3 (Distributed Correctness)** | Durable cloud outbox; anchored audit checkpoints; CCE fails closed on write errors; DAG rejects cycles; quorum degradation explicit |

---

## References

- Audit source: Internal investigation of TriBase monorepo (2026-12-15)
- CLAIMS.md for proven claims (CLAIM-15.1, 15.4, 15.5, 19.6, 23.1, 32.2, 52.3)
- Related docs: `docs/audits/phase-4.md`, `docs/security/THREAT_MODEL.md`, `docs/security/adversary-scenarios.md`
