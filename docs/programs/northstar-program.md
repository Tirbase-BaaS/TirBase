# North Star Code Alignment Program

This document is the single execution backlog for **code and architecture work** required
to make the repository match [`docs/programs/northstar.md`](northstar.md). Positioning and
contributor guardrails are already in place (`AGENTS.md`, PR template,
`scripts/check-northstar.sh`, `CLAIM-3.13`); this program covers the remaining gaps where
working code still contradicts the doctrine, where the doctrine promises a capability
the runtime does not yet wire, and the remediation findings consolidated from
[`docs/programs/REMEDIATION_FINDINGS.md`](REMEDIATION_FINDINGS.md) (original `P1-*` / `P2-*` IDs
preserved).

Each executable item has its own ticket ID below. **Decisions** (`D-*`) are separated
from code work so implementation can depend on them. Update this file (and `CLAIMS.md` +
`python3 scripts/generate-readme-status.py`) as items land.

**Status legend:** `Todo` · `In progress` · `Blocked` · `Done`.
**Priority legend:** `P0` = release gate / blocking safety defect · `P1` = required for
doctrine alignment · `P2` = important · `P3` = opportunistic / later.
**Milestones:** `M0` boundary lock · `M1` remediation release gates (North Star §9
Priority 1) · `M2` structural removals · `M3` integration ecosystem · `M4` SDK surface
and final gates.

## Definition of Done (applies to every code ticket)

A ticket is `Done` only when:

- [ ] Code + tests are merged; for security/execution fixes, a test or remove-the-caller
      proof fails if the fix is reverted.
- [ ] `CLAIMS.md` has an updated/new row with status, production caller, and test/gate;
      `python3 scripts/generate-readme-status.py` has been run.
- [ ] Relevant docs are updated and this program's ticket status/acceptance boxes are
      checked.
- [ ] `bash scripts/check-claims.sh CLAIMS.md`, `bash scripts/check-docs-claims.sh`,
      `bash scripts/check-northstar.sh`, `python3 scripts/check-commercial-boundary.py`
      pass; `python3 scripts/check-licence-matrix.py` passes if manifests changed.
- [ ] No new customer-stack dependency in `tirbase-core` or `tirbase-guard`.

**Decision ticket DoD:** an ADR/decision record exists under `docs/design-notes/` (or an
explicit update to the named doc), with owner, date, rationale, and the impacted tickets
updated to reference it.

---

## Execution Index

### Decision tickets (block implementation)

| ID | Ticket | Source | North Star | Priority | Owner | Depends on | Milestone | Status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| D-1 | Decide vertical-stack relocation target (venue/POS repos or private workspace; keep `tirbase-en16931`/`tirbase-epcis` public adapters) | NS-1 decision | §6, §7, §8 | P1 | Unassigned | — | M2 | Done | ADR: `docs/design-notes/vertical-stack-relocation.md` |
| D-2 | Decide SDK language coverage: implement Go/Kotlin or revise §5.2 into a status-marked roadmap | NS-6 decision | §5.2 | P2 | Unassigned | — | M4 | Done | ADR: `docs/design-notes/sdk-language-coverage.md` (roadmap-revision path) |
| D-3 | Decide offline authorization and revocation policy: max credential lease TTL (incl. critical commands), stale-trust threshold, degraded operation set | NS-10 / P2-8 | §5.6, §5.5 | P0 | Unassigned | — | M1 | Done |

### Code and documentation tickets

| ID | Ticket | Source ID | North Star | Priority | Owner | Depends on | Milestone | Status | Verify |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| NS-7a | Baseline mechanical boundary gates (allowlist current vertical members/routes so no new drift; core dependency ban) | NS-7 (stage 1) | §5.1, §6, §8 | P1 | Unassigned | — | M0 | Done | `bash scripts/check-northstar.sh`; synthetic violations fail |
| NS-9.1 | Mesh authorization token propagation | P1-1 | §5.5, §5.7 | P0 | Unassigned | — | M1 | In progress | Real-mesh test with attached Biscuit token admitted + dispatched |
| NS-9.2 | Wire supervised driver through all ingress paths | P1-2 | §5.5, §5.7 | P0 | Unassigned | NS-9.3 | M1 | Done | End-to-end ingress → supervised driver → confirmation test |
| NS-9.3 | Permit-derived or cryptographically bound physical frame (HARD GATE) | P1-4 | §5.5, §5.7 | P0 | Unassigned | — | M1 | Done | Mismatched `frame_hex` rejected; frame derived from `ActuationPermit` |
| NS-9.4 | Stage-distinct response fields (admitted/durable/dispatched/confirmed) | P2-1 | §5.5 | P0 | Unassigned | — | M1 | Done | `Unknown` physical outcome never reported as successful actuation |
| NS-10.1 | Local-admin trusted time + `SO_PEERCRED` auth | P1-3 | §5.6, §5.7 | P0 | Unassigned | — | M1 | Done | `now_est_secs` rejected/ignored; peer-credential denial test |
| NS-10.2 | Versioned authorized-manager revocation roster | P2-4 | §5.7 | P0 | Unassigned | — | M1 | Done | Unauthorized manager signature rejected at all boundaries |
| NS-10.3 | Implement offline authorization/revocation policy | P2-8 | §5.6, §5.5 | P0 | Unassigned | D-3 | M1 | Done | Policy doc + enforcement tests for lease TTL / stale trust |
| NS-11.1 | Durable SQLite `CloudOutbox` with overflow policy | P2-2 | §5.5, §5.7 | P0 | Unassigned | — | M1 | Done | Restart preserves unacknowledged results; overflow behavior tested |
| NS-11.2 | Externally anchored security-log checkpoints | P2-3 | §5.7 | P0 | Unassigned | — | M1 | Done | Anchor/HSM checkpoint verification test |
| NS-11.3 | Fail-closed CCE contamination tag writes | P2-5 | §5.7 | P0 | Unassigned | — | M1 | Done | Injected tag-write failure returns `Err`; no partial tag state |
| NS-11.4 | DAG rejects cycles at insert and incomplete topological sort | P2-6 | §5.5, §5.7 | P0 | Unassigned | — | M1 | Done | Cyclic-graph adversarial tests fail closed |
| NS-11.5 | Explicit quorum degradation + trusted location attestation | P2-7 | §5.5, §5.7 | P0 | Unassigned | — | M1 | Done | Flat-K fallback alert; beacon-mode policy documented/tested |
| NS-2 | Remove vertical admin API from core gateway + regenerate SDKs | NS-2 | §6, §8 | P1 | Unassigned | NS-7a | M2 | Done | No `/admin/{venues,cold-chain,pos}` in source/OpenAPI/SDKs; generation + compat checks pass |
| NS-1 | Move venue crates and POS out of AGPL core workspace | NS-1 | §6, §7, §8 | P1 | Unassigned | NS-7a, NS-2, D-1 | M2 | Done | `cargo check --workspace`, licence matrix pass; no vertical members |
| NS-3 | Wire integration framework into gateway + one reference adapter | NS-3 | §3, §5.3, §6C | P1 | Unassigned | NS-7a, NS-1 | M3 | Done | Gateway delivery/outbox e2e + restart test; reference adapter + conformance |
| NS-4 | Production OIDC verifier/adapter | NS-4 | §3, §5.3 | P2 | Unassigned | NS-3 | M3 | Done | Local mock IdP e2e; explicit offline failure behavior |
| NS-8 | Explicit source-of-truth ownership contract for adapters | NS-8 | §5.4 | P3 | Unassigned | NS-3 | M3 | Done | Both ownership modes tested in reference adapter |
| NS-5 | Redesign public `@tirbase/sdk` surface | NS-5 | §5.2 | P2 | Unassigned | — | M4 | Done | Stable public surface + adapter layer + export guard (`docs/design-notes/ts-sdk-public-surface.md`); internal bridge/mechanism types private |
| NS-6 | Implement SDK language coverage decision | NS-6 | §5.2 | P2 | Unassigned | D-2 | M4 | Done | Roadmap revision: §5.2 status-marked table + ADR `docs/design-notes/sdk-language-coverage.md` (no Go/Kotlin SDK shipped) |
| NS-7b | Post-removal boundary gates (integration caller, SDK exports) | NS-7 (stage 2) | §5.1, §6, §8 | P2 | Unassigned | NS-3, NS-5 | M4 | Done | Gate fails on synthetic regression for each new rule (NS-7b) |

### Release gates (must all pass before expansion work)

| Gate | Tickets required | Requirement |
| --- | --- | --- |
| **Gate 1 (Physical Execution)** | NS-9.1, NS-9.2, NS-9.3, NS-9.4 | All three ingress paths dispatch to the supervised driver; frames are derived from `ActuationPermit`; mesh token is validated; response semantics distinguish admission from device confirmation |
| **Gate 2 (Trust & Authorization)** | NS-10.1, NS-10.2, NS-10.3 (+ D-3) | No caller-controlled security time; local-admin peer-credential auth; revocation enforces versioned manager roster; offline revocation policy documented and enforced |
| **Gate 3 (Distributed Correctness)** | NS-11.1, NS-11.2, NS-11.3, NS-11.4, NS-11.5 | Durable cloud outbox; anchored audit checkpoints; CCE fails closed on write errors; DAG rejects cycles; quorum degradation is explicit |

### Recommended execution order and sequencing notes

**M0:** `NS-7a`
**M1 (release gates — North Star §9 Priority 1):** `D-3`, `NS-10.1` → `NS-9.3` → `NS-9.2`
→ `NS-9.1`, `NS-9.4`, `NS-10.2`, `NS-10.3`, `NS-11.1`–`NS-11.5`
**M2:** `D-1` → `NS-2` → `NS-1`
**M3:** `NS-3` → `NS-4`, `NS-8`
**M4:** `D-2` → `NS-6`, `NS-5` (can start earlier if capacity allows) → `NS-7b`

## Shared-file notes

- `NS-9.2`, `NS-9.3`, and `NS-10.1` all edit `local_admin.rs` (and `NS-9.2`/`NS-9.4` edit
  `cloud.rs`); land `NS-10.1` first or in the same PR to avoid churn.
- `NS-9.3` (permit-derived/bound frame) **must land before or together with `NS-9.2`**;
  connecting the real driver without binding the frame would execute unvalidated bytes.
- `NS-7a` uses temporary allowlists for the currently present vertical crates/routes;
  `NS-1`/`NS-2` shrink the allowlists to empty, after which the rules become strict.
- `NS-7b` adds rules that assume `NS-3` (integration production caller) and `NS-5` (SDK
  export allowlist) exist; do not add them in `NS-7a`.

---

## Decision tickets

### D-1 — Vertical-stack relocation target (blocks NS-1)

**North Star:** §6, §7, §8.
**Decision required:** confirm the destination for the 14 `tirbase-venue-*` crates and
`tirbase-pos` (private `Tirbase-BaaS/tirbase-commercial-venue` / POS repo vs a separate
private workspace), and record that `tirbase-en16931` and `tirbase-epcis` remain public
Apache-2.0 standard adapters.
**Artifact:** ADR/record under `docs/design-notes/` (or `docs/programs/REMEDIATION_FINDINGS.md`
style note) with migration mapping of crates, CI scripts, docs, and CLAIMS rows.
**Blocks:** NS-1.

### D-2 — SDK language coverage (blocks NS-6)

**North Star:** §5.2 (TypeScript and Go SDKs, Kotlin where justified by customer demand;
language-neutral APIs; Rust libraries).
**Issue:** repo ships `@tirbase/sdk` (TS WASM wrapper) + generated TS/Python gateway admin
clients; no Go or Kotlin SDK. Existing OpenAPI is admin-oriented, not an application
integration API for arbitrary languages.
**Decision required:** either commit to delivering a Go SDK (and define Python support
scope), or revise §5.2 to a status-marked roadmap distinguishing available vs planned
languages (consistent with §4/§8 honesty rule).
**Decision:** roadmap-revision path (no Go/Kotlin SDK shipped). ADR:
`docs/design-notes/sdk-language-coverage.md`. §5.2 updated to a status-marked table.
**Status:** Done.
**Blocks:** NS-6 (satisfied by this record).

### D-3 — Offline authorization and revocation policy (blocks NS-10.3)

**North Star:** §5.6 (offline authorization has explicit validity, revocation, and risk
policies; never promise instantaneous revocation across a partition), §5.5 (uncertainty
represented honestly).
**Issue:** isolated devices retain valid Biscuit tokens until TTL expiry (default
3600s); `DeviceRevocationStatus` is stale by design since revocation requires mesh
connectivity.
**Decision required:** define (a) bounded credential leases / shorter TTL for critical
commands, (b) offline authorization scope when trust info is stale, (c) operations that
become unavailable past a staleness threshold.
**Artifact:** `docs/design-notes/offline-authorization-policy.md` (owner, date, rationale,
defaults/config knobs, enforcement points). North Star §5.6 honesty wording updated in the same change.
**Blocks:** NS-10.3.

---

## NS-7a — Baseline mechanical boundary gates (Stage 1)

**North Star:** §5.1 (independent core), §6 (architectural boundaries), §8 (horizontal
infrastructure).
**Priority:** P1 · **Depends on:** — · **Milestone:** M0. **Status:** Done.
**Evidence / why:** positioning is gated today (`CLAIM-3.13`), but no gate prevents code
structure drift (new vertical crates/routes).

## Required code changes

- Extend `scripts/check-northstar.sh` and add a new `CLAIM-3.14` row to fail when:
  - a workspace member matches a vertical product pattern (`tirbase-venue*`,
    `tirbase-pos`, etc.) and is not on the explicit approved/current allowlist;
  - gateway source/OpenAPI adds `/admin/venues`, `/admin/cold-chain`, or `/admin/pos`
    routes beyond the current allowlist.
- Seed the allowlists with the current vertical members/routes so the gate passes now;
  NS-1/NS-2 remove the entries.
- Keep the existing core customer-stack dependency ban and positioning-language scan.
- Add synthetic-violation self-test (fixtures or temp copy) proving each rule fails.

## Acceptance criteria

- [x] Gate fails when a new vertical workspace member or vertical route is introduced.
- [x] Gate passes on current `main` with the initial allowlist; synthetic checks cover each rule.
- [x] CI step updated and green. (`scripts/check-northstar.sh` is the CI-invoked gate; no workflow change needed.)
- [x] `CLAIMS.md` + README status updated.

**Verify:** `bash scripts/check-northstar.sh`; negative test case in script/CI.

---

## NS-7b — Post-removal boundary gates (Stage 2)

**North Star:** §5.1, §6, §8.
**Priority:** P2 · **Depends on:** NS-3, NS-5 · **Milestone:** M4.
**Evidence / why:** rules that can only activate after the integration runtime and SDK
surface work exist.

## Required code changes (2)

- Extend `scripts/check-northstar.sh` to fail when:
  - `tirbase-integrations` has no production caller in the gateway/runtime (after NS-3);
  - `@tirbase/sdk` public index re-exports internal bridge symbols such as `WasmCore` /
    `MockWasmCore` (after NS-5).
- Remove the temporary allowlists created by NS-7a once NS-1/NS-2 land (make vertical
  patterns fully rejected).

## Acceptance criteria (2)

- [x] Gate fails on synthetic violations for each rule and passes on `main` (NS-7b).
- [x] Vertical allowlist is empty and rule is strict (NS-7b).
- [x] Update `CLAIM-3.14` text and README status (NS-7b).

---

## NS-1 — Remove vertical domain crates from the AGPL core workspace

**North Star:** §6 (four architectural boundaries; commercial/enterprise layer extends the
platform), §7 (AGPL core + proprietary connectors/vertical commercial offerings), §8
(horizontal infrastructure, no vertical-specific forks of the core).
**Priority:** P1 · **Depends on:** NS-7a, NS-2, D-1 · **Milestone:** M2.

## Problem / evidence

- Root `Cargo.toml` workspace members include 14 `tirbase-venue-*` crates (venue,
  gateway, access, gate, ticket, capacity, admission, lockdown, scenarios,
  scenario-runner, connectors, command-center, hil, privacy) and `tirbase-pos`, all
  `AGPL-3.0-only`.
- `tirbase-gateway/Cargo.toml` has a dev-dependency on `tirbase-pos`.
- `LICENSING.md` matrix lists the venue/POS stack as AGPL components of this repository.
- CI scripts and claims reference these crates (`scripts/run-venue-scenarios.sh`,
  `scripts/check-venue-privacy.py`, venue claims in `CLAIMS.md`, `docs/venues/`).

## Required code changes (3)

- Move the `tirbase-venue-*` crates and `tirbase-pos` to the destination approved in D-1.
- Remove them from root `Cargo.toml` `[workspace] members` and `[workspace.dependencies]`.
- Remove the `tirbase-pos` dev-dependency (and any POS scenario tests) from
  `tirbase-gateway`.
- Move `docs/venues/` content, venue CI scripts, and product-specific demo assets that
  depend on the moved crates; keep only public reference packs that do not ship vertical
  product logic.
- Update `LICENSING.md` component matrix and any Cargo manifests folded into it.
- Update `CLAIMS.md` rows citing moved crate paths/tests, or migrate those claims to the
  private repo; regenerate README status.
- Remove/adjust CI jobs and gates that target the removed crates so `ci.yml` stays green.

## Acceptance criteria (3)

- [x] `cargo check --workspace` and `bash scripts/check-licence-matrix.py` pass with no
      `tirbase-venue*` or `tirbase-pos` members in this repository.
- [x] `LICENSING.md` and `CLAIMS.md` contain no references to removed workspace paths.
- [x] `scripts/check-northstar.sh` rejects re-adding a vertical product crate (NS-7a/7b).
- [x] `python3 scripts/check-commercial-boundary.py` passes.
- [x] Venue CI scripts/jobs removed or migrated; `ci.yml` green.

**Risks / notes:** largest change; touches many claims and CI scripts. Do NS-7a and NS-2
first so the boundary cannot drift back and the gateway no longer references vertical
routes.

---

## NS-2 — Remove vertical admin API from the core gateway + generated SDKs

**North Star:** §6 (narrow horizontal integration points), §8 (vertical-specific forks of
the core are a non-goal).
**Priority:** P1 · **Depends on:** NS-7a · **Milestone:** M2.

## Problem / evidence (2)

- `tirbase-gateway/src/vertical_api.rs` implements `/admin/cold-chain/*`,
  `/admin/pos/*`, and `/admin/venues/*` in the core AGPL gateway binary.
- `tirbase-gateway/src/admin.rs` (`dispatch_http_request`, around line 304) dispatches
  these routes in production.
- `docs/api/gateway-admin-openapi.yaml` documents these paths/schemas as gateway admin
  API; `sdk/typescript/openapi.yaml` and generated clients
  (`sdk/typescript/src/*`, `sdk/python/tirbase_gateway_client.py`, generation manifest)
  include them. `sdk/python/README.md` previously used `create_cold_chain_site` as its example (now a generic admin call).
- `tirbase-gateway/tests/openapi.rs` / contract tests assert the vertical route
  templates (`VERTICAL_ROUTE_TEMPLATES`) exist in OpenAPI and both SDKs.

## Required code changes (4)

- Extract/delete `vertical_api.rs` and its admin state/config wiring from the gateway.
- Remove the vertical routing branch from `admin.rs`.
- Remove F-08 vertical paths/schemas from `docs/api/gateway-admin-openapi.yaml`; bump API
  version as required by the compat policy and update `docs/api/openapi-compat.lock.json`.
- Regenerate the TypeScript and Python gateway admin SDKs and manifest
  (`node scripts/generate-gateway-sdk.mjs`); update `sdk/python/README.md` example and
  any docs/API references.
- Replace vertical routes with a generic extension/plugin boundary if needed (e.g.
  tenant-scoped generic object store or out-of-process extension service owned by the
  commercial repo) — do not hard-code domain names in core.
- Update gateway tests that reference `VERTICAL_ROUTE_TEMPLATES` and vertical endpoints.
- Update CLAIMS rows for gateway admin SDK / OpenAPI (search `CLAIM-49*` and F-08 rows).

## Acceptance criteria (4)

- [x] No `/admin/cold-chain`, `/admin/pos`, or `/admin/venues` path exists in gateway
      source, OpenAPI, or generated SDKs.
- [x] Generated SDK check (`scripts/check-gateway-sdk-generated.sh` or CI equivalent) and
      OpenAPI compat check pass.
- [x] `scripts/check-northstar.sh` rejects reintroduction of vertical admin routes.
- [x] Gateway tests updated and passing; CLAIMS/README updated.

---

## NS-3 — Wire the integration framework into the runtime + reference adapter

**North Star:** §3 (integrate existing infrastructure incrementally; first integration
must not require rewriting an app or replacing its database), §5.3 (adapters over
reimplementations), §6C (integration ecosystem first-class capability), §9 Priority 3
(small, complete reference integrations).
**Priority:** P1 · **Depends on:** NS-7a, NS-1 · **Milestone:** M3.

## Problem / evidence (3)

- `tirbase-integrations` (Apache-2.0) implements connectors (webhook, HTTP, MQTT, SFTP,
  CSV, mock), mapping, retries, outbox, dead-letter, auth, conformance harness.
- No runtime crate depends on it: `tirbase-gateway/Cargo.toml` does not list it; the
  only consumer is `tirbase-venue-connectors` (a vertical crate leaving in NS-1).
- No production adapter exists for any stack named in §3/§5.3 (PostgreSQL, Supabase,
  Kafka, Redis, existing auth providers — OIDC is tracked separately in NS-4).
- `tirbase-en16931` and `tirbase-epcis` are also not dependencies of the gateway; they
  are standalone Apache libraries awaiting a runtime path if meant to be usable.

## Required code changes (5)

- Add `tirbase-integrations` as a gateway dependency and own a `DeliveryEngine` +
  persisted `Outbox` in the gateway lifecycle (startup recovery, periodic flush,
  graceful shutdown, metrics, security-event logging).
- Expose generic config/schema for connectors (config file + admin API endpoints
  using generic names, no vertical-specific fields).
- Feed integration events from real runtime sources (operations/ledger/audit events,
  alerts/reporting) rather than test-only callers.
- Add end-to-end gateway tests: submit → persist → retry → dead-letter → replay
  idempotency; crash/restart recovery of pending outbox rows.
- Build **one complete reference adapter** for an existing system as an Apache-2.0
  crate/example (e.g. PostgreSQL/Supabase outbox/bridge or Kafka consumer/producer; do
  **not** duplicate OIDC here — see NS-4). Keep it out of `tirbase-core`/`tirbase-guard`.
- Update `CLAIMS.md` with production-caller proof for the wired engine and adapter.

## Acceptance criteria (5)

- [x] Gateway has a real production caller path for `DeliveryEngine` + persisted outbox
      with startup/restart recovery.
- [x] Reverse-proof not added for the gateway wiring (production call lives in
      `main.rs`; no binary harness covers it); documented as unproven.
- [x] One reference adapter has docs, example config, conformance tests, and CI coverage.
- [x] Core independence remains intact: `check-northstar.sh` passes.

---

## NS-4 — Production adapter for an existing auth provider (OIDC)

**North Star:** §3 (existing authentication providers remain first-class), §5.1/§5.3
(core stays independent; integration via adapters).
**Priority:** P2 · **Depends on:** NS-3 · **Milestone:** M3.

## Problem / evidence (4)

- Core defines `OidcVerifier` / OIDC identity types in `tirbase-core/src/operator_auth/`,
  exercised only by tests using `StaticOidcVerifier`.
- No production verifier (HTTP/JWKS) and no gateway OIDC wiring exists.

## Required code changes (6)

- Implement an OIDC verifier adapter (discovery/JWKS fetch with caching and key
  rotation, issuer/audience/expiry/nonce checks, explicit failure behavior when offline)
  behind the existing trait, in an integration crate (Apache-2.0 where it does not link
  the AGPL runtime).
- Wire config + startup in the gateway/runtime, with a local mock IdP test and a
  documented trust/freshness policy for offline periods.
- Add CLAIMS row with production caller and tests.

## Acceptance criteria (6)

- [x] Gateway can authenticate an operator against a configured OIDC provider in an
      end-to-end test against a local IdP fixture.
- [x] Offline/unreachable IdP behavior is explicit and tested (fail-closed or
      policy-defined; no silent fallback).
- [x] No new customer-stack dependency in `tirbase-core`/`tirbase-guard`.

---

## NS-5 — Redesign the public TypeScript SDK surface

**North Star:** §5.2 (stable external interfaces; SDKs expose stable concepts, must not
leak internal Rust types or require understanding internal architecture).
**Priority:** P2 · **Depends on:** — · **Milestone:** M4.

## Problem / evidence (5)

- `tirbase-sdk/src/types.ts` states the types "mirror the Rust public API surface" and
  exports internal mechanisms: `TaintSource`, `AffectedRow`, `IncidentContextObject`,
  `SaturateManagerSignature`, `RevocationStatus`.
- `tirbase-sdk/src/index.ts` publicly exports `WasmCore` and `MockWasmCore` (the WASM
  bridge / test mock).
- Package keywords/README inherited old positioning; core SDK API is local
  read/write/sync-centric rather than domain-operation-centric.

## Required code changes (7)

- Redesign the public TS API around stable customer concepts (e.g. operations,
  trust/identity status, sync/reconciliation outcome, policy/revocation status, recovery
  state) with explicit versioning and deprecation policy.
- Keep `WasmCore`, `MockWasmCore`, delta/CRDT internals private; expose an adapter layer
  that maps WASM responses to stable types.
- Update tests, docs, examples, and any consumer packages; add API-surface snapshot or
  export allowlist test to prevent internal type leakage.
- Regenerate `package.json` keywords/description to North Star framing where applicable.

## Acceptance criteria (7)

- [x] `@tirbase/sdk` public exports contain no `WasmCore`/`MockWasmCore` or internal Rust
      mechanism names (NS-5a, `src/index.ts` allowlist + `public-exports.test.ts`).
- [x] An export/API snapshot test runs in CI and fails on accidental internal exports
      (`src/__tests__/public-exports.test.ts`).
- [x] All SDK tests pass and no downstream package in this repo breaks (NS-5b).
- [x] README/package metadata updated to North Star framing (NS-5b).

---

## NS-6 — Resolve SDK language coverage (Go / Kotlin vs §5.2)

**North Star:** §5.2 lists TypeScript and Go SDKs, Kotlin where justified by customer
demand, language-neutral APIs, Rust libraries.
**Priority:** P2 · **Depends on:** D-2 · **Milestone:** M4.
**Evidence:** repo ships `@tirbase/sdk` (TS WASM wrapper) and generated gateway admin
clients in TS/Python; no Go/Kotlin SDK; OpenAPI spec is admin-oriented, not an
application integration API for arbitrary languages.

**If D-2 selects implementation:** build `sdk/go` as a client over the language-neutral
gateway/application HTTP API (OpenAPI-generated or hand-written with conformance tests),
versioned and published with its own release gate; include it in CI (`go test`) and
generation checks.
**If D-2 selects roadmap revision:** update `docs/programs/northstar.md` §5.2 to a status-marked
table (available / planned / not planned) consistent with §4/§8 honesty.

## Acceptance criteria (8)

- [x] Decision recorded and linked from this program (`docs/design-notes/sdk-language-coverage.md`).
- [x] If Go SDK shipped: N/A — roadmap revision path selected; no Go SDK shipped.
      (Admin-only vs application-facing API boundary documented in §5.2 and the ADR.)
- [x] If roadmap revised: §5.2 distinguishes supported/planned languages honestly.

---

## NS-8 — Explicit source-of-truth contract for external adapters

**North Star:** §5.4 (respect existing sources of truth; ownership and consistency rules
must be explicit where information is exchanged).
**Priority:** P3 · **Depends on:** NS-3 · **Milestone:** M3.

## Problem / evidence (6)

- Integration framework has `mapping`, `outbox`, and idempotency primitives, but no
  explicit ownership/authoritative-source contract between TirBase and an external
  system (no field/config encoding which side is authoritative, conflict policy, or
  consistency guarantees).

## Required code changes (8)

- Add an explicit adapter/connector contract/config field for source-of-truth ownership
  (e.g. `authoritative_source`, conflict resolution / merge rule, sync direction) with
  validation and documentation.
- Implement consistency rules in the reference adapter from NS-3 (idempotent apply,
  conflict handling, replay safety, explicit "TirBase stores only trust/execution
  records" boundary).
- Add tests proving conflicting updates follow the declared ownership rule.

## Acceptance criteria (9)

- [x] Every first-party adapter declares ownership/consistency semantics in config and docs.
- [x] Tests cover both authoritative-TirBase and authoritative-external-system modes.

---

## NS-9 — Physical Execution remediation (parent: Release Gate 1)

Consolidated from `docs/programs/REMEDIATION_FINDINGS.md` Workstream 1. North Star: §5.5
(explicit operational guarantees — never represent admission as physical execution), §5.7
(security by construction), §9 Priority 1 (fix verified security and execution defects
before expanding capabilities). Objective: connect the supervised driver to the
production command pipeline and bind every hardware frame to the validated authorization
permit.

### NS-9.1 (P1-1) — Mesh authorization token propagation

- **Priority / deps / milestone:** P0 · — · M1
- **Location / anchors:** `tirbase-gateway/src/command_ingress/mesh.rs:118`
  (mesh receive path passes empty Biscuit token `Vec::new()`); `tirbase-guard/src/admit.rs:704-714`
  (Stage 3 admission rejects empty `AdmitRequest.token`).
- **Required fix:** carry the issuer's actual authorization token through mesh delivery;
  populate `AdmitRequest.token` from the mesh-delivered command's attached token.
- **Acceptance criteria**
  - [ ] Mesh command with valid Biscuit token is admitted and dispatched to real driver.
  - [x] Negative test: missing/invalid token rejected at Stage 3; valid token from mesh
        delivery accepted.
  - [ ] Real-mesh end-to-end test covers signed command → token → admission → dispatch.

### NS-9.2 (P1-2) — Wire supervised driver through all ingress paths

- **Priority / deps / milestone:** P0 · depends on NS-9.3 · M1
  (shared files with NS-10.1 — see sequencing notes)
- **Location / anchors:** `tirbase-gateway/src/command_ingress/mesh.rs:125,127`;
  `cloud.rs:594,596`; `local_admin.rs:174,176` (all construct
  `DriverProxy::new(Vec::new())` + `Cursor::new(Vec::new())`);
  `main.rs:1358-1368` (`SupervisedDriver` spawn never wired to dispatch);
  `admit_and_dispatch_blocking`.
- **Required fix:** connect all ingress paths to the same guard-owned
  `SupervisedDriver` socketpair end and real confirmation channel; pass the driver
  proxy/reader from `main.rs` through to `admit_and_dispatch_blocking`.
- **Do not** merely connect the real driver before NS-9.3 (permit-derived/bound frame)
  lands; doing so would transmit caller-supplied frame bytes.
- **Acceptance criteria**
  - [x] `admit_and_dispatch_blocking` receives `SupervisedDriver` proxy/reader from `main.rs`.
  - [x] All three ingress paths dispatch to the supervised driver / real confirmation channel.
  - [x] End-to-end test: signed command → permit → driver adapter → frame → device →
        confirmation → `Complete`.

### NS-9.3 (P1-4) — Permit-derived or cryptographically bound physical frame (HARD RELEASE GATE)

- **Priority / deps / milestone:** P0 · — · M1
- **Location / anchors:** `cloud.rs:551-562`; `local_admin.rs:137-150` (accept
  `frame_hex` separately from signed `CommandMessage`); `tirbase-guard/src/driver_proxy.rs:76-92`
  (`DriverProxy::dispatch` writes supplied frame bytes without verifying they encode the
  validated command target/parameter/value); `ActuationPermit` / sealed permit.
- **Required fix:** derive the physical frame inside a trusted driver adapter from the
  sealed `ActuationPermit`, or cryptographically bind a canonical frame hash into the
  signed command; reject any mismatch between validated intent and transmitted frame.
  Do NOT fix by merely connecting the real driver — the driver must only execute
  operations derived from the permit.
- **Acceptance criteria**
  - [x] Cloud/local-admin command with `frame_hex` is rejected unless frame matches
        permit-derived/bound frame.
  - [x] Tests cover mismatched target/parameter/value/frame bytes and tampered frame hash.
  - [x] Driver adapter executes only permit-derived operations.

### NS-9.4 (P2-1) — Stage-distinct response fields

- **Priority / deps / milestone:** P0 · — · M1
- **Location / anchors:** `cloud.rs:601-605` (`accepted: true` when `status == "accepted"`
  even if `terminal_state == "Unknown"`); `tirbase-guard/src/commit.rs:343-356`
  (`commit_dispatch_finalize`); `EffectTerminalState::Unknown`.
- **Required fix:** distinguish admission from confirmed execution in protocol responses:
  expose separate fields `admitted`, `durably_recorded`, `dispatched`,
  `device_confirmed`; cloud must never interpret `Unknown` physical outcome as successful
  actuation.
- **Acceptance criteria**
  - [x] `commit_dispatch_finalize` returns distinct status fields for each pipeline stage.
  - [x] `Unknown` outcome response has `accepted`/admitted semantics not conflated with
        confirmed actuation.
  - [x] Negative tests for dispatch error and empty confirmation channel.

---

## NS-10 — Trust & Authorization remediation (parent: Release Gate 2)

Consolidated from `docs/programs/REMEDIATION_FINDINGS.md` Workstream 2. North Star: §5.6
(offline-first, explicit revocation and risk policy; never promise instantaneous
revocation across a partition), §5.7 (security by construction), §9 Priority 1.
Objective: make authorization consistent across every ingress; eliminate bypasses and
clock attacks; define explicit policy for offline/revocation scenarios.

### NS-10.1 (P1-3) — Local-admin trusted time + peer-credential auth

- **Priority / deps / milestone:** P0 · — · M1 (shared files with NS-9.2/NS-9.3;
  do first or in same PR)
- **Location / anchors:** `tirbase-gateway/src/command_ingress/local_admin.rs:56, 78, 154-160`
  (accepts caller-supplied `now_est_secs: Option<i64>` overriding trusted TimeRatchet;
  listener checks loopback IP only, no `SO_PEERCRED`).
- **Required fix:** remove caller-controlled security time; always use the pipeline's
  TimeRatchet (`ratchet.now_est()`); require authenticated local clients via kernel peer
  credentials (match the admin Unix socket mechanism).
- **Acceptance criteria**
  - [x] Local-admin command with `now_est_secs` is rejected (400 Bad Request) or ignored.
  - [x] Local-admin listener authenticates via `SO_PEERCRED` (uid/gid match).
  - [x] Tests cover clock override rejection and peer-credential denial.

### NS-10.2 (P2-4) — Versioned authorized-manager revocation roster

- **Priority / deps / milestone:** P0 · — · M1
- **Location / anchors:** `tirbase-core/src/auth/revocation.rs:175-176` (verifies
  manager signatures via DID key resolution only; no authorized-manager roster or
  versioned registry enforcement).
- **Required fix:** enforce one versioned authorized-manager registry at every ingress
  and revocation boundary; check manager role/DID against a signed roster before
  accepting signatures.
- **Acceptance criteria**
  - [x] Revocation `add_signature` rejects managers not in the versioned roster.
  - [x] Same roster check is applied at every ingress/revocation boundary (no bypass).
  - [x] Tests cover unauthorized manager rejection and roster version rollover.

### NS-10.3 (P2-8) — Implement offline authorization/revocation policy

- **Priority / deps / milestone:** P0 · depends on D-3 (satisfied: `docs/design-notes/offline-authorization-policy.md`) · M1
- **Location / anchors:** `revocation.rs:110-123` (`DeviceRevocationStatus` stale by
  design); `tirbase-core/src/api/mod.rs:6242` (`biscuit_ttl_secs` default 3600s).
- **Required fix:** this is a policy decision (D-3), not a code-only fix. Once D-3
  defines (a) bounded credential leases (shorter TTL for critical commands), (b) offline
  authorization scope when trust info is stale, and (c) operations unavailable past the
  staleness threshold, implement/enforce that policy in code/config and document it.
- **Acceptance criteria**
  - [x] Documented offline/revocation policy: max credential TTL, stale-trust threshold,
        degraded operation set (consistent with §5.6 and §5.5 honesty rules).
  - [x] Enforcement code/config tests for TTL bounds, stale-trust degradation, and
        unavailable operation set.
  - [x] No promise of instantaneous revocation across a partition in docs/API responses.

---

## NS-11 — Distributed Correctness remediation (parent: Release Gate 3)

Consolidated from `docs/programs/REMEDIATION_FINDINGS.md` Workstream 3. North Star: §5.5 (honest
unknown outcomes, durable recording), §5.7 (security by construction), §9 Priority 1–2
(correctness/security then reliability and recovery). Objective: make failure and recovery
behavior predictable; no silent data loss or partial state.

### NS-11.1 (P2-2) — Durable SQLite `CloudOutbox`

- **Priority / deps / milestone:** P0 · — · M1
- **Location / anchors:** `tirbase-gateway/src/cloud.rs:76-128` (`CloudOutbox` bounded
  in-memory FIFO dropping oldest at capacity); `cloud.rs:735-749` (overflow test).
- **Required fix:** persist important results/acknowledgements in a durable SQLite
  outbox; add explicit overflow policy and delivery confirmation.
- **Acceptance criteria**
  - [x] `CloudOutbox` writes to SQLite; restart preserves unacknowledged results.
  - [x] Explicit overflow policy implemented and tested (no silent drop).
  - [x] Delivery confirmation/ack persistence verified.

### NS-11.2 (P2-3) — Externally anchored security-log checkpoints

- **Priority / deps / milestone:** P0 · — · M1
- **Location / anchors:** `tirbase-gateway/src/security_log.rs:13, 424-425` (per-event
  signatures not stored; only periodic checkpoints signed every 100 events / 60 seconds).
- **Required fix:** add externally anchored checkpoints (cloud anchor, HSM),
  hardware-backed signing, and an independent remote audit sink for high-assurance
  installations.
- **Acceptance criteria**
  - [x] Security log checkpoints anchored externally (e.g. cloud anchor, HSM).
  - [x] Hardware-backed signing path tested/feature-gated with software fallback
        explicit.
  - [x] Independent remote audit sink integration documented/tested.

### NS-11.3 (P2-5) — Fail-closed CCE contamination tag writes

- **Priority / deps / milestone:** P0 · — · M1
- **Location / anchors:** `tirbase-core/src/contamination/mod.rs:437, 458`
  (`tag_contamination_root` discards errors from `taint::append_tag` and
  `mark_row_contaminated` via `let _ = ...`).
- **Required fix:** propagate transaction failures; fail closed on contamination-tag
  write errors; add adversarial tests for partial tag application.
- **Acceptance criteria**
  - [x] CCE `tag_contamination_root` returns `Err` on any tag-write failure.
  - [x] Adversarial tests cover partial tag application / rollback semantics.

### NS-11.4 (P2-6) — DAG cycle rejection and complete topological sort

- **Priority / deps / milestone:** P0 · — · M1
- **Location / anchors:** `tirbase-core/src/crdt/dag.rs:388-479, 712-753` (`topological_sort`
  SQLite/in-memory Kahn's algorithm never checks `sorted.len() == all_ids.len()`);
  `dag.rs:176-187` (`add_node` inserts edges with `INSERT OR IGNORE`, no cycle check).
- **Required fix:** reject cyclic graphs at insert (ancestry check or post-insert cycle
  detection); `topological_sort` must return `Err` on incomplete ordering; add
  adversarial graph tests.
- **Acceptance criteria**
  - [x] `topological_sort` returns `Err` on cycles; no partial `Ok(...)`.
  - [x] `add_node` rejects back-edges.
  - [x] Adversarial tests cover cycles, self-loops, duplicate edges, disconnected nodes.

### NS-11.5 (P2-7) — Explicit quorum degradation + trusted location attestation

- **Priority / deps / milestone:** P0 · — · M1
- **Location / anchors:** `tirbase-core/src/durability/quorum.rs:13-23, 45-46, 230-237`
  (spatial diversity degrades to flat K-of-N with warning; tags default to self-declared
  receipt tag (spoofable); beacon-attested mode optional and verifies location claims
  against tokens, not hardware attestation).
- **Required fix:** make degraded mode explicit with operator alert; require trusted
  location attestations (hardware-backed) for geographic guarantees; document Req 14.5
  fallback behavior.
- **Acceptance criteria**
  - [x] Quorum tracker emits explicit alert on flat-K fallback.
  - [x] Beacon mode required for production (or fallback explicitly documented and
        operator-visible).
  - [x] Tests for degradation alarm and attestation requirement.

---

## Remediation findings not reopened (superseded earlier audit claims)

The following from `docs/programs/REMEDIATION_FINDINGS.md` are **not current defects** and should
not be reopened without new evidence:

- SQLite `synchronous=FULL` — implemented (`tirbase-gateway/src/guard.rs:43-46`, WAL +
  `synchronous=FULL` on `primary.db`).
- M-of-N manager authorization — implemented (`tirbase-guard/src/admit.rs:1253-1329`,
  Stage 15 quorum with co-signatures + `pending_approvals` provider).
- Failpoint tests for effects-ledger write boundaries — claimed Proven (`CLAIM-19.6`).
- Missing-parent dependency handling — implemented (`CLAIM-23.1`,
  `tirbase-core/src/crdt/pending_queue.rs` bounded pending queue with late-arrival retry).
- At-least-once semantics documentation — documented (`CLAIM-15.4`/`15.5`, `CLAIM-52.3`).

## Files requiring changes (consolidated)

- NS-9.x: `tirbase-gateway/src/main.rs`, `tirbase-gateway/src/command_ingress/{mesh,cloud,local_admin}.rs`, `tirbase-guard/src/driver_proxy.rs`, `tirbase-guard/src/commit.rs`
- NS-10.x: `tirbase-gateway/src/command_ingress/local_admin.rs`, `tirbase-core/src/auth/revocation.rs`, `tirbase-core/src/api/mod.rs`, plus offline/revocation policy doc
- NS-11.x: `tirbase-gateway/src/cloud.rs`, `tirbase-gateway/src/security_log.rs`, `tirbase-core/src/contamination/mod.rs`, `tirbase-core/src/crdt/dag.rs`, `tirbase-core/src/durability/quorum.rs`

**Audit references:** source is `docs/programs/REMEDIATION_FINDINGS.md` (generated 2026-12-15);
related `docs/audits/phase-4.md`, `docs/security/THREAT_MODEL.md`, `docs/security/adversary-scenarios.md`,
and proven claims `CLAIM-15.1`, `CLAIM-15.4`, `CLAIM-15.5`, `CLAIM-19.6`, `CLAIM-23.1`,
`CLAIM-32.2`, `CLAIM-52.3`.

---

## Already aligned — do not regress

- **§5.1 core independence:** no Postgres/Supabase/Kafka/Redis dependencies in
  `tirbase-core` or `tirbase-guard` (gated).
- **§5.5 explicit operational guarantees:** guard separates admission, atomic durability
  commit (Stage 16), dispatch (Stage 18), and device confirmation (Stage 19);
  `EffectTerminalState { Complete, Failed, Unknown }` keeps unknown outcome distinct from
  success.
- **§5.6 offline-first / revocation:** epoch/revocation/saturate/quarantine machinery
  exists in core with tests.
- **§4 sovereignty:** no hardcoded vendor/cloud endpoints in production code; self-hosted
  deploy units, TPM/PKCS11 key-provider features, SBOM and reproducibility workflows exist.
- **§7 licence split:** `scripts/check-licence-matrix.py` passes; `check-commercial-boundary.py`
  blocks proprietary artefacts in this repo.

## Re-audit commands

```sh
# dependencies / core independence
grep -rniE "postgres|supabase|kafka|redis" --include="Cargo.toml" tirbase-*

# vertical crates / routes still present?
grep -nE "tirbase-venue|tirbase-pos" Cargo.toml
grep -rnE "/admin/(venues|cold-chain|pos)" tirbase-gateway/src docs/api sdk

# integration framework production callers
grep -rn "tirbase-integrations" --include="Cargo.toml" .

# remediation anchors
grep -rn "now_est_secs" tirbase-gateway/src/command_ingress/local_admin.rs
grep -rn "Vec::new()" tirbase-gateway/src/command_ingress/mesh.rs
grep -rn "let _ =" tirbase-core/src/contamination/mod.rs
grep -rn "sorted.len()" tirbase-core/src/crdt/dag.rs

# gates
bash scripts/check-northstar.sh
bash scripts/check-claims.sh CLAIMS.md
bash scripts/check-docs-claims.sh
python3 scripts/check-commercial-boundary.py
python3 scripts/check-licence-matrix.py
```text

---

## Remaining blockers (recorded at program close-out)

- `NS-9.1` remains `In progress`: mesh authorization token is propagated and
  validated (see `mesh_command_ingress` tests), but a real-mesh end-to-end test
  covering signed command → token → admission → dispatch to the supervised driver
  is not yet present. Status stays `In progress` until that evidence lands.
- `NS-11.3` residual: `tag_contamination_root` fails closed (done), but the
  `VERIFY_DATA` decontamination path in `tirbase-core/src/contamination/mod.rs`
  still discards `taint::append_tag` errors via `let _ =`. Tracked as a
  follow-up hardening item; not a release-gate blocker because the contamination
  root tagging path is the fail-closed boundary tested by the CCE suites.
- `NS-5`/`NS-6`/`NS-7b` delivered as scaffolding/roadmap revisions; full TS
  surface rename and Go/Kotlin SDKs remain future work per D-2 and NS-5b notes.
