# Decision Record — SDK Language Coverage (D-2)

**Decision ID:** D-2
**Status:** Accepted / Done
**Date:** 2026-12-16
**Owner:** Unassigned (SDK maintainers)
**North Star:** §4 (honesty), §5.2 (stable external interfaces), §8 (no unsupported claims)
**Blocks / unblocks:** NS-6 (dependency satisfied by this record)
**Related:** `sdk/`, `docs/api/gateway-admin-openapi.yaml`, `docs/programs/northstar-program.md` (NS-5, NS-6), `CLAIM-49.1`/`CLAIM-49.2`

---

## 1. Context

The North Star (§5.2) originally named "TypeScript and Go SDKs" and "Kotlin support
where justified by customer demand". The repository currently ships:

- `@tirbase/sdk` — a TypeScript WASM wrapper over the AGPL core (local operations,
  trust state, manager operations, events). Its public surface is being redesigned
  under NS-5 because it currently leaks internal Rust/WASM types.
- `@tirbase/gateway-admin-sdk` — a TypeScript client generated from
  `docs/api/gateway-admin-openapi.yaml` (CLAIM-49.1/49.2).
- `sdk/python/tirbase_gateway_client.py` — a Python client generated from the same
  OpenAPI document, standard library only.

There is no Go or Kotlin SDK. The only machine-readable API definition is the
gateway **admin** OpenAPI document; there is no language-neutral **application**
integration API for arbitrary languages. Committing to a Go SDK today would mean
building over an admin-only surface and would imply shipped language support that
does not exist (violating the §4/§8 honesty rule).

## 2. Decision

Choose the **roadmap-revision** option, not the implementation option.

1. Do **not** commit to delivering a Go SDK now. Go is **Planned**, contingent on a
   language-neutral application HTTP API (beyond the admin-only OpenAPI document) and
   on NS-6's own delivery ticket.
2. Python is **Available** only as a generated gateway **admin** client. It is not a
   core SDK and does not wrap the WASM core. Do not describe Python as a full SDK.
3. Kotlin is **Not planned** by default; it will be considered only on demonstrated
   customer demand, per §5.2.
4. Revise `docs/programs/northstar.md` §5.2 to a status-marked table
   (Available / Planned / Not planned) so supported and unsupported languages are
   distinguished honestly.
5. No SDK may be described as shipped until it exists in the repository with tests in
   CI.

## 3. Status-marked language coverage

| Language / surface | Status | Notes |
| --- | --- | --- |
| Rust libraries (core/gateway crates) | Available | Native integration surface; customer stacks stay behind adapters. |
| TypeScript — `@tirbase/sdk` (core WASM wrapper) | Available (unstable surface) | Redesign to stable customer concepts tracked under NS-5; currently exports internal mechanism types. |
| TypeScript — gateway admin client | Available | Generated from `docs/api/gateway-admin-openapi.yaml` (CLAIM-49.1/49.2); admin surface only. |
| Python — gateway admin client | Available | Generated from the same OpenAPI document; standard library only; admin surface only. |
| Go | Planned | Not shipped. Delivered only after a language-neutral application HTTP API exists; tracked under NS-6. |
| Kotlin | Not planned | Considered only on demonstrated customer demand (§5.2). |

## 4. Consequences

- NS-6's roadmap-revision acceptance criteria are satisfied by this record and the
  §5.2 update; no `sdk/go` or `sdk/kotlin` is created by this decision.
- `README.md` already lists Go and Kotlin SDKs as **Planned**; that wording stays
  accurate and must not be upgraded without a shipped, tested SDK.
- NS-5 continues to own the TypeScript public-surface redesign; this decision does
  not change NS-5 scope.
- If customer demand later justifies Go or Kotlin, a new decision record (or an
  update to this one) must precede any implementation, and §5.2 must be updated in
  the same change.

## 5. Rationale

- Honesty (§4, §8): never claim SDK support that is not tested and shipped.
- Scope discipline (§9 Priority 3/10): build small, complete reference integrations
  before expanding language coverage; do not expand SDK surface before a
  language-neutral application API exists.
- Core independence (§5.1): SDK work stays in integration crates and generated
  clients; no customer-stack dependency enters `tirbase-core` or `tirbase-guard`.
