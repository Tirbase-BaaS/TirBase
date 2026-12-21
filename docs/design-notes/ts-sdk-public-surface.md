# Design Note — Stable Public TypeScript SDK Surface (NS-5a)

**Decision / ticket:** NS-5 (part 1, scaffolding)
**Date:** 2026-12-16
**North Star:** §5.2 (stable external interfaces; SDKs expose stable concepts, must
not leak internal Rust types or require understanding internal architecture).

## 1. Goal

Redesign the public `@tirbase/sdk` surface around stable customer concepts
(operations, trust/identity status, sync/reconciliation outcome, policy/revocation
status, recovery state) instead of the internal Rust/WASM mechanism types.

## 2. Public export allowlist (NS-5a)

Value exports (runtime):

- `TirBase`, `TirBaseInitError`, `TirBaseNotInitializedError`

Type exports (stable customer concepts):

- Trust/identity status: `TrustLevel`, `UnverifiedWarning`, `TrustLevelChangedEvent`
- Sync/reconciliation outcome: `DurabilityTier`, `DurabilityTierChangedEvent`,
  `ConnectionStatus`, `MeshStatus`
- Operations: `WriteResult`, `QueryResult`
- Contamination/recovery state (stable names): `ContaminationSource`,
  `AffectedRecord`, `AuditEntry`, `ContaminationIncident`
- Policy/revocation status: `RevocationStatus`
- Config: `InitConfig`, `DeploymentConfig`
- Event map: `TirBaseEvents`

Explicitly excluded from the public surface:

- Bridge types: `WasmCore`, `MockWasmCore`, `loadWasmCore`, `initialiseCore`,
  `buildBridgeFromWasmModule` (remain in `wasm-bridge.ts` for advanced/testing use
  via direct module import, not the package entry point).
- Rust-mirroring mechanism names: `TaintSource`, `AffectedRow`,
  `IncidentContextObject`, `SaturateManagerSignature`, and raw revocation internals.
  Stable aliases (`ContaminationSource`, `AffectedRecord`, `ContaminationIncident`,
  `ManagerSignature`) are provided; the legacy names remain implementation types in
  `types.ts` but are not re-exported from the package entry point.

## 3. Adapter layer

`TirBase` (in `tirbase.ts`) keeps using the internal types internally and maps WASM
responses to the stable public types. The WASM bridge (`wasm-bridge.ts`) is unchanged
and remains an internal module. No behavior change is intended for existing callers
that import `TirBase` and the stable types.

## 4. Migration / deprecation plan

- Consumers importing `WasmCore` or `MockWasmCore` from `@tirbase/sdk` must switch to
  importing them from `@tirbase/sdk`'s internal `wasm-bridge` module path or, for
  tests, from `../wasm-bridge`. These are advanced/testing surfaces and were never
  meant for application code.
- Consumers importing `TaintSource`, `AffectedRow`, `IncidentContextObject`, or
  `SaturateManagerSignature` must migrate to `ContaminationSource`, `AffectedRecord`,
  `ContaminationIncident`, and `ManagerSignature` respectively.
- A future NS-5b will rename the implementation types fully and remove the legacy
  aliases from `types.ts`; until then the aliases keep the internal code compiling.
- Deprecated names are not re-exported, so TypeScript will surface missing-export
  errors at compile time; the migration is mechanical (rename imports).

## 5. Guard

`src/__tests__/public-exports.test.ts` fails if an internal name reappears in
`src/index.ts` or if the runtime export set changes unexpectedly. NS-7b will add a
mechanical gate on top of this.
