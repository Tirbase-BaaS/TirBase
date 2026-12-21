# Console–Admin Versioned Contract

The future operator console talks to the gateway admin interface over the
remote mTLS admin listener. This document fixes that interaction as a
**versioned contract** so the console and the gateway can evolve
independently.

## Contract source

- OpenAPI definition: `docs/api/gateway-admin-openapi.yaml`
- Compatibility lock: `docs/api/openapi-compat.lock.json`
- Compatibility check: `scripts/check-openapi-compat.mjs`
- Generated client: `sdk/typescript` (`@tirbase/gateway-admin-sdk`)

The OpenAPI `info.version` (currently `1.2.0`) is the contract version.
The gateway admin surface that is part of this contract is marked
`x-stability: stable` on every path item. Endpoints that exist in the
gateway but are **not** in this contract are unstable and may change
without a version bump:

- `/admin/integrations/*`
- `/admin/reporting/*`
- `/admin/provisioning/*`
- `/admin/self-update`
- `/admin/ota`
- `/admin/status` (without an issuer id)

## Version header

Every response on the contract carries the header:

```text
X-TirBase-Admin-Version: <info.version>
```text

The console sends the same header on requests to declare the contract
version it was built against. A mismatch is a contract violation and the
console must treat it as an error.

The header name is recorded in the spec as
`info.x-tirbase-version-header`.

## Deprecation rule

An operation is deprecated by setting `deprecated: true` in the OpenAPI
definition. Deprecated operations:

- remain available for at least one minor version after deprecation;
- may only be removed in a major version bump;
- must have been deprecated in the previous version before removal.

Removal of a stable operation without a version bump is a breaking change
and fails `scripts/check-openapi-compat.mjs`.

## Stability

- `stable`: part of the console contract; removal or rename requires a
  version bump (breaking).
- `unstable`: not part of the contract; may change freely.

## Compatibility check

Run `node scripts/check-openapi-compat.mjs`. It fails on a breaking
change (stable operation removed/renamed without a version bump) and
passes otherwise. After an intentional version bump, refresh the lock with
`node scripts/check-openapi-compat.mjs --update`.
