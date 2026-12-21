# Known open findings

## Open security findings (P029 adversarial review)

Source: `docs/security/open-findings.md`.

| ID | Component | Severity | Status | Summary |
| --- | --- | --- | --- | --- |
| OF-01 | tirbase-guard key storage (FileKeyProvider) | High | Open | Stolen software-stored link key can sign valid frames until revoked/rotated. Prefer TPM-backed storage. |
| OF-02 | tirbase-guard admission Stage 15 | Medium | Partially resolved | Revoked capability ids are in-memory only; not persisted across restart. |
| OF-03 | Command admission / frame binding | Medium | Open | No dedicated per-frame nonce/replay cache at the frame layer; relies on expiry and idempotency caches. |
| OF-04 | Controller lease registry | Medium | Open | Lease state is in-memory; delayed handoff can be accepted after crash/restart if counter seeding skipped. |
| OF-05 | Guard lockdown / recovery | High | Open | Guard crash can lose in-memory lockdown and revocation state. |

## External review and pentest

Source: `docs/security/security-findings.md`.

- External cryptographic review: not started.
- External penetration test: not started.
- No external findings recorded. Per policy (PV-29.3), no HIGH or CRITICAL finding may
  remain unresolved before any public security claim that relies on the reviewed controls.
- Current state is not evidence that no such issues exist; it reflects pending assessment.

## Dependency audit

Source: `docs/security/dependency-audit.md`.

- `cargo deny check` passes (advisories, bans, licenses, sources).
- 32 pre-existing RustSec advisories recorded with justification; removal tracked.
- 4 pre-existing exceptions (crypto-bigint, hickory-proto, tokio, wasmtime) remain.
- Yanked crates updated in Cargo.lock.

## Residual risks

See `docs/security/THREAT_MODEL.md` section 7 (RR-1 through RR-8).
