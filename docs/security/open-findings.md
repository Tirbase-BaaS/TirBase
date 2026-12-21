# Open Security Findings (P029 adversarial review)

This file records findings from the P029 adversarial review that are not fully
resolved in code. Each entry has a severity per
`docs/security/security-findings.md`.

## Findings

| ID | Attack scenario | Component | Severity | Status | Summary | Mitigation / next step |
| --- | --- | --- | --- | --- | --- | --- |
| OF-01 | Stolen link key | `tirbase-guard` key storage (`FileKeyProvider`) | High | Open | A stolen software-stored link key can be used to sign valid frames until the key is revoked/rotated. Software storage cannot prevent extraction. | Prefer TPM-backed storage where available; document key-rotation/revocation runbook. Partially mitigated by `KeyStorage` trait and `SoftwareKeyStorage` (P025). |
| OF-02 | Revoked operator token | `tirbase-guard` admission Stage 15 | Medium | Partially resolved | Capability-token revocation is now wired into admission (`revoked_capability_ids`), but the revoked set is in-memory and not persisted across guard restart. | Persist revoked capability ids; add restart test. Fixed wiring in P029. |
| OF-03 | Captured and replayed frames | Command admission / frame binding | Medium | Open | Replayed commands rely on `expiry_est` and sequence/idempotency caches; there is no dedicated per-frame nonce/replay cache at the frame layer. | Add frame-level replay cache keyed by (issuer, sequence, enrollment_epoch) with TTL; tests to verify. |
| OF-04 | Delayed handoff | Controller lease registry | Medium | Open | Lease state is in-memory; a delayed handoff command can be accepted after a crash/restart if persisted counter seeding is skipped. | Persist and seed the monotonic handoff counter on startup; add crash-restart test. |
| OF-05 | Crashed guard | Guard lockdown / recovery | High | Open | A guard crash can lose in-memory lockdown and revocation state; recovery behavior depends on persisted state. | Persist lockdown/revocation state and verify recovery; add crash scenario tests. |
