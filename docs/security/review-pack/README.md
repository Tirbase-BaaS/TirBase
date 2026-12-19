# TirBase Security Review Pack

This pack collects the material an outside cryptography and security reviewer needs
to understand, build, test, and assess TirBase. It does not add new claims; every
statement is sourced from the repository files it references.

## Contents

1. `architecture-overview.md` — system shape, crates, command pipeline, trust boundaries.
2. `threat-model.md` — assets, actors, boundaries, failure modes, residual risks.
3. `guarantees.md` — verification claims from `CLAIMS.md` with statuses.
4. `open-findings.md` — known open and partially resolved findings.
5. `build-and-test.md` — exact build and test commands to reproduce results.

## Source documents

- Threat model (full): `docs/security/THREAT_MODEL.md`
- Adversary scenarios: `docs/security/adversary-scenarios.md`
- Security event catalog: `docs/security/security-event-catalog.md`
- System invariants: `docs/architecture/system-invariants.md`
- Claim registry: `CLAIMS.md`
- Open findings: `docs/security/open-findings.md`
- External review tracker: `docs/security/security-findings.md`
- Security programme: `docs/security/SECURITY_PROGRAM.md`
- Dependency audit: `docs/security/dependency-audit.md`

## Scope note

TirBase makes no Safety Integrity Level (SIL) claims. It is not a PLC and not a
replacement for safety-instrumented systems. See `docs/security/THREAT_MODEL.md`
section 1 and section 6.
