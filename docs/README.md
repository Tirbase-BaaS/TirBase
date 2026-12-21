# TirBase Documentation Map

This directory is organized by audience and lifecycle so tracked documentation does not
accumulate at the `docs/` root. Add new documents to the closest matching folder and
update this map if you introduce a new area.

## Where things live

| Folder | Contents |
| --- | --- |
| [`programs/`](programs/) | Strategy and execution: [`northstar.md`](programs/northstar.md) (top-level doctrine), [`northstar-program.md`](programs/northstar-program.md) (code alignment backlog), [`REMEDIATION_FINDINGS.md`](programs/REMEDIATION_FINDINGS.md) (audit findings) |
| [`adr/`](adr/) | Architecture decision records and RFCs: workspace layout, TUF adoption, `no_std` verifier, external time anchors |
| [`architecture/`](architecture/) | System design references: effect semantics, invariants, state inventory, token schema, freshness policy, time sync, traceability matrix, unit registry, memory budget, sync backend design, orphan-API allowlist |
| [`security/`](security/) | Threat model, security programme, adversary scenarios, security event catalog, findings, root ceremony, crypto-review and pentest scope, [`security-critical-callers.toml`](security/security-critical-callers.toml) |
| [`engineering/`](engineering/) | Build, packaging, localization, performance baselines, reference hardware, HIL checklists/procedures, soak testing, chaos testing, failure-injection catalog, registry setup |
| [`operations/`](operations/) | Alerting, observability, reporting, capacity planning, incident communication templates |
| [`runbooks/`](runbooks/) | Step-by-step operational response procedures (restore, crash loop, lockdown, tamper, key compromise, SLO alerts, time-anchor failure) |
| [`guides/`](guides/) | Operator, integrator, auditor, and partner training/certification guides |
| [`drivers/`](drivers/) | Driver API conformance kit, register-map format, and driver-specific integration guides |
| [`connectors/`](connectors/) | External-system connector guides (GS1 EPCIS, EN 16931, POS connector) |
| [`compliance/`](compliance/) | Regulatory and assurance material: CRA checklist, IEC 62443 gap analysis, data-protection procedures, DPIA templates, vulnerability handling, support policy, licence exceptions, venue/POS compliance packs |
| [`api/`](api/) | Gateway OpenAPI contract and compatibility lock (`gateway-admin-openapi.yaml`, `openapi-compat.lock.json`) |
| [`audits/`](audits/) | Phase audit records and workstream closeouts |
| [`releases/`](releases/) | Release notes and dependency-review records |
| [`evidence/`](evidence/) | Captured HIL/field-validation evidence packs and campaign summaries |
| [`demo/`](demo/) | Demo scenario guides and runbooks |
| [`venues/`](venues/) | Venue vertical reference documents (scheduled for relocation outside the AGPL core workspace; see [`northstar-program.md`](programs/northstar-program.md) NS-1/NS-2) |
| [`agent/`](agent/) | Agent/contributor workstream charters and status notes |
| [`src/`](src/) | mdBook source pages; build configuration is in [`book.toml`](book.toml) |

Private/local planning documents use the gitignored `*.local.md` suffix (for example
`docs/vertical-expansion-plan.local.md`) and are intentionally not part of the tracked
documentation set.

## Conventions

- **Top-level doctrine stays tracked:** [`programs/northstar.md`](programs/northstar.md) is
  mandatory reading and is checked by `scripts/check-northstar.sh`.
- **Use relative links inside `docs/`** so pages render correctly on GitHub and in mdBook;
  use `docs/...` paths when referring to documentation from repository-root files, code,
  CI, or `CLAIMS.md`.
- **Keep verification claims in `CLAIMS.md`:** do not introduce undocumented status
  markers in prose; update `CLAIMS.md` and run
  `python3 scripts/generate-readme-status.py` when claims change.
- **Validation gates:**
  `bash scripts/check-claims.sh CLAIMS.md`,
  `bash scripts/check-docs-claims.sh`,
  `bash scripts/check-northstar.sh`,
  `python3 scripts/check-commercial-boundary.py`,
  and `python3 scripts/check-licence-matrix.py`.
