# Agent and Contributor Guide — TirBase

## Read first: the North Star

[`docs/programs/northstar.md`](docs/programs/northstar.md) is the top-level product, architecture, and
engineering doctrine for this repository. Read it before proposing or implementing any
change to product scope, architecture, public interfaces, positioning documentation,
licensing, or the workspace layout.

Short version of the non-negotiables:

- **Integrate, never require replacement.** TirBase must work alongside existing
  databases, authentication providers, message brokers, cloud/on-prem systems, and
  industrial devices. Never introduce coupling that forces customers to migrate off
  working infrastructure.
- **Do not reintroduce BaaS or generic sync-engine framing.** TirBase is distributed
  trust and execution infrastructure, not another Backend-as-a-Service, database
  replacement, or offline-first synchronization library. Positioning language in
  README, mdBook docs, and SDK READMEs is gated by `scripts/check-northstar.sh`.
- **Keep the core independent.** `tirbase-core` and `tirbase-guard` must not depend on
  customer-specific stacks (PostgreSQL, Supabase, Kafka, Redis, a cloud provider, or an
  application framework). Existing technologies go behind adapters in integration crates.
- **State guarantees honestly.** Never represent admission as successful physical
  execution, and distinguish what is technically supported, what is tested/verified,
  and what is formally certified. Every claim belongs in `CLAIMS.md`.
- **Respect the open-core boundary.** Runtime crates are AGPL-3.0-only; integration
  surfaces are Apache-2.0; proprietary connectors, vertical commercial kits, and OEM
  material live in the private sibling repositories (`Tirbase-BaaS/tirbase-commercial-*`).
  `scripts/check-commercial-boundary.py` fails CI if proprietary content reappears here.
- **Stay horizontal.** Do not add a vertical-specific fork of the core or expand into
  new verticals before the platform is validated in real environments. Vertical
  product work belongs outside the AGPL core unless it is a narrow, reusable
  integration point — call this out explicitly in the PR if you touch this area.

## Evaluate changes against the North Star

Every major feature or architectural change should answer the ten questions in
`docs/programs/northstar.md` §10:

1. Does it strengthen distributed trust, execution, continuity, or verifiability?
2. Does it preserve compatibility with existing customer infrastructure?
3. Can it be integrated without replacing an existing database or application?
4. Does it introduce unnecessary coupling into the core?
5. Does it work in disconnected environments?
6. Are its security and reliability guarantees testable?
7. Does it support European sovereignty and customer control?
8. Can multiple industries use the capability without requiring separate implementations?
9. Does it improve the developer or operator adoption experience?
10. Is it necessary now, or are we expanding scope prematurely?

If a feature requires customers to abandon working infrastructure, stop and justify it
explicitly (or choose the integration path instead). The pull request template carries
this checklist.

Code and architecture work still needed for full alignment is tracked in
[`docs/programs/northstar-program.md`](docs/programs/northstar-program.md). Check it before touching
workspace members, gateway routes, integration adapters, or SDK public surfaces.
For the documentation folder layout, see [`docs/README.md`](docs/README.md).

## How enforcement works in this repository

- `CLAIMS.md` is the machine-readable registry of verification claims. Update it whenever
  a test or status changes, then run `python3 scripts/generate-readme-status.py` to
  regenerate the README status table.
- Run these gates before opening a PR:
  - `bash scripts/check-claims.sh CLAIMS.md`
  - `bash scripts/check-docs-claims.sh`
  - `bash scripts/check-northstar.sh`
  - `python3 scripts/check-commercial-boundary.py`
- Local/private planning documents use the `*.local.md` suffix and are gitignored (for
  example `docs/vertical-expansion-plan.local.md`). Shared doctrine such as
  `docs/programs/northstar.md` stays tracked so every contributor and agent sees it.
