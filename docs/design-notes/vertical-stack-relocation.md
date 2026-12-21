# ADR: D-1 Vertical-stack relocation target

Date: 2026-12-16
Status: Accepted (decision record only; no code moves yet)
Owner: TriBase maintainers
North Star: §6, §7, §8

## Decision

Move the 14 vertical venue crates and `tirbase-pos` out of the AGPL core workspace into
the private commercial repository `Tirbase-BaaS/tirbase-commercial-venue` (POS into
`Tirbase-BaaS/tirbase-commercial-pos`). Keep `tirbase-en16931` and `tirbase-epcis` as
public Apache-2.0 standard adapters in this repository.

## Rationale

TirBase stays horizontal: distributed trust and execution infrastructure. Vertical
product code (venue management, ticketing, access control, POS) is proprietary
commercial material and must not live in the AGPL core workspace. Public standard
adapters (EN 16931, EPCIS) remain here because they are reusable integration points,
not vertical products.

## Migration mapping

### Crates (move to private commercial repos)

Destination `Tirbase-BaaS/tirbase-commercial-venue`:

- `tirbase-venue`
- `tirbase-venue-access`
- `tirbase-venue-admission`
- `tirbase-venue-capacity`
- `tirbase-venue-command-center`
- `tirbase-venue-connectors`
- `tirbase-venue-gate`
- `tirbase-venue-gateway`
- `tirbase-venue-hil`
- `tirbase-venue-lockdown`
- `tirbase-venue-privacy`
- `tirbase-venue-scenario-runner`
- `tirbase-venue-scenarios`
- `tirbase-venue-ticket`

Destination `Tirbase-BaaS/tirbase-commercial-pos`:

- `tirbase-pos`

### Crates (stay public Apache-2.0)

- `tirbase-en16931`
- `tirbase-epcis`

### Workspace / CI

- Remove the 15 members from the root `Cargo.toml` workspace list in NS-1.
- Update `scripts/check-northstar.sh` allowlists (NS-1/NS-2) so vertical members
  become forbidden rather than allowed.
- Update `scripts/check-commercial-boundary.py` inputs if paths change.

### Docs and CLAIMS

- CLAIMS rows referencing venue/POS crates (CLAIM-52.7, CLAIM-60.1, CLAIM-61.1–61.3,
  CLAIM-62.x, CLAIM-63.x, CLAIM-64.x) migrate to the private repos; public rows
  stay here.
- `docs/venues/*` and `docs/compliance/venue-*` move or link to private repos.
- SDK/OpenAPI touchpoints that reference `/admin/venues`, `/admin/cold-chain`,
  `/admin/pos` stay governed by the allowlist until NS-2 removes them.

## Consequences

- NS-1 is unblocked once this decision is accepted.
- No code moves in this commit; moves happen in NS-1.
- Public adapters remain buildable in this workspace.
