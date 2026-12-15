## Summary

<!-- What changed and why? Link issues/specs. -->

## North Star check (`docs/programs/northstar.md` §10)

- [ ] I read `docs/programs/northstar.md` and this change is consistent with it.
- [ ] This strengthens distributed trust, execution, continuity, or verifiability.
- [ ] This preserves compatibility with existing customer infrastructure.
- [ ] This does **not** require customers to replace an existing database, application, or system.
  - If it does, explain the exceptional reason here:
- [ ] This does not introduce unnecessary coupling into the core.
- [ ] This works in disconnected environments (or explicitly scopes that out).
- [ ] Its security and reliability guarantees are testable and covered by a claim/test/gate.
- [ ] It supports European sovereignty and customer control.
- [ ] It is horizontal / reusable across industries (no vertical-specific fork of the core).
- [ ] It improves the developer or operator adoption experience.
- [ ] It is necessary now rather than premature scope expansion.

## Positioning and licensing boundary

- [ ] Public docs/README/SDK READMEs keep North Star framing (no BaaS / generic sync-engine / database-replacement claims).
- [ ] No proprietary or closed-source content was added to this repository; runtime stays AGPL-3.0-only and integration surfaces stay Apache-2.0 where applicable.
- [ ] Any new dependency on customer-stack technology is behind an adapter/integration crate, not in `tirbase-core` or `tirbase-guard`.

## Verification

- [ ] `CLAIMS.md` updated if tests, statuses, or deliverables changed, and `python3 scripts/generate-readme-status.py` run.
- [ ] `bash scripts/check-claims.sh CLAIMS.md`
- [ ] `bash scripts/check-docs-claims.sh`
- [ ] `bash scripts/check-northstar.sh`
- [ ] `python3 scripts/check-commercial-boundary.py`
- [ ] Additional tests/gates run (list them):
