# LTS and Maintenance Branch Policy

This policy describes how long-term support (LTS) branches are cut, maintained, and retired for TirBase. It is a project policy, not a service-level agreement (SLA).

## Scope

- Applies to the AGPL core in this repository.
- Commercial kits and connectors follow their own release policies in their repositories.

## Definitions

- **LTS release**: a tagged release designated for long-term security support.
- **Maintenance branch**: a branch cut from an LTS tag that receives security fixes only.
- **Security fix**: a change that remediates a vulnerability or security-relevant defect, per `docs/compliance/vulnerability-handling.md`.
- **EoSS (End of Security Support)**: the date after which security patches are no longer guaranteed for a release line.

## How an LTS branch is cut

1. All required gates pass on `main` (see `AGENTS.md`).
2. An annotated release tag is created from `main` (for example `v0.1.1`).
3. Run `scripts/release/create-maintenance-branch.sh <tag>`.
4. The script creates branch `maintenance/<tag>` pointing at the tag commit. It does not change any files.
5. Push the branch to the remote if needed: `git push -u origin maintenance/<tag>`.
6. Record the GA date and EoSS date in the release notes and in `docs/compliance/support-period-policy.md`.

## What gets backported

- Security fixes only.
- Fixes are cherry-picked from `main` with the smallest possible diff.
- A backport must not add features, refactors, performance work, or dependency upgrades unless one is required to deliver the security fix.
- Backport decisions consider severity, exploitability, affected configurations, and regression risk.

## Support length

- Minimum **24 months** of security patches from the GA date of a designated LTS or supported major release line.
- Non-LTS minor and patch releases: best effort, until superseded by the next release on the same line.
- Pre-release, nightly, and development builds: no guarantee.
- After EoSS: no security patches are guaranteed.

See `docs/compliance/support-period-policy.md` for the full support model.

## Deprecation notice period

- A release line entering deprecation is announced at least **90 days** before its EoSS date.
- The announcement names the affected versions, the EoSS date, and the recommended upgrade target.
- EoSS dates are published in release notes and the changelog when a line is designated or retired.

## What is not promised

- No SLA. No guaranteed response, triage, or resolution times.
- No uptime, availability, or performance guarantees.
- No support for modified, forked, or rebuilt distributions.
- No backports of non-security fixes, features, or enhancements.
- No guarantee that every security fix applies to every historical version.
- No certification, conformity assessment, or compliance claim.
- Timelines are best-effort targets and depend on technical feasibility and coordinated disclosure constraints.

## Branch script

Create a maintenance branch from a tag:

    scripts/release/create-maintenance-branch.sh <tag>

Optional second argument overrides the branch name:

    scripts/release/create-maintenance-branch.sh <tag> <branch-name>

The script requires the tag to exist and refuses to overwrite an existing branch.
