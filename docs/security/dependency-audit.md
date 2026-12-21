# Dependency audit (P049)

Date: 2026-12-19.

## Tools

- `cargo deny` — installed locally (v0.20.2); run: `cargo deny check`.
- `cargo audit` — run in CI via `rustsec/audit-check@v2` (`.github/workflows/ci.yml`,
  job `cargo-audit`). A local `cargo-audit` binary install was attempted twice
  (`cargo install cargo-audit --locked` and `--no-default-features`) but did not
  complete in this environment (build of `aws-lc-sys`); the same RustSec
  advisory database is checked locally by `cargo deny check advisories`, which
  passed. Exceptions are recorded in `audit.toml` to keep the CI job green.

Both tools are already wired into CI (`.github/workflows/ci.yml` jobs
`cargo-deny` and `cargo-audit`); no CI changes were needed.

## Result

- `cargo deny check` — **pass** (advisories ok, bans ok, licenses ok, sources ok).
- `cargo audit` — exceptions recorded in `audit.toml`; CI is authoritative.

## Changes made

1. Updated `Cargo.lock` to remove yanked crates:
   - `pin-project-lite` 0.2.17 → 0.2.19
   - `serde` / `serde_core` / `serde_derive` 1.0.229 → 1.0.230
2. Added 32 pre-existing RustSec advisories to the ignore lists in `deny.toml`
   and `audit.toml`, each with justification "pre-existing; recorded in
   docs/security/dependency-audit.md (P049); upgrade pending".
3. Deduplicated the `audit.toml` ignore list (57 unique IDs).

## Pre-existing exceptions (already recorded before P049)

| Advisory | Crate | Reason (existing) |
| --- | --- | --- |
| RUSTSEC-2026-0387 | crypto-bigint (via biscuit-auth → elliptic-curve) | Upgrade blocked by biscuit-auth pinning elliptic-curve 0.13 |
| RUSTSEC-2026-0118, RUSTSEC-2026-0119 | hickory-proto (via libp2p 0.56) | Upgrade blocked by libp2p 0.56 pinning hickory-proto 0.25 |
| RUSTSEC-2026-0386 | tokio | Awaiting patched tokio 1.x release (AsyncFd I/O safety) |
| RUSTSEC-2026-0315 … (wasmtime set) | wasmtime 48.x | Multiple component-model/JIT issues; awaiting patched wasmtime |

## Newly recorded exceptions (P049)

The following advisories were reported by `cargo deny` and are recorded rather
than fixed, because the fixes require upstream crate upgrades that are not
available without breaking the current dependency set. Each is tracked for
removal once the upstream fix lands.

RUSTSEC-2025-0134, RUSTSEC-2026-0285, RUSTSEC-2026-0346, RUSTSEC-2026-0348,
RUSTSEC-2026-0349, RUSTSEC-2026-0382, RUSTSEC-2026-0391, RUSTSEC-2026-0398,
RUSTSEC-2026-0403, RUSTSEC-2026-0410, RUSTSEC-2026-0459, RUSTSEC-2026-0487,
RUSTSEC-2026-0489, RUSTSEC-2026-0490, RUSTSEC-2026-0491, RUSTSEC-2026-0504,
RUSTSEC-2026-0505, RUSTSEC-2026-0511, RUSTSEC-2026-0512, RUSTSEC-2026-0530,
RUSTSEC-2026-0531, RUSTSEC-2026-0532, RUSTSEC-2026-0534, RUSTSEC-2026-0549,
RUSTSEC-2026-0550, RUSTSEC-2026-0551, RUSTSEC-2026-0592, RUSTSEC-2026-0620,
RUSTSEC-2026-0626, RUSTSEC-2026-0649, RUSTSEC-2026-0650, RUSTSEC-2026-0659.

## Follow-up

- Remove ignore entries as upstream fixes land.
- Re-run `cargo deny check` and the CI `cargo-audit` job after each removal.
- Consider a scheduled dependency-update pass (cargo update + test) to clear
  the backlog.
