# Build and test instructions

## Prerequisites

- Rust stable toolchain (cargo). Version used in CI: stable.
- Git.
- Optional: Kellnr proxy (see `docs/engineering/kellnr-setup.md`) for offline builds.

## Clone and build

```sh
git clone https://github.com/Tirbase-BaaS/TirBase.git
cd TirBase
cargo build --workspace
```text

## Run the test suite

Full workspace (long):

```sh
cargo test --workspace
```text

Focused suites:

```sh
cargo test -p tirbase-core
cargo test -p tirbase-guard
cargo test -p tirbase-sim
cargo test -p tirbase-gateway
```text

## Security-relevant test commands

Power-loss crash campaign (10,000 seeded iterations):

```sh
cargo test -p tirbase-gateway --test power_loss_campaign --features failpoints
```text

HIL campaign:

```sh
cargo test -p tirbase-sim --test hil_campaign
```text

Load measurement:

```sh
cargo run -p tirbase-gateway --example load_bench --release
```text

BLE radio adapter compile check:

```sh
cargo check -p tirbase-guard --features ble-radio
```text

## Claim and documentation gates

```sh
bash scripts/check-claims.sh CLAIMS.md
bash scripts/check-docs-claims.sh
bash scripts/check-northstar.sh
python3 scripts/check-commercial-boundary.py
cargo deny check
```text

## Reproducing a single claim

1. Find the claim id in `CLAIMS.md`.
2. Read the `Test or CI Gate` column.
3. Run the cited test, e.g. for a real-mesh test:

```sh
cargo test -p tirbase-core --features native --lib api::real_mesh_tests -- --test-threads=1
```text

## Notes

- `cargo-audit` runs in CI via `rustsec/audit-check@v2`; locally, `cargo deny check`
  covers the same RustSec advisory database.
- Some tests are `#[ignore]`d and require `--ignored`.
- Physical HIL and hardware validation are gated on real hardware and are not
  runnable in this repository alone.
