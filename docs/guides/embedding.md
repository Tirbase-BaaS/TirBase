# Embedding TirBase in a device driver (device makers)

This guide is for a device maker who writes a pure codec driver for a device
and validates it against TirBase. It uses only the Apache-2.0 integration
surface, so the driver can be built and shipped without AGPL obligations.

## Licence boundary

TirBase uses a split licence. A device driver must link only the
Apache-2.0 crates.

| Licence | Crates | Use in a device driver |
| --- | --- | --- |
| Apache-2.0 | `tirbase-driver-api`, `tirbase-types` | Link these. They hold the trait, device models, register-map parser, pure Modbus/MQTT codecs, and the conformance harness. |
| AGPL-3.0-only | `tirbase-core`, `tirbase-guard`, `tirbase-gateway`, `tirbase-drivers`, `tirbase-admin`, `tirbase-sim`, `@tirbase/core-wasm` | Do not link these. The guard process owns device I/O and runs the driver out of process. |
| Apache-2.0 (other) | `tirbase-integrations`, `tirbase-notify`, `tirbase-epcis`, `tirbase-en16931`, `tirbase-oidc`, `tirbase-postgres-outbox`, `tirbase-demo`, SDKs | Available for non-driver integration work; not needed for a device driver. |

If a driver's dependency list contains any AGPL crate, the boundary is
broken. See `LICENSING.md` for the full component matrix.

## How to link TirBase

TirBase is not published to crates.io. Link it from a clone or from Git.

### From a local clone

```toml
[dependencies]
tirbase-driver-api = { path = "/path/to/TirBase/tirbase-driver-api" }
```text

### From Git

```toml
[dependencies]
tirbase-driver-api = { git = "https://github.com/pablogutil/TirBase.git", branch = "main" }
```text

Keep the dependency list to `tirbase-driver-api` (and non-AGPL third-party
crates). Do not add `tirbase-drivers`, `tirbase-core`, `tirbase-guard`,
`tirbase-gateway`, `tirbase-admin`, or `tirbase-sim`.

Check the resolved graph:

```sh
cargo tree -p <your-driver-crate>
python3 scripts/check-agpl-free.py
```text

The first command must show no AGPL crate. The second command checks every
Apache-2.0 workspace crate in CI.

## How to run the conformance harness

The harness lives in `tirbase_driver_api::conformance`. It is pure: it reads
a caller-supplied monotonic clock and performs no I/O.

```sh
# API crate tests (includes the AGPL-free graph check)
cargo test -p tirbase-driver-api

# Vendor example and its conformance test
cargo test -p tirbase-example-vendor-driver
```text

A new driver should add an integration test that calls `run_conformance` and
then `report.assert_ok()`:

```rust
use tirbase_driver_api::conformance::{run_conformance, CodecCase, SourceFile};

let report = run_conformance(
    &driver,
    &cases,   // golden frames for each advertised parameter
    driver.map(),
    &[SourceFile { path: "src/lib.rs", contents: include_str!("../src/lib.rs") }],
    &clock,   // caller-supplied monotonic milliseconds
);
report.assert_ok();
```text

The harness checks encode/decode round-trips, bounded time, typed errors,
register scaling, word order, and the absence of I/O APIs in driver sources.

## Worked example

The reference submission is `examples/vendor-driver`. It depends only on
`tirbase-driver-api`, ships a register map, golden frames, and a conformance
test.

Inspect it:

```sh
sed -n '1,80p' examples/vendor-driver/Cargo.toml
sed -n '1,60p' examples/vendor-driver/src/lib.rs
cat examples/vendor-driver/register-map.toml
cat examples/vendor-driver/golden/frames.txt
```text

Build and test it:

```sh
cargo build -p tirbase-example-vendor-driver
cargo test -p tirbase-example-vendor-driver
```text

The conformance test `driver_passes_conformance_harness` must pass. The test
`vendor_depends_only_on_the_apache_crate` proves the manifest lists only
`tirbase-driver-api` from this repository.

## Clean clone verification

From a clean clone, these commands must succeed:

```sh
git clone https://github.com/pablogutil/TirBase.git
cd TirBase
cargo test -p tirbase-driver-api
cargo test -p tirbase-example-vendor-driver
python3 scripts/check-agpl-free.py
```text
