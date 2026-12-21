# no-std verifier example (UNVERIFIED)

This example builds a `no_std` binary that uses `tirbase-verifier`. It has **not**
been run on real hardware or in an emulator in this repository. QEMU is not
available in CI, so the example is UNVERIFIED.

## Build

```text
cargo build -p no-std-verifier-example --target thumbv7em-none-eabihf --release
```text

## What is missing

- An emulator (QEMU) or real board to run the binary.
- A linker script and startup code for the chosen MCU.
- Hardware-level validation of timing and memory budgets.
