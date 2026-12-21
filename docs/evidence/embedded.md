# Embedded verifier measurements

Status: UNVERIFIED on target hardware or an emulator.

## Target

- Target triple: `thumbv7em-none-eabihf` (ARM Cortex-M4F).
- Toolchain: Rust 1.97.1 (stable).
- Example binary: `examples/no-std-verifier`.

## Measured (build artefact)

| Item | Value |
| --- | --- |
| Example ELF load size (flash) | 148 bytes (`0x94`) |
| Example ELF memory size (RAM) | 148 bytes (`0x94`) |
| Replay state slot size | 36 bytes |
| Replay state slots | 2 (72 bytes total) |

## Measured (host, not target)

- Host: x86_64-apple-darwin.
- `verify_ed25519`: 17.99 us per call (100000 calls in 1798.894 ms).

## Not measured

- Verification time on the target CPU.
- Stack and heap high-water marks on target.
- Power and timing on real hardware.

These require an emulator (QEMU) or a real board, which are not available in this repository.
