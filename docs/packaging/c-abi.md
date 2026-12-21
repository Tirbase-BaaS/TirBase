# Packaging the C ABI (clean-machine build)

This note describes how to build and package the C ABI on a clean machine.

## What is shipped

- `libtirbase_ffi.a` (static library)
- `libtirbase_ffi.so` / `libtirbase_ffi.dylib` (shared library, platform dependent)
- `tirbase_ffi.h` (generated header)
- Licence files: `LICENSE-AGPL-3.0`, `LICENSE-APACHE-2.0`, `LICENSING.md`

## Clean-machine build steps

1. Install Rust (stable) and a C compiler (`cc`).
2. Clone the repository.
3. Build the crate:

   ```text
   cargo build -p tirbase-ffi --release
   ```text

4. (Optional) Regenerate the header:

   ```text
   cbindgen --crate tirbase-ffi --lang c --output tirbase-ffi/tirbase_ffi.h
   ```text

5. Package:

   ```text
   ./scripts/package-c-abi.sh
   ```text

   The archive is written to `dist/tirbase-c-abi.tar.gz`.

## Licence position (factual)

- `tirbase-ffi` is marked `AGPL-3.0-only` in its manifest.
- It wraps the AGPL runtime (`tirbase-core`, `tirbase-guard`).
- The Apache-2.0 surfaces (`tirbase-driver-api`, `tirbase-types`) are not part
  of this crate.
- A proprietary application that links this library may trigger AGPL obligations.
- This note is not legal advice. Counsel must review the distribution boundary
  before any OEM or proprietary use.

## Verification

After packaging, compile the example against the packaged files:

```text
cd examples/c-device
make
./c-device
```text
