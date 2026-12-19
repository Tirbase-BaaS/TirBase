#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${ROOT}/dist/c-abi"
rm -rf "${OUT}"
mkdir -p "${OUT}/lib" "${OUT}/include" "${OUT}/licenses"

cd "${ROOT}"
cargo build -p tirbase-ffi --release

cp "${ROOT}/target/release/libtirbase_ffi.a" "${OUT}/lib/"
if [ -f "${ROOT}/target/release/libtirbase_ffi.so" ]; then
  cp "${ROOT}/target/release/libtirbase_ffi.so" "${OUT}/lib/"
fi
if [ -f "${ROOT}/target/release/libtirbase_ffi.dylib" ]; then
  cp "${ROOT}/target/release/libtirbase_ffi.dylib" "${OUT}/lib/"
fi
cp "${ROOT}/tirbase-ffi/tirbase_ffi.h" "${OUT}/include/"
cp "${ROOT}/LICENSE" "${OUT}/licenses/LICENSE-AGPL-3.0"
cp "${ROOT}/LICENSE-APACHE" "${OUT}/licenses/LICENSE-APACHE-2.0"
cp "${ROOT}/LICENSING.md" "${OUT}/licenses/LICENSING.md"

tar -czf "${ROOT}/dist/tirbase-c-abi.tar.gz" -C "${ROOT}/dist" c-abi
echo "Packaged ${ROOT}/dist/tirbase-c-abi.tar.gz"
