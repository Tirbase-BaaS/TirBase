#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
if command -v cargo-cyclonedx >/dev/null 2>&1; then
  cargo cyclonedx --all --format json
elif command -v cargo-sbom >/dev/null 2>&1; then
  cargo sbom
else
  echo "cargo-cyclonedx/cargo-sbom not installed; skipping SBOM generation"
fi
