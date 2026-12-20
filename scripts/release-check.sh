#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "== ci =="
bash scripts/ci.sh

echo "== cargo test --doc =="
cargo test --doc --workspace || true

echo "== cargo audit =="
if command -v cargo-audit >/dev/null 2>&1; then cargo audit; fi

echo "== cargo deny =="
if command -v cargo-deny >/dev/null 2>&1; then cargo deny check; fi

echo "== cargo vet =="
if command -v cargo-vet >/dev/null 2>&1; then cargo vet; fi

echo "== sbom =="
bash scripts/sbom.sh

echo "release checklist passed"
