#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
mkdir -p vendor
cargo vendor --locked vendor 2>/dev/null || cargo vendor vendor
echo "vendored dependencies in $ROOT/vendor"
