#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1700000000}"
export RUSTFLAGS="${RUSTFLAGS:-} -C debuginfo=0 --remap-path-prefix=${ROOT}=/src"
OUT="${ROOT}/release-artifacts"
rm -rf "$OUT"
mkdir -p "$OUT"
if command -v cargo-auditable >/dev/null 2>&1; then
  cargo auditable build --release --locked
else
  cargo build --release --locked
fi
python3 scripts/release/gen-sbom.py --output "$OUT/sbom.cdx.json"
bash scripts/sbom.sh || true
if command -v gpg >/dev/null 2>&1; then
  gpg --batch --yes --detach-sign --armor "$OUT/sbom.cdx.json" || true
fi
find target/release -maxdepth 1 -type f \( -perm -111 -o -name '*.dylib' \) -exec strip {} \; 2>/dev/null || true
(cd target/release && find . -maxdepth 1 -type f -perm -111 -print0 | sort -z | xargs -0 sha256sum) > "$OUT/checksums.sha256"
openssl genpkey -algorithm RSA -out "$OUT/test-signing.key" >/dev/null 2>&1
openssl pkey -in "$OUT/test-signing.key" -pubout -out "$OUT/test-signing.pub" >/dev/null 2>&1
openssl dgst -sha256 -sign "$OUT/test-signing.key" -out "$OUT/checksums.sha256.sig" "$OUT/checksums.sha256"
echo "release artifacts in $OUT"
