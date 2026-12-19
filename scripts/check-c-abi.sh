#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CRATE="tirbase-ffi"

if ! command -v cbindgen >/dev/null 2>&1; then
  echo "cbindgen not found" >&2
  exit 1
fi

TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT
REGEN="${TMPDIR}/tirbase_ffi.h"

cbindgen --crate "${CRATE}" --lang c \
  --output "${REGEN}" \
  --quiet 2>/dev/null || cbindgen --crate "${CRATE}" --lang c --output "${REGEN}"

# 1. Regenerated header must match the committed header.
if ! cmp -s "${REGEN}" "${ROOT}/${CRATE}/tirbase_ffi.h"; then
  echo "ERROR: committed header is out of date; regenerate with cbindgen." >&2
  diff -u "${ROOT}/${CRATE}/tirbase_ffi.h" "${REGEN}" >&2 || true
  exit 1
fi

# 2. ABI change without version bump is not allowed.
BASELINE="${ROOT}/${CRATE}/abi-baseline.txt"
CUR_VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' "${ROOT}/${CRATE}/Cargo.toml" | head -1)"
BASE_VERSION="$(sed -n 's/^version=//p' "${BASELINE}")"
BASE_HASH="$(sed -n 's/^header_sha256=//p' "${BASELINE}")"
REGEN_HASH="$(sha256sum "${REGEN}" | awk '{print $1}')"

if [ "${REGEN_HASH}" != "${BASE_HASH}" ]; then
  if [ "${CUR_VERSION}" = "${BASE_VERSION}" ]; then
    echo "ERROR: ABI header changed but crate version was not bumped." >&2
    exit 1
  fi
  echo "OK: ABI changed and version bumped (${BASE_VERSION} -> ${CUR_VERSION})."
  echo "    Update abi-baseline.txt to the new hash/version before merge."
else
  echo "OK: ABI header unchanged."
fi
