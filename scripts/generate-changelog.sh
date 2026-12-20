#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
LAST_TAG="$(git describe --tags --abbrev=0 2>/dev/null || echo '')"
OUT="${1:-CHANGELOG.md}"
{
  echo "# Changelog"
  echo
  if [ -n "$LAST_TAG" ]; then
    echo "## Changes since $LAST_TAG"
    git log "${LAST_TAG}..HEAD" --pretty=format:'- %s (%h)'
  else
    echo "## All changes"
    git log --pretty=format:'- %s (%h)'
  fi
  echo
} > "$OUT"
echo "wrote $OUT"
