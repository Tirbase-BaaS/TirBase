#!/usr/bin/env bash
# Create a maintenance branch from a release tag.
#
# Usage:
#   scripts/release/create-maintenance-branch.sh <tag> [branch-name]
#
# The branch points at the tag commit. No files are changed.

set -euo pipefail

if [[ $# -lt 1 || $# -gt 2 ]]; then
    echo "Usage: $0 <tag> [branch-name]" >&2
    exit 2
fi

TAG="$1"
BRANCH="${2:-maintenance/${TAG}}"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

# Require the tag to exist (annotated or lightweight).
if ! git rev-parse --verify --quiet "${TAG}^{commit}" >/dev/null; then
    echo "Error: tag '${TAG}' not found" >&2
    exit 1
fi

# Refuse to overwrite an existing branch.
if git show-ref --verify --quiet "refs/heads/${BRANCH}"; then
    echo "Error: branch '${BRANCH}' already exists" >&2
    exit 1
fi

git branch "${BRANCH}" "${TAG}"
echo "Created branch '${BRANCH}' from tag '${TAG}'"
