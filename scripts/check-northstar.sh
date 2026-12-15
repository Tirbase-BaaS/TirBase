#!/usr/bin/env bash
# check-northstar.sh — keep the repository aligned with docs/programs/northstar.md (CLAIM-3.13).
#
# Enforces:
#   1. docs/programs/northstar.md exists and still contains its core doctrine sections.
#   2. AGENTS.md and the pull-request template exist and point at the North Star.
#   3. Public positioning docs do not reintroduce BaaS / generic sync-engine framing.
#   4. Core crates (tirbase-core, tirbase-guard) carry no customer-stack dependencies
#      (PostgreSQL, Supabase, Kafka, Redis) — adapters belong in integration crates.
#
# Usage: bash scripts/check-northstar.sh
# Exit codes: 0 — aligned; 1 — at least one violation.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

failures=0

fail() {
  echo "ERROR: $*" >&2
  failures=$((failures + 1))
}

require_file() {
  [[ -f "$1" ]] || fail "required document '$1' is missing"
}

# 1. North Star doctrine document and its required anchors.
require_file "docs/programs/northstar.md"
if [[ -f "docs/programs/northstar.md" ]]; then
  for heading in "Our Mission" "The Fundamental Product Principle" "What TirBase Must Not Become" "Final Principle"; do
    if ! grep -qiE "^#{1,4}[[:space:]]+.*${heading}" docs/programs/northstar.md; then
      fail "docs/programs/northstar.md is missing the '$heading' section"
    fi
  done
  if ! grep -qF "Integrate, don't replace" docs/programs/northstar.md; then
    fail "docs/programs/northstar.md is missing the 'Integrate, don't replace' principle"
  fi
fi

# 2. Contributor / agent guardrails must exist and reference the North Star.
for f in "AGENTS.md" ".github/pull_request_template.md"; do
  require_file "$f"
  if [[ -f "$f" ]] && ! grep -q "northstar.md" "$f"; then
    fail "$f does not reference docs/programs/northstar.md"
  fi
done

# 3. Public positioning docs must not use BaaS / generic sync-engine framing.
#    The private repository name `Tirbase-BaaS` is an allowed proper noun, so it is
#    stripped before matching.
if ! python3 - <<'PY'
from pathlib import Path
import re
import sys

root = Path(".")
files = []
for fixed in ("README.md", "tirbase-sdk/README.md", "sdk/typescript/README.md", "sdk/python/README.md"):
    p = root / fixed
    if p.is_file():
        files.append(p)
for pattern in ("docs/src/**/*.md", "docs/demo/**/*.md", "tirbase-demo/**/README.md", "tirbase-demo/**/docs/*.md"):
    files.extend(sorted(root.glob(pattern)))

banned = re.compile(
    r"backend[- ]as[- ]a[- ]service|\bbaas\b|general[- ]purpose local[- ]first data layer|"
    r"replacement (?:synchronization|sync) engine|crdt baas",
    re.IGNORECASE,
)

failures = 0
seen = set()
for path in files:
    if not path.is_file():
        continue
    resolved = path.resolve()
    if resolved in seen:
        continue
    seen.add(resolved)
    text = path.read_text(encoding="utf-8", errors="ignore")
    for lineno, line in enumerate(text.splitlines(), start=1):
        cleaned = line.replace("Tirbase-BaaS", "Tirbase-Private")
        if banned.search(cleaned):
            print(
                f"ERROR: {path}:{lineno}: North Star positioning violation "
                f"(BaaS / sync-engine framing): {line.strip()[:160]}",
                file=sys.stderr,
            )
            failures += 1
sys.exit(1 if failures else 0)
PY
then
  failures=$((failures + 1))
fi

# 4. Core crate dependency boundary (§5.1 / §5.3): customer-stack dependencies
#    belong in adapters/integration crates, not the independent core.
if ! python3 - <<'PY'
from pathlib import Path
import re
import sys

banned_deps = {
    "postgres", "postgresql", "tokio-postgres", "rust-postgres", "sqlx", "diesel",
    "supabase", "rdkafka", "kafka", "rskafka", "redis", "fred", "deadpool-redis",
}
failures = 0
for crate in ("tirbase-core", "tirbase-guard"):
    manifest = Path(crate) / "Cargo.toml"
    if not manifest.is_file():
        print(f"ERROR: {manifest} is missing", file=sys.stderr)
        failures += 1
        continue
    in_deps = False
    for lineno, raw in enumerate(manifest.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("["):
            # Match [dependencies], [dev-dependencies], [target.'...'.dependencies],
            # [dependencies.<name>] etc. Only table headers count.
            bracket = line.strip("[]").strip()
            in_deps = bool(re.search(r"(^|\.)(dev-)?dependencies($|\.)", bracket))
            if in_deps and "." in bracket:
                # [dependencies.foo] form
                dep = bracket.rsplit(".", 1)[-1].strip().strip('"').strip("'")
                if dep.lower() in banned_deps:
                    print(
                        f"ERROR: {manifest}:{lineno}: {crate} depends on customer-stack crate '{dep}' "
                        "(North Star §5.1/§5.3: adapters over reimplementations)",
                        file=sys.stderr,
                    )
                    failures += 1
            continue
        if not in_deps or "=" not in line:
            continue
        dep = line.split("=", 1)[0].strip().strip('"').strip("'").lower()
        if dep in banned_deps:
            print(
                f"ERROR: {manifest}:{lineno}: {crate} depends on customer-stack crate '{dep}' "
                "(North Star §5.1/§5.3: adapters over reimplementations)",
                file=sys.stderr,
            )
            failures += 1
sys.exit(1 if failures else 0)
PY
then
  failures=$((failures + 1))
fi

if [[ "$failures" -ne 0 ]]; then
  echo "North Star gate FAILED with $failures violation(s)." >&2
  exit 1
fi

echo "North Star gate passed (CLAIM-3.13)."
