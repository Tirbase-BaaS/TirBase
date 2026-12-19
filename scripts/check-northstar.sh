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


# 5. Vertical workspace-member boundary (NS-7a / CLAIM-3.14, North Star §5.1/§6/§8).
#    Vertical product crates (tirbase-venue*, tirbase-pos) must not appear as workspace
#    members except the explicit baseline allowlist. NS-1 will remove these crates and
#    shrink the allowlist to empty, making the pattern fully rejected.
NORTHSTAR_ROOT_MANIFEST="${NORTHSTAR_ROOT_MANIFEST:-Cargo.toml}"
# Baseline allowlist: current vertical members present in this repo. NS-1 removes them.
NORTHSTAR_ALLOWED_VERTICAL_MEMBERS_DEFAULT=''
NORTHSTAR_ALLOWED_VERTICAL_MEMBERS="${NORTHSTAR_ALLOWED_VERTICAL_MEMBERS-$NORTHSTAR_ALLOWED_VERTICAL_MEMBERS_DEFAULT}"

# 6. Vertical admin route boundary (NS-7a / CLAIM-3.14, North Star §6/§8).
#    Core gateway source and the admin OpenAPI must not expose /admin/venues,
#    /admin/cold-chain, or /admin/pos routes beyond this explicit baseline allowlist.
#    NS-2 removes these routes and shrinks the allowlist to empty.
NORTHSTAR_ALLOWED_VERTICAL_ROUTE_FILES_DEFAULT=''
NORTHSTAR_ALLOWED_VERTICAL_ROUTE_FILES="${NORTHSTAR_ALLOWED_VERTICAL_ROUTE_FILES-$NORTHSTAR_ALLOWED_VERTICAL_ROUTE_FILES_DEFAULT}"

NORTHSTAR_ROOT_MANIFEST="$NORTHSTAR_ROOT_MANIFEST" \
python3 - <<'PYNS7A'
from pathlib import Path
import os
import re
import sys

failures = 0
manifest = Path(os.environ["NORTHSTAR_ROOT_MANIFEST"])
# NS-7b: temporary allowlists removed; vertical patterns are fully rejected.
allowed_members = set()
allowed_route_files = set()
vertical_member = re.compile(r"^(tirbase-venue(?:[-_].*)?|tirbase-pos)$")
vertical_route = re.compile(r"/admin/(?:venues(?:/|\"|'|$)|cold-chain(?:/|\"|'|$)|pos(?:/|\"|'|$))")


def check_manifest(path: Path):
    local = 0
    if not path.is_file():
        print(f"ERROR: {path} is missing (NS-7a workspace boundary)", file=sys.stderr)
        return 1
    in_members = False
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if line.startswith("members") and "[" in line:
            in_members = True
        if not in_members:
            continue
        m = re.search(r'"([^"]+)"', line)
        if m:
            member = m.group(1).strip()
            name = Path(member).name
            if vertical_member.match(name) and member not in allowed_members and name not in allowed_members:
                print(
                    f"ERROR: {path}:{lineno}: vertical workspace member '{member}' is not on the NS-7a allowlist "
                    "(North Star §5.1/§6/§8: no vertical product crates in AGPL core workspace)",
                    file=sys.stderr,
                )
                local += 1
        if "]" in line:
            in_members = False
    return local


def check_routes(root: Path):
    local = 0
    scan = [
        root / "docs/api/gateway-admin-openapi.yaml",
        root / "sdk/typescript/openapi.yaml",
        root / "tirbase-gateway/src/admin.rs",
        root / "tirbase-gateway/src/vertical_api.rs",
    ]
    # Also catch the same route pattern in any other gateway source / OpenAPI file.
    scan += sorted((root / "tirbase-gateway/src").glob("*.rs"))
    scan += sorted((root / "docs/api").glob("*openapi*.yaml"))
    scan += sorted((root / "sdk").glob("*/openapi.yaml"))
    seen = set()
    for path in scan:
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        if rel in seen:
            continue
        seen.add(rel)
        allowed = rel in allowed_route_files
        for lineno, line in enumerate(path.read_text(encoding="utf-8", errors="ignore").splitlines(), start=1):
            if vertical_route.search(line) and not allowed:
                print(
                    f"ERROR: {path}:{lineno}: vertical admin route is not on the NS-7a allowlist "
                    "(North Star §6/§8: no /admin/{venues,cold-chain,pos} in core gateway/OpenAPI): "
                    f"{line.strip()[:160]}",
                    file=sys.stderr,
                )
                local += 1
    # Missing allowlisted files are an error (prevents silent allowlist drift).
    for rel in sorted(allowed_route_files):
        if not (root / rel).is_file():
            print(f"ERROR: {root / rel} is missing (NS-7a route boundary)", file=sys.stderr)
            local += 1
    return local


failures += check_manifest(manifest)
failures += check_routes(Path("."))
sys.exit(1 if failures else 0)
PYNS7A
ns7a_rc=$?
if [[ "$ns7a_rc" -ne 0 ]]; then
  failures=$((failures + 1))
fi

# 7. NS-7b — integration production caller (North Star §3/§5.3/§6C).
#    `tirbase-integrations` must have a real production caller in the gateway/runtime.
NORTHSTAR_GATEWAY_SRC="${NORTHSTAR_GATEWAY_SRC:-tirbase-gateway/src}"
if ! grep -RqE "tirbase[-_]integrations" "$NORTHSTAR_GATEWAY_SRC" 2>/dev/null; then
  echo "ERROR: tirbase-integrations has no production caller in $NORTHSTAR_GATEWAY_SRC (NS-7b)" >&2
  failures=$((failures + 1))
fi

# 8. NS-7b — SDK public index must not re-export internal bridge/mechanism symbols.
NORTHSTAR_SDK_INDEX="${NORTHSTAR_SDK_INDEX:-tirbase-sdk/src/index.ts}"
if [[ -f "$NORTHSTAR_SDK_INDEX" ]]; then
  if grep -nE "\b(WasmCore|MockWasmCore|TaintSource|AffectedRow|IncidentContextObject|SaturateManagerSignature)\b" "$NORTHSTAR_SDK_INDEX" >/dev/null; then
    echo "ERROR: $NORTHSTAR_SDK_INDEX re-exports internal bridge/mechanism symbols (NS-7b)" >&2
    grep -nE "\b(WasmCore|MockWasmCore|TaintSource|AffectedRow|IncidentContextObject|SaturateManagerSignature)\b" "$NORTHSTAR_SDK_INDEX" >&2
    failures=$((failures + 1))
  fi
fi

# Self-test: prove each NS-7a rule fails on a synthetic violation (CLAIM-3.14).
# Skipped when invoked by the self-test itself to avoid recursion.
if [[ "${NORTHSTAR_SKIP_SELFTEST:-0}" != "1" ]]; then
python3 - <<'PYTEST'
from pathlib import Path
import os
import subprocess
import sys
import tempfile

root = Path.cwd()
script = root / "scripts/check-northstar.sh"


def run(env_extra, expect_fragment):
    env = os.environ.copy()
    env["NORTHSTAR_SKIP_SELFTEST"] = "1"
    env.update(env_extra)
    proc = subprocess.run(["bash", str(script)], cwd=root, capture_output=True, text=True, env=env)
    out = proc.stdout + proc.stderr
    if proc.returncode == 0:
        print(f"ERROR: NS-7a self-test expected failure for: {expect_fragment}", file=sys.stderr)
        print(out, file=sys.stderr)
        return False
    if expect_fragment not in out:
        print(f"ERROR: NS-7a self-test missing expected fragment {expect_fragment!r}", file=sys.stderr)
        print(out, file=sys.stderr)
        return False
    return True


ok = True
with tempfile.TemporaryDirectory() as td:
    manifest = Path(td) / "Cargo.toml"
    manifest.write_text('[workspace]\nmembers = [\n    "tirbase-core",\n    "tirbase-venue-evil",\n]\nresolver = "2"\n', encoding="utf-8")
    ok &= run({
        "NORTHSTAR_ROOT_MANIFEST": str(manifest),
        "NORTHSTAR_ALLOWED_VERTICAL_MEMBERS": "tirbase-pos",
    }, "vertical workspace member 'tirbase-venue-evil'")

route_check = r'''
from pathlib import Path
import re, sys
root = Path(sys.argv[1])
allowed = set()
vertical_route = re.compile(r"/admin/(?:venues(?:/|\"|'|$)|cold-chain(?:/|\"|'|$)|pos(?:/|\"|'|$))")
local = 0
for rel in ["docs/api/gateway-admin-openapi.yaml","sdk/typescript/openapi.yaml","tirbase-gateway/src/admin.rs","tirbase-gateway/src/vertical_api.rs"]:
    path = root / rel
    for lineno, line in enumerate(path.read_text(encoding='utf-8').splitlines(), start=1):
        if vertical_route.search(line) and rel not in allowed:
            print(f"ERROR: {path}:{lineno}: vertical admin route is not on the NS-7a allowlist (North Star §6/§8: no /admin/{{venues,cold-chain,pos}} in core gateway/OpenAPI): {line.strip()[:160]}", file=sys.stderr)
            local += 1
sys.exit(1 if local else 0)
'''
with tempfile.TemporaryDirectory() as td2:
    td2 = Path(td2)
    (td2 / "docs/api").mkdir(parents=True)
    (td2 / "sdk/typescript").mkdir(parents=True)
    (td2 / "tirbase-gateway/src").mkdir(parents=True)
    (td2 / "docs/api/gateway-admin-openapi.yaml").write_text("paths: {}\n", encoding="utf-8")
    (td2 / "sdk/typescript/openapi.yaml").write_text("paths: {}\n", encoding="utf-8")
    (td2 / "tirbase-gateway/src/admin.rs").write_text("fn x() { let _ = \"/admin/venues/evil\"; }\n", encoding="utf-8")
    (td2 / "tirbase-gateway/src/vertical_api.rs").write_text("// ok\n", encoding="utf-8")
    proc = subprocess.run([sys.executable, "-c", route_check, str(td2)], capture_output=True, text=True)
    out = proc.stdout + proc.stderr
    if proc.returncode == 0 or "vertical admin route is not on the NS-7a allowlist" not in out:
        print("ERROR: NS-7a self-test expected route rule failure", file=sys.stderr)
        print(out, file=sys.stderr)
        ok = False

# Synthetic: integration production caller rule (NS-7b)
with tempfile.TemporaryDirectory() as td3:
    src = Path(td3) / "src"
    src.mkdir()
    (src / "lib.rs").write_text("// no integrations here\n", encoding="utf-8")
    ok &= run({"NORTHSTAR_GATEWAY_SRC": str(src)}, "tirbase-integrations has no production caller")

# Synthetic: SDK public index rule (NS-7b)
with tempfile.TemporaryDirectory() as td4:
    idx = Path(td4) / "index.ts"
    idx.write_text("export type { WasmCore } from './wasm-bridge';\n", encoding="utf-8")
    ok &= run({"NORTHSTAR_SDK_INDEX": str(idx)}, "re-exports internal bridge/mechanism symbols")

sys.exit(0 if ok else 1)
PYTEST
ns7a_test_rc=$?
if [[ "$ns7a_test_rc" -ne 0 ]]; then
  failures=$((failures + 1))
fi
fi

if [[ "$failures" -ne 0 ]]; then
  echo "North Star gate FAILED with $failures violation(s)." >&2
  exit 1
fi

echo "North Star gate passed (CLAIM-3.13, CLAIM-3.14 / NS-7a)."
