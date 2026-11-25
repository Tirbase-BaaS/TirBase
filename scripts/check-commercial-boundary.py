#!/usr/bin/env python3
"""Commercial boundary gate (F-01).

The open TirBase repository ships the socket, not the vendor plug. Every
proprietary artefact — sold kits, vendor connectors, fiscal modules, PCI/OEM
bundles, certification dossiers and SLAs — lives in a private sibling
repository under the same GitHub organisation:

    Tirbase-BaaS/tirbase-commercial-cold-chain
    Tirbase-BaaS/tirbase-commercial-pos
    Tirbase-BaaS/tirbase-commercial-venue

This gate proves the open checkout has not grown one back. It fails when:

  * a ``closed/`` or ``commercial/`` directory exists at the repository root;
  * any tracked path matches a proprietary product prefix (``connector-*``,
    ``fiscal-*``, ``terminal-*``, ``accounting-*``, ``delivery-*``,
    ``alert-*``, ``bundle-*``, ``venue-ops-*``, ``venue-ticketing-*``);
  * a tracked file carries a proprietary licence marker;
  * a tracked manifest references a path inside a private repository.

Usage:
    python3 scripts/check-commercial-boundary.py [--root DIR]
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

PRIVATE_REPOS = (
    "tirbase-commercial-cold-chain",
    "tirbase-commercial-pos",
    "tirbase-commercial-venue",
)

#: Directories that only ever exist in a private repository.
FORBIDDEN_DIRS = ("closed", "commercial")

#: Crate and package name prefixes owned by the sold products.
PROPRIETARY_PREFIXES = (
    "connector-",
    "fiscal-",
    "terminal-",
    "accounting-",
    "delivery-",
    "alert-",
    "bundle-",
    "acct-sdk",
    "pos-sdk",
    "venue-ops-sdk",
    "venue-ticketing-sdk",
    "commercial-sdk",
)

#: Licence strings that must never appear in a first-party manifest.
PROPRIETARY_MARKERS = ("LicenseRef-Proprietary", "UNLICENSED")

#: A path that reaches into a private checkout. Matched as a *reference* — a
#: Cargo path dependency, a Markdown link, or a string literal — not as prose.
PRIVATE_PATH = re.compile(r"(?:^|[/\"'(])(?:closed|commercial)/")
CARGO_PATH_DEP = re.compile(r'path\s*=\s*"[^"]*"')
MARKDOWN_LINK = re.compile(r"\]\(([^)]*)\)")
STRING_LITERAL = re.compile(r'"([^"\\]*)"')


def tracked_files(root: Path) -> list[str]:
    result = subprocess.run(
        ["git", "ls-files", "-z"],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        return []
    return [path for path in result.stdout.split("\0") if path]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=".", help="repository root (default: .)")
    args = parser.parse_args()
    root = Path(args.root).resolve()

    problems: list[str] = []

    for name in FORBIDDEN_DIRS:
        if (root / name).exists():
            problems.append(
                f"{name}/ exists at the repository root; proprietary content belongs in "
                f"one of {', '.join(PRIVATE_REPOS)}"
            )

    files = tracked_files(root)
    if not files:
        problems.append("git ls-files returned nothing; run this gate inside the repository")

    for relative in files:
        parts = Path(relative).parts
        if not parts:
            continue
        # Only the path segments a crate or package owns are checked; a
        # documentation file that merely mentions a vendor is not a product.
        for segment in parts:
            stem = segment.split(".")[0]
            if stem in PROPRIETARY_PREFIXES or any(
                stem.startswith(prefix) for prefix in PROPRIETARY_PREFIXES
            ):
                problems.append(f"{relative}: proprietary artefact name '{stem}'")
                break

    for relative in files:
        path = root / relative
        suffix = path.suffix
        if suffix not in {".toml", ".json", ".md", ".rs", ".yml", ".yaml"}:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        if suffix in {".toml", ".json"}:
            for marker in PROPRIETARY_MARKERS:
                if marker in text:
                    problems.append(f"{relative}: proprietary licence marker '{marker}'")
                    break

        # A *reference* into a private checkout, not a prose mention.
        if suffix == ".toml":
            candidates = CARGO_PATH_DEP.findall(text)
        elif suffix == ".md":
            candidates = MARKDOWN_LINK.findall(text)
        else:
            candidates = STRING_LITERAL.findall(text)
        for candidate in candidates:
            if PRIVATE_PATH.search(candidate):
                problems.append(
                    f"{relative}: references private path '{candidate.strip()}'; the "
                    "open repo must not depend on a private checkout"
                )
                break

    if problems:
        print(f"FAIL: {len(problems)} commercial-boundary violation(s)", file=sys.stderr)
        for problem in problems:
            print(f"  - {problem}", file=sys.stderr)
        return 1

    print(
        f"OK: open repository carries no proprietary artefact "
        f"({len(files)} tracked files scanned; private repos: {', '.join(PRIVATE_REPOS)})."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
