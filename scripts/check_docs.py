#!/usr/bin/env python3
"""Check required project documents and local Markdown links."""

from __future__ import annotations

import re
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit


ROOT = Path(__file__).resolve().parent.parent
REQUIRED_FILES = (
    "README.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "CODE_OF_CONDUCT.md",
    "GOVERNANCE.md",
    "ROADMAP.md",
    "docs/adr/ADR-001-sandbox-runtime-architecture.md",
    "docs/adr/ADR-002-durable-layer-store.md",
    "docs/adr/ADR-003-native-control-plane.md",
    "docs/rfcs/0001-strong-isolated-resumable-sandbox.md",
    "docs/testing.md",
    "docs/ci.md",
)
LINK_PATTERN = re.compile(r"!?(?:\[[^\]]*\])\(([^)]+)\)")


def markdown_files() -> list[Path]:
    return sorted(
        path
        for path in ROOT.rglob("*.md")
        if ".git" not in path.parts
        and "target" not in path.parts
        and "node_modules" not in path.parts
    )


def check_required_files(errors: list[str]) -> None:
    for relative in REQUIRED_FILES:
        path = ROOT / relative
        if not path.is_file():
            errors.append(f"required document is missing: {relative}")


def check_markdown(path: Path, errors: list[str]) -> None:
    content = path.read_text(encoding="utf-8")
    relative = path.relative_to(ROOT)
    if not re.search(r"^#\s+\S", content, flags=re.MULTILINE):
        errors.append(f"{relative}: missing a level-one heading")

    for match in LINK_PATTERN.finditer(content):
        target = match.group(1).strip().split()[0]
        parsed = urlsplit(target)
        if parsed.scheme or parsed.netloc or target.startswith("#"):
            continue
        target_path = unquote(parsed.path)
        if not target_path:
            continue
        resolved = (path.parent / target_path).resolve()
        if not resolved.is_file():
            errors.append(f"{relative}: broken local link {target}")


def main() -> int:
    errors: list[str] = []
    check_required_files(errors)
    for path in markdown_files():
        check_markdown(path, errors)
    if errors:
        for error in errors:
            print(f"error: {error}", file=sys.stderr)
        return 1
    print(f"checked {len(markdown_files())} Markdown files and local links")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
