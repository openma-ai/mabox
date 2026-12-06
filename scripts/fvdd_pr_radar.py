#!/usr/bin/env python3
"""FVDD PR Implicit-State-Machine Radar (ADR-018 / FVDD Stage 5).

Inspects newly added production Rust lines in a PR diff to catch:
1. Hard failures:
   - Any newly added `crates/mabox-core/src/fsm/<mod>.rs` module that is NOT
     registered in `formal/invariants.md`, `scripts/check_fvdd.py`, and
     `scripts/ci.sh` (`mutants` gate).
2. Advisory implicit-state radar signals (written to stdout and
   `$GITHUB_STEP_SUMMARY` when running in GitHub Actions):
   - Production structs adding >= 3 `bool` fields (classic implicit state smell);
   - Wall-clock calls (`SystemTime::now()` / `Instant::now()`) added in
     stateful production shells (reminds reviewers to keep ordering on logical
     epochs/fences);
   - Added `.lock()` and `.await` in the same diff hunk (potential lock held
     across async suspension point).
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FSM_DIR = ROOT / "crates" / "mabox-core" / "src" / "fsm"
INVARIANTS_MD = ROOT / "formal" / "invariants.md"
CI_SH = ROOT / "scripts" / "ci.sh"
CHECK_FVDD = ROOT / "scripts" / "check_fvdd.py"

WALL_CLOCK_RE = re.compile(r"\b(?:SystemTime|Instant)::now\s*\(")
BOOL_FIELD_RE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?[a-zA-Z_][a-zA-Z0-9_]*\s*:\s*bool\b")
STRUCT_DECL_RE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?struct\s+([A-Za-z_][A-Za-z0-9_]*)")
LOCK_RE = re.compile(r"\.lock\s*\(\s*\)")
AWAIT_RE = re.compile(r"\.await\b")


def resolve_base_ref(explicit: str | None) -> str | None:
    if explicit:
        return explicit
    env_base = os.environ.get("GITHUB_BASE_REF")
    if env_base:
        candidate = f"origin/{env_base}"
        if git_ref_exists(candidate):
            return candidate
    for candidate in ("origin/main", "main", "HEAD~1"):
        if git_ref_exists(candidate):
            return candidate
    return None


def git_ref_exists(ref: str) -> bool:
    proc = subprocess.run(
        ["git", "rev-parse", "--verify", "--quiet", ref],
        cwd=ROOT,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    return proc.returncode == 0


def collect_diff(base_ref: str | None) -> str:
    if base_ref:
        cmd = ["git", "diff", "--unified=0", f"{base_ref}...HEAD", "--", "crates/"]
    else:
        cmd = ["git", "diff", "--unified=0", "--", "crates/"]
    proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, check=False)
    if proc.returncode != 0 and base_ref:
        # Fallback for shallow clones where merge-base `...` is unavailable.
        proc = subprocess.run(
            ["git", "diff", "--unified=0", base_ref, "HEAD", "--", "crates/"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
    return proc.stdout


def check_fsm_registration(hard_errors: list[str]) -> None:
    """Every stateful FSM module under crates/mabox-core/src/fsm/ must be wired into
    the invariants ledger and the cargo-mutants PR gate."""
    ledger = INVARIANTS_MD.read_text(encoding="utf-8") if INVARIANTS_MD.is_file() else ""
    ci_text = CI_SH.read_text(encoding="utf-8") if CI_SH.is_file() else ""
    check_text = CHECK_FVDD.read_text(encoding="utf-8") if CHECK_FVDD.is_file() else ""

    for path in sorted(FSM_DIR.glob("*.rs")):
        if path.name in ("mod.rs", "trace.rs"):
            continue
        rel = f"crates/mabox-core/src/fsm/{path.name}"
        if rel not in ledger:
            hard_errors.append(
                f"{rel}: pure FSM module is not referenced in formal/invariants.md"
            )
        if rel not in ci_text:
            hard_errors.append(
                f"{rel}: pure FSM module is not listed in scripts/ci.sh mutants gate"
            )
        if not check_text:
            hard_errors.append("missing scripts/check_fvdd.py")


def is_prod_rust_path(rel_path: str) -> bool:
    if not rel_path.endswith(".rs"):
        return False
    if "/tests/" in rel_path or rel_path.startswith("crates/mabox-verify/"):
        return False
    return True


def scan_diff_for_signals(diff_text: str) -> list[tuple[str, str, str]]:
    """Return advisory radar items as `(file, category, detail)`."""
    signals: list[tuple[str, str, str]] = []
    current_file: str | None = None
    in_cfg_test = False
    hunk_added: list[str] = []

    def flush_hunk() -> None:
        if not current_file or not hunk_added or in_cfg_test:
            return
        joined = "\n".join(hunk_added)
        if WALL_CLOCK_RE.search(joined) and not current_file.startswith(
            "crates/mabox-core/src/fsm/"
        ):
            signals.append(
                (
                    current_file,
                    "wall-clock",
                    "Added SystemTime::now()/Instant::now(); verify ordering decisions use logical fences/epochs.",
                )
            )
        if LOCK_RE.search(joined) and AWAIT_RE.search(joined):
            signals.append(
                (
                    current_file,
                    "lock-near-await",
                    "Added .lock() and .await in same hunk; verify mutex guard is dropped before every .await.",
                )
            )
        # Count bool fields inside newly added struct declarations in this hunk.
        struct_name: str | None = None
        bool_count = 0
        for line in hunk_added:
            m = STRUCT_DECL_RE.match(line)
            if m:
                if struct_name and bool_count >= 3:
                    signals.append(
                        (
                            current_file,
                            "multi-bool-struct",
                            f"Struct `{struct_name}` adds {bool_count} bool fields; consider explicit phase enum in mabox-core::fsm.",
                        )
                    )
                struct_name = m.group(1)
                bool_count = 0
            elif struct_name:
                if BOOL_FIELD_RE.match(line):
                    bool_count += 1
                elif line.strip().startswith("}"):
                    if bool_count >= 3:
                        signals.append(
                            (
                                current_file,
                                "multi-bool-struct",
                                f"Struct `{struct_name}` adds {bool_count} bool fields; consider explicit phase enum in mabox-core::fsm.",
                            )
                        )
                    struct_name = None
                    bool_count = 0

    for raw in diff_text.splitlines():
        if raw.startswith("+++ b/"):
            flush_hunk()
            hunk_added = []
            rel = raw[6:].strip()
            current_file = rel if is_prod_rust_path(rel) else None
            in_cfg_test = False
            continue
        if raw.startswith("@@ "):
            flush_hunk()
            hunk_added = []
            continue
        if current_file is None:
            continue
        if raw.startswith("+") and not raw.startswith("+++"):
            content = raw[1:]
            if re.match(r"^\s*#\[cfg\(test\)\]", content):
                in_cfg_test = True
            if not in_cfg_test:
                hunk_added.append(content)
    flush_hunk()

    # Deduplicate per (file, category, detail) preserving order.
    deduped: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    for item in signals:
        if item not in seen:
            seen.add(item)
            deduped.append(item)
    return deduped


def write_step_summary(base_ref: str | None, hard_errors: list[str], signals: list[tuple[str, str, str]]) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary_path:
        return
    lines = ["## FVDD PR Implicit-State Radar", ""]
    lines.append(f"- Base ref: `{base_ref or 'working-tree'}`")
    lines.append(f"- Hard registration violations: **{len(hard_errors)}**")
    lines.append(f"- Advisory implicit-state signals: **{len(signals)}**")
    lines.append("")
    if hard_errors:
        lines.append("### Hard Violations")
        for err in hard_errors:
            lines.append(f"- ❌ {err}")
        lines.append("")
    if signals:
        lines.append("### Advisory Signals (review against `formal/invariants.md`)")
        lines.append("| File | Signal | Guidance |")
        lines.append("| :--- | :--- | :--- |")
        for rel, cat, detail in signals:
            lines.append(f"| `{rel}` | `{cat}` | {detail} |")
        lines.append("")
    with Path(summary_path).open("a", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")


def main() -> int:
    parser = argparse.ArgumentParser(description="FVDD PR Implicit-State Radar")
    parser.add_argument("--base", default=None, help="Git base ref to diff against")
    args = parser.parse_args()

    hard_errors: list[str] = []
    check_fsm_registration(hard_errors)

    base_ref = resolve_base_ref(args.base)
    diff_text = collect_diff(base_ref)
    signals = scan_diff_for_signals(diff_text)

    write_step_summary(base_ref, hard_errors, signals)

    if hard_errors:
        for err in hard_errors:
            print(f"error: {err}", file=sys.stderr)
        return 1

    print(
        f"FVDD PR radar passed (base={base_ref or 'working-tree'}): "
        f"0 hard violations, {len(signals)} advisory signal(s)"
    )
    for rel, cat, detail in signals:
        print(f"  [radar:{cat}] {rel}: {detail}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
