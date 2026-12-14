#!/usr/bin/env python3
"""Enforce ILVM Formal Verification & Paper Evidence CI Gates (ADR-018).

Five hard CI enforcement layers:
1. Full ILVM corpus verification:
   - `ilvm check <spec> --format json` for every `formal/ilvm/*.ilvm` (0 violations,
     0 truncated, 0 `u64_bound_clipped`, 0 unreachable checkpoints).
   - `ilvm check <spec> --mutate` for every `formal/ilvm/*.ilvm` (100% mutant kill).
   - `ilvm check formal/invariants.md --root .` (zero broken ledger paths).
2. PR diff state-machine & forbidden-hint scan (when `--base <ref>` is set):
   - `ilvm diff --base <ref>` (blocks new uncovered state machines & guard regressions).
   - `ilvm fsm-scan <changed_prod_rs> --core crates/mabox-core/src/fsm --purity-check --max-suspects 0`
     (blocks new HIGH implicit state-machine suspects in shell code without tripping on legacy code).
   - Blocks forbidden temporary / existing-system invariant hints in PR diff
     (`TODO(ilvm)`, `FIXME(ilvm)`, `@ilvm-hint`, `ilvm-suggest`, `invariant-hint`,
     or unreasoned `fvdd:allow(...)` annotations).
3. Paper-grade ILVM evidence anti-tamper cross-check:
   - Validates every `formal/ilvm/evidence/<mod>.json` schema & file links.
   - Cross-checks live solver `states_explored`, `edges_explored`, `unreachable_checkpoints`,
     and `mutant_kill` against `evidence/<mod>.json` (prevents drift or fabricated metrics).
   - Requires every newly added or modified `formal/ilvm/<mod>.ilvm` in `--base..HEAD`
     to ship a matching, live-verified `formal/ilvm/evidence/<mod>.json`.
   - Verifies `formal/ilvm/evidence/corpus_summary.json` matches live solver aggregates
     (use `--update-corpus` to regenerate deterministically).
4. Paper-grade performance ablation gate (`benchmarks/results/ablations/*.json`):
   - Validates every archived ablation JSON via `benchmarks/harness/validate_result.py`
     and requires `paper_provenance` metadata (`paper_tracks`, `baseline_ref`,
     `candidate_sha`, `hardware_sku`, `kernel_version`, `repro_command`).
   - When `--require-ablation` is set or any commit subject in `--base..HEAD` uses
     `perf(...)`, requires at least one ablation JSON added/updated in the diff.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
ILVM_DIR = ROOT / "formal" / "ilvm"
EVIDENCE_DIR = ILVM_DIR / "evidence"
CORPUS_SUMMARY = EVIDENCE_DIR / "corpus_summary.json"
INVARIANTS_MD = ROOT / "formal" / "invariants.md"
ILVM_VERSION_FILE = ILVM_DIR / "ILVM_VERSION"
ABLATIONS_DIR = ROOT / "benchmarks" / "results" / "ablations"
VALIDATE_RESULT_PY = ROOT / "benchmarks" / "harness" / "validate_result.py"

MUTATE_SUMMARY_RE = re.compile(
    r"mutate\s+`[^`]+`:\s+(\d+)/(\d+)\s+(?:non-equivalent\s+)?mutants killed\s+\((\d+)%"
)
FORBIDDEN_HINT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("TODO(ilvm)", re.compile(r"\b(?:TODO|FIXME)\s*\(\s*ilvm\s*\)", re.IGNORECASE)),
    ("debug invariant hint marker", re.compile(r"(?:@ilvm-hint|\bilvm-suggest\b|\binvariant-hint\b)", re.IGNORECASE)),
    ("unreasoned fvdd:allow", re.compile(r"fvdd:allow\([^)]*\)(?!\s+reason=\"[^\"]+\")")),
)
PERF_COMMIT_RE = re.compile(r"^perf(?:\([^)]+\))?:", re.IGNORECASE)

REQUIRED_EVIDENCE_FIELDS = (
    "schema_version",
    "module",
    "ilvm_version",
    "spec_path",
    "rust_fsm_path",
    "paper_tracks",
    "invariants",
    "verification",
    "bugs_caught_by_ilvm",
    "hardware_escaped_bugs",
    "repro_command",
)

REQUIRED_ABLATION_PROVENANCE = (
    "paper_tracks",
    "baseline_ref",
    "candidate_sha",
    "hardware_sku",
    "kernel_version",
    "repro_command",
)


def resolve_ilvm_bin() -> Path | None:
    env_bin = os.environ.get("ILVM_BIN")
    if env_bin:
        p = Path(env_bin)
        if p.is_file():
            return p
    found = shutil.which("ilvm")
    if found:
        return Path(found)
    for candidate in (
        Path("/Volumes/Media/cargo-target/shared/release/ilvm"),
        Path("/Users/botty/.t3/projects/ilvm/target/release/ilvm"),
        ROOT / "target" / "tools" / "ilvm" / "bin" / "ilvm",
    ):
        if candidate.is_file():
            return candidate
    return None


def git_changed_files(base_ref: str) -> list[str]:
    proc = subprocess.run(
        ["git", "diff", "--name-only", "--diff-filter=ACMR", f"{base_ref}...HEAD"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        proc = subprocess.run(
            ["git", "diff", "--name-only", "--diff-filter=ACMR", base_ref, "HEAD"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]


def git_commit_subjects(base_ref: str) -> list[str]:
    proc = subprocess.run(
        ["git", "log", "--format=%s", f"{base_ref}..HEAD"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]


def git_added_diff_lines(base_ref: str, paths: list[str]) -> list[tuple[str, str]]:
    if not paths:
        return []
    cmd = ["git", "diff", "--unified=0", f"{base_ref}...HEAD", "--", *paths]
    proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        cmd = ["git", "diff", "--unified=0", base_ref, "HEAD", "--", *paths]
        proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, check=False)
    out: list[tuple[str, str]] = []
    cur_file = ""
    for line in proc.stdout.splitlines():
        if line.startswith("+++ b/"):
            cur_file = line[6:].strip()
        elif line.startswith("+") and not line.startswith("+++"):
            out.append((cur_file, line[1:]))
    return out


def count_spec_metrics(spec_path: Path) -> tuple[int, int, int]:
    non_comment_loc = 0
    safety = 0
    liveness = 0
    for raw in spec_path.read_text(encoding="utf-8").splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("//"):
            continue
        non_comment_loc += 1
        if stripped.startswith("invariant "):
            safety += 1
        elif stripped.startswith("eventually "):
            liveness += 1
    return non_comment_loc, safety, liveness


def run_live_spec_checks(
    ilvm_bin: Path, errors: list[str]
) -> dict[str, dict[str, Any]]:
    specs = sorted(ILVM_DIR.glob("*.ilvm"))
    if not specs:
        errors.append("no .ilvm specifications found under formal/ilvm/")
        return {}

    results: dict[str, dict[str, Any]] = {}
    for spec in specs:
        rel = spec.relative_to(ROOT).as_posix()
        loc, safety, liveness = count_spec_metrics(spec)

        t0 = time.perf_counter()
        chk = subprocess.run(
            [str(ilvm_bin), "check", str(spec), "--format", "json"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        check_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        if chk.returncode != 0:
            errors.append(f"{rel}: `ilvm check` failed (exit={chk.returncode}): {chk.stdout.strip() or chk.stderr.strip()}")
            continue
        try:
            payload = json.loads(chk.stdout)
        except json.JSONDecodeError as exc:
            errors.append(f"{rel}: invalid JSON from `ilvm check`: {exc}")
            continue

        if payload.get("status") != "OK":
            errors.append(f"{rel}: `ilvm check` status={payload.get('status')!r}")
        if payload.get("truncated"):
            errors.append(f"{rel}: `ilvm check` state space truncated")
        if payload.get("u64_bound_clipped"):
            errors.append(f"{rel}: `ilvm check` hit u64_bound_clipped vacuity")
        unreachable = payload.get("unreachable_checkpoints") or []
        if unreachable:
            errors.append(f"{rel}: unreachable checkpoints: {unreachable}")
        if payload.get("violation") is not None:
            errors.append(f"{rel}: safety violation present")
        if payload.get("liveness_violation") is not None:
            errors.append(f"{rel}: liveness violation present")

        t1 = time.perf_counter()
        mut = subprocess.run(
            [str(ilvm_bin), "check", str(spec), "--mutate"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        mutate_ms = round((time.perf_counter() - t1) * 1000.0, 1)
        m = MUTATE_SUMMARY_RE.search(mut.stdout)
        if mut.returncode != 0 or not m:
            errors.append(
                f"{rel}: `ilvm check --mutate` failed (exit={mut.returncode}): {mut.stdout.strip() or mut.stderr.strip()}"
            )
            continue
        killed = int(m.group(1))
        total = int(m.group(2))
        if total == 0 or killed != total:
            errors.append(f"{rel}: mutant kill score {killed}/{total} < 100%")

        results[spec.stem] = {
            "spec": spec.name,
            "rel": rel,
            "loc": loc,
            "safety": safety,
            "liveness": liveness,
            "states": int(payload.get("states_explored", 0)),
            "edges": int(payload.get("edges_explored", 0)),
            "unreachable_checkpoints": len(unreachable),
            "mutants_killed": killed,
            "mutants_total": total,
            "check_ms": check_ms,
            "mutate_ms": mutate_ms,
        }
    return results


def check_invariants_ledger(ilvm_bin: Path, errors: list[str]) -> None:
    proc = subprocess.run(
        [str(ilvm_bin), "check", str(INVARIANTS_MD), "--root", str(ROOT)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        errors.append(
            f"formal/invariants.md ledger-check failed:\n{proc.stdout.strip() or proc.stderr.strip()}"
        )


def check_pr_diff_gates(
    ilvm_bin: Path, base_ref: str, changed_files: list[str], errors: list[str]
) -> None:
    # 2a. `ilvm diff --base <ref>` tamper-resistant PR gate.
    diff_proc = subprocess.run(
        [str(ilvm_bin), "diff", "--base", base_ref],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if diff_proc.returncode != 0:
        errors.append(
            f"`ilvm diff --base {base_ref}` failed:\n{diff_proc.stdout.strip() or diff_proc.stderr.strip()}"
        )

    # 2b. `ilvm fsm-scan` on PR-changed production Rust shell files (0 HIGH suspects).
    changed_shell_rs = [
        f
        for f in changed_files
        if f.startswith("crates/")
        and f.endswith(".rs")
        and "/tests/" not in f
        and not f.startswith("crates/mabox-verify/")
        and not f.startswith("crates/mabox-core/src/fsm/")
        and (ROOT / f).is_file()
    ]
    for rel in changed_shell_rs:
        scan = subprocess.run(
            [
                str(ilvm_bin),
                "fsm-scan",
                str(ROOT / rel),
                "--core",
                str(ROOT / "crates" / "mabox-core" / "src" / "fsm"),
                "--purity-check",
                "--max-suspects",
                "0",
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        if scan.returncode != 0:
            errors.append(
                f"{rel}: `ilvm fsm-scan --max-suspects 0` failed:\n{scan.stdout.strip() or scan.stderr.strip()}"
            )

    # 2c. Forbid debug/existing-system invariant hints in PR diff added lines.
    changed_code_paths = [
        f for f in changed_files if f.startswith("crates/") and f.endswith(".rs")
    ]
    for rel, added_line in git_added_diff_lines(base_ref, changed_code_paths):
        for label, pattern in FORBIDDEN_HINT_PATTERNS:
            if pattern.search(added_line):
                errors.append(
                    f"{rel}: forbidden {label} in PR diff line: {added_line.strip()[:120]}"
                )


def _norm_version(v: Any) -> str:
    return str(v or "").strip().lstrip("v")


def _extract_verification_counts(ver: dict[str, Any]) -> tuple[int | None, int | None, int, int | None, int | None]:
    states = ver.get("states_explored", ver.get("states"))
    edges = ver.get("edges_explored", ver.get("edges"))
    unreach_raw = ver.get("unreachable_checkpoints", 0)
    unreach = len(unreach_raw) if isinstance(unreach_raw, list) else int(unreach_raw or 0)
    mk = ver.get("mutant_kill") or ver.get("mutation_testing") or {}
    killed = mk.get("killed", mk.get("mutants_killed"))
    total = mk.get("total", mk.get("mutants_total"))
    return states, edges, unreach, killed, total


def check_evidence_files(
    live_specs: dict[str, dict[str, Any]],
    changed_files: list[str] | None,
    errors: list[str],
) -> None:
    pinned_ver = _norm_version(
        ILVM_VERSION_FILE.read_text(encoding="utf-8") if ILVM_VERSION_FILE.is_file() else ""
    )
    changed_set = set(changed_files or ())

    for ev_path in sorted(EVIDENCE_DIR.glob("*.json")):
        if ev_path.name == "corpus_summary.json":
            continue
        rel = ev_path.relative_to(ROOT).as_posix()
        try:
            data = json.loads(ev_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            errors.append(f"{rel}: invalid JSON: {exc}")
            continue

        # Study-level paper artifacts (e.g. noncore_refactoring_study.json) use
        # `study_id` instead of per-spec `module`/`spec_path`. Validate their core
        # paper metadata without requiring single-spec solver fields.
        if "study_id" in data and "module" not in data:
            for field in ("schema_version", "study_id", "paper_tracks"):
                if field not in data:
                    errors.append(f"{rel}: missing required study evidence field '{field}'")
            tracks = data.get("paper_tracks")
            if not isinstance(tracks, list) or not tracks:
                errors.append(f"{rel}: paper_tracks must be a non-empty list")
            continue

        # Base fields required on every per-spec evidence file (existing + new).
        for field in ("schema_version", "module", "ilvm_version", "spec_path", "paper_tracks", "verification"):
            if field not in data:
                errors.append(f"{rel}: missing required evidence field '{field}'")

        # Canonical README schema strictly enforced on all PR-added/modified evidence files.
        if rel in changed_set:
            for field in REQUIRED_EVIDENCE_FIELDS:
                if field not in data:
                    errors.append(f"{rel}: PR evidence file missing canonical field '{field}'")

        if pinned_ver and _norm_version(data.get("ilvm_version")) != pinned_ver:
            errors.append(
                f"{rel}: ilvm_version={data.get('ilvm_version')!r} != pinned {pinned_ver!r}"
            )
        tracks = data.get("paper_tracks")
        if not isinstance(tracks, list) or not tracks:
            errors.append(f"{rel}: paper_tracks must be a non-empty list")

        spec_rel = data.get("spec_path")
        fsm_rel = data.get("rust_fsm_path")
        if isinstance(spec_rel, str) and not (ROOT / spec_rel).is_file():
            errors.append(f"{rel}: spec_path not found: {spec_rel}")
        if isinstance(fsm_rel, str) and not (ROOT / fsm_rel).exists():
            errors.append(f"{rel}: rust_fsm_path not found: {fsm_rel}")

        mod = data.get("module")
        if mod in live_specs:
            live = live_specs[mod]
            ver = data.get("verification") or {}
            states, edges, unreach, killed, total = _extract_verification_counts(ver)
            if states != live["states"]:
                errors.append(
                    f"{rel}: stale/mismatched states_explored={states} != live {live['states']}"
                )
            if edges != live["edges"]:
                errors.append(
                    f"{rel}: stale/mismatched edges_explored={edges} != live {live['edges']}"
                )
            if unreach != live["unreachable_checkpoints"]:
                errors.append(
                    f"{rel}: unreachable_checkpoints={unreach} != live {live['unreachable_checkpoints']}"
                )
            if killed != live["mutants_killed"] or total != live["mutants_total"]:
                errors.append(
                    f"{rel}: stale/mismatched mutant_kill={killed}/{total} != live {live['mutants_killed']}/{live['mutants_total']}"
                )

    # Any newly added or modified formal/ilvm/<mod>.ilvm in PR MUST ship evidence/<mod>.json.
    if changed_files is not None:
        for rel in changed_files:
            if rel.startswith("formal/ilvm/") and rel.endswith(".ilvm"):
                mod = Path(rel).stem
                ev_rel = f"formal/ilvm/evidence/{mod}.json"
                if not (ROOT / ev_rel).is_file():
                    errors.append(
                        f"{rel}: PR added/modified ILVM spec without paper evidence file `{ev_rel}`"
                    )


def update_or_check_corpus_summary(
    live_specs: dict[str, dict[str, Any]],
    *,
    update: bool,
    errors: list[str],
) -> None:
    if not CORPUS_SUMMARY.is_file():
        errors.append("missing formal/ilvm/evidence/corpus_summary.json")
        return

    summary = json.loads(CORPUS_SUMMARY.read_text(encoding="utf-8"))
    existing_by_spec = {
        item["spec"]: item
        for item in summary.get("ilvm_corpus_specs", [])
        if isinstance(item, dict) and "spec" in item
    }

    tla_count = len(list((ROOT / "formal" / "tla").glob("*.tla"))) + len(
        list((ROOT / "formal" / "tla" / "bugs").glob("*"))
    )
    lean_count = len(list((ROOT / "formal" / "lean").rglob("*.lean")))
    fsm_count = len(
        [
            p
            for p in (ROOT / "crates" / "mabox-core" / "src" / "fsm").rglob("*.rs")
            if p.name not in ("mod.rs", "trace.rs")
        ]
    )

    new_specs_list = []
    for mod in sorted(live_specs.keys()):
        live = live_specs[mod]
        entry: dict[str, Any] = {
            "spec": live["spec"],
            "loc": live["loc"],
            "safety": live["safety"],
            "liveness": live["liveness"],
            "states": live["states"],
            "edges": live["edges"],
            "mutants_killed": live["mutants_killed"],
            "mutants_total": live["mutants_total"],
            "check_ms": live["check_ms"],
            "mutate_ms": live["mutate_ms"],
        }
        prev = existing_by_spec.get(live["spec"], {})
        if "track_a_soak_issue" in prev:
            entry["track_a_soak_issue"] = prev["track_a_soak_issue"]
        new_specs_list.append(entry)

    total_loc = sum(x["loc"] for x in new_specs_list)
    total_safety = sum(x["safety"] for x in new_specs_list)
    total_liveness = sum(x["liveness"] for x in new_specs_list)
    total_states = sum(x["states"] for x in new_specs_list)
    total_edges = sum(x["edges"] for x in new_specs_list)
    total_killed = sum(x["mutants_killed"] for x in new_specs_list)
    total_mutants = sum(x["mutants_total"] for x in new_specs_list)
    total_check_ms = round(sum(x["check_ms"] for x in new_specs_list), 1)
    total_mutate_ms = round(sum(x["mutate_ms"] for x in new_specs_list), 1)

    if update:
        summary["repository_formal_inventory"] = {
            "ilvm_specs": len(new_specs_list),
            "ilvm_non_comment_loc": total_loc,
            "ilvm_safety_invariants": total_safety,
            "ilvm_liveness_properties": total_liveness,
            "ilvm_total_properties": total_safety + total_liveness,
            "ilvm_states_explored": total_states,
            "ilvm_edges_explored": total_edges,
            "ilvm_mutants_killed": total_killed,
            "ilvm_mutants_total": total_mutants,
            "ilvm_mutant_kill_rate_pct": round((total_killed / total_mutants) * 100.0, 1)
            if total_mutants
            else 0.0,
            "ilvm_check_total_wall_ms": total_check_ms,
            "ilvm_check_mutate_total_wall_ms": total_mutate_ms,
            "tla_files": summary.get("repository_formal_inventory", {}).get("tla_files", tla_count),
            "lean4_files": lean_count,
            "sans_io_rust_fsm_modules": fsm_count,
        }
        summary["ilvm_corpus_specs"] = new_specs_list
        CORPUS_SUMMARY.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        return

    inv = summary.get("repository_formal_inventory") or {}
    checks = [
        ("ilvm_specs", inv.get("ilvm_specs"), len(new_specs_list)),
        ("ilvm_safety_invariants", inv.get("ilvm_safety_invariants"), total_safety),
        ("ilvm_liveness_properties", inv.get("ilvm_liveness_properties"), total_liveness),
        ("ilvm_states_explored", inv.get("ilvm_states_explored"), total_states),
        ("ilvm_edges_explored", inv.get("ilvm_edges_explored"), total_edges),
        ("ilvm_mutants_killed", inv.get("ilvm_mutants_killed"), total_killed),
        ("ilvm_mutants_total", inv.get("ilvm_mutants_total"), total_mutants),
    ]
    for field, recorded, live_val in checks:
        if recorded != live_val:
            errors.append(
                f"formal/ilvm/evidence/corpus_summary.json: {field}={recorded} != live {live_val} "
                f"(run `python3 scripts/check_ilvm_ci.py --update-corpus`)"
            )


def check_ablations(
    base_ref: str | None,
    changed_files: list[str] | None,
    require_ablation: bool,
    errors: list[str],
) -> None:
    ablation_files = sorted(ABLATIONS_DIR.glob("*.json")) if ABLATIONS_DIR.is_dir() else []
    for path in ablation_files:
        rel = path.relative_to(ROOT).as_posix()
        proc = subprocess.run(
            [sys.executable, str(VALIDATE_RESULT_PY), str(path)],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            errors.append(
                f"{rel}: validate_result.py failed:\n{proc.stdout.strip() or proc.stderr.strip()}"
            )
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            errors.append(f"{rel}: invalid JSON: {exc}")
            continue
        prov = data.get("paper_provenance")
        if not isinstance(prov, dict):
            errors.append(f"{rel}: missing required paper_provenance block")
            continue
        for field in REQUIRED_ABLATION_PROVENANCE:
            if not prov.get(field):
                errors.append(f"{rel}: missing paper_provenance.{field}")

    perf_pr = require_ablation
    if not perf_pr and base_ref:
        subjects = git_commit_subjects(base_ref)
        if any(PERF_COMMIT_RE.match(s) for s in subjects):
            perf_pr = True
    if perf_pr and changed_files is not None:
        has_ablation_in_diff = any(
            f.startswith("benchmarks/results/ablations/") and f.endswith(".json")
            for f in changed_files
        )
        if not has_ablation_in_diff:
            errors.append(
                "Performance optimization PR requires an OFF-vs-ON ablation JSON under "
                "`benchmarks/results/ablations/` (validated with `validate_result.py`)"
            )


def main() -> int:
    parser = argparse.ArgumentParser(description="Enforce ILVM & paper evidence CI gates")
    parser.add_argument("--base", default=None, help="Git base ref for PR diff gates")
    parser.add_argument(
        "--update-corpus",
        action="store_true",
        help="Regenerate formal/ilvm/evidence/corpus_summary.json from live solver output",
    )
    parser.add_argument(
        "--require-ablation",
        action="store_true",
        help="Require at least one benchmarks/results/ablations/*.json in PR diff",
    )
    args = parser.parse_args()

    ilvm_bin = resolve_ilvm_bin()
    if ilvm_bin is None:
        print(
            "ERROR: `ilvm` binary not found (set ILVM_BIN or install pinned hrhrng/ilvm from formal/ilvm/ILVM_VERSION)",
            file=sys.stderr,
        )
        return 1

    errors: list[str] = []
    live_specs = run_live_spec_checks(ilvm_bin, errors)
    check_invariants_ledger(ilvm_bin, errors)

    changed_files = git_changed_files(args.base) if args.base else None
    if args.base and changed_files is not None:
        check_pr_diff_gates(ilvm_bin, args.base, changed_files, errors)

    check_evidence_files(live_specs, changed_files, errors)
    update_or_check_corpus_summary(live_specs, update=args.update_corpus, errors=errors)
    check_ablations(args.base, changed_files, args.require_ablation, errors)

    if errors:
        print(f"ILVM & Paper Evidence CI gate FAILED ({len(errors)} error(s)):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    total_states = sum(x["states"] for x in live_specs.values())
    total_killed = sum(x["mutants_killed"] for x in live_specs.values())
    total_mutants = sum(x["mutants_total"] for x in live_specs.values())
    print(
        f"ILVM & Paper Evidence CI gate PASSED: {len(live_specs)} specs verified "
        f"({total_states} states, {total_killed}/{total_mutants} mutants killed [100%]), "
        f"ledger clean, evidence & corpus_summary cross-checked, ablations validated."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
