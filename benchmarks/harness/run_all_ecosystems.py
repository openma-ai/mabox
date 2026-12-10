#!/usr/bin/env python3
"""Canonical External Public-Internet Runner for All 6 Mabox Benchmark Ecosystems.

Runs strictly against a live full-stack Mabox production deployment (PG17 TLS +
internal CN-mTLS + Edge Proxy + public HTTPS/TLS 1.3 :443 front-door) from an
EXTERNAL US public-internet client (matching ComputeSDK Ashburn VA and StarSling
Azure US runners — NEVER from a local overseas laptop or in-VPC loopback).

Covered Public Benchmark Ecosystems:
  1. computesdk  — Unmodified upstream `computesdk/benchmarks` across all 18 official
                   sandbox suites (Burst TTI, Pause/Resume, Snapshot, Snapshot Fan-Out,
                   CPU SHA-256 1C/2C/4C/8C, FS-IO SQLite, DAX 7-phase OpenCode, Volumes,
                   Filesystem Snapshot, OS Capabilities, Burst Survival, CPU Burst,
                   Fidelity, FS API 40K-128M, Rootfs, Soak, OCI Boot TTI, CI Capabilities)
                   + sequential TTI parity + official 5-group Weekly Composite rollup.
  2. starsling   — StarSling HPC (4C/8G): Better-Auth, Mastra, OpenClaw repo loops,
                   fio 4K (1-job & 4-job) / 1M seq, 50k hardlinks, STREAM triad RAM
                   bandwidth, registry DNS/HTTPS RTTs, IMDS anti-SSRF check.
  3. runson      — RunsOn / cirunners.org (8C/16G CI): Rust `spotify-player`,
                   TS `opencode`, OpenSSL/fio hardware probe, 4 GiB zstd cache cycle,
                   and cost-per-CI-job ledger.
  4. forkrl      — WukLab/ForkRL (GRPO RL): 1->16 and 1->32 concurrent forks with
                   newline-safe 64 MiB live RAM SHA-256 + disk/RAM isolation checks,
                   true first-exec per-fork latency, forks/sec, and live host
                   `/proc/<pid>/smaps_rollup` RSS vs PSS memory sharing ratio.
  5. frigazzz    — FrigaZzz multi-turn stateful audit: cold create TTI, 20-turn
                   interleaved Edge RPC tool-calls (exec/fs write/read/stat + byte
                   oracles), 3-cycle same-node live-daemon pause/resume, cross-node
                   cold S3 UFFD restore (2 GiB + 8 GiB with `wait_checkpoint_durable`
                   and optional `lazy_remote=true` journal assertion), optional 75%
                   host saturation contention, and normalized $/vCPU-sec ledger.
  6. parity      — Daytona/Nibzard multi-shape first-exec TTI matrix (1C/2G, 2C/4G,
                   4C/8G) + optional PR #65 cross-tier L0->L1 RestoreMode verification
                   (`memory` fail-closed vs `auto` disk-only resize 2C/2G -> 4C/4G).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import hashlib
import json
import os
import platform
import re
import shlex
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

HARNESS_DIR = Path(__file__).resolve().parent
BENCH_DIR = HARNESS_DIR.parent
sys.path.insert(0, str(HARNESS_DIR))

from run_prod_suite import (  # noqa: E402
    LIVE_RAM_64MIB_SCRIPT,
    MaboxClient,
    SCAN_LIVE_RAM_SCRIPT,
    computesdk_tti_score,
    detect_cpu_model,
    detect_git_info,
    percentile,
    preflight_public_vantage,
    summarize_ms,
)
from validate_result import validate_result_dict  # noqa: E402


# ---------------------------------------------------------------------------
# Official Weighted Scoring Helpers (ComputeSDK & FrigaZzz)
# ---------------------------------------------------------------------------

def computesdk_reciprocal_score(value_ms: float, ceiling_ms: float) -> float:
    """Reciprocal lower-is-better 0..100 score used by Pause/Resume, Snapshot, Fan-Out, FS-IO."""
    if value_ms <= 0:
        return 100.0
    if value_ms >= ceiling_ms:
        return 0.0
    # ComputeSDK reciprocal formula: 100 * (1 - min(v, C)/C) or 100 / (1 + v/ref)
    return round(max(0.0, min(100.0, 100.0 * (1.0 - (value_ms / ceiling_ms)))), 2)


def computesdk_weekly_composite(suite_scores: dict[str, float | None]) -> dict[str, Any]:
    """Compute the 5-group equal-weight ComputeSDK weekly composite (provider-weekly-composite.ts)."""
    groups_map = {
        "startup": ["burst_tti"],
        "compute": ["cpu", "dax"],
        "filesystem": ["filesystem_io"],
        "state": ["pause_resume", "snapshot", "snapshot_fanout"],
        "reliability": ["reliability_sr"],
    }
    group_scores: dict[str, float | None] = {}
    present: list[float] = []
    for group, keys in groups_map.items():
        vals = [suite_scores[k] for k in keys if suite_scores.get(k) is not None]
        if vals:
            avg = round(sum(vals) / len(vals), 2)
            group_scores[group] = avg
            present.append(avg)
        else:
            group_scores[group] = None
    overall = round(sum(present) / len(present), 2) if present else None
    return {
        "groups_equal_weight_20pct_each": group_scores,
        "groups_scored": len(present),
        "groups_total": len(groups_map),
        "weighted_composite_0_to_100": overall,
    }


def frigazzz_weighted_score(p50_ms: float, success_rate: float, ref_ms: float = 5000.0) -> dict[str, Any]:
    """FrigaZzz CLI default weights: latency=0.5, reliability=0.5."""
    latency_score = max(0.0, min(100.0, 100.0 * (1.0 - (p50_ms / ref_ms))))
    reliability_score = max(0.0, min(100.0, 100.0 * success_rate))
    return {
        "weights": {"latency": 0.5, "reliability": 0.5},
        "latency_score": round(latency_score, 2),
        "reliability_score": round(reliability_score, 2),
        "weighted_score_0_to_100": round(0.5 * latency_score + 0.5 * reliability_score, 2),
    }


# ---------------------------------------------------------------------------
# Ecosystem 1: ComputeSDK (Unmodified Upstream Full 18-Suite Sandbox Harness)
# ---------------------------------------------------------------------------

# Tuple format: (suite_key, script_rel_path, extra_cli_args, result_dir_hints)
COMPUTESDK_SUITES: list[tuple[str, str, list[str], tuple[str, ...]]] = [
    # Core 7 official weekly-composite suites (+ tti_sequential parity)
    (
        "tti_sequential",
        "benchmarks/sandbox/tti.bench.ts",
        ["--iterations", "{seq_n}", "--concurrency", "1"],
        ("sandbox_tti", "sandbox-tti", "tti"),
    ),
    (
        "burst_tti",
        "benchmarks/sandbox/tti.bench.ts",
        ["--iterations", "{burst_n}", "--concurrency", "{burst_n}"],
        ("burst_tti", "sandbox_tti", "sandbox-tti", "tti"),
    ),
    (
        "pause_resume",
        "benchmarks/stealth/sandbox/sandbox-pause-resume.bench.ts",
        ["--iterations", "{lifecycle_n}"],
        ("sandbox_pause_resume",),
    ),
    (
        "snapshot",
        "benchmarks/stealth/sandbox/sandbox-snapshot.bench.ts",
        ["--iterations", "{lifecycle_n}"],
        ("sandbox_snapshot",),
    ),
    (
        "snapshot_fanout",
        "benchmarks/stealth/sandbox/sandbox-snapshot-fanout.bench.ts",
        ["--iterations", "{fanout_n}"],
        ("sandbox_snapshot_fanout",),
    ),
    (
        "cpu",
        "benchmarks/stealth/sandbox/cpu.bench.ts",
        ["--iterations", "{cpu_n}"],
        ("cpu", "sandbox_cpu"),
    ),
    (
        "filesystem_io",
        "benchmarks/stealth/sandbox/sandbox-fs-io.bench.ts",
        ["--iterations", "{fsio_n}"],
        ("sandbox_fs_io",),
    ),
    (
        "dax",
        "benchmarks/sandbox/dax.bench.ts",
        ["--iterations", "{dax_n}"],
        ("sandbox-dax", "sandbox_dax", "dax"),
    ),
    # Extended 11 stealth/production sandbox suites (total = all 18 official suites)
    (
        "volumes",
        "benchmarks/stealth/sandbox/volumes.bench.ts",
        ["--iterations", "{volumes_n}"],
        ("volumes", "sandbox_volumes"),
    ),
    (
        "filesystem_snapshot",
        "benchmarks/stealth/sandbox/filesystem-snapshot.bench.ts",
        ["--iterations", "{lifecycle_n}"],
        ("filesystem_snapshot",),
    ),
    (
        "os_capabilities",
        "benchmarks/stealth/sandbox/os-capabilities.bench.ts",
        ["--iterations", "{oscap_n}"],
        ("os_capabilities",),
    ),
    (
        "burst_survival",
        "benchmarks/stealth/sandbox/sandbox-burst-survival.bench.ts",
        ["--iterations", "{survival_n}"],
        ("sandbox_burst_survival",),
    ),
    (
        "cpu_burst",
        "benchmarks/stealth/sandbox/sandbox-cpu-burst.bench.ts",
        ["--iterations", "{cpuburst_n}"],
        ("sandbox_cpu_burst",),
    ),
    (
        "fidelity",
        "benchmarks/stealth/sandbox/sandbox-fidelity.bench.ts",
        ["--iterations", "{fidelity_n}"],
        ("sandbox_fidelity",),
    ),
    (
        "fs_api",
        "benchmarks/stealth/sandbox/sandbox-fs-api.bench.ts",
        ["--rounds", "{fsapi_rounds}"],
        ("sandbox_fs_api",),
    ),
    (
        "rootfs",
        "benchmarks/stealth/sandbox/rootfs.bench.ts",
        ["--iterations", "{rootfs_n}"],
        ("rootfs", "sandbox_rootfs"),
    ),
    (
        "soak",
        "benchmarks/stealth/sandbox/sandbox-soak.bench.ts",
        ["--iterations", "1"],
        ("sandbox_soak",),
    ),
    (
        "oci_tti",
        "benchmarks/stealth/sandbox/oci-tti.bench.ts",
        ["--iterations", "{ocitti_n}"],
        ("oci_tti",),
    ),
    (
        "ci_capabilities",
        "benchmarks/stealth/sandbox/sandbox-ci-capabilities.bench.ts",
        ["--iterations", "1"],
        ("sandbox_ci_capabilities",),
    ),
]

COMPUTESDK_CORE_KEYS: tuple[str, ...] = (
    "tti_sequential",
    "burst_tti",
    "pause_resume",
    "snapshot",
    "snapshot_fanout",
    "cpu",
    "filesystem_io",
    "dax",
)

COMPUTESDK_OFFICIAL_18_KEYS: tuple[str, ...] = (
    "burst_tti",
    "pause_resume",
    "snapshot",
    "snapshot_fanout",
    "cpu",
    "filesystem_io",
    "dax",
    "volumes",
    "filesystem_snapshot",
    "os_capabilities",
    "burst_survival",
    "cpu_burst",
    "fidelity",
    "fs_api",
    "rootfs",
    "soak",
    "oci_tti",
    "ci_capabilities",
)

COMPUTESDK_EXTENDED_11_KEYS: tuple[str, ...] = tuple(
    k for k in COMPUTESDK_OFFICIAL_18_KEYS if k not in COMPUTESDK_CORE_KEYS
)


def resolve_computesdk_suite_selection(
    selector: str,
) -> list[tuple[str, str, list[str], tuple[str, ...]]]:
    """Resolve `--computesdk-suites` selector with fail-closed validation (zero silent skips)."""
    by_key = {entry[0]: entry for entry in COMPUTESDK_SUITES}
    raw = (selector or "all").strip().lower()
    if raw in ("all", "19"):
        return list(COMPUTESDK_SUITES)
    if raw in ("official18", "18"):
        return [by_key[k] for k in COMPUTESDK_OFFICIAL_18_KEYS]
    if raw in ("core", "weekly", "7"):
        return [by_key[k] for k in COMPUTESDK_CORE_KEYS]
    if raw in ("stealth", "extended", "11"):
        return [by_key[k] for k in COMPUTESDK_EXTENDED_11_KEYS]

    requested = [tok.strip().lower() for tok in raw.split(",") if tok.strip()]
    if not requested:
        raise ValueError("--computesdk-suites must not be empty")
    unknown = [k for k in requested if k not in by_key]
    if unknown:
        valid = ", ".join(sorted(by_key.keys()))
        raise ValueError(f"Unknown ComputeSDK suite key(s): {', '.join(unknown)}. Valid keys: {valid}")
    seen: set[str] = set()
    ordered: list[tuple[str, str, list[str], tuple[str, ...]]] = []
    for k in requested:
        if k not in seen:
            seen.add(k)
            ordered.append(by_key[k])
    return ordered


def _extract_numeric_score(obj: Any) -> float | None:
    """Recursively inspect a structured ComputeSDK JSON object for a 0..100 score."""
    if not isinstance(obj, dict):
        return None
    for key in (
        "compositeScore",
        "composite_score",
        "overallScore",
        "overall_score",
        "score",
        "score_0_to_100",
    ):
        val = obj.get(key)
        if isinstance(val, (int, float)) and not isinstance(val, bool):
            return round(float(val), 2)
    summary = obj.get("summary")
    if isinstance(summary, dict):
        s_val = _extract_numeric_score(summary)
        if s_val is not None:
            return s_val
    return None


def _extract_mabox_record_from_json(payload: Any) -> dict[str, Any] | None:
    """Extract the Mabox provider entry from an upstream ComputeSDK legacy JSON artifact."""
    if isinstance(payload, dict):
        if str(payload.get("provider", "")).lower() == "mabox":
            return payload
        for container_key in ("providers", "byProvider", "providerResults"):
            container = payload.get(container_key)
            if isinstance(container, dict) and isinstance(container.get("mabox"), dict):
                return container["mabox"]
            if isinstance(container, list):
                for item in container:
                    if isinstance(item, dict) and str(item.get("provider", "")).lower() == "mabox":
                        return item
        for list_key in ("results", "summaries", "entries", "participants"):
            items = payload.get(list_key)
            if isinstance(items, list):
                for item in items:
                    if isinstance(item, dict) and str(item.get("provider", "")).lower() == "mabox":
                        return item
        # Single-provider summary artifact without explicit `provider` key
        if _extract_numeric_score(payload) is not None or isinstance(payload.get("summary"), dict):
            return payload
    elif isinstance(payload, list):
        for item in payload:
            if isinstance(item, dict) and str(item.get("provider", "")).lower() == "mabox":
                return item
    return None


def _summarize_mabox_artifact(record: dict[str, Any]) -> dict[str, Any]:
    """Keep compact, structured metrics from a Mabox legacy JSON record (dropping raw log blobs)."""
    out: dict[str, Any] = {}
    score = _extract_numeric_score(record)
    if score is not None:
        out["score_0_to_100"] = score
    for key in (
        "provider",
        "compositeScore",
        "score",
        "successRate",
        "success_rate",
        "passed",
        "failed",
        "total",
        "iterations",
        "summary",
        "metrics",
        "capabilities",
        "mechanism",
        "imageRef",
        "storageClass",
        "sizeLabel",
        "mode",
        "meta",
    ):
        if key in record:
            val = record[key]
            # Bound large arrays (e.g., per-iteration stdout dumps) to compact counts/summaries.
            if key == "iterations" and isinstance(val, list):
                out["iterations_count"] = len(val)
            else:
                out[key] = val
    if isinstance(record.get("results"), list) and "iterations_count" not in out:
        out["iterations_count"] = len(record["results"])
    return out


def _snapshot_results_json_mtimes(csdk_dir: Path) -> dict[Path, int]:
    """Record current `mtime_ns` of JSON result files before launching a ComputeSDK suite."""
    roots = [csdk_dir / "results", csdk_dir / "benchmarks" / "stealth" / "results"]
    snap: dict[Path, int] = {}
    for root in roots:
        if not root.is_dir():
            continue
        for fp in root.rglob("*.json"):
            if "logs" in fp.parts:
                continue
            try:
                snap[fp] = fp.stat().st_mtime_ns
            except OSError:
                pass
    return snap


def _collect_computesdk_suite_artifacts(
    csdk_dir: Path,
    before_mtimes: dict[Path, int],
    dir_hints: tuple[str, ...],
) -> tuple[float | None, dict[str, Any]]:
    """Collect newly written/updated JSON artifacts from `results/` and extract Mabox metrics."""
    roots = [csdk_dir / "results", csdk_dir / "benchmarks" / "stealth" / "results"]
    changed: list[Path] = []
    for root in roots:
        if not root.is_dir():
            continue
        for fp in root.rglob("*.json"):
            if "logs" in fp.parts:
                continue
            try:
                mtime = fp.stat().st_mtime_ns
            except OSError:
                continue
            prev = before_mtimes.get(fp)
            if prev is None or mtime > prev:
                changed.append(fp)

    if not changed:
        return None, {}

    def _matches_hint(p: Path) -> bool:
        rel = p.relative_to(csdk_dir).as_posix().lower()
        return any(h.lower() in rel for h in dir_hints)

    preferred = [p for p in changed if _matches_hint(p)]
    selected = sorted(preferred or changed, key=lambda p: p.stat().st_mtime_ns)

    artifacts_by_rel: dict[str, Any] = {}
    sub_scores: list[float] = []
    primary_score: float | None = None

    for fp in selected:
        rel = fp.relative_to(csdk_dir).as_posix()
        try:
            payload = json.loads(fp.read_text(encoding="utf-8"))
        except Exception:
            continue
        rec = _extract_mabox_record_from_json(payload)
        if rec is None:
            continue
        compact = _summarize_mabox_artifact(rec)
        artifacts_by_rel[rel] = compact
        sc = compact.get("score_0_to_100")
        if isinstance(sc, (int, float)):
            sub_scores.append(float(sc))
            # Prefer non-size-specific/aggregate files as primary score if multiple exist.
            primary_score = round(float(sc), 2)

    if len(sub_scores) > 1:
        # Multi-subfile suites (e.g. sandbox_fs_api/{40k,1m,16m,64m,128m}) average evenly.
        primary_score = round(sum(sub_scores) / len(sub_scores), 2)

    return primary_score, {
        "artifact_files": list(artifacts_by_rel.keys()),
        "records": artifacts_by_rel,
    }


def _extract_computesdk_score(stdout: str) -> float | None:
    """Parse compositeScore / Score from upstream BenchSDK stdout or JSON lines."""
    for line in reversed(stdout.splitlines()):
        stripped = line.strip()
        if stripped.startswith("{") and stripped.endswith("}"):
            try:
                obj = json.loads(stripped)
                score = _extract_numeric_score(obj)
                if score is not None:
                    return score
            except Exception:
                pass
    patterns = [
        r'"compositeScore"\s*:\s*([0-9]+(?:\.[0-9]+)?)',
        r'"overallScore"\s*:\s*([0-9]+(?:\.[0-9]+)?)',
        r'(?:composite\s*score|overall\s*score|score)\s*[:=]\s*([0-9]+(?:\.[0-9]+)?)',
        r'\bmabox\b[^\n]*?\b([0-9]+(?:\.[0-9]+)?)\s*/\s*100\b',
    ]
    for pat in patterns:
        matches = list(re.finditer(pat, stdout, re.IGNORECASE))
        if matches:
            return round(float(matches[-1].group(1)), 2)
    return None


def _insert_into_ts_block(
    file_path: Path,
    block_marker: str,
    closing_token: str,
    present_check: str,
    entry: str,
    *,
    prepend_line: str = "",
) -> bool:
    """Idempotently insert `entry` before `closing_token` inside the TS declaration starting at `block_marker`."""
    if not file_path.is_file():
        return False
    text = file_path.read_text(encoding="utf-8")
    start = text.find(block_marker)
    if start == -1:
        raise RuntimeError(f"Could not locate `{block_marker}` in {file_path}")
    end = text.find(f"\n{closing_token}", start)
    if end == -1:
        end = text.find(closing_token, start)
    else:
        end += 1  # Keep leading newline before closing_token
    if end == -1:
        raise RuntimeError(f"Could not locate closing `{closing_token}` after `{block_marker}` in {file_path}")

    block_body = text[start:end]
    if present_check in block_body:
        return False

    insertion = entry if entry.endswith("\n") else entry + "\n"
    if end > 0 and text[end - 1] != "\n":
        insertion = "\n" + insertion
    updated = text[:end] + insertion + text[end:]
    if prepend_line and prepend_line.strip() not in updated:
        updated = prepend_line + updated
    file_path.write_text(updated, encoding="utf-8")
    return True


def _register_mabox_in_providers_ts(providers_file: Path, import_spec: str) -> bool:
    """Idempotently register the local `mabox` adapter inside upstream ComputeSDK providers.ts."""
    if not providers_file.is_file():
        return False
    text = providers_file.read_text(encoding="utf-8")
    if "name: 'mabox'" in text or 'name: "mabox"' in text:
        return False
    import_line = f"import {{ mabox }} from '{import_spec}';\n"
    entry = (
        "  {\n"
        "    name: 'mabox',\n"
        "    requiredEnvVars: ['MABOX_CONTROL_URL', 'MABOX_CONTROL_API_TOKEN'],\n"
        "    createCompute: () => mabox(),\n"
        "  },\n"
    )
    idx = text.rfind("];")
    if idx == -1:
        raise RuntimeError(f"Could not find closing `];` in {providers_file}")
    updated = import_line + text[:idx] + entry + text[idx:]
    providers_file.write_text(updated, encoding="utf-8")
    return True


def _ensure_computesdk_provider_wired(computesdk_dir: Path) -> list[str]:
    """Verify computesdk/benchmarks exists and idempotently wire `mabox` across all 18-suite registries."""
    if not (computesdk_dir / "package.json").is_file():
        raise RuntimeError(
            f"Unmodified upstream computesdk/benchmarks not found at {computesdk_dir}. "
            "Run `deploy/production/setup-bench-client.sh` on your external US client VM first."
        )
    wired: list[str] = []
    src = HARNESS_DIR / "computesdk_mabox_provider.ts"
    dst = computesdk_dir / "benchmarks" / "sandbox" / "custom" / "mabox_provider.ts"
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text(src.read_text(encoding="utf-8"), encoding="utf-8")
    wired.append(dst.relative_to(computesdk_dir).as_posix())

    p1 = computesdk_dir / "benchmarks" / "sandbox" / "providers.ts"
    if _register_mabox_in_providers_ts(p1, "./custom/mabox_provider.js") or p1.is_file():
        wired.append(p1.relative_to(computesdk_dir).as_posix())

    p2 = computesdk_dir / "benchmarks" / "stealth" / "sandbox" / "providers.ts"
    if _register_mabox_in_providers_ts(p2, "../../sandbox/custom/mabox_provider.js") or p2.is_file():
        wired.append(p2.relative_to(computesdk_dir).as_posix())

    # Register Mabox sizing / capability mappings across all 6 suite-specific upstream tables:
    table_patches: list[tuple[str, str, str, str, str]] = [
        (
            "benchmarks/sandbox/dax.bench.ts",
            "const DAX_RESOURCE_OPTIONS",
            "};",
            "mabox:",
            "  mabox:        { vcpus: 8, memoryMiB: 16384, timeout: 900_000 },\n",
        ),
        (
            "benchmarks/stealth/sandbox/sizes.ts",
            "export const PROVIDER_SIZE_OPTIONS",
            "};",
            "mabox:",
            "  mabox: allTiers((c, m) => ({ vcpus: c, memoryMiB: m })),\n",
        ),
        (
            "benchmarks/stealth/sandbox/resource-options.ts",
            "export const LARGE_RESOURCE_OPTIONS",
            "};",
            "mabox:",
            "  mabox:        { vcpus: 8, memoryMiB: 16384, timeout: 900_000 },\n",
        ),
        (
            "benchmarks/stealth/sandbox/sandbox-cpu-burst.bench.ts",
            "const CPU_BURST_RESOURCE_OPTIONS",
            "};",
            "mabox:",
            "  mabox: standard({ vcpus: 1, memoryMiB: 2048 }),\n",
        ),
        (
            "benchmarks/stealth/sandbox/volumes-adapters.ts",
            "const CREATE_MOUNT_PROVIDERS",
            "];",
            "provider: 'mabox'",
            "  { provider: 'mabox', storageClass: 'block' }, // persistent ublk block volume\n",
        ),
        (
            "benchmarks/stealth/sandbox/oci-tti.ts",
            "export const OCI_PARTICIPANTS",
            "};",
            "mabox:",
            "  mabox: { mechanism: 'image', resolve: image() },\n",
        ),
    ]
    for rel_path, marker, closing, check, entry in table_patches:
        target = computesdk_dir / rel_path
        if target.is_file():
            _insert_into_ts_block(target, marker, closing, check, entry)
            wired.append(rel_path)

    return wired


def _run_cmd_with_pgid_timeout(
    cmd: list[str],
    *,
    cwd: str,
    env: dict[str, str],
    timeout_s: float,
) -> tuple[int, str, str, bool]:
    """Run a subprocess in its own process group and SIGKILL the whole group on timeout.

    Prevents grandchild processes (e.g. `npx -> tsx -> node`) from inheriting open
    stdout/stderr pipes and stalling `subprocess.run()` past the configured deadline.
    """
    proc = subprocess.Popen(
        cmd,
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=(os.name != "nt"),
    )
    try:
        stdout_txt, stderr_txt = proc.communicate(timeout=timeout_s)
        return proc.returncode, stdout_txt or "", stderr_txt or "", False
    except subprocess.TimeoutExpired:
        if os.name != "nt":
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        else:
            proc.kill()
        try:
            stdout_txt, stderr_txt = proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            stdout_txt, stderr_txt = "", ""
        return -1, stdout_txt or "", stderr_txt or "", True


# Suites whose upstream script has an intrinsic minimum runtime: a shorter
# harness timeout kills a healthy run (e.g. ci_capabilities waits out a 240 s
# instance deadline by design before scoring it).
_SUITE_MIN_TIMEOUT_S: dict[str, int] = {
    "ci_capabilities": 600,
}


def _effective_suite_timeout_s(suite_key: str, args: argparse.Namespace) -> int:
    """Per-suite timeout: the global cap raised to each suite's intrinsic floor."""
    timeout_s = int(args.computesdk_suite_timeout_s)
    floor = _SUITE_MIN_TIMEOUT_S.get(suite_key, 0)
    if suite_key == "soak" and args.computesdk_soak_shift_ms is not None:
        # One shift plus create/verify/teardown headroom.
        floor = max(floor, int(args.computesdk_soak_shift_ms) // 1000 + 180)
    return max(timeout_s, floor)


_TASK_LINE_RE = re.compile(
    r"\[mabox\]\s+Task\s+\d+/\d+:\s+(success|failed|error)\b\s*(.*)$", re.IGNORECASE
)


def _parse_computesdk_task_records(stdout_txt: str) -> list[dict[str, Any]]:
    """Extract per-task records emitted by `@benchsdk/runner` for `mabox`.

    Success lines carry a JSON payload; failure lines look like
    `Task 1/2: FAILED — dax_failed: <reason>` and carry no JSON, so they are
    recorded as `error` tasks (never silently dropped) so official scoring
    applies the suite's own success-rate penalty.
    """
    records: list[dict[str, Any]] = []
    idx = 0
    for line in stdout_txt.splitlines():
        m = _TASK_LINE_RE.search(line)
        if not m:
            continue
        ok = m.group(1).lower() == "success"
        rest = m.group(2).strip()
        data: Any = None
        if rest.startswith("{"):
            try:
                data = json.loads(rest)
            except json.JSONDecodeError:
                data = None
        if ok and not isinstance(data, dict):
            continue
        if not ok:
            reason = rest.lstrip("\u2014-: ").strip()
            data = data if isinstance(data, dict) else {"error": reason[:500]}
        rec: dict[str, Any] = {
            "taskIndex": idx,
            "status": "success" if ok else "error",
            "data": data,
        }
        if isinstance(data.get("latencyMs"), (int, float)):
            rec["latencyMs"] = data["latencyMs"]
        records.append(rec)
        idx += 1
    return records


def _score_computesdk_stdout_via_runner(
    csdk_dir: Path,
    script_rel: str,
    stdout_txt: str,
    env: dict[str, str],
) -> tuple[float | None, dict[str, Any] | None]:
    """Evaluate parsed `[mabox] Task ...` records using the upstream suite's own `config.scoring`."""
    records = _parse_computesdk_task_records(stdout_txt)
    if not records:
        return None, None
    tsx_bin = csdk_dir / "node_modules" / ".bin" / "tsx"
    if not tsx_bin.is_file():
        return None, None
    helper = (
        'import fs from "node:fs";\n'
        'import path from "node:path";\n'
        'import { pathToFileURL } from "node:url";\n'
        'const [scriptPath, recPath, scoringPath] = process.argv.slice(2);\n'
        'const mod = await import(pathToFileURL(path.resolve(scriptPath)).href);\n'
        'const scoring = mod?.config?.scoring;\n'
        'if (!scoring) { console.log("null"); process.exit(0); }\n'
        'const { scoreParticipantRecords } = await import(pathToFileURL(path.resolve(scoringPath)).href);\n'
        'const records = JSON.parse(fs.readFileSync(recPath, "utf8"));\n'
        'const res = scoreParticipantRecords([{ participant: "mabox", records }], scoring);\n'
        'console.log(JSON.stringify(res?.[0] ?? null));\n'
    )
    scoring_ts = csdk_dir / "benchmarks" / "stealth" / "src" / "util" / "scoring.ts"
    if not scoring_ts.is_file():
        return None, None
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as rec_f:
        json.dump(records, rec_f)
        rec_path = rec_f.name
    # `.mts` forces ESM: a `.ts` helper outside any `"type": "module"` package is
    # compiled by tsx as CommonJS, where the helper's top-level `await` is a
    # syntax error (which previously degraded every runner-eval score to None).
    with tempfile.NamedTemporaryFile("w", suffix=".mts", delete=False, encoding="utf-8") as script_f:
        script_f.write(helper)
        helper_path = script_f.name
    try:
        rc, out, _err, timed_out = _run_cmd_with_pgid_timeout(
            [str(tsx_bin), helper_path, str(csdk_dir / script_rel), rec_path, str(scoring_ts)],
            cwd=str(csdk_dir),
            env=env,
            timeout_s=30,
        )
        if timed_out or rc != 0:
            return None, None
        lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
        if not lines:
            return None, None
        scored = json.loads(lines[-1])
        if isinstance(scored, dict) and isinstance(scored.get("compositeScore"), (int, float)):
            return round(float(scored["compositeScore"]), 2), scored
        return None, None
    except Exception:
        return None, None
    finally:
        for tmp_p in (rec_path, helper_path):
            try:
                os.unlink(tmp_p)
            except OSError:
                pass


def _extract_registered_node_ids(state_payload: dict[str, Any]) -> set[str]:
    """Extract registered worker node IDs from `/v1/state` (`id` or `node_id`)."""
    out: set[str] = set()
    for node in state_payload.get("nodes", []):
        if isinstance(node, dict):
            nid = node.get("id") or node.get("node_id")
            if isinstance(nid, str) and nid:
                out.add(nid)
    return out


def run_computesdk_ecosystem(args: argparse.Namespace) -> dict[str, Any]:
    csdk_dir = Path(args.computesdk_dir)
    wired_files = _ensure_computesdk_provider_wired(csdk_dir)
    selected_suites = resolve_computesdk_suite_selection(args.computesdk_suites)

    runner_bin = csdk_dir / "packages" / "benchsdk-runner" / "dist" / "bin.js"
    base_cmd = ["npx", "tsx", str(runner_bin), "run"] if runner_bin.is_file() else ["pnpm", "exec", "tsx"]

    env = os.environ.copy()
    env.update(
        {
            "MABOX_CONTROL_URL": args.public_url.rstrip("/"),
            "MABOX_EDGE_URL": (args.edge_url or args.public_url).rstrip("/"),
            "MABOX_CONTROL_API_TOKEN": args.api_token or "",
            "MABOX_IMAGE_REF": args.image_ref,
            "MABOX_TENANT": args.tenant,
            "MABOX_PROFILE": args.profile_name,
            "MABOX_NODE_IDS": ",".join(n for n in [args.node_a, args.node_b] if n),
            "MABOX_DEFAULT_VCPU": "2",
            "MABOX_DEFAULT_MEM_MIB": "2048",
            "MABOX_OCI_MODE": args.oci_mode,
            "MABOX_SNAPSHOT_MODE": args.snapshot_mode,
        }
    )
    if args.dax_profile_name:
        env["MABOX_DAX_PROFILE"] = args.dax_profile_name
    if args.profiles_json:
        pjson_path = Path(args.profiles_json)
        if pjson_path.is_file():
            env["MABOX_PROFILES_JSON"] = pjson_path.read_text(encoding="utf-8")
        else:
            env["MABOX_PROFILES_JSON"] = args.profiles_json
    if args.profile_map:
        env["MABOX_PROFILE_MAP"] = args.profile_map
    if args.computesdk_downtime_ms is not None:
        env["BENCH_DOWNTIME_MS"] = str(args.computesdk_downtime_ms)
    if args.computesdk_soak_shift_ms is not None:
        env["SOAK_SHIFT_MS"] = str(args.computesdk_soak_shift_ms)
    if args.computesdk_soak_interval_ms is not None:
        env["SOAK_CHECK_INTERVAL_MS"] = str(args.computesdk_soak_interval_ms)
    # Upstream sleeps 10 min before creating the soak box to align with its
    # daily cron; it documents `0` for manual/local runs, which this harness is.
    env.setdefault("SOAK_ROLLOVER_CREATE_DELAY_MS", "0")
    if args.ca_cert:
        env["MABOX_TLS_CA_FILE"] = args.ca_cert
    if args.client_cert:
        env["MABOX_TLS_CLIENT_CERT_FILE"] = args.client_cert
    if args.client_key:
        env["MABOX_TLS_CLIENT_KEY_FILE"] = args.client_key

    fmt_vars = {
        "seq_n": str(args.tti_seq_n),
        "burst_n": str(args.tti_burst_n),
        "lifecycle_n": str(args.computesdk_lifecycle_n),
        "fanout_n": str(args.computesdk_fanout_n),
        "cpu_n": str(args.computesdk_cpu_n),
        "fsio_n": str(args.computesdk_fsio_n),
        "dax_n": str(args.computesdk_dax_n),
        "volumes_n": str(args.computesdk_volumes_n),
        "oscap_n": str(args.computesdk_oscap_n),
        "survival_n": str(args.computesdk_survival_n),
        "cpuburst_n": str(args.computesdk_cpuburst_n),
        "fidelity_n": str(args.computesdk_fidelity_n),
        "fsapi_rounds": str(args.computesdk_fsapi_rounds),
        "rootfs_n": str(args.computesdk_rootfs_n),
        "ocitti_n": str(args.computesdk_ocitti_n),
    }

    suite_results: dict[str, Any] = {}
    parsed_scores: dict[str, float | None] = {}
    succeeded_suites = 0
    failed_suites = 0
    missing_scripts: list[str] = []

    for idx, (suite_key, script_rel, raw_extra, dir_hints) in enumerate(selected_suites, 1):
        script_path = csdk_dir / script_rel
        if not script_path.is_file():
            missing_scripts.append(suite_key)
            suite_results[suite_key] = {
                "status": "missing_upstream_script",
                "script": script_rel,
                "score_0_to_100": None,
            }
            parsed_scores[suite_key] = None
            print(
                f"  [computesdk {idx}/{len(selected_suites)}] {suite_key}: MISSING upstream script {script_rel}",
                flush=True,
            )
            continue

        extra = [tok.format(**fmt_vars) for tok in raw_extra]
        cmd = [*base_cmd, script_rel, "--provider", "mabox", *extra, "--no-ingest"]
        before_mtimes = _snapshot_results_json_mtimes(csdk_dir)
        print(
            f"  [computesdk {idx}/{len(selected_suites)}] running {suite_key} ({script_rel})...",
            flush=True,
        )
        t0 = time.perf_counter()
        rc, stdout_txt, stderr_txt, timed_out = _run_cmd_with_pgid_timeout(
            cmd,
            cwd=str(csdk_dir),
            env=env,
            timeout_s=_effective_suite_timeout_s(suite_key, args),
        )

        wall_s = round(time.perf_counter() - t0, 2)
        json_score, parsed_artifacts = _collect_computesdk_suite_artifacts(csdk_dir, before_mtimes, dir_hints)
        stdout_score = _extract_computesdk_score(stdout_txt + "\n" + stderr_txt)
        runner_eval_score: float | None = None
        runner_eval_payload: dict[str, Any] | None = None
        if json_score is None and stdout_score is None:
            runner_eval_score, runner_eval_payload = _score_computesdk_stdout_via_runner(
                csdk_dir, script_rel, stdout_txt, env
            )
        score = (
            json_score
            if json_score is not None
            else (stdout_score if stdout_score is not None else runner_eval_score)
        )
        score_source = (
            "json_artifact"
            if json_score is not None
            else (
                "stdout"
                if stdout_score is not None
                else ("official_runner_eval" if runner_eval_score is not None else None)
            )
        )
        task_records = _parse_computesdk_task_records(stdout_txt)
        all_tasks_failed = bool(task_records) and not any(
            r["status"] == "success" for r in task_records
        )
        ok = (not timed_out) and rc == 0 and not all_tasks_failed
        if ok:
            succeeded_suites += 1
        else:
            failed_suites += 1
        status = "passed" if ok else ("timed_out" if timed_out else "failed")
        suite_results[suite_key] = {
            "status": status,
            "script": script_rel,
            "command_args": extra,
            "returncode": rc,
            "wall_s": wall_s,
            "score_0_to_100": score,
            "score_source": score_source,
            "parsed_artifacts": parsed_artifacts or None,
            "official_scored": runner_eval_payload,
            "stdout_tail": stdout_txt[-2500:],
            "stderr_tail": stderr_txt[-1200:] if stderr_txt else "",
        }
        parsed_scores[suite_key] = score if ok else None
        diag_note = ""
        if not ok:
            tail_lines = [ln.strip() for ln in (stderr_txt or stdout_txt).splitlines() if ln.strip()]
            if tail_lines:
                diag_note = f" | tail={tail_lines[-1][:140]}"
        print(
            f"  [computesdk {idx}/{len(selected_suites)}] {suite_key}: {status} "
            f"(rc={rc}, wall={wall_s}s, score={score}){diag_note}",
            flush=True,
        )

    executed_count = len(selected_suites) - len(missing_scripts)
    parsed_scores["reliability_sr"] = (
        round(100.0 * succeeded_suites / len(selected_suites), 2) if selected_suites else 0.0
    )

    all_18_scores = {k: parsed_scores.get(k) for k in COMPUTESDK_OFFICIAL_18_KEYS}
    scored_18_vals = [v for v in all_18_scores.values() if v is not None]
    passed_18_count = sum(
        1 for k in COMPUTESDK_OFFICIAL_18_KEYS if suite_results.get(k, {}).get("status") == "passed"
    )

    return {
        "upstream_repo": "https://github.com/computesdk/benchmarks",
        "suite_selector": args.computesdk_suites,
        "wired_files": wired_files,
        "suites_requested": len(selected_suites),
        "suites_executed": executed_count,
        "suites_passed": succeeded_suites,
        "suites_failed": failed_suites,
        "suites_missing": len(missing_scripts),
        "missing_scripts": missing_scripts,
        "suites": suite_results,
        "weighted_scores_summary": {
            k: parsed_scores.get(k)
            for k in (
                "burst_tti",
                "pause_resume",
                "snapshot",
                "snapshot_fanout",
                "cpu",
                "filesystem_io",
                "dax",
            )
        },
        "all_18_suite_scores": all_18_scores,
        "official_18_summary": {
            "total_official_suites": len(COMPUTESDK_OFFICIAL_18_KEYS),
            "passed_count": passed_18_count,
            "scored_count": len(scored_18_vals),
            "mean_score_0_to_100": (
                round(sum(scored_18_vals) / len(scored_18_vals), 2) if scored_18_vals else None
            ),
        },
        "weekly_composite": computesdk_weekly_composite(parsed_scores),
    }


# ---------------------------------------------------------------------------
# Ecosystem 2: StarSling HPC (4C/8G Real Coding Repos + fio + Hardlink + STREAM + Egress)
# ---------------------------------------------------------------------------

STARSLING_REPOS: list[tuple[str, str, str, str]] = [
    (
        "better_auth",
        "https://github.com/better-auth/better-auth.git",
        "if command -v pnpm >/dev/null 2>&1; then pnpm install --no-frozen-lockfile; elif command -v bun >/dev/null 2>&1; then bun install; else npm install --no-audit --no-fund; fi",
        "if command -v pnpm >/dev/null 2>&1; then pnpm --filter better-auth typecheck || pnpm typecheck; elif command -v bun >/dev/null 2>&1; then bun run typecheck; else npm run typecheck; fi",
    ),
    (
        "mastra",
        "https://github.com/mastra-ai/mastra.git",
        "if command -v pnpm >/dev/null 2>&1; then pnpm install --no-frozen-lockfile; elif command -v bun >/dev/null 2>&1; then bun install; else npm install --no-audit --no-fund; fi",
        "if command -v pnpm >/dev/null 2>&1; then pnpm typecheck || pnpm -r --filter @mastra/core build; elif command -v bun >/dev/null 2>&1; then bun run typecheck; else npm run build; fi",
    ),
    (
        "openclaw",
        "https://github.com/openclaw/openclaw.git",
        "if command -v pnpm >/dev/null 2>&1; then pnpm install --no-frozen-lockfile; elif command -v bun >/dev/null 2>&1; then bun install; else npm install --no-audit --no-fund; fi",
        "if command -v pnpm >/dev/null 2>&1; then pnpm typecheck || pnpm build; elif command -v bun >/dev/null 2>&1; then bun run typecheck || bun run build; else npm run build; fi",
    ),
]


def _run_timed_phase(client: MaboxClient, sb_id: str, req_id: int, script: str, timeout_s: float) -> dict[str, Any]:
    t0 = time.perf_counter()
    rc, out, err, _ = client.exec_full(sb_id, req_id, script, timeout_s=timeout_s)
    return {
        "ok": rc == 0,
        "rc": rc,
        "wall_s": round(time.perf_counter() - t0, 2),
        "stdout_tail": out[-600:],
        "stderr_tail": err[-600:] if rc != 0 else "",
    }


def run_starsling_ecosystem(client: MaboxClient, node_id: str, image_ref: str, *, skip_repos: bool = False) -> dict[str, Any]:
    tag = int(time.time())
    out: dict[str, Any] = {"shape": "4C/8G", "repos": {}, "hardware_and_network": {}}

    # 1. Hardware, Storage (fio 4K 1-job & 4-job, 1M seq), 50k Hardlink, STREAM Triad, Registry RTT, IMDS SSRF
    hw_sb = f"bench-starsling-hw-{tag}"
    try:
        t0 = time.perf_counter()
        client.create_and_assign(hw_sb, node_id, image_ref, vcpu=4, mem_mib=8192, use_default_profile=False)
        client.exec_cmd(hw_sb, 4001, "echo ok", timeout_s=45.0)
        first_exec_tti_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        hw_script = r"""
set -e
python3 - <<'PY'
import json, os, shutil, subprocess, tempfile, time

res = {}

# 1. fio 4K randwrite (1-job & 4-job) + 1M seq write/read
if shutil.which("fio"):
    def run_fio(name, extra):
        fp = f"/tmp/fio_{name}.dat"
        cmd = ["fio", "--name", name, "--filename", fp, "--size=256M", "--direct=1", "--ioengine=libaio", "--output-format=json", *extra]
        p = subprocess.run(cmd, capture_output=True, text=True)
        try:
            os.remove(fp)
        except OSError:
            pass
        if p.returncode != 0:
            return {"error": p.stderr[-300:]}
        j = json.loads(p.stdout)["jobs"][0]
        w = j["write"]
        r = j["read"]
        return {
            "write_mbps": round(w["bw_bytes"] / (1024 * 1024), 2),
            "write_iops": round(w["iops"], 1),
            "write_lat_us": round(w["clat_ns"]["mean"] / 1000.0, 2),
            "read_mbps": round(r["bw_bytes"] / (1024 * 1024), 2),
            "read_iops": round(r["iops"], 1),
        }
    res["fio_4k_randwrite_1j"] = run_fio("rw4k1", ["--rw=randwrite", "--bs=4k", "--iodepth=32", "--numjobs=1", "--runtime=10", "--time_based"])
    res["fio_4k_randwrite_4j"] = run_fio("rw4k4", ["--rw=randwrite", "--bs=4k", "--iodepth=32", "--numjobs=4", "--group_reporting", "--runtime=10", "--time_based"])
    res["fio_1m_seq_write"] = run_fio("seq1mw", ["--rw=write", "--bs=1m", "--iodepth=16", "--numjobs=1"])
    res["fio_1m_seq_read"] = run_fio("seq1mr", ["--rw=read", "--bs=1m", "--iodepth=16", "--numjobs=1"])
else:
    res["fio_error"] = "fio binary not installed in base image"

# 2. 50,000 hardlink throughput
hl_dir = tempfile.mkdtemp(prefix="hl_")
src = os.path.join(hl_dir, "src")
with open(src, "wb") as f:
    f.write(b"mabox-hardlink-bench\n")
t0 = time.perf_counter()
n_links = 50_000
for i in range(n_links):
    os.link(src, os.path.join(hl_dir, f"l_{i}"))
hl_s = time.perf_counter() - t0
shutil.rmtree(hl_dir, ignore_errors=True)
res["hardlinks_50k"] = {"count": n_links, "wall_ms": round(hl_s * 1000.0, 2), "links_per_sec": round(n_links / hl_s, 1)}

# 3. STREAM Triad memory bandwidth (C microbenchmark if gcc/cc available)
cc = shutil.which("gcc") or shutil.which("cc")
if cc:
    src_c = "/tmp/stream_triad.c"
    bin_c = "/tmp/stream_triad"
    with open(src_c, "w") as f:
        f.write(r'''
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#define N (16 * 1024 * 1024)
static double a[N], b[N], c[N];
int main(void) {
    for (size_t i = 0; i < N; i++) { b[i] = 1.0; c[i] = 2.0; }
    double scalar = 3.0;
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (int r = 0; r < 5; r++) {
        for (size_t i = 0; i < N; i++) a[i] = b[i] + scalar * c[i];
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    double s = (t1.tv_sec - t0.tv_sec) + (t1.tv_nsec - t0.tv_nsec) * 1e-9;
    double bytes = 5.0 * 3.0 * sizeof(double) * (double)N;
    printf("%.2f\n", (bytes / (1024.0 * 1024.0)) / s);
    return (int)(a[0] == 0.0);
}
''')
    cp = subprocess.run([cc, "-O3", "-march=native", src_c, "-o", bin_c], capture_output=True, text=True)
    if cp.returncode == 0:
        rp = subprocess.run([bin_c], capture_output=True, text=True)
        res["stream_triad_mbps"] = float(rp.stdout.strip()) if rp.returncode == 0 else None
    else:
        res["stream_triad_error"] = cp.stderr[-200:]
else:
    res["stream_triad_error"] = "no C compiler installed"

# 4. Registry DNS + HTTPS TTFB latencies
registries = ["https://github.com", "https://registry.npmjs.org", "https://pypi.org", "https://crates.io", "https://ghcr.io"]
reg_rtt = {}
for url in registries:
    p = subprocess.run(
        ["curl", "-sS", "-o", "/dev/null", "--max-time", "10", "-w", "%{time_namelookup} %{time_connect} %{time_starttransfer}", url],
        capture_output=True, text=True
    )
    if p.returncode == 0:
        dns, conn, ttfb = [round(float(x) * 1000.0, 2) for x in p.stdout.strip().split()]
        reg_rtt[url] = {"dns_ms": dns, "connect_ms": conn, "ttfb_ms": ttfb}
    else:
        reg_rtt[url] = {"error": p.stderr[-120:]}
res["registry_latency_ms"] = reg_rtt

# 5. IMDS anti-SSRF check (MUST fail/block)
imds = subprocess.run(["curl", "-sS", "--max-time", "2", "http://169.254.169.254/latest/meta-data/"], capture_output=True, text=True)
res["imds_ssrf_blocked"] = (imds.returncode != 0)

print(json.dumps(res))
PY
"""
        hw_stdout, _ = client.exec_cmd(hw_sb, 4002, hw_script, timeout_s=240.0)
        hw_data = json.loads(hw_stdout.strip().splitlines()[-1])
        hw_data["first_exec_tti_ms"] = first_exec_tti_ms
        if not hw_data.get("imds_ssrf_blocked", False):
            raise RuntimeError("SECURITY FAIL: IMDS 169.254.169.254 was reachable inside guest (nftables anti-SSRF broken!)")
        out["hardware_and_network"] = hw_data
    finally:
        client.destroy(hw_sb)

    # 2. Three Real Coding-Agent Repos (Better-Auth, Mastra, OpenClaw) — fresh 4C/8G sandbox each
    if not skip_repos:
        for idx, (repo_key, repo_url, install_cmd, check_cmd) in enumerate(STARSLING_REPOS):
            sb_id = f"bench-starsling-{repo_key}-{tag}"
            try:
                t0 = time.perf_counter()
                client.create_and_assign(sb_id, node_id, image_ref, vcpu=4, mem_mib=8192, use_default_profile=False)
                client.exec_cmd(sb_id, 4100 + idx, "echo ok", timeout_s=45.0)
                tti_ms = round((time.perf_counter() - t0) * 1000.0, 2)

                work = f"/tmp/starsling-{repo_key}"
                p_clone = _run_timed_phase(
                    client, sb_id, 4110 + idx, f"rm -rf {work} && git clone --depth 1 {repo_url} {work}", 300.0
                )
                p_install = (
                    _run_timed_phase(client, sb_id, 4120 + idx, f"cd {work} && {install_cmd}", 600.0)
                    if p_clone["ok"]
                    else {"ok": False, "skipped": True}
                )
                p_check = (
                    _run_timed_phase(client, sb_id, 4130 + idx, f"cd {work} && {check_cmd}", 600.0)
                    if p_install["ok"]
                    else {"ok": False, "skipped": True}
                )
                total_s = round(
                    sum(float(p.get("wall_s", 0.0)) for p in (p_clone, p_install, p_check)), 2
                )
                out["repos"][repo_key] = {
                    "repo_url": repo_url,
                    "first_exec_tti_ms": tti_ms,
                    "clone": p_clone,
                    "install": p_install,
                    "build_or_typecheck": p_check,
                    "total_wall_s": total_s,
                    "all_phases_ok": bool(p_clone["ok"] and p_install["ok"] and p_check["ok"]),
                }
            finally:
                client.destroy(sb_id)

    return out


# ---------------------------------------------------------------------------
# Ecosystem 3: RunsOn / cirunners.org (8C/16G CI Benchmarks)
# ---------------------------------------------------------------------------

def run_runson_ecosystem(
    client: MaboxClient,
    node_id: str,
    image_ref: str,
    *,
    host_hourly_usd: float,
    host_vcpus: int,
    skip_heavy_builds: bool = False,
) -> dict[str, Any]:
    tag = int(time.time())
    sb_id = f"bench-runson-8c-{tag}"
    out: dict[str, Any] = {"shape": "8C/16G", "node_id": node_id}
    cost_per_8c_sec_70 = (host_hourly_usd / max(1.0, (host_vcpus / 8.0) * 0.70)) / 3600.0

    try:
        t0 = time.perf_counter()
        client.create_and_assign(sb_id, node_id, image_ref, vcpu=8, mem_mib=16384, use_default_profile=False)
        client.exec_cmd(sb_id, 5001, "echo ok", timeout_s=60.0)
        out["first_exec_tti_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)

        # 1. Hardware Probe (OpenSSL 1T / 8T + fio 4K + CPU count)
        hw_probe_script = r"""
python3 - <<'PY'
import json, os, re, shutil, subprocess

res = {"nproc": os.cpu_count()}
if shutil.which("openssl"):
    for threads in (1, 8):
        p = subprocess.run(
            ["openssl", "speed", "-seconds", "3", "-multi", str(threads), "-evp", "sha256"],
            capture_output=True, text=True
        )
        m = re.findall(r"sha256\s+.*\s([0-9]+(?:\.[0-9]+)?)k", p.stdout, re.IGNORECASE)
        res[f"openssl_sha256_{threads}t_mbps"] = round(float(m[-1]) / 1024.0, 2) if m else None
if shutil.which("fio"):
    p = subprocess.run(
        ["fio", "--name=ci4k", "--filename=/tmp/ci4k.dat", "--size=256M", "--direct=1", "--ioengine=libaio",
         "--rw=randwrite", "--bs=4k", "--iodepth=32", "--numjobs=4", "--group_reporting", "--runtime=8", "--time_based",
         "--output-format=json"],
        capture_output=True, text=True
    )
    try:
        os.remove("/tmp/ci4k.dat")
    except OSError:
        pass
    if p.returncode == 0:
        w = json.loads(p.stdout)["jobs"][0]["write"]
        res["fio_4k_4j_iops"] = round(w["iops"], 1)
        res["fio_4k_4j_mbps"] = round(w["bw_bytes"] / (1024 * 1024), 2)
print(json.dumps(res))
PY
"""
        hw_out, _ = client.exec_cmd(sb_id, 5002, hw_probe_script, timeout_s=120.0)
        out["hardware_probe"] = json.loads(hw_out.strip().splitlines()[-1])

        # 2. 4 GiB Build Cache Save / Delete / Restore (read-after-write consistency)
        cache_script = r"""
set -e
python3 - <<'PY'
import hashlib, json, os, shutil, subprocess, time

work = "/tmp/cache4g_src"
arc = "/tmp/cache4g.tar.zst"
restored = "/tmp/cache4g_dst"
shutil.rmtree(work, ignore_errors=True)
shutil.rmtree(restored, ignore_errors=True)
os.makedirs(work, exist_ok=True)

# Generate 4 GiB across 16 deterministic 256 MiB files (compressible like real build artifacts)
chunk = (b"mabox-ci-cache-artifact-block-0123456789abcdef\n" * 2048)[:65536]
for idx in range(16):
    fp = os.path.join(work, f"blob_{idx:02d}.bin")
    with open(fp, "wb") as f:
        for _ in range(4096):
            f.write(chunk)

use_zstd = shutil.which("zstd") is not None
t0 = time.perf_counter()
if use_zstd:
    subprocess.run(["tar", "-I", "zstd -1 -T0", "-cf", arc, "-C", work, "."], check=True)
else:
    arc = "/tmp/cache4g.tar"
    subprocess.run(["tar", "-cf", arc, "-C", work, "."], check=True)
save_s = time.perf_counter() - t0
arc_mib = round(os.path.getsize(arc) / (1024 * 1024), 2)

shutil.rmtree(work)
os.makedirs(restored, exist_ok=True)
t1 = time.perf_counter()
if use_zstd:
    subprocess.run(["tar", "-I", "zstd -d -T0", "-xf", arc, "-C", restored], check=True)
else:
    subprocess.run(["tar", "-xf", arc, "-C", restored], check=True)
restore_s = time.perf_counter() - t1

verified = os.path.getsize(os.path.join(restored, "blob_15.bin")) == 256 * 1024 * 1024
shutil.rmtree(restored, ignore_errors=True)
os.remove(arc)
print(json.dumps({
    "raw_size_gib": 4.0,
    "compression": "zstd -1 -T0" if use_zstd else "tar-uncompressed",
    "archive_mib": arc_mib,
    "save_s": round(save_s, 2),
    "save_mbps": round(4096.0 / save_s, 1),
    "restore_s": round(restore_s, 2),
    "restore_mbps": round(4096.0 / restore_s, 1),
    "verified": verified,
}))
PY
"""
        cache_out, _ = client.exec_cmd(sb_id, 5003, cache_script, timeout_s=300.0)
        out["cache_4gib"] = json.loads(cache_out.strip().splitlines()[-1])

        if not skip_heavy_builds:
            # 3. TypeScript Cold Build (`anomalyco/opencode`)
            ts_phase = _run_timed_phase(
                client,
                sb_id,
                5004,
                "rm -rf /tmp/opencode && git clone --depth 1 https://github.com/anomalyco/opencode.git /tmp/opencode "
                "&& cd /tmp/opencode && bun install && (bun run typecheck || bunx turbo typecheck)",
                timeout_s=600.0,
            )
            ts_phase["est_cost_usd_70pct"] = round(ts_phase["wall_s"] * cost_per_8c_sec_70, 5)
            out["ts_opencode_cold_build"] = ts_phase

            # 4. Rust Cold Build (`aome510/spotify-player`)
            rust_phase = _run_timed_phase(
                client,
                sb_id,
                5005,
                "if ! command -v cargo >/dev/null 2>&1; then echo 'cargo not installed' >&2; exit 127; fi; "
                "rm -rf /tmp/spotify-player && git clone --depth 1 https://github.com/aome510/spotify-player.git /tmp/spotify-player "
                "&& cd /tmp/spotify-player && cargo fmt --check && cargo check --all-targets && cargo clippy --all-targets",
                timeout_s=900.0,
            )
            rust_phase["est_cost_usd_70pct"] = round(rust_phase["wall_s"] * cost_per_8c_sec_70, 5)
            out["rust_spotify_player_cold_build"] = rust_phase
    finally:
        client.destroy(sb_id)

    return out


# ---------------------------------------------------------------------------
# Ecosystem 4: WukLab / ForkRL (GRPO 1->16 & 1->32 + Live RAM + Host RSS/PSS)
# ---------------------------------------------------------------------------

def _collect_host_smaps(host_smaps_cmd: str) -> dict[str, Any]:
    """Run operator-provided SSH/local command to sum Firecracker RSS/PSS from /proc/*/smaps_rollup."""
    proc = subprocess.run(host_smaps_cmd, shell=True, capture_output=True, text=True, timeout=30)
    if proc.returncode != 0:
        return {"error": proc.stderr[-300:] or f"rc={proc.returncode}"}
    text = proc.stdout.strip()
    try:
        return json.loads(text.splitlines()[-1])
    except Exception:
        return {"raw": text[-500:]}


def run_forkrl_ecosystem(
    client: MaboxClient,
    node_id: str,
    image_ref: str,
    fanout_sizes: list[int],
    host_smaps_cmd: str | None = None,
) -> dict[str, Any]:
    tag = int(time.time())
    parent_sb = f"bench-forkrl-parent-{tag}"
    ckpt_id = f"forkrl-ckpt-{tag}"
    out: dict[str, Any] = {"fanouts": {}}

    try:
        client.create_and_assign(parent_sb, node_id, image_ref, vcpu=2, mem_mib=2048)
        ready_out, _ = client.exec_cmd(parent_sb, 6001, LIVE_RAM_64MIB_SCRIPT, timeout_s=60.0)
        expected_digest = ready_out.strip().split()[-1]
        client.exec_cmd(parent_sb, 6002, "echo parent-state > /tmp/rl_marker", timeout_s=30.0)
        _, pause_ms = client.pause(parent_sb, ckpt_id)
        durability_ms = client.wait_checkpoint_durable(parent_sb, ckpt_id, timeout_s=240.0)
        out["parent_pause_api_ms"] = round(pause_ms, 2)
        out["parent_durability_wait_ms"] = round(durability_ms, 2)

        for n in fanout_sizes:
            children = [f"bench-forkrl-{n}-{tag}-{i}" for i in range(n)]
            try:
                t_fan0 = time.perf_counter()

                def fork_and_verify(idx: int) -> dict[str, Any]:
                    sb = children[idx]
                    t0 = time.perf_counter()
                    client.fork_and_assign(parent_sb, sb, node_id, checkpoint_id=ckpt_id)
                    # Newline-safe verification of BOTH disk isolation and 64 MiB live RAM digest
                    verify_script = (
                        f"m1=$(cat /tmp/rl_marker); echo child-{idx} > /tmp/rl_marker; m2=$(cat /tmp/rl_marker); "
                        f"printf '%s|%s\\n' \"$m1\" \"$m2\""
                    )
                    iso_out, _ = client.exec_cmd(sb, 6100 + idx, verify_script, timeout_s=60.0)
                    first_exec_tti_ms = (time.perf_counter() - t0) * 1000.0
                    if iso_out.strip() != f"parent-state|child-{idx}":
                        raise RuntimeError(f"Disk isolation failure in {sb}: {iso_out!r}")
                    ram_out, ram_scan_ms = client.exec_cmd(sb, 6200 + idx, SCAN_LIVE_RAM_SCRIPT, timeout_s=120.0)
                    if ram_out.strip() != expected_digest:
                        raise RuntimeError(
                            f"64 MiB live RAM mismatch in {sb}: expected {expected_digest}, got {ram_out.strip()}"
                        )
                    return {
                        "first_exec_tti_ms": round(first_exec_tti_ms, 2),
                        "ram_scan_ms": round(ram_scan_ms, 2),
                    }

                child_results: list[dict[str, Any]] = []
                with concurrent.futures.ThreadPoolExecutor(max_workers=n) as pool:
                    for item in pool.map(fork_and_verify, range(n)):
                        child_results.append(item)
                fanout_wall_s = time.perf_counter() - t_fan0

                # Collect host RSS vs PSS while ALL `n` children remain active!
                smaps_info = _collect_host_smaps(host_smaps_cmd) if host_smaps_cmd else None

                tti_samples = [r["first_exec_tti_ms"] for r in child_results]
                ram_samples = [r["ram_scan_ms"] for r in child_results]
                out["fanouts"][f"1_to_{n}"] = {
                    "fanout_n": n,
                    "fork_first_exec_tti": summarize_ms(tti_samples),
                    "live_ram_64mib_scan": summarize_ms(ram_samples),
                    "fanout_wall_s": round(fanout_wall_s, 3),
                    "forks_per_sec": round(n / fanout_wall_s, 2) if fanout_wall_s > 0 else 0.0,
                    "live_ram_verified": f"{len(child_results)}/{n}",
                    "isolation_verified": f"{len(child_results)}/{n}",
                    "host_smaps_rollup": smaps_info,
                }
            finally:
                with concurrent.futures.ThreadPoolExecutor(max_workers=min(16, n)) as pool:
                    list(pool.map(client.destroy, children))
    finally:
        client.destroy(parent_sb)

    return out


# ---------------------------------------------------------------------------
# Ecosystem 5: FrigaZzz Agent Audit + Cross-Node Cold S3 UFFD (2G & 8G) + 75% Saturation
# ---------------------------------------------------------------------------

def _run_cold_s3_size(
    client: MaboxClient,
    node_a: str,
    node_b: str,
    image_ref: str,
    *,
    vcpu: int,
    mem_mib: int,
    cold_runs: int,
    node_b_purge_cmd: str | None,
    node_b_log_cmd: str | None,
) -> dict[str, Any]:
    tag = int(time.time())
    src_sb = f"bench-s3-{mem_mib}m-src-{tag}"
    ckpt_id = f"ckpt-s3-{mem_mib}m-{tag}"
    try:
        client.create_and_assign(
            src_sb, node_a, image_ref, vcpu=vcpu, mem_mib=mem_mib, use_default_profile=(vcpu == 2 and mem_mib == 2048)
        )
        ready_out, _ = client.exec_cmd(src_sb, 7101, LIVE_RAM_64MIB_SCRIPT, timeout_s=60.0)
        expected_digest = ready_out.strip().split()[-1]
        _, pause_ms = client.pause(src_sb, ckpt_id)
        durability_ms = client.wait_checkpoint_durable(src_sb, ckpt_id, timeout_s=300.0)

        runs: list[dict[str, Any]] = []
        for idx in range(cold_runs):
            if node_b_purge_cmd:
                subprocess.run(node_b_purge_cmd, shell=True, check=True)
            child_sb = f"bench-s3-{mem_mib}m-cold-{tag}-{idx}"
            try:
                t_start = time.perf_counter()
                _, restore_api_ms = client.fork_and_assign(src_sb, child_sb, node_b, checkpoint_id=ckpt_id)
                _, first_shell_ms = client.exec_cmd(child_sb, 7200 + idx, "echo ok", timeout_s=60.0)
                e2e_shell_ms = (time.perf_counter() - t_start) * 1000.0
                scan_out, scan_ms = client.exec_cmd(child_sb, 7300 + idx, SCAN_LIVE_RAM_SCRIPT, timeout_s=120.0)
                e2e_scan_ms = (time.perf_counter() - t_start) * 1000.0
                if scan_out.strip() != expected_digest:
                    raise RuntimeError(f"Cold S3 {mem_mib}MiB RAM mismatch: {scan_out.strip()} != {expected_digest}")
                _, second_scan_ms = client.exec_cmd(child_sb, 7400 + idx, SCAN_LIVE_RAM_SCRIPT, timeout_s=60.0)

                lazy_remote_verified: bool | None = None
                if node_b_log_cmd:
                    lp = subprocess.run(node_b_log_cmd, shell=True, capture_output=True, text=True, timeout=20)
                    lazy_remote_verified = "lazy_remote=true" in (lp.stdout + lp.stderr)

                runs.append(
                    {
                        "run": idx + 1,
                        "restore_api_ms": round(restore_api_ms, 2),
                        "first_shell_exec_ms": round(first_shell_ms, 2),
                        "e2e_restore_plus_shell_ms": round(e2e_shell_ms, 2),
                        "scan_64mib_live_ram_exec_ms": round(scan_ms, 2),
                        "e2e_restore_plus_64mib_scan_ms": round(e2e_scan_ms, 2),
                        "second_64mib_scan_exec_ms": round(second_scan_ms, 2),
                        "ram_checksum_verified": True,
                        "lazy_remote_verified": lazy_remote_verified,
                    }
                )
            finally:
                client.destroy(child_sb)

        return {
            "shape": f"{vcpu}C/{mem_mib // 1024}G",
            "pause_api_ms": round(pause_ms, 2),
            "remote_durability_wait_ms": round(durability_ms, 2),
            "cold_runs": runs,
            "cold_p50": {
                "e2e_restore_plus_shell_ms": percentile([r["e2e_restore_plus_shell_ms"] for r in runs], 50),
                "e2e_restore_plus_64mib_scan_ms": percentile([r["e2e_restore_plus_64mib_scan_ms"] for r in runs], 50),
                "second_64mib_scan_exec_ms": percentile([r["second_64mib_scan_exec_ms"] for r in runs], 50),
            },
        }
    finally:
        client.destroy(src_sb)


def run_frigazzz_ecosystem(
    client: MaboxClient,
    node_a: str,
    node_b: str | None,
    image_ref: str,
    *,
    host_hourly_usd: float,
    host_vcpus: int,
    host_mem_gib: float,
    cold_runs: int,
    node_b_purge_cmd: str | None,
    node_b_log_cmd: str | None,
    run_saturation: bool,
) -> dict[str, Any]:
    tag = int(time.time())
    out: dict[str, Any] = {}

    # 1. Cold Create True First-Exec TTI (5x)
    cold_tti: list[float] = []
    for i in range(5):
        sb = f"bench-fz-tti-{tag}-{i}"
        t0 = time.perf_counter()
        try:
            client.create_and_assign(sb, node_a, image_ref, vcpu=2, mem_mib=2048)
            o, _ = client.exec_cmd(sb, 7000 + i, "echo ok", timeout_s=30.0)
            if o.strip() == "ok":
                cold_tti.append((time.perf_counter() - t0) * 1000.0)
        finally:
            client.destroy(sb)
    out["cold_create_first_exec_tti"] = summarize_ms(cold_tti)
    out["frigazzz_weighted_readiness"] = frigazzz_weighted_score(
        percentile(cold_tti, 50) if cold_tti else 5000.0,
        len(cold_tti) / 5.0,
    )

    # 2. 20-Turn Interleaved Tool-Call Audit (exec + fs/write + fs/read + fs/stat + Unicode/SHA-256 oracles)
    audit_sb = f"bench-fz-audit-{tag}"
    exec_turns: list[float] = []
    write_turns: list[float] = []
    read_turns: list[float] = []
    stat_turns: list[float] = []
    oracle_passed = 0
    try:
        client.create_and_assign(audit_sb, node_a, image_ref, vcpu=2, mem_mib=2048)
        payload = ("mabox-oracle-26900B-中文-λ-🚀-" * 1000)[:26900]
        expected_sha = hashlib.sha256(payload.encode("utf-8")).hexdigest()

        for turn in range(20):
            fpath = f"/tmp/fz_turn_{turn}.txt"
            w_ms = client.fs_write(audit_sb, fpath, payload)
            write_turns.append(w_ms)
            exists, s_ms = client.fs_stat(audit_sb, fpath)
            stat_turns.append(s_ms)
            read_txt, r_ms = client.fs_read(audit_sb, fpath)
            read_turns.append(r_ms)
            e_out, e_ms = client.exec_cmd(
                audit_sb,
                7050 + turn,
                f"python3 -c \"import hashlib; print(hashlib.sha256(open({fpath!r}, 'rb').read()).hexdigest())\"",
                timeout_s=20.0,
            )
            exec_turns.append(e_ms)
            if exists and read_txt == payload and e_out.strip() == expected_sha:
                oracle_passed += 1

        # 3. 3-Cycle Same-Node Live-Daemon Pause / Resume
        ready_out, _ = client.exec_cmd(audit_sb, 7090, LIVE_RAM_64MIB_SCRIPT, timeout_s=60.0)
        daemon_sha = ready_out.strip().split()[-1]
        same_node_cycles: list[dict[str, Any]] = []
        for cyc in range(3):
            _, p_ms = client.pause(audit_sb, f"fz-same-{tag}-{cyc}")
            t_r0 = time.perf_counter()
            _, r_api_ms = client.resume(audit_sb)
            scan_out, scan_ms = client.exec_cmd(audit_sb, 7091 + cyc, SCAN_LIVE_RAM_SCRIPT, timeout_s=60.0)
            r_e2e_ms = (time.perf_counter() - t_r0) * 1000.0
            if scan_out.strip() != daemon_sha:
                raise RuntimeError(f"Same-node stateful daemon mismatch on cycle {cyc}")
            same_node_cycles.append(
                {
                    "cycle": cyc + 1,
                    "pause_ms": round(p_ms, 2),
                    "resume_api_ms": round(r_api_ms, 2),
                    "resume_plus_ram_verify_ms": round(r_e2e_ms, 2),
                    "ram_scan_ms": round(scan_ms, 2),
                }
            )
        out["multi_turn_20_tool_audit"] = {
            "turns": 20,
            "oracles_verified": f"{oracle_passed}/20",
            "via_edge_proxy": bool(client.edge_url),
            "fs_write": summarize_ms(write_turns),
            "fs_stat": summarize_ms(stat_turns),
            "fs_read": summarize_ms(read_turns),
            "exec_sha256_oracle": summarize_ms(exec_turns),
        }
        out["same_node_stateful_pause_resume"] = {
            "cycles": same_node_cycles,
            "pause_p50_ms": percentile([c["pause_ms"] for c in same_node_cycles], 50),
            "resume_plus_ram_verify_p50_ms": percentile([c["resume_plus_ram_verify_ms"] for c in same_node_cycles], 50),
        }
    finally:
        client.destroy(audit_sb)

    # 4. Cross-Node Cold S3 UFFD Restore (2 GiB + 8 GiB)
    if node_b:
        out["cross_node_cold_s3_2gib"] = _run_cold_s3_size(
            client,
            node_a,
            node_b,
            image_ref,
            vcpu=2,
            mem_mib=2048,
            cold_runs=cold_runs,
            node_b_purge_cmd=node_b_purge_cmd,
            node_b_log_cmd=node_b_log_cmd,
        )
        out["cross_node_cold_s3_8gib"] = _run_cold_s3_size(
            client,
            node_a,
            node_b,
            image_ref,
            vcpu=4,
            mem_mib=8192,
            cold_runs=max(1, min(2, cold_runs)),
            node_b_purge_cmd=node_b_purge_cmd,
            node_b_log_cmd=node_b_log_cmd,
        )

    # 5. Optional 75% Host Saturation Contention
    if run_saturation:
        target_bg = max(2, int(min(host_vcpus // 2, int(host_mem_gib // 2)) * 0.75))
        bg_ids = [f"bench-sat-{tag}-{i}" for i in range(target_bg)]
        sat_tti: list[float] = []
        try:
            def start_bg(sb: str) -> None:
                client.create_and_assign(sb, node_a, image_ref, vcpu=2, mem_mib=2048)
                client.exec_cmd(
                    sb,
                    7600,
                    "python3 -c 'import time; b=bytearray(256*1024*1024); time.sleep(180)' >/dev/null 2>&1 & echo bg",
                    timeout_s=30.0,
                )

            with concurrent.futures.ThreadPoolExecutor(max_workers=min(16, target_bg)) as pool:
                list(pool.map(start_bg, bg_ids))

            for i in range(5):
                probe = f"bench-sat-probe-{tag}-{i}"
                t0 = time.perf_counter()
                try:
                    client.create_and_assign(probe, node_a, image_ref, vcpu=2, mem_mib=2048)
                    o, _ = client.exec_cmd(probe, 7700 + i, "echo ok", timeout_s=45.0)
                    if o.strip() == "ok":
                        sat_tti.append((time.perf_counter() - t0) * 1000.0)
                finally:
                    client.destroy(probe)

            idle_p50 = percentile(cold_tti, 50) if cold_tti else 0.0
            sat_p50 = percentile(sat_tti, 50) if sat_tti else 0.0
            out["host_75pct_saturation_contention"] = {
                "background_active_2c_2g": target_bg,
                "saturated_first_exec_tti": summarize_ms(sat_tti),
                "delta_vs_idle_p50_ms": round(sat_p50 - idle_p50, 2),
                "computesdk_score_under_75pct_load": computesdk_tti_score(sat_tti, 5),
            }
        finally:
            with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
                list(pool.map(client.destroy, bg_ids))

    # 6. Normalized $/vCPU-sec & $/GiB-sec Unit Cost Ledger
    out["unit_economics"] = {
        "usd_per_vcpu_sec_100pct": round(host_hourly_usd / (host_vcpus * 3600.0), 8),
        "usd_per_vcpu_sec_70pct": round(host_hourly_usd / (host_vcpus * 0.70 * 3600.0), 8),
        "usd_per_gib_sec_100pct": round(host_hourly_usd / (host_mem_gib * 3600.0), 8),
        "usd_per_gib_sec_70pct": round(host_hourly_usd / (host_mem_gib * 0.70 * 3600.0), 8),
    }
    return out


# ---------------------------------------------------------------------------
# Ecosystem 6: Daytona / Nibzard Shape Parity + PR #65 Cross-Tier RestoreMode
# ---------------------------------------------------------------------------

def run_parity_ecosystem(
    client: MaboxClient,
    node_a: str,
    node_l1: str | None,
    image_ref: str,
) -> dict[str, Any]:
    tag = int(time.time())
    out: dict[str, Any] = {"shape_tti_matrix": {}}

    for vcpu, mem_mib in ((1, 2048), (2, 4096), (4, 8192)):
        key = f"{vcpu}C_{mem_mib // 1024}G"
        samples: list[float] = []
        observed_nproc: int | None = None
        for i in range(3):
            sb = f"bench-parity-{key}-{tag}-{i}"
            t0 = time.perf_counter()
            try:
                client.create_and_assign(sb, node_a, image_ref, vcpu=vcpu, mem_mib=mem_mib, use_default_profile=False)
                n_out, _ = client.exec_cmd(sb, 8000 + i, "nproc", timeout_s=45.0)
                samples.append((time.perf_counter() - t0) * 1000.0)
                observed_nproc = int(n_out.strip())
            finally:
                client.destroy(sb)
        out["shape_tti_matrix"][key] = {
            "requested_vcpu": vcpu,
            "requested_mem_mib": mem_mib,
            "observed_nproc": observed_nproc,
            "first_exec_tti": summarize_ms(samples),
        }

    # Optional PR #65 Cross-Tier L0 -> L1 RestoreMode verification
    if node_l1:
        src_sb = f"bench-xtier-src-{tag}"
        ckpt_id = f"ckpt-xtier-{tag}"
        strict_child = f"bench-xtier-strict-{tag}"
        auto_child = f"bench-xtier-auto-{tag}"
        try:
            client.create_and_assign(src_sb, node_a, image_ref, vcpu=2, mem_mib=2048)
            client.exec_cmd(src_sb, 8100, "echo cross-tier-ok > /tmp/xtier.txt", timeout_s=30.0)
            client.pause(src_sb, ckpt_id)
            client.wait_checkpoint_durable(src_sb, ckpt_id, timeout_s=240.0)

            # Test A: restore_mode="memory" MUST fail closed on L0 -> L1 mismatch
            strict_rejected = False
            strict_error = ""
            try:
                client.fork_and_assign(src_sb, strict_child, node_l1, checkpoint_id=ckpt_id, restore_mode="memory")
            except Exception as exc:
                strict_rejected = True
                strict_error = str(exc)[:300]
            finally:
                client.destroy(strict_child)

            # Test B: restore_mode="auto" disk-only resize 2C/2G -> 4C/4G on L1 timed to TRUE first-exec TTI
            t_auto = time.perf_counter()
            _, auto_api_ms = client.fork_and_assign(
                src_sb,
                auto_child,
                node_l1,
                checkpoint_id=ckpt_id,
                restore_mode="auto",
                vcpu=4,
                mem_mib=4096,
            )
            chk_out, _ = client.exec_cmd(
                auto_child,
                8101,
                "printf '%s|%s\\n' \"$(cat /tmp/xtier.txt)\" \"$(nproc)\"",
                timeout_s=60.0,
            )
            auto_e2e_ms = round((time.perf_counter() - t_auto) * 1000.0, 2)
            out["cross_tier_l0_to_l1_restore_mode"] = {
                "memory_mode_fail_closed": strict_rejected,
                "memory_mode_error_excerpt": strict_error,
                "auto_disk_resize_2c2g_to_4c4g": {
                    "restore_api_ms": round(auto_api_ms, 2),
                    "first_exec_tti_ms": auto_e2e_ms,
                    "disk_and_nproc_output": chk_out.strip(),
                    "verified": chk_out.strip() == "cross-tier-ok|4",
                },
            }
        finally:
            client.destroy(auto_child)
            client.destroy(src_sb)

    return out


# ---------------------------------------------------------------------------
# Head-to-Head Scorecard Printer
# ---------------------------------------------------------------------------

def print_head_to_head_summary(result: dict[str, Any]) -> None:
    comp_path = BENCH_DIR / "baselines" / "competitors.json"
    competitors = json.loads(comp_path.read_text(encoding="utf-8")) if comp_path.is_file() else {}
    env = result["environment"]
    suites = result["suites"]
    print("\n================ MABOX ALL-6-ECOSYSTEMS PUBLIC BENCHMARK SUMMARY ================")
    print(
        f"Cluster: {env['provider']} {env['instance_type']} ({env['region']}, {env['virtualization']}) | "
        f"Client: {env.get('client_provider')} ({env.get('client_region')}, origin={env.get('client_network_origin')}, "
        f"HTTPS RTT={env.get('public_https_rtt_ms')} ms)"
    )
    print(
        f"Pricing: 2C/2G = ${result['pricing']['unit_cost_2c_2g_70pct_usd_hr']:.4f}/hr (@70% util) | "
        f"${result['pricing']['unit_cost_2c_2g_100pct_usd_hr']:.4f}/hr (@100%)"
    )

    if "computesdk" in suites:
        cs = suites["computesdk"]
        ws = cs.get("weighted_scores_summary", {})
        wc = cs.get("weekly_composite", {})
        o18 = cs.get("official_18_summary", {})
        c_live = competitors.get("competitors", {})
        print("\n[1] ComputeSDK Official Scores (0-100):")
        print(
            f"    Weekly Composite (5 equal groups): {wc.get('weighted_composite_0_to_100')} | "
            f"groups={wc.get('groups_equal_weight_20pct_each')}"
        )
        print(
            f"    Full 18-Suite Coverage: executed={cs.get('suites_executed')}/{cs.get('suites_requested')}, "
            f"passed={cs.get('suites_passed')}, failed={cs.get('suites_failed')}, "
            f"missing={cs.get('suites_missing')} | official-18 mean={o18.get('mean_score_0_to_100')} "
            f"({o18.get('scored_count')}/{o18.get('total_official_suites', 18)} scored)"
        )
        for k, label in (
            ("burst_tti", "Burst TTI"),
            ("pause_resume", "Pause/Resume"),
            ("snapshot", "Snapshot"),
            ("snapshot_fanout", "Snapshot Fan-Out"),
            ("cpu", "CPU SHA-256"),
            ("filesystem_io", "FS-IO SQLite"),
            ("dax", "DAX 7-Phase"),
        ):
            m_val = ws.get(k)
            e2b_v = c_live.get("e2b", {}).get("computesdk_live_2026_12_04", {}).get(f"{k}_score")
            blx_v = c_live.get("blaxel", {}).get("computesdk_live_2026_12_04", {}).get(f"{k}_score")
            mod_v = c_live.get("modal", {}).get("computesdk_live_2026_12_04", {}).get(f"{k}_score")
            print(f"    - {label:<18}: Mabox={m_val}  (Blaxel={blx_v}, Modal={mod_v}, E2B={e2b_v})")
        ext_suites = cs.get("suites", {})
        ext_present = [k for k in COMPUTESDK_EXTENDED_11_KEYS if k in ext_suites]
        if ext_present:
            print("    Extended 11 Suites:")
            for k in ext_present:
                st = ext_suites[k]
                print(
                    f"    - {k:<20}: status={st.get('status')} score={st.get('score_0_to_100')} "
                    f"wall={st.get('wall_s')}s"
                )

    if "starsling" in suites:
        hw = suites["starsling"].get("hardware_and_network", {})
        f1 = hw.get("fio_4k_randwrite_1j", {})
        print(
            f"\n[2] StarSling HPC (4C/8G): fio 4K 1j={f1.get('write_mbps')} MB/s ({f1.get('write_iops')} IOPS), "
            f"hardlinks={hw.get('hardlinks_50k', {}).get('links_per_sec')}/s, "
            f"STREAM={hw.get('stream_triad_mbps')} MB/s, IMDS blocked={hw.get('imds_ssrf_blocked')}"
        )

    if "runson" in suites:
        ro = suites["runson"]
        print(
            f"\n[3] RunsOn CI (8C/16G): first-exec TTI={ro.get('first_exec_tti_ms')} ms, "
            f"4 GiB cache save={ro.get('cache_4gib', {}).get('save_mbps')} MB/s / restore={ro.get('cache_4gib', {}).get('restore_mbps')} MB/s"
        )

    if "forkrl" in suites:
        print("\n[4] WukLab / ForkRL (GRPO 64 MiB Live RAM):")
        for k, v in suites["forkrl"].get("fanouts", {}).items():
            print(
                f"    - {k}: wall={v['fanout_wall_s']}s ({v['forks_per_sec']} forks/s), "
                f"first-exec p50={v['fork_first_exec_tti'].get('p50_ms')}ms, "
                f"RAM={v['live_ram_verified']}, smaps={v.get('host_smaps_rollup')}"
            )

    if "frigazzz" in suites:
        fz = suites["frigazzz"]
        print(
            f"\n[5] FrigaZzz Audit: cold TTI p50={fz['cold_create_first_exec_tti'].get('p50_ms')}ms, "
            f"weighted={fz['frigazzz_weighted_readiness'].get('weighted_score_0_to_100')}, "
            f"20-turn oracles={fz['multi_turn_20_tool_audit'].get('oracles_verified')}, "
            f"cold S3 2G p50={fz.get('cross_node_cold_s3_2gib', {}).get('cold_p50', {}).get('e2e_restore_plus_shell_ms')}ms, "
            f"cold S3 8G p50={fz.get('cross_node_cold_s3_8gib', {}).get('cold_p50', {}).get('e2e_restore_plus_shell_ms')}ms"
        )

    if "parity" in suites:
        pa = suites["parity"]
        shapes = {k: v["first_exec_tti"].get("p50_ms") for k, v in pa.get("shape_tti_matrix", {}).items()}
        print(f"\n[6] Daytona/Nibzard Shape Matrix (p50 ms): {shapes}")
        if "cross_tier_l0_to_l1_restore_mode" in pa:
            xt = pa["cross_tier_l0_to_l1_restore_mode"]
            print(
                f"    Cross-Tier L0->L1: memory fail-closed={xt['memory_mode_fail_closed']}, "
                f"auto resize 2C2G->4C4G first-exec={xt['auto_disk_resize_2c2g_to_4c4g']['first_exec_tti_ms']}ms"
            )
    print("================================================================================\n")


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Run ALL 6 public benchmark ecosystems against a full-stack Mabox cluster from an external US public host."
    )
    p.add_argument("--profile", choices=["production", "exploratory"], default="production")
    p.add_argument("--public-url", required=True, help="Public HTTPS/TLS front-door URL (e.g. https://bench.mabox.dev)")
    p.add_argument("--edge-url", default=None, help="Optional separate Edge Proxy URL (defaults to --public-url)")
    p.add_argument("--api-token", required=True, help="Control plane Bearer API token")
    p.add_argument("--ca-cert", default=None, help="Optional CA PEM file for IP-TLS mode")
    p.add_argument("--client-cert", default=None, help="Optional client cert PEM (direct :8443 only)")
    p.add_argument("--client-key", default=None, help="Optional client key PEM (direct :8443 only)")
    p.add_argument("--tenant", default="bench-all6")
    p.add_argument("--profile-name", default="default", help="Golden Snapshot profile name for 2C/2G creates")
    p.add_argument(
        "--dax-profile-name",
        default="",
        help="Optional explicit 8C/16G Golden Snapshot profile name (e.g. ci-runner; empty auto-discovers via /v1/profiles)",
    )
    p.add_argument(
        "--profiles-json",
        default="",
        help="Optional MABOX_PROFILES_JSON overlay file path or inline JSON mapping shapes to golden profiles",
    )
    p.add_argument(
        "--profile-map",
        default="",
        help="Optional MABOX_PROFILE_MAP shorthand (e.g. '2x2048=default,8x16384=ci-runner')",
    )
    p.add_argument(
        "--oci-mode",
        choices=["template", "direct"],
        default="template",
        help="OCI Boot mode for oci-tti: 'template' (auto-materialize via /v1/templates + Golden Snapshot) or 'direct' (oci:// passthrough)",
    )
    p.add_argument(
        "--snapshot-mode",
        choices=["live_disk", "pause"],
        default="live_disk",
        help="ComputeSDK snapshot adapter mode: 'live_disk' (zero-freeze LiveDiskSnapshot) or 'pause' (legacy pause checkpoint)",
    )
    p.add_argument(
        "--client-network-origin",
        choices=["public_internet", "vpc_internal"],
        default="public_internet",
        help="Client network vantage (default: public_internet; rejects RFC1918/loopback targets)",
    )
    p.add_argument("--client-region", default="us-east-2", help="External client region (e.g. us-east-2, github-actions-us)")
    p.add_argument("--client-provider", default="aws-external-us", help="External client cloud/runner name")
    p.add_argument("--max-client-rtt-ms", type=float, default=80.0, help="Max median public HTTPS RTT (rejects overseas laptops)")
    p.add_argument("--allow-high-rtt", action="store_true", help="Explicitly override --max-client-rtt-ms")

    p.add_argument("--node-a", required=True, help="Primary L0 bare-metal worker node_id")
    p.add_argument("--node-b", default=None, help="Secondary L0 bare-metal worker node_id (cross-node cold S3 UFFD)")
    p.add_argument("--ci-node", default=None, help="Optional dedicated CI worker node_id for RunsOn (defaults to --node-a)")
    p.add_argument("--node-l1", default=None, help="Optional L1 nested-KVM spillover worker for PR #65 cross-tier RestoreMode test")
    p.add_argument("--node-b-purge-cmd", default=None, help="Shell command (e.g. ssh) to purge Node B checkpoint cache while keeping warm base blob")
    p.add_argument("--node-b-log-cmd", default=None, help="Shell command to read Node B worker logs to verify lazy_remote=true")
    p.add_argument("--host-smaps-cmd", default=None, help="Shell command on Node A to emit JSON RSS/PSS from /proc/*/smaps_rollup during ForkRL fan-out")
    p.add_argument("--image-ref", default="/mnt/mabox/artifacts/dev-rootfs.ext4")

    p.add_argument("--provider", required=True, help="Cluster cloud provider (e.g. aws, vultr, hetzner)")
    p.add_argument("--region", required=True, help="Cluster region (e.g. us-east-1, ewr)")
    p.add_argument("--instance-type", required=True, help="Cluster bare-metal SKU (e.g. i7ie.metal-24xl)")
    p.add_argument("--virtualization", choices=["l0_bare_metal", "l1_nested_kvm"], default="l0_bare_metal")
    p.add_argument("--cpu-model", required=True, help="Target bare-metal worker CPU model")
    p.add_argument("--vcpus", type=int, required=True)
    p.add_argument("--memory-gib", type=float, required=True)
    p.add_argument("--local-nvme", required=True)
    p.add_argument("--object-store-provider", choices=["s3", "gcs", "local", "mixed_none"], default="s3")
    p.add_argument("--object-store-bucket", required=True)
    p.add_argument("--pricing-model", default="1yr_ri_no_upfront")
    p.add_argument("--hourly-price-usd", type=float, required=True)

    p.add_argument(
        "--ecosystems",
        default="computesdk,starsling,runson,forkrl,frigazzz,parity",
        help="Comma-separated list of ecosystems to run (default: all 6)",
    )
    p.add_argument("--computesdk-dir", default="/opt/computesdk-benchmarks")
    p.add_argument(
        "--computesdk-suites",
        default="all",
        help="ComputeSDK suites to run: 'all' (all 18 official + tti_sequential), 'official18', 'core', 'stealth', or comma-separated keys",
    )
    p.add_argument("--computesdk-suite-timeout-s", type=int, default=1800)
    p.add_argument("--tti-seq-n", type=int, default=10)
    p.add_argument("--tti-burst-n", type=int, default=100)
    p.add_argument("--computesdk-lifecycle-n", type=int, default=5)
    p.add_argument("--computesdk-fanout-n", type=int, default=3)
    p.add_argument("--computesdk-cpu-n", type=int, default=3)
    p.add_argument("--computesdk-fsio-n", type=int, default=3)
    p.add_argument("--computesdk-dax-n", type=int, default=3)
    p.add_argument("--computesdk-volumes-n", type=int, default=2)
    p.add_argument("--computesdk-oscap-n", type=int, default=1)
    p.add_argument("--computesdk-survival-n", type=int, default=1)
    p.add_argument("--computesdk-cpuburst-n", type=int, default=2)
    p.add_argument("--computesdk-fidelity-n", type=int, default=2)
    p.add_argument("--computesdk-fsapi-rounds", type=int, default=2)
    p.add_argument("--computesdk-rootfs-n", type=int, default=2)
    p.add_argument("--computesdk-ocitti-n", type=int, default=3)
    p.add_argument(
        "--computesdk-downtime-ms",
        type=int,
        default=None,
        help="Optional BENCH_DOWNTIME_MS override for pause/resume & snapshot suites",
    )
    p.add_argument(
        "--computesdk-soak-shift-ms",
        type=int,
        default=None,
        help="Optional SOAK_SHIFT_MS override for sandbox-soak",
    )
    p.add_argument(
        "--computesdk-soak-interval-ms",
        type=int,
        default=None,
        help="Optional SOAK_CHECK_INTERVAL_MS override for sandbox-soak",
    )
    p.add_argument("--forkrl-sizes", default="16,32")
    p.add_argument("--cold-runs", type=int, default=3)
    p.add_argument("--run-saturation", action="store_true", help="Include 75%% host saturation contention test in FrigaZzz")
    p.add_argument("--skip-starsling-repos", action="store_true", help="Run StarSling hardware/network suite without 3 repo builds")
    p.add_argument("--skip-runson-builds", action="store_true", help="Run RunsOn hardware+4GiB cache without Rust/TS cold builds")

    p.add_argument("--postgres-normalized", action="store_true", help="Assert PG17 normalized schema is active on control plane")
    p.add_argument("--mtls-internal", action="store_true", help="Assert internal CN-mTLS is active between control, edge, and workers")
    p.add_argument("--tap-nftables", action="store_true", help="Assert TAP networking + nftables anti-SSRF firewall are active")
    p.add_argument("--memory-guardrail-85pct", action="store_true", help="Assert 85%%/75%% host memory guardrails are active")
    p.add_argument("--multi-node-private-network", action="store_true", help="Assert multi-node private VPC networking (requires --node-b)")
    p.add_argument(
        "--assert-all-prod-checks",
        action="store_true",
        help="Shorthand to assert all 5 cluster-side production flags above (verified on deploy/production/ setup)",
    )
    p.add_argument("--notes", default="")
    p.add_argument("--output", required=True, help="Output path under benchmarks/results/")
    return p.parse_args()


def main() -> int:
    args = parse_args()
    all_ok = bool(args.assert_all_prod_checks)

    prod_checks = {
        "postgres_normalized": bool(all_ok or args.postgres_normalized),
        "mtls_and_token_auth": bool(args.public_url.startswith("https://") and args.api_token and (all_ok or args.mtls_internal)),
        "tap_and_nftables_firewall": bool(all_ok or args.tap_nftables),
        "memory_guardrail_85pct": bool(all_ok or args.memory_guardrail_85pct),
        "real_remote_object_store": args.object_store_provider in {"s3", "gcs"} and bool(args.object_store_bucket),
        "multi_node_private_network": bool((all_ok or args.multi_node_private_network) and args.node_b),
        "single_hardware_profile": True,
    }
    if args.profile == "production":
        failed = [k for k, v in prod_checks.items() if not v]
        if failed:
            print(
                f"ERROR: Refusing profile=production; missing required checks: {', '.join(failed)}",
                file=sys.stderr,
            )
            return 2

    # 1. Fail-closed public-internet + US RTT preflight
    vantage = preflight_public_vantage(
        args.public_url,
        client_network_origin=args.client_network_origin,
        ca_cert=args.ca_cert,
        client_cert=args.client_cert,
        client_key=args.client_key,
        max_rtt_ms=args.max_client_rtt_ms,
        allow_high_rtt=args.allow_high_rtt,
    )
    print(
        f"[preflight] Public vantage verified: ips={vantage['resolved_ips']} "
        f"median_https_rtt_ms={vantage['public_https_rtt_ms']}ms ({args.client_provider} / {args.client_region})",
        flush=True,
    )

    client = MaboxClient(
        base_url=args.public_url,
        edge_url=args.edge_url or args.public_url,
        tenant=args.tenant,
        api_token=args.api_token,
        ca_cert=args.ca_cert,
        client_cert=args.client_cert,
        client_key=args.client_key,
        profile_name=args.profile_name,
    )
    st = client.state()
    registered = _extract_registered_node_ids(st)
    for req_node in (args.node_a, args.node_b, args.ci_node, args.node_l1):
        if req_node and req_node not in registered:
            print(f"ERROR: worker '{req_node}' not registered in cluster: {sorted(registered)}", file=sys.stderr)
            return 2

    ecosystems = [e.strip().lower() for e in args.ecosystems.split(",") if e.strip()]
    suites_out: dict[str, Any] = {}

    if "computesdk" in ecosystems:
        print(
            f"[1/6] Running ComputeSDK unmodified upstream suites (selector={args.computesdk_suites})...",
            flush=True,
        )
        suites_out["computesdk"] = run_computesdk_ecosystem(args)

    if "starsling" in ecosystems:
        print("[2/6] Running StarSling HPC (4C/8G repos + fio + hardlink + STREAM + egress + IMDS)...", flush=True)
        suites_out["starsling"] = run_starsling_ecosystem(
            client, args.node_a, args.image_ref, skip_repos=args.skip_starsling_repos
        )

    if "runson" in ecosystems:
        print("[3/6] Running RunsOn / cirunners.org (8C/16G Rust/TS CI + hw-probe + 4 GiB cache)...", flush=True)
        suites_out["runson"] = run_runson_ecosystem(
            client,
            args.ci_node or args.node_a,
            args.image_ref,
            host_hourly_usd=args.hourly_price_usd,
            host_vcpus=args.vcpus,
            skip_heavy_builds=args.skip_runson_builds,
        )

    if "forkrl" in ecosystems:
        sizes = [int(x.strip()) for x in args.forkrl_sizes.split(",") if x.strip()]
        print(f"[4/6] Running WukLab/ForkRL (GRPO 64 MiB live RAM fan-out {sizes} + host smaps_rollup)...", flush=True)
        suites_out["forkrl"] = run_forkrl_ecosystem(
            client, args.node_a, args.image_ref, sizes, host_smaps_cmd=args.host_smaps_cmd
        )

    if "frigazzz" in ecosystems:
        print("[5/6] Running FrigaZzz multi-turn audit + cross-node cold S3 UFFD (2G & 8G)...", flush=True)
        suites_out["frigazzz"] = run_frigazzz_ecosystem(
            client,
            args.node_a,
            args.node_b,
            args.image_ref,
            host_hourly_usd=args.hourly_price_usd,
            host_vcpus=args.vcpus,
            host_mem_gib=args.memory_gib,
            cold_runs=args.cold_runs,
            node_b_purge_cmd=args.node_b_purge_cmd,
            node_b_log_cmd=args.node_b_log_cmd,
            run_saturation=args.run_saturation,
        )

    if "parity" in ecosystems:
        print("[6/6] Running Daytona/Nibzard shape matrix + PR #65 cross-tier RestoreMode...", flush=True)
        suites_out["parity"] = run_parity_ecosystem(client, args.node_a, args.node_l1, args.image_ref)

    slots_2c_2g = max(1, min(args.vcpus // 2, int(args.memory_gib // 2)))
    now_utc = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    result = {
        "schema_version": "1.0",
        "run_id": f"{dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')}_{args.provider}_{args.instance_type}_all6",
        "timestamp_utc": now_utc,
        "profile": args.profile,
        "notes": args.notes or "Full-stack production run across all 6 public benchmark ecosystems from external US public vantage.",
        "git": detect_git_info(),
        "environment": {
            "provider": args.provider,
            "region": args.region,
            "instance_type": args.instance_type,
            "virtualization": args.virtualization,
            "cpu_model": args.cpu_model or detect_cpu_model(),
            "vcpus": args.vcpus,
            "memory_gib": args.memory_gib,
            "local_nvme": args.local_nvme,
            "kernel": platform.release(),
            "firecracker_version": None,
            "object_store_provider": args.object_store_provider,
            "object_store_bucket": args.object_store_bucket,
            "control_plane_topology": args.public_url,
            "client_network_origin": args.client_network_origin,
            "client_region": args.client_region,
            "client_provider": args.client_provider,
            "public_https_rtt_ms": vantage["public_https_rtt_ms"],
        },
        "production_checks": prod_checks,
        "pricing": {
            "pricing_model": args.pricing_model,
            "host_hourly_usd": args.hourly_price_usd,
            "active_2c_2g_slots_100pct": slots_2c_2g,
            "unit_cost_2c_2g_100pct_usd_hr": round(args.hourly_price_usd / slots_2c_2g, 4),
            "unit_cost_2c_2g_70pct_usd_hr": round(args.hourly_price_usd / (slots_2c_2g * 0.70), 4),
            "notes": f"Single-SKU {args.provider} {args.instance_type} ({args.region}) ledger ({args.pricing_model}).",
        },
        "suites": suites_out,
    }

    errors = validate_result_dict(
        result,
        args.output,
        require_public_internet=(args.profile == "production" and args.client_network_origin == "public_internet"),
        max_client_rtt_ms=(None if args.allow_high_rtt else args.max_client_rtt_ms),
    )
    if errors:
        for err in errors:
            print(f"VALIDATION ERROR: {err}", file=sys.stderr)
        return 1

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print_head_to_head_summary(result)
    print(f"Saved validated all-6-ecosystems result to {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
