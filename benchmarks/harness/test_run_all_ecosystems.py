#!/usr/bin/env python3
"""Unit tests for the full 18-suite ComputeSDK harness in `run_all_ecosystems.py`."""

from __future__ import annotations

import json
import sys
import tempfile
import time
import unittest
from pathlib import Path

HARNESS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(HARNESS_DIR))

import run_all_ecosystems as harness  # noqa: E402


class TestRunAllEcosystemsComputeSdk(unittest.TestCase):
    def test_suite_selection_covers_all_18_and_rejects_unknown(self) -> None:
        all_suites = harness.resolve_computesdk_suite_selection("all")
        self.assertEqual(len(all_suites), 19)
        keys = [s[0] for s in all_suites]
        self.assertIn("tti_sequential", keys)
        for official in harness.COMPUTESDK_OFFICIAL_18_KEYS:
            self.assertIn(official, keys)
        self.assertEqual(len(harness.COMPUTESDK_OFFICIAL_18_KEYS), 18)

        official18 = harness.resolve_computesdk_suite_selection("official18")
        self.assertEqual(len(official18), 18)
        core = harness.resolve_computesdk_suite_selection("core")
        self.assertEqual(len(core), 8)
        stealth = harness.resolve_computesdk_suite_selection("stealth")
        self.assertEqual(len(stealth), 11)

        subset = harness.resolve_computesdk_suite_selection("oci_tti,filesystem_snapshot,fs_api")
        self.assertEqual([s[0] for s in subset], ["oci_tti", "filesystem_snapshot", "fs_api"])

        # Zero silent skips: unknown suite key must fail closed
        with self.assertRaises(ValueError):
            harness.resolve_computesdk_suite_selection("burst_tti,nonexistent_suite")

    def test_provider_wiring_all_8_upstream_files_is_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "package.json").write_text('{"name":"computesdk-benchmarks"}\n', encoding="utf-8")

            fixtures = {
                "benchmarks/sandbox/providers.ts": (
                    "export const providers = [\n"
                    "  { name: 'e2b', requiredEnvVars: [], createCompute: () => ({}) },\n"
                    "];\n"
                ),
                "benchmarks/stealth/sandbox/providers.ts": (
                    "export const providers = [\n"
                    "  { name: 'e2b', requiredEnvVars: [], createCompute: () => ({}) },\n"
                    "];\n"
                ),
                "benchmarks/sandbox/dax.bench.ts": (
                    "const DAX_RESOURCE_OPTIONS: Record<string, any> = {\n"
                    "  modal: { memoryMiB: 16384 },\n"
                    "};\n"
                ),
                "benchmarks/stealth/sandbox/sizes.ts": (
                    "export const PROVIDER_SIZE_OPTIONS: Record<string, any> = {\n"
                    "  modal: allTiers((c, m) => ({ cpu: c, memoryMiB: m })),\n"
                    "};\n"
                ),
                "benchmarks/stealth/sandbox/resource-options.ts": (
                    "export const LARGE_RESOURCE_OPTIONS: Record<string, any> = {\n"
                    "  modal: { memoryMiB: 16384 },\n"
                    "};\n"
                ),
                "benchmarks/stealth/sandbox/sandbox-cpu-burst.bench.ts": (
                    "const CPU_BURST_RESOURCE_OPTIONS: Record<string, any> = {\n"
                    "  beam: standard({ cpu: 1, memory: 2048 }),\n"
                    "};\n"
                ),
                "benchmarks/stealth/sandbox/volumes-adapters.ts": (
                    "const CREATE_MOUNT_PROVIDERS = [\n"
                    "  { provider: 'daytona', storageClass: 'object' },\n"
                    "];\n"
                ),
                "benchmarks/stealth/sandbox/oci-tti.ts": (
                    "export const OCI_PARTICIPANTS: Record<string, any> = {\n"
                    "  daytona: { mechanism: 'image', resolve: image() },\n"
                    "};\n"
                ),
            }
            for rel, body in fixtures.items():
                p = root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(body, encoding="utf-8")

            wired_first = harness._ensure_computesdk_provider_wired(root)
            self.assertEqual(len(wired_first), 9)  # custom provider + 8 upstream files
            snapshots_after_first = {
                rel: (root / rel).read_text(encoding="utf-8") for rel in fixtures
            }
            for rel, txt in snapshots_after_first.items():
                self.assertIn("mabox", txt, f"mabox missing from {rel}")

            # Second call must be strictly idempotent (no duplicate mabox entries)
            harness._ensure_computesdk_provider_wired(root)
            for rel, prev_txt in snapshots_after_first.items():
                self.assertEqual((root / rel).read_text(encoding="utf-8"), prev_txt, f"not idempotent on {rel}")

    def test_structured_json_artifact_extraction_single_and_multi_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            before = harness._snapshot_results_json_mtimes(root)

            # Single-file legacy JSON (e.g., oci_tti)
            oci_dir = root / "results" / "oci_tti"
            oci_dir.mkdir(parents=True, exist_ok=True)
            (oci_dir / "latest.json").write_text(
                json.dumps(
                    {
                        "results": [
                            {"provider": "e2b", "compositeScore": 70.0},
                            {
                                "provider": "mabox",
                                "compositeScore": 96.4,
                                "successRate": 100.0,
                                "mechanism": "image",
                                "summary": {"p50Ms": 145.2},
                            },
                        ]
                    }
                ),
                encoding="utf-8",
            )
            score, artifacts = harness._collect_computesdk_suite_artifacts(root, before, ("oci_tti",))
            self.assertEqual(score, 96.4)
            self.assertEqual(artifacts["artifact_files"], ["results/oci_tti/latest.json"])
            rec = artifacts["records"]["results/oci_tti/latest.json"]
            self.assertEqual(rec["mechanism"], "image")
            self.assertEqual(rec["summary"]["p50Ms"], 145.2)

            # Multi-file legacy JSON (e.g., sandbox_fs_api/{40k,1m,16m})
            before2 = harness._snapshot_results_json_mtimes(root)
            time.sleep(0.01)
            for sz, sc in (("40k", 94.0), ("1m", 96.0), ("16m", 98.0)):
                d = root / "results" / "sandbox_fs_api" / sz
                d.mkdir(parents=True, exist_ok=True)
                (d / "result.json").write_text(
                    json.dumps({"provider": "mabox", "sizeLabel": sz, "compositeScore": sc}),
                    encoding="utf-8",
                )
            avg_score, multi_artifacts = harness._collect_computesdk_suite_artifacts(
                root, before2, ("sandbox_fs_api",)
            )
            self.assertEqual(avg_score, 96.0)
            self.assertEqual(len(multi_artifacts["artifact_files"]), 3)

    def test_pgid_timeout_kills_grandchild_holding_stdout_and_node_id_extraction(self) -> None:
        # Regression guard: a grandchild keeping stdout open must NOT stall timeout cleanup.
        t0 = time.perf_counter()
        rc, _out, _err, timed_out = harness._run_cmd_with_pgid_timeout(
            ["/bin/sh", "-c", "(sleep 30) & wait"],
            cwd=".",
            env={},
            timeout_s=0.4,
        )
        elapsed = time.perf_counter() - t0
        self.assertTrue(timed_out)
        self.assertEqual(rc, -1)
        self.assertLess(elapsed, 3.0)

        # `/v1/state` emits `id` (and legacy callers may emit `node_id`).
        self.assertEqual(
            harness._extract_registered_node_ids(
                {"nodes": [{"id": "node-a"}, {"node_id": "node-b"}, {}]}
            ),
            {"node-a", "node-b"},
        )

        # Task JSON parser handles mixed success/failed stdout lines.
        recs = harness._parse_computesdk_task_records(
            '  [mabox] Task 1/2: success {"latencyMs": 32, "seqWriteRawMBps": 1717.2}\n'
            '  [mabox] Task 2/2: failed {"latencyMs": 5000}\n'
        )
        self.assertEqual(len(recs), 2)
        self.assertEqual(recs[0]["status"], "success")
        self.assertEqual(recs[0]["latencyMs"], 32)
        self.assertEqual(recs[1]["status"], "error")

    def test_failed_lines_without_json_are_recorded_not_dropped(self) -> None:
        # Real runner output for a DAX install failure: uppercase, no JSON.
        recs = harness._parse_computesdk_task_records(
            "  [mabox] Task 1/2: FAILED \u2014 dax_failed: install phase failed (exit code 1)\n"
            "  [mabox] Task 2/2: FAILED \u2014 dax_failed: install phase failed (exit code 1)\n"
        )
        self.assertEqual([r["status"] for r in recs], ["error", "error"])
        self.assertIn("install phase failed", recs[0]["data"]["error"])
        # A malformed success line is still skipped (no fabricated success).
        self.assertEqual(
            harness._parse_computesdk_task_records("  [mabox] Task 1/1: success not-json\n"), []
        )

    def test_suite_timeout_floors(self) -> None:
        import argparse

        args = argparse.Namespace(computesdk_suite_timeout_s=240, computesdk_soak_shift_ms=30_000)
        self.assertEqual(harness._effective_suite_timeout_s("burst_tti", args), 240)
        # ci_capabilities waits out a 240 s instance deadline by design.
        self.assertEqual(harness._effective_suite_timeout_s("ci_capabilities", args), 600)
        self.assertEqual(harness._effective_suite_timeout_s("soak", args), 240)
        args.computesdk_soak_shift_ms = 600_000
        self.assertEqual(harness._effective_suite_timeout_s("soak", args), 780)
        args.computesdk_suite_timeout_s = 1800
        self.assertEqual(harness._effective_suite_timeout_s("ci_capabilities", args), 1800)


if __name__ == "__main__":
    unittest.main()
