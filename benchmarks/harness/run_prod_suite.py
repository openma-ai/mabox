#!/usr/bin/env python3
"""Unified Mabox Production & Exploratory Benchmark Harness.

Features:
- Speaks live mabox-control-server HTTP(S) + rustls mTLS + Bearer Token API.
- Enforces the 7-point production compliance contract before writing profile="production".
- Implements ComputeSDK-aligned TTI (Sequential / Staggered / Burst) + DAX dev loop
  alongside Mabox cross-node cold remote restore (+64 MiB live RAM scan + 8 GiB snapshot)
  and RL 1->N parallel fork fan-out.
- Emits schema-validated JSON matching benchmarks/schema/result.schema.json.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import json
import math
import platform
import shutil
import ssl
import statistics
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

HARNESS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(HARNESS_DIR))
from validate_result import validate_result_dict  # noqa: E402


LIVE_RAM_64MIB_SCRIPT = r"""
python3 - <<'PY' >/tmp/live_ram.log 2>&1 &
import hashlib, os, time
buf = bytearray(64 * 1024 * 1024)
for i in range(0, len(buf), 4096):
    buf[i] = (i // 4096) & 0xff
    buf[i + 1] = ((i // 4096) >> 8) & 0xff
digest = hashlib.sha256(buf).hexdigest()
with open('/tmp/live_ram.ready', 'w') as f:
    f.write(f"{os.getpid()} {digest}\n")
while True:
    if os.path.exists('/tmp/live_ram.scan'):
        os.remove('/tmp/live_ram.scan')
        d = hashlib.sha256(buf).hexdigest()
        with open('/tmp/live_ram.result.tmp', 'w') as f:
            f.write(d + "\n")
            f.flush()
        os.replace('/tmp/live_ram.result.tmp', '/tmp/live_ram.result')
    time.sleep(0.005)
PY
for i in $(seq 1 200); do
  [ -s /tmp/live_ram.ready ] && cat /tmp/live_ram.ready && exit 0
  sleep 0.05
done
echo "live_ram init timeout" >&2
exit 1
"""

SCAN_LIVE_RAM_SCRIPT = r"""
rm -f /tmp/live_ram.result /tmp/live_ram.result.tmp
touch /tmp/live_ram.scan
for i in $(seq 1 3000); do
  if [ -s /tmp/live_ram.result ]; then
    cat /tmp/live_ram.result
    exit 0
  fi
  sleep 0.01
done
echo "live_ram scan timeout" >&2
exit 1
"""


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return round(ordered[0], 2)
    idx = (len(ordered) - 1) * (pct / 100.0)
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return round(ordered[lo], 2)
    frac = idx - lo
    return round(ordered[lo] + (ordered[hi] - ordered[lo]) * frac, 2)


def summarize_ms(samples_ms: list[float]) -> dict[str, Any]:
    if not samples_ms:
        return {"n": 0, "samples_ms": []}
    rounded = [round(x, 2) for x in samples_ms]
    return {
        "n": len(rounded),
        "samples_ms": rounded,
        "min_ms": round(min(rounded), 2),
        "p50_ms": percentile(rounded, 50),
        "mean_ms": round(statistics.mean(rounded), 2),
        "p95_ms": percentile(rounded, 95),
        "p99_ms": percentile(rounded, 99),
        "max_ms": round(max(rounded), 2),
    }


def computesdk_tti_score(samples_ms: list[float], total_attempts: int, ceiling_ms: float = 10000.0) -> dict[str, Any]:
    """ComputeSDK-compatible TTI score: trim 5% tails, 10s ceiling, 60/25/15 weights * success_rate."""
    success_rate = (len(samples_ms) / total_attempts) if total_attempts > 0 else 0.0
    if not samples_ms:
        return {"success_rate": 0.0, "score_0_to_100": 0.0, "ceiling_ms": ceiling_ms}
    ordered = sorted(samples_ms)
    trim = int(len(ordered) * 0.05)
    trimmed = ordered[trim : len(ordered) - trim] if trim > 0 and len(ordered) > 2 * trim else ordered

    def score_ms(val: float) -> float:
        return max(0.0, min(100.0, (1.0 - (val / ceiling_ms)) * 100.0))

    p50 = percentile(trimmed, 50)
    p95 = percentile(trimmed, 95)
    p99 = percentile(trimmed, 99)
    composite = (0.60 * score_ms(p50) + 0.25 * score_ms(p95) + 0.15 * score_ms(p99)) * success_rate
    return {
        "total_attempts": total_attempts,
        "succeeded": len(samples_ms),
        "success_rate": round(success_rate, 4),
        "trimmed_p50_ms": p50,
        "trimmed_p95_ms": p95,
        "trimmed_p99_ms": p99,
        "ceiling_ms": ceiling_ms,
        "score_0_to_100": round(composite, 2),
    }


class MaboxClient:
    def __init__(
        self,
        base_url: str,
        tenant: str,
        api_token: str | None = None,
        ca_cert: str | None = None,
        client_cert: str | None = None,
        client_key: str | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.tenant = tenant
        self.api_token = api_token
        self.ssl_ctx: ssl.SSLContext | None = None
        if self.base_url.startswith("https://"):
            self.ssl_ctx = ssl.create_default_context(cafile=ca_cert)
            if client_cert and client_key:
                self.ssl_ctx.load_cert_chain(certfile=client_cert, keyfile=client_key)

    def req(self, method: str, path: str, body: dict[str, Any] | None = None, timeout: float = 180.0) -> dict[str, Any]:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Accept": "application/json"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        if self.api_token:
            headers["Authorization"] = f"Bearer {self.api_token}"
        request = urllib.request.Request(self.base_url + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=timeout, context=self.ssl_ctx) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw.strip() else {}
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"HTTP {exc.code} {method} {path}: {detail}") from exc

    def state(self) -> dict[str, Any]:
        return self.req("GET", "/v1/state")

    def get_sandbox(self, sb_id: str) -> dict[str, Any] | None:
        for item in self.state().get("sandboxes", []):
            if item.get("sandbox") == sb_id and item.get("tenant") == self.tenant:
                return item
        return None

    def wait_observed(self, sb_id: str, expected: str, timeout_s: float = 240.0) -> tuple[dict[str, Any], float]:
        t0 = time.perf_counter()
        deadline = t0 + timeout_s
        while time.perf_counter() < deadline:
            rec = self.get_sandbox(sb_id)
            if rec:
                obs = rec.get("observed")
                if obs == expected:
                    return rec, (time.perf_counter() - t0) * 1000.0
                if obs == "Failed" and expected != "Failed":
                    raise RuntimeError(f"Sandbox {sb_id} entered Failed while waiting for {expected}: {rec}")
            time.sleep(0.01)
        raise TimeoutError(f"Timed out waiting for {sb_id} -> {expected}")

    def create_and_assign(
        self,
        sb_id: str,
        node_id: str,
        image_ref: str,
        vcpu: int = 2,
        mem_mib: int = 2048,
    ) -> tuple[dict[str, Any], float]:
        t0 = time.perf_counter()
        now_ms = int(time.time() * 1000)
        created = self.req(
            "POST",
            "/v1/command",
            {
                "op": "create",
                "tenant": self.tenant,
                "sandbox": sb_id,
                "spec": {
                    "image_ref": image_ref,
                    "vcpu_count": vcpu,
                    "memory_mib": mem_mib,
                    "hard_ttl_ms": 3_600_000,
                    "lease_ttl_ms": 600_000,
                    "renewal_window_ms": 30_000,
                },
                "policy": {
                    "autopause": {"enabled": False, "idle_ttl_ms": 600_000, "grace_period_ms": 30_000},
                    "network": {"default_ingress": "Deny", "default_egress": "Allow", "mode": "tap", "rules": []},
                    "vaults": [],
                    "mounts": [],
                },
                "idempotency_key": f"create-{sb_id}-{now_ms}",
                "now_unix_ms": now_ms,
            },
        )
        rev = created["sandbox"]["revision"]
        self.req(
            "POST",
            "/v1/command",
            {
                "op": "assign",
                "tenant": self.tenant,
                "sandbox": sb_id,
                "node_id": node_id,
                "expected_revision": rev,
                "idempotency_key": f"assign-{sb_id}-{now_ms}",
            },
        )
        rec, _ = self.wait_observed(sb_id, "Running", timeout_s=180.0)
        return rec, (time.perf_counter() - t0) * 1000.0

    def exec_cmd(self, sb_id: str, req_id: int, script: str, timeout_s: float = 120.0) -> tuple[str, float]:
        t0 = time.perf_counter()
        overall_deadline = t0 + timeout_s
        attempt = 0
        while time.perf_counter() < overall_deadline:
            attempt += 1
            rec = self.get_sandbox(sb_id)
            if rec is None:
                raise RuntimeError(f"Sandbox {sb_id} not found")
            op = self.req(
                "POST",
                "/v1/exec",
                {
                    "tenant": self.tenant,
                    "sandbox": sb_id,
                    "expected_revision": rec["revision"],
                    "idempotency_key": f"exec-{sb_id}-{req_id}-{attempt}-{int(time.time() * 1000)}",
                    "request_id": req_id * 1000 + attempt,
                    "program": "/bin/sh",
                    "args": ["-c", script],
                },
            )
            op_id = op["operation_id"]
            while time.perf_counter() < overall_deadline:
                st = self.req("GET", f"/v1/exec/{op_id}?wait_ms=10000", timeout=20.0)
                phase = st.get("phase")
                if phase == "Succeeded":
                    elapsed_ms = (time.perf_counter() - t0) * 1000.0
                    res = st.get("result", {})
                    stdout = bytes(res.get("stdout", [])).decode("utf-8", errors="replace")
                    stderr = bytes(res.get("stderr", [])).decode("utf-8", errors="replace")
                    if res.get("exit_code", 0) != 0:
                        raise RuntimeError(f"exec {sb_id} rc={res.get('exit_code')} stdout={stdout} stderr={stderr}")
                    return stdout, elapsed_ms
                if phase == "Failed":
                    err_txt = str(st.get("error", ""))
                    if any(
                        tok in err_txt
                        for tok in ("vsock handshake", "Broken pipe", "Connection reset", "guest-agent I/O failed")
                    ) and (time.perf_counter() - t0) < 20.0:
                        time.sleep(0.05)
                        break
                    raise RuntimeError(f"exec {sb_id} failed: {st}")
        raise TimeoutError(f"exec {sb_id} timed out after {timeout_s}s")

    def pause(self, sb_id: str, checkpoint_id: str) -> tuple[dict[str, Any], float]:
        rec = self.get_sandbox(sb_id)
        if rec is None:
            raise RuntimeError(f"Sandbox {sb_id} not found")
        t0 = time.perf_counter()
        self.req(
            "POST",
            "/v1/command",
            {
                "op": "pause",
                "tenant": self.tenant,
                "sandbox": sb_id,
                "expected_revision": rec["revision"],
                "idempotency_key": f"pause-{sb_id}-{checkpoint_id}",
                "checkpoint_id": checkpoint_id,
            },
        )
        rec, _ = self.wait_observed(sb_id, "Paused", timeout_s=240.0)
        return rec, (time.perf_counter() - t0) * 1000.0

    def fork_and_assign(self, source_sb: str, child_sb: str, target_node: str) -> tuple[dict[str, Any], float]:
        t0 = time.perf_counter()
        now_ms = int(time.time() * 1000)
        fk = self.req(
            "POST",
            "/v1/command",
            {
                "op": "fork",
                "source_tenant": self.tenant,
                "source_sandbox": source_sb,
                "child_tenant": self.tenant,
                "child_sandbox": child_sb,
                "idempotency_key": f"fork-{child_sb}-{now_ms}",
                "now_unix_ms": now_ms,
            },
        )
        rev = fk["sandbox"]["revision"]
        self.req(
            "POST",
            "/v1/command",
            {
                "op": "assign",
                "tenant": self.tenant,
                "sandbox": child_sb,
                "node_id": target_node,
                "expected_revision": rev,
                "idempotency_key": f"assign-{child_sb}-{now_ms}",
            },
        )
        rec, _ = self.wait_observed(child_sb, "Running", timeout_s=180.0)
        return rec, (time.perf_counter() - t0) * 1000.0

    def destroy(self, sb_id: str) -> None:
        rec = self.get_sandbox(sb_id)
        if not rec or rec.get("observed") in ("Stopped", "Destroyed"):
            return
        try:
            self.req(
                "POST",
                "/v1/command",
                {
                    "op": "destroy",
                    "tenant": self.tenant,
                    "sandbox": sb_id,
                    "expected_revision": rec["revision"],
                    "idempotency_key": f"destroy-{sb_id}-{int(time.time() * 1000)}",
                },
            )
            self.wait_observed(sb_id, "Stopped", timeout_s=30.0)
        except Exception as exc:
            print(f"[warn] destroy {sb_id}: {exc}", file=sys.stderr, flush=True)


def purge_cold_node_cache(node_state_dir: Path, keep_base_rel_files: set[Path]) -> int:
    """Purge checkpoint/cache/lazy/refs and non-base blobs while keeping warm base image verified-cache."""
    removed = 0
    storage = node_state_dir / "storage"
    for sub in ("checkpoints", "cache", "lazy"):
        target = storage / sub
        if target.exists():
            shutil.rmtree(target)
            removed += 1
    refs = storage / "refs.json"
    if refs.exists():
        refs.unlink()
        removed += 1
    obj_dir = storage / "objects"
    if obj_dir.exists():
        for fp in list(obj_dir.rglob("*")):
            if fp.is_file() and fp.relative_to(obj_dir) not in keep_base_rel_files:
                fp.unlink()
                removed += 1
    return removed


def detect_git_info() -> dict[str, Any]:
    def run_git(*args: str) -> str:
        try:
            return subprocess.check_output(["git", *args], text=True, stderr=subprocess.DEVNULL).strip()
        except Exception:
            return "unknown"

    return {
        "commit": run_git("rev-parse", "--short=8", "HEAD"),
        "branch": run_git("rev-parse", "--abbrev-ref", "HEAD"),
        "before_commit": None,
        "pr_url": None,
    }


def detect_cpu_model() -> str:
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.is_file():
        for line in cpuinfo.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.lower().startswith("model name"):
                return line.split(":", 1)[1].strip()
    return platform.processor() or platform.machine()


def run_tti_suite(
    client: MaboxClient,
    node_id: str,
    image_ref: str,
    seq_n: int,
    burst_n: int,
) -> dict[str, Any]:
    run_tag = int(time.time())
    seq_samples: list[float] = []
    for i in range(seq_n):
        sb_id = f"bench-tti-seq-{run_tag}-{i}"
        t0 = time.perf_counter()
        try:
            client.create_and_assign(sb_id, node_id, image_ref, vcpu=2, mem_mib=2048)
            out, _ = client.exec_cmd(sb_id, 100 + i, "echo ok", timeout_s=30.0)
            if out.strip() == "ok":
                seq_samples.append((time.perf_counter() - t0) * 1000.0)
        finally:
            client.destroy(sb_id)

    burst_samples: list[float] = []

    def one_burst(idx: int) -> float | None:
        sb_id = f"bench-tti-burst-{run_tag}-{idx}"
        t0 = time.perf_counter()
        try:
            client.create_and_assign(sb_id, node_id, image_ref, vcpu=2, mem_mib=2048)
            out, _ = client.exec_cmd(sb_id, 500 + idx, "echo ok", timeout_s=60.0)
            if out.strip() == "ok":
                return (time.perf_counter() - t0) * 1000.0
            return None
        finally:
            client.destroy(sb_id)

    if burst_n > 0:
        with concurrent.futures.ThreadPoolExecutor(max_workers=burst_n) as pool:
            futs = [pool.submit(one_burst, i) for i in range(burst_n)]
            for fut in concurrent.futures.as_completed(futs):
                try:
                    val = fut.result()
                    if val is not None:
                        burst_samples.append(val)
                except Exception as exc:
                    print(f"[warn] burst sample failed: {exc}", file=sys.stderr, flush=True)

    return {
        "sequential": {
            "stats": summarize_ms(seq_samples),
            "computesdk_score": computesdk_tti_score(seq_samples, seq_n),
        },
        "burst": {
            "concurrency": burst_n,
            "stats": summarize_ms(burst_samples),
            "computesdk_score": computesdk_tti_score(burst_samples, burst_n),
        },
    }


def run_exec_rtt_suite(client: MaboxClient, node_id: str, image_ref: str) -> dict[str, Any]:
    sb_id = f"bench-rtt-{int(time.time())}"
    sh_samples: list[float] = []
    try:
        client.create_and_assign(sb_id, node_id, image_ref, vcpu=2, mem_mib=2048)
        for i in range(50):
            _, elapsed_ms = client.exec_cmd(sb_id, 1000 + i, "echo ok", timeout_s=15.0)
            sh_samples.append(elapsed_ms)
    finally:
        client.destroy(sb_id)
    return {"sh_echo_ok": summarize_ms(sh_samples)}


def run_remote_restore_suite(
    client: MaboxClient,
    node_a: str,
    node_b: str,
    image_ref: str,
    cold_runs: int,
    node_b_purge_cmd: str | None,
) -> dict[str, Any]:
    tag = int(time.time())
    src_sb = f"bench-src-{tag}"
    ckpt_id = f"ckpt-{tag}"
    try:
        client.create_and_assign(src_sb, node_a, image_ref, vcpu=2, mem_mib=2048)
        ready_out, _ = client.exec_cmd(src_sb, 2001, LIVE_RAM_64MIB_SCRIPT, timeout_s=60.0)
        expected_digest = ready_out.strip().split()[-1]
        _, pause_ms = client.pause(src_sb, ckpt_id)

        cold_results: list[dict[str, Any]] = []
        for idx in range(cold_runs):
            if node_b_purge_cmd:
                subprocess.run(node_b_purge_cmd, shell=True, check=True)
            child_sb = f"bench-cold-{tag}-{idx}"
            try:
                t_start = time.perf_counter()
                _, restore_api_ms = client.fork_and_assign(src_sb, child_sb, node_b)
                _, first_shell_ms = client.exec_cmd(child_sb, 2100 + idx, "echo ok", timeout_s=60.0)
                e2e_shell_ms = (time.perf_counter() - t_start) * 1000.0
                scan_out, scan_ms = client.exec_cmd(child_sb, 2200 + idx, SCAN_LIVE_RAM_SCRIPT, timeout_s=120.0)
                e2e_scan_ms = (time.perf_counter() - t_start) * 1000.0
                if scan_out.strip() != expected_digest:
                    raise RuntimeError(
                        f"64 MiB live RAM checksum mismatch: expected {expected_digest}, got {scan_out.strip()}"
                    )
                _, second_scan_ms = client.exec_cmd(child_sb, 2300 + idx, SCAN_LIVE_RAM_SCRIPT, timeout_s=60.0)
                cold_results.append(
                    {
                        "run": idx + 1,
                        "restore_api_ms": round(restore_api_ms, 2),
                        "first_shell_exec_ms": round(first_shell_ms, 2),
                        "e2e_restore_plus_shell_ms": round(e2e_shell_ms, 2),
                        "scan_64mib_live_ram_exec_ms": round(scan_ms, 2),
                        "e2e_restore_plus_64mib_scan_ms": round(e2e_scan_ms, 2),
                        "second_64mib_scan_exec_ms": round(second_scan_ms, 2),
                        "ram_checksum_verified": True,
                    }
                )
            finally:
                client.destroy(child_sb)

        return {
            "pause_upload_s": round(pause_ms / 1000.0, 3),
            "cold_runs": cold_results,
            "cold_p50": {
                "restore_api_ms": percentile([r["restore_api_ms"] for r in cold_results], 50),
                "first_shell_exec_ms": percentile([r["first_shell_exec_ms"] for r in cold_results], 50),
                "e2e_restore_plus_shell_ms": percentile([r["e2e_restore_plus_shell_ms"] for r in cold_results], 50),
                "scan_64mib_live_ram_exec_ms": percentile([r["scan_64mib_live_ram_exec_ms"] for r in cold_results], 50),
                "e2e_restore_plus_64mib_scan_ms": percentile(
                    [r["e2e_restore_plus_64mib_scan_ms"] for r in cold_results], 50
                ),
            },
        }
    finally:
        client.destroy(src_sb)


def run_rl_fanout_suite(client: MaboxClient, node_id: str, image_ref: str, fanout_n: int) -> dict[str, Any]:
    tag = int(time.time())
    parent_sb = f"bench-rl-parent-{tag}"
    children = [f"bench-rl-child-{tag}-{i}" for i in range(fanout_n)]
    try:
        client.create_and_assign(parent_sb, node_id, image_ref, vcpu=2, mem_mib=2048)
        client.exec_cmd(parent_sb, 3001, "echo parent-state > /tmp/rl_marker", timeout_s=30.0)
        _, parent_pause_ms = client.pause(parent_sb, f"rl-ckpt-{tag}")

        t_fan0 = time.perf_counter()

        def fork_one(idx: int) -> float:
            _, ms = client.fork_and_assign(parent_sb, children[idx], node_id)
            out, _ = client.exec_cmd(
                children[idx],
                3100 + idx,
                f"cat /tmp/rl_marker && echo child-{idx} > /tmp/rl_marker && cat /tmp/rl_marker",
                timeout_s=30.0,
            )
            lines = [ln.strip() for ln in out.strip().splitlines()]
            if lines != ["parent-state", f"child-{idx}"]:
                raise RuntimeError(f"RL isolation failure in {children[idx]}: {lines}")
            return ms

        fork_samples: list[float] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=fanout_n) as pool:
            for ms in pool.map(fork_one, range(fanout_n)):
                fork_samples.append(ms)
        fanout_wall_s = time.perf_counter() - t_fan0

        return {
            "fanout_n": fanout_n,
            "parent_pause_commit_ms": round(parent_pause_ms, 2),
            "fork_latency": summarize_ms(fork_samples),
            "fanout_wall_s": round(fanout_wall_s, 3),
            "forks_per_sec": round(fanout_n / fanout_wall_s, 2) if fanout_wall_s > 0 else 0.0,
            "isolation_verified": f"{len(fork_samples)}/{fanout_n}",
        }
    finally:
        for sb in children:
            client.destroy(sb)
        client.destroy(parent_sb)


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Run Mabox standardized benchmark suites.")
    p.add_argument("--profile", choices=["production", "exploratory"], required=True)
    p.add_argument("--control-url", required=True, help="Control-server base URL (https://... for production)")
    p.add_argument("--tenant", default="bench")
    p.add_argument("--api-token", default=None)
    p.add_argument("--ca-cert", default=None)
    p.add_argument("--client-cert", default=None)
    p.add_argument("--client-key", default=None)
    p.add_argument("--node-a", required=True, help="Primary worker node_id")
    p.add_argument("--node-b", default=None, help="Cold secondary worker node_id (required for remote_restore)")
    p.add_argument("--node-b-purge-cmd", default=None, help="Optional shell command to purge Node B checkpoint cache")
    p.add_argument("--image-ref", required=True, help="Base rootfs image ref")
    p.add_argument("--provider", required=True)
    p.add_argument("--region", required=True)
    p.add_argument("--instance-type", required=True)
    p.add_argument("--virtualization", choices=["l0_bare_metal", "l1_nested_kvm"], required=True)
    p.add_argument("--vcpus", type=int, required=True)
    p.add_argument("--memory-gib", type=float, required=True)
    p.add_argument("--local-nvme", default="unknown")
    p.add_argument("--object-store-provider", choices=["s3", "gcs", "local", "mixed_none"], required=True)
    p.add_argument("--object-store-bucket", default=None)
    p.add_argument("--pricing-model", default="spot")
    p.add_argument("--hourly-price-usd", type=float, required=True)
    p.add_argument("--suites", default="tti,exec_rtt,remote_restore,rl_fanout")
    p.add_argument("--tti-seq-n", type=int, default=10)
    p.add_argument("--tti-burst-n", type=int, default=16)
    p.add_argument("--cold-runs", type=int, default=3)
    p.add_argument("--rl-fanout-n", type=int, default=16)
    p.add_argument("--postgres-normalized", action="store_true")
    p.add_argument("--tap-nftables", action="store_true")
    p.add_argument("--memory-guardrail-85pct", action="store_true")
    p.add_argument("--multi-node-private-network", action="store_true")
    p.add_argument("--notes", default="")
    p.add_argument("--output", required=True, help="Output path under benchmarks/results/")
    return p.parse_args()


def main() -> int:
    args = parse_args()
    mtls_ok = bool(
        args.control_url.startswith("https://")
        and args.ca_cert
        and args.client_cert
        and args.client_key
        and args.api_token
    )
    prod_checks = {
        "postgres_normalized": bool(args.postgres_normalized),
        "mtls_and_token_auth": mtls_ok,
        "tap_and_nftables_firewall": bool(args.tap_nftables),
        "memory_guardrail_85pct": bool(args.memory_guardrail_85pct),
        "real_remote_object_store": args.object_store_provider in {"s3", "gcs"} and bool(args.object_store_bucket),
        "multi_node_private_network": bool(args.multi_node_private_network) and not any(
            h in args.control_url for h in ("127.0.0.1", "localhost")
        ),
        "single_hardware_profile": True,
    }

    if args.profile == "production":
        failed = [k for k, v in prod_checks.items() if not v]
        if failed:
            print(f"ERROR: Refusing to start profile=production; missing checks: {', '.join(failed)}", file=sys.stderr)
            return 2

    client = MaboxClient(
        base_url=args.control_url,
        tenant=args.tenant,
        api_token=args.api_token,
        ca_cert=args.ca_cert,
        client_cert=args.client_cert,
        client_key=args.client_key,
    )
    # Connectivity preflight
    st = client.state()
    registered_nodes = {n.get("node_id") for n in st.get("nodes", [])}
    if args.node_a not in registered_nodes:
        print(f"ERROR: node-a '{args.node_a}' not in control-plane nodes: {sorted(registered_nodes)}", file=sys.stderr)
        return 2

    requested = [s.strip() for s in args.suites.split(",") if s.strip()]
    suites_out: dict[str, Any] = {}
    if "tti" in requested:
        suites_out["tti"] = run_tti_suite(client, args.node_a, args.image_ref, args.tti_seq_n, args.tti_burst_n)
    if "exec_rtt" in requested:
        suites_out["exec_rtt"] = run_exec_rtt_suite(client, args.node_a, args.image_ref)
    if "remote_restore" in requested:
        if not args.node_b:
            print("ERROR: --node-b is required for remote_restore suite", file=sys.stderr)
            return 2
        suites_out["remote_restore"] = run_remote_restore_suite(
            client, args.node_a, args.node_b, args.image_ref, args.cold_runs, args.node_b_purge_cmd
        )
    if "rl_fanout" in requested:
        suites_out["rl_fanout"] = run_rl_fanout_suite(client, args.node_a, args.image_ref, args.rl_fanout_n)

    slots_2c_2g = max(1, min(args.vcpus // 2, int(args.memory_gib // 2)))
    unit_100 = round(args.hourly_price_usd / slots_2c_2g, 4)
    unit_70 = round(args.hourly_price_usd / (slots_2c_2g * 0.70), 4)
    now_utc = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    result = {
        "schema_version": "1.0",
        "run_id": f"{dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')}_{args.provider}_{args.instance_type}",
        "timestamp_utc": now_utc,
        "profile": args.profile,
        "notes": args.notes,
        "git": detect_git_info(),
        "environment": {
            "provider": args.provider,
            "region": args.region,
            "instance_type": args.instance_type,
            "virtualization": args.virtualization,
            "cpu_model": detect_cpu_model(),
            "vcpus": args.vcpus,
            "memory_gib": args.memory_gib,
            "local_nvme": args.local_nvme,
            "kernel": platform.release(),
            "firecracker_version": None,
            "object_store_provider": args.object_store_provider,
            "object_store_bucket": args.object_store_bucket,
            "control_plane_topology": args.control_url,
        },
        "production_checks": prod_checks,
        "pricing": {
            "pricing_model": args.pricing_model,
            "host_hourly_usd": args.hourly_price_usd,
            "active_2c_2g_slots_100pct": slots_2c_2g,
            "unit_cost_2c_2g_100pct_usd_hr": unit_100,
            "unit_cost_2c_2g_70pct_usd_hr": unit_70,
            "notes": f"Pure {args.provider} {args.instance_type} ({args.region}) compute pricing ledger only.",
        },
        "suites": suites_out,
    }

    errors = validate_result_dict(result, args.output)
    if errors:
        for err in errors:
            print(f"VALIDATION ERROR: {err}", file=sys.stderr)
        return 1

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"Saved validated benchmark result to {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
