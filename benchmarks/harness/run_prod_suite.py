#!/usr/bin/env python3
"""Unified Mabox Production & Exploratory Benchmark Harness.

Features:
- Speaks live Mabox public HTTPS Edge + Control Plane front-door (or internal CN-mTLS :8443)
  using O(1) `op: "get"` lookups and zero-DB Edge Data Plane (`/_mabox/agent/{id}/*`).
- Enforces the 7-point production compliance contract AND external US public-internet
  vantage preflight (rejecting private/loopback targets and >80ms trans-Pacific laptop links).
- Measures true **first-exec TTI** everywhere (never `InstanceStart` / `observed == Running`).
- Waits for explicit remote S3/GCS durability (`wait_checkpoint_durable`) before cold
  cross-node UFFD restores.
- Emits schema-validated JSON matching benchmarks/schema/result.schema.json.
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import datetime as dt
import ipaddress
import json
import math
import platform
import shutil
import socket
import ssl
import statistics
import subprocess
import sys
import time
import urllib.error
import urllib.parse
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


def preflight_public_vantage(
    url: str,
    *,
    client_network_origin: str,
    ca_cert: str | None = None,
    client_cert: str | None = None,
    client_key: str | None = None,
    max_rtt_ms: float = 80.0,
    allow_high_rtt: bool = False,
) -> dict[str, Any]:
    """Verify target DNS visibility and measure real HTTPS /readyz RTT from this client vantage."""
    parsed = urllib.parse.urlparse(url.rstrip("/"))
    if not parsed.hostname:
        raise RuntimeError(f"Invalid target URL: {url}")

    if client_network_origin == "public_internet" and parsed.scheme != "https":
        raise RuntimeError(
            f"Refusing client_network_origin='public_internet' with non-HTTPS URL: {url}"
        )

    addrs = sorted(
        {info[4][0] for info in socket.getaddrinfo(parsed.hostname, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)}
    )
    if client_network_origin == "public_internet":
        for addr in addrs:
            ip = ipaddress.ip_address(addr)
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
                raise RuntimeError(
                    f"FAIL-CLOSED: target '{parsed.hostname}' resolved to non-public address {addr}. "
                    "Public-internet benchmarks MUST hit a public HTTPS/TLS Edge Proxy outside the VPC "
                    "(pass --client-network-origin vpc_internal only for exploratory internal profiling)."
                )

    ssl_ctx: ssl.SSLContext | None = None
    if parsed.scheme == "https":
        ssl_ctx = ssl.create_default_context(cafile=ca_cert)
        if client_cert and client_key:
            ssl_ctx.load_cert_chain(certfile=client_cert, keyfile=client_key)

    samples: list[float] = []
    ready_url = f"{url.rstrip('/')}/readyz"
    for _ in range(5):
        t0 = time.perf_counter()
        req = urllib.request.Request(ready_url, method="GET")
        with urllib.request.urlopen(req, timeout=15.0, context=ssl_ctx) as resp:
            resp.read()
            if resp.status != 200:
                raise RuntimeError(f"Preflight {ready_url} returned HTTP {resp.status}")
        samples.append((time.perf_counter() - t0) * 1000.0)

    median_rtt_ms = round(statistics.median(samples), 2)
    if (
        client_network_origin == "public_internet"
        and not allow_high_rtt
        and median_rtt_ms > max_rtt_ms
    ):
        raise RuntimeError(
            f"FAIL-CLOSED: median public HTTPS RTT to {ready_url} is {median_rtt_ms:.2f}ms "
            f"(exceeds --max-client-rtt-ms={max_rtt_ms:.1f}ms). "
            "Do NOT benchmark from an overseas/residential laptop — run from an external US cloud VM "
            "(matching ComputeSDK Ashburn VA / StarSling Azure US runners), or pass --allow-high-rtt explicitly."
        )

    return {
        "resolved_ips": addrs,
        "readyz_rtt_samples_ms": [round(x, 2) for x in samples],
        "public_https_rtt_ms": median_rtt_ms,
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
        edge_url: str | None = None,
        disable_edge: bool = False,
        profile_name: str | None = "default",
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.tenant = tenant
        self.api_token = api_token
        self.profile_name = profile_name.strip() if profile_name and profile_name.strip() else None

        parsed = urllib.parse.urlparse(self.base_url)
        if edge_url:
            self.edge_url: str | None = edge_url.rstrip("/")
        elif not disable_edge and parsed.scheme == "https" and parsed.port != 8443:
            # Unified public Caddy :443 front-door serves both /v1/* and /_mabox/*
            self.edge_url = self.base_url
        else:
            self.edge_url = None

        self.ssl_ctx: ssl.SSLContext | None = None
        if self.base_url.startswith("https://") or (self.edge_url and self.edge_url.startswith("https://")):
            self.ssl_ctx = ssl.create_default_context(cafile=ca_cert)
            if client_cert and client_key:
                self.ssl_ctx.load_cert_chain(certfile=client_cert, keyfile=client_key)

    def _raw_req(
        self,
        origin: str,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        timeout: float = 180.0,
    ) -> dict[str, Any]:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Accept": "application/json"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        if self.api_token:
            headers["Authorization"] = f"Bearer {self.api_token}"
        request = urllib.request.Request(origin + path, data=data, headers=headers, method=method)
        ctx = self.ssl_ctx if origin.startswith("https://") else None
        try:
            with urllib.request.urlopen(request, timeout=timeout, context=ctx) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw.strip() else {}
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            err = RuntimeError(f"HTTP {exc.code} {method} {path}: {detail}")
            setattr(err, "status_code", exc.code)
            raise err from exc

    def req(self, method: str, path: str, body: dict[str, Any] | None = None, timeout: float = 180.0) -> dict[str, Any]:
        return self._raw_req(self.base_url, method, path, body=body, timeout=timeout)

    def edge_req(
        self, method: str, path: str, body: dict[str, Any] | None = None, timeout: float = 180.0
    ) -> dict[str, Any]:
        if not self.edge_url:
            raise RuntimeError("Edge proxy URL is not configured")
        return self._raw_req(self.edge_url, method, path, body=body, timeout=timeout)

    def state(self) -> dict[str, Any]:
        return self.req("GET", "/v1/state")

    def get_sandbox(self, sb_id: str) -> dict[str, Any] | None:
        """O(1) single-sandbox lookup via POST /v1/command {op: 'get'}."""
        try:
            return self.req("POST", "/v1/command", {"op": "get", "tenant": self.tenant, "sandbox": sb_id})
        except RuntimeError as exc:
            if getattr(exc, "status_code", None) == 404 or "HTTP 404" in str(exc):
                return None
            raise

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
            time.sleep(0.015)
        raise TimeoutError(f"Timed out waiting for {sb_id} -> {expected}")

    def wait_checkpoint_durable(self, sb_id: str, checkpoint_id: str, timeout_s: float = 240.0) -> float:
        """Wait until async remote object-store upload confirms `Durable` state."""
        t0 = time.perf_counter()
        deadline = t0 + timeout_s
        qs = urllib.parse.urlencode({"tenant": self.tenant})
        path = f"/v1/sandboxes/{urllib.parse.quote(sb_id, safe='')}/checkpoints/{urllib.parse.quote(checkpoint_id, safe='')}?{qs}"
        while time.perf_counter() < deadline:
            try:
                rec = self.req("GET", path, timeout=30.0)
                rs = rec.get("remote_state")
                # `CheckpointRecord::remote_state` omits when Durable (skip_serializing_if = is_durable)
                if rs is None or (isinstance(rs, dict) and rs.get("state") == "durable"):
                    return (time.perf_counter() - t0) * 1000.0
                if isinstance(rs, dict) and rs.get("state") == "failed":
                    raise RuntimeError(
                        f"Checkpoint {checkpoint_id} remote upload failed: {rs.get('reason', 'unknown')}"
                    )
                if isinstance(rs, dict) and rs.get("state") == "local_only":
                    raise RuntimeError(f"Checkpoint {checkpoint_id} is local_only (not remote durable)")
            except RuntimeError as exc:
                if getattr(exc, "status_code", None) != 404:
                    raise
            time.sleep(0.05)
        raise TimeoutError(f"Timed out waiting for checkpoint {checkpoint_id} on {sb_id} to reach remote Durable")

    def create_and_assign(
        self,
        sb_id: str,
        node_id: str | None,
        image_ref: str,
        vcpu: int = 2,
        mem_mib: int = 2048,
        profile_name: str | None = None,
        use_default_profile: bool = True,
    ) -> tuple[dict[str, Any], float]:
        t0 = time.perf_counter()
        now_ms = int(time.time() * 1000)
        payload: dict[str, Any] = {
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
        }
        chosen_profile = profile_name if profile_name is not None else (
            self.profile_name if (use_default_profile and vcpu == 2 and mem_mib == 2048) else None
        )
        if chosen_profile:
            payload["profile"] = chosen_profile

        created = self.req("POST", "/v1/command", payload)
        if node_id:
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

    def exec_full(
        self, sb_id: str, req_id: int, script: str, timeout_s: float = 120.0
    ) -> tuple[int, str, str, float]:
        """Run a shell command via Zero-DB Edge Proxy when configured, else /v1/exec."""
        t0 = time.perf_counter()
        overall_deadline = t0 + timeout_s
        attempt = 0

        if self.edge_url:
            path = f"/_mabox/agent/{urllib.parse.quote(sb_id, safe='')}/exec"
            while time.perf_counter() < overall_deadline:
                attempt += 1
                rem_ms = max(1000, int((overall_deadline - time.perf_counter()) * 1000))
                try:
                    res = self.edge_req(
                        "POST",
                        path,
                        {
                            "program": "/bin/sh",
                            "args": ["-c", script],
                            "timeout_ms": rem_ms,
                            "request_id": req_id * 1000 + attempt,
                        },
                        timeout=max(15.0, rem_ms / 1000.0 + 10.0),
                    )
                    if res.get("error") and int(res.get("exit_code", -1)) == -1:
                        raise RuntimeError(f"edge exec {sb_id} error: {res.get('error')}")
                    elapsed_ms = (time.perf_counter() - t0) * 1000.0
                    stdout = (
                        res["stdout_text"]
                        if isinstance(res.get("stdout_text"), str)
                        else bytes(res.get("stdout", [])).decode("utf-8", errors="replace")
                    )
                    stderr = (
                        res["stderr_text"]
                        if isinstance(res.get("stderr_text"), str)
                        else bytes(res.get("stderr", [])).decode("utf-8", errors="replace")
                    )
                    return int(res.get("exit_code", 0)), stdout, stderr, elapsed_ms
                except Exception as exc:
                    msg = str(exc)
                    transient = any(
                        tok in msg
                        for tok in (
                            "HTTP 502",
                            "HTTP 503",
                            "HTTP 504",
                            "vsock",
                            "Broken pipe",
                            "Connection reset",
                            "RemoteDisconnected",
                        )
                    )
                    if transient and (time.perf_counter() - t0) < 25.0:
                        time.sleep(0.04)
                        continue
                    raise
            raise TimeoutError(f"edge exec {sb_id} timed out after {timeout_s}s")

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
                    return int(res.get("exit_code", 0)), stdout, stderr, elapsed_ms
                if phase == "Failed":
                    err_txt = str(st.get("error", ""))
                    if any(
                        tok in err_txt
                        for tok in ("vsock handshake", "Broken pipe", "Connection reset", "guest-agent I/O failed")
                    ) and (time.perf_counter() - t0) < 25.0:
                        time.sleep(0.05)
                        break
                    raise RuntimeError(f"exec {sb_id} failed: {st}")
        raise TimeoutError(f"exec {sb_id} timed out after {timeout_s}s")

    def exec_cmd(self, sb_id: str, req_id: int, script: str, timeout_s: float = 120.0) -> tuple[str, float]:
        rc, stdout, stderr, elapsed_ms = self.exec_full(sb_id, req_id, script, timeout_s=timeout_s)
        if rc != 0:
            raise RuntimeError(f"exec {sb_id} rc={rc} stdout={stdout[:400]} stderr={stderr[:400]}")
        return stdout, elapsed_ms

    def fs_write(self, sb_id: str, path: str, content: str) -> float:
        t0 = time.perf_counter()
        if self.edge_url:
            self.edge_req(
                "POST",
                f"/_mabox/agent/{urllib.parse.quote(sb_id, safe='')}/fs/write",
                {"path": path, "content": content, "create_parents": True},
            )
            return (time.perf_counter() - t0) * 1000.0
        b64 = base64.b64encode(content.encode("utf-8")).decode("ascii")
        self.exec_cmd(
            sb_id,
            9001,
            f"mkdir -p \"$(dirname {json.dumps(path)})\" && printf '%s' '{b64}' | base64 -d > {json.dumps(path)}",
        )
        return (time.perf_counter() - t0) * 1000.0

    def fs_read(self, sb_id: str, path: str) -> tuple[str, float]:
        t0 = time.perf_counter()
        if self.edge_url:
            res = self.edge_req(
                "POST",
                f"/_mabox/agent/{urllib.parse.quote(sb_id, safe='')}/fs/read",
                {"path": path},
            )
            text = (
                res["text"]
                if isinstance(res.get("text"), str)
                else bytes(res.get("data", [])).decode("utf-8", errors="replace")
            )
            return text, (time.perf_counter() - t0) * 1000.0
        out, _ = self.exec_cmd(sb_id, 9002, f"cat {json.dumps(path)}")
        return out, (time.perf_counter() - t0) * 1000.0

    def fs_stat(self, sb_id: str, path: str) -> tuple[bool, float]:
        t0 = time.perf_counter()
        if self.edge_url:
            res = self.edge_req(
                "POST",
                f"/_mabox/agent/{urllib.parse.quote(sb_id, safe='')}/fs/stat",
                {"path": path},
            )
            return bool(res.get("exists")), (time.perf_counter() - t0) * 1000.0
        out, _ = self.exec_cmd(sb_id, 9003, f"[ -e {json.dumps(path)} ] && echo 1 || echo 0")
        return out.strip() == "1", (time.perf_counter() - t0) * 1000.0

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

    def resume(self, sb_id: str) -> tuple[dict[str, Any], float]:
        rec = self.get_sandbox(sb_id)
        if rec is None:
            raise RuntimeError(f"Sandbox {sb_id} not found")
        t0 = time.perf_counter()
        self.req(
            "POST",
            "/v1/command",
            {
                "op": "resume",
                "tenant": self.tenant,
                "sandbox": sb_id,
                "expected_revision": rec["revision"],
                "idempotency_key": f"resume-{sb_id}-{int(time.time() * 1000)}",
            },
        )
        rec, _ = self.wait_observed(sb_id, "Running", timeout_s=240.0)
        return rec, (time.perf_counter() - t0) * 1000.0

    def restore(
        self,
        sb_id: str,
        target_node: str,
        *,
        checkpoint_id: str | None = None,
        restore_mode: str | None = None,
        vcpu: int | None = None,
        mem_mib: int | None = None,
    ) -> tuple[dict[str, Any], float]:
        rec = self.get_sandbox(sb_id)
        if rec is None:
            raise RuntimeError(f"Sandbox {sb_id} not found")
        t0 = time.perf_counter()
        payload: dict[str, Any] = {
            "op": "restore",
            "tenant": self.tenant,
            "sandbox": sb_id,
            "node_id": target_node,
            "expected_revision": rec["revision"],
            "idempotency_key": f"restore-{sb_id}-{int(time.time() * 1000)}",
        }
        if checkpoint_id:
            payload["checkpoint_id"] = checkpoint_id
        if restore_mode:
            payload["restore_mode"] = restore_mode
        if vcpu is not None:
            payload["vcpu_count"] = vcpu
        if mem_mib is not None:
            payload["memory_mib"] = mem_mib
        self.req("POST", "/v1/command", payload)
        rec, _ = self.wait_observed(sb_id, "Running", timeout_s=240.0)
        return rec, (time.perf_counter() - t0) * 1000.0

    def fork_and_assign(
        self,
        source_sb: str,
        child_sb: str,
        target_node: str | None,
        *,
        checkpoint_id: str | None = None,
        restore_mode: str | None = None,
        vcpu: int | None = None,
        mem_mib: int | None = None,
    ) -> tuple[dict[str, Any], float]:
        t0 = time.perf_counter()
        now_ms = int(time.time() * 1000)
        payload: dict[str, Any] = {
            "op": "fork",
            "source_tenant": self.tenant,
            "source_sandbox": source_sb,
            "child_tenant": self.tenant,
            "child_sandbox": child_sb,
            "idempotency_key": f"fork-{child_sb}-{now_ms}",
            "now_unix_ms": now_ms,
        }
        if checkpoint_id:
            payload["checkpoint_id"] = checkpoint_id
        if restore_mode:
            payload["restore_mode"] = restore_mode
        if vcpu is not None:
            payload["vcpu_count"] = vcpu
        if mem_mib is not None:
            payload["memory_mib"] = mem_mib

        fk = self.req("POST", "/v1/command", payload)
        if target_node:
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
        rec, _ = self.wait_observed(child_sb, "Running", timeout_s=240.0)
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
        client.exec_cmd(sb_id, 999, "echo warmup", timeout_s=30.0)
        for i in range(50):
            _, elapsed_ms = client.exec_cmd(sb_id, 1000 + i, "echo ok", timeout_s=15.0)
            sh_samples.append(elapsed_ms)
    finally:
        client.destroy(sb_id)
    return {"sh_echo_ok": summarize_ms(sh_samples), "via_edge_proxy": bool(client.edge_url)}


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
        durability_wait_ms = client.wait_checkpoint_durable(src_sb, ckpt_id, timeout_s=240.0)

        cold_results: list[dict[str, Any]] = []
        for idx in range(cold_runs):
            if node_b_purge_cmd:
                subprocess.run(node_b_purge_cmd, shell=True, check=True)
            child_sb = f"bench-cold-{tag}-{idx}"
            try:
                t_start = time.perf_counter()
                _, restore_api_ms = client.fork_and_assign(src_sb, child_sb, node_b, checkpoint_id=ckpt_id)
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
            "pause_api_ms": round(pause_ms, 2),
            "remote_durability_wait_ms": round(durability_wait_ms, 2),
            "pause_upload_s": round((pause_ms + durability_wait_ms) / 1000.0, 3),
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
    """True first-exec RL 1->N parallel fork fan-out with disk isolation check."""
    tag = int(time.time())
    parent_sb = f"bench-rl-parent-{tag}"
    children = [f"bench-rl-child-{tag}-{i}" for i in range(fanout_n)]
    try:
        client.create_and_assign(parent_sb, node_id, image_ref, vcpu=2, mem_mib=2048)
        client.exec_cmd(parent_sb, 3001, "echo parent-state > /tmp/rl_marker", timeout_s=30.0)
        _, parent_pause_ms = client.pause(parent_sb, f"rl-ckpt-{tag}")

        t_fan0 = time.perf_counter()

        def fork_one(idx: int) -> float:
            t0 = time.perf_counter()
            client.fork_and_assign(parent_sb, children[idx], node_id)
            out, _ = client.exec_cmd(
                children[idx],
                3100 + idx,
                f"cat /tmp/rl_marker && echo child-{idx} > /tmp/rl_marker && cat /tmp/rl_marker",
                timeout_s=45.0,
            )
            e2e_ms = (time.perf_counter() - t0) * 1000.0
            lines = [ln.strip() for ln in out.strip().splitlines()]
            if lines != ["parent-state", f"child-{idx}"]:
                raise RuntimeError(f"RL isolation failure in {children[idx]}: {lines}")
            return e2e_ms

        fork_samples: list[float] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=fanout_n) as pool:
            for ms in pool.map(fork_one, range(fanout_n)):
                fork_samples.append(ms)
        fanout_wall_s = time.perf_counter() - t_fan0

        return {
            "fanout_n": fanout_n,
            "parent_pause_commit_ms": round(parent_pause_ms, 2),
            "fork_first_exec_tti": summarize_ms(fork_samples),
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
    p.add_argument("--control-url", required=True, help="Public HTTPS front-door (https://...) or internal control URL")
    p.add_argument("--edge-url", default=None, help="Explicit Edge Proxy URL (auto-defaults to --control-url on :443 HTTPS)")
    p.add_argument("--disable-edge", action="store_true", help="Disable Edge Proxy fast path and force PG /v1/exec")
    p.add_argument("--profile-name", default="default", help="Golden Snapshot profile name for 2C/2G creates ('' to disable)")
    p.add_argument("--tenant", default="bench")
    p.add_argument("--api-token", default=None)
    p.add_argument("--ca-cert", default=None)
    p.add_argument("--client-cert", default=None)
    p.add_argument("--client-key", default=None)
    p.add_argument("--mtls-internal", action="store_true", help="Assert internal worker/control CN-mTLS behind public TLS front-door")
    p.add_argument(
        "--client-network-origin",
        choices=["public_internet", "vpc_internal"],
        default="public_internet",
        help="Client network vantage point (default: public_internet; rejects private/loopback targets)",
    )
    p.add_argument("--client-region", default="us-east", help="External client geographic region (e.g. us-east-2, github-actions-us)")
    p.add_argument("--client-provider", default="external-us-vm", help="External client host class (e.g. aws-separate-vpc, vultr-ewr, github-actions)")
    p.add_argument("--max-client-rtt-ms", type=float, default=80.0, help="Fail-closed max median HTTPS RTT in ms for US public vantage")
    p.add_argument("--allow-high-rtt", action="store_true", help="Override --max-client-rtt-ms check explicitly")
    p.add_argument("--node-a", required=True, help="Primary worker node_id")
    p.add_argument("--node-b", default=None, help="Cold secondary worker node_id (required for remote_restore)")
    p.add_argument("--node-b-purge-cmd", default=None, help="Optional shell command to purge Node B checkpoint cache")
    p.add_argument("--image-ref", required=True, help="Base rootfs image ref")
    p.add_argument("--provider", required=True)
    p.add_argument("--region", required=True)
    p.add_argument("--instance-type", required=True)
    p.add_argument("--virtualization", choices=["l0_bare_metal", "l1_nested_kvm"], required=True)
    p.add_argument("--cpu-model", default=None, help="Target worker CPU model (defaults to local detect when omitted)")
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
    direct_mtls = bool(args.ca_cert and args.client_cert and args.client_key)
    public_tls_with_internal_mtls = bool(
        args.client_network_origin == "public_internet"
        and args.control_url.startswith("https://")
        and args.api_token
        and (args.mtls_internal or direct_mtls)
    )
    mtls_ok = bool(args.control_url.startswith("https://") and args.api_token and (direct_mtls or public_tls_with_internal_mtls))

    prod_checks = {
        "postgres_normalized": bool(args.postgres_normalized),
        "mtls_and_token_auth": mtls_ok,
        "tap_and_nftables_firewall": bool(args.tap_nftables),
        "memory_guardrail_85pct": bool(args.memory_guardrail_85pct),
        "real_remote_object_store": args.object_store_provider in {"s3", "gcs"} and bool(args.object_store_bucket),
        "multi_node_private_network": bool(args.multi_node_private_network)
        and not any(h in args.control_url for h in ("127.0.0.1", "localhost")),
        "single_hardware_profile": True,
    }

    if args.profile == "production":
        failed = [k for k, v in prod_checks.items() if not v]
        if failed:
            print(f"ERROR: Refusing to start profile=production; missing checks: {', '.join(failed)}", file=sys.stderr)
            return 2

    vantage = preflight_public_vantage(
        args.control_url,
        client_network_origin=args.client_network_origin,
        ca_cert=args.ca_cert,
        client_cert=args.client_cert,
        client_key=args.client_key,
        max_rtt_ms=args.max_client_rtt_ms,
        allow_high_rtt=args.allow_high_rtt,
    )

    client = MaboxClient(
        base_url=args.control_url,
        tenant=args.tenant,
        api_token=args.api_token,
        ca_cert=args.ca_cert,
        client_cert=args.client_cert,
        client_key=args.client_key,
        edge_url=args.edge_url,
        disable_edge=args.disable_edge,
        profile_name=args.profile_name,
    )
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
            "cpu_model": args.cpu_model or detect_cpu_model(),
            "vcpus": args.vcpus,
            "memory_gib": args.memory_gib,
            "local_nvme": args.local_nvme,
            "kernel": platform.release(),
            "firecracker_version": None,
            "object_store_provider": args.object_store_provider,
            "object_store_bucket": args.object_store_bucket,
            "control_plane_topology": args.control_url,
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
            "unit_cost_2c_2g_100pct_usd_hr": unit_100,
            "unit_cost_2c_2g_70pct_usd_hr": unit_70,
            "notes": f"Pure {args.provider} {args.instance_type} ({args.region}) compute pricing ledger only.",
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
    print(f"Saved validated benchmark result to {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
