"""End-to-end unit & integration tests for the official Mabox Python SDK (sync + asyncio)."""

from __future__ import annotations

import asyncio
import base64
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlsplit

from mabox import (
    AsyncMaboxClient,
    AsyncSandbox,
    ExecError,
    MaboxApiError,
    MaboxClient,
    Mount,
    STDIO_CH_ERROR,
    STDIO_CH_EXIT,
    STDIO_CH_STDERR,
    STDIO_CH_STDIN,
    STDIO_CH_STDIN_EOF,
    STDIO_CH_STDOUT,
    Sandbox,
    Secret,
    Template,
    allow_all_network,
    allow_hosts,
    build_policy_wire,
    deny_all_network,
    net_rule,
    normalize_command,
    tap_network,
    to_anthropic_tools,
    to_mcp_tools,
    to_openai_tools,
)


class MockState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.recorded: List[Tuple[str, str, Any]] = []
        self.sandboxes: Dict[str, Dict[str, Any]] = {}
        self.templates: Dict[str, Dict[str, Any]] = {}
        self.checkpoints: Dict[str, Dict[str, Any]] = {}
        self.api_keys: Dict[str, Dict[str, Any]] = {}
        self.fs_store: Dict[str, bytes] = {}
        self.edge_fs: Dict[str, bytes] = {}
        self.archive_store: Dict[str, bytes] = {}
        self.signals_received: List[Dict[str, Any]] = []
        self.ops: List[Dict[str, Any]] = []
        self.op_seq = 1
        self.disable_direct_fs = False


def start_mock_server(state: MockState) -> Tuple[ThreadingHTTPServer, str]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _read_body(self) -> bytes:
            length = int(self.headers.get("Content-Length", "0"))
            return self.rfile.read(length) if length > 0 else b""

        def _send_json(self, status: int, data: Any) -> None:
            raw = json.dumps(data).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)

        def _send_bytes(self, status: int, content_type: str, raw: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)

        def _send_chunked_ndjson(self, events: List[Dict[str, Any]]) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "application/x-ndjson")
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Connection", "close")
            self.end_headers()
            for ev in events:
                line = (json.dumps(ev) + "\n").encode("utf-8")
                self.wfile.write(f"{len(line):x}\r\n".encode("ascii") + line + b"\r\n")
                self.wfile.flush()
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()

        def do_GET(self) -> None:
            self._handle("GET")

        def do_POST(self) -> None:
            self._handle("POST")

        def do_PUT(self) -> None:
            self._handle("PUT")

        def do_DELETE(self) -> None:
            self._handle("DELETE")

        def _handle(self, method: str) -> None:
            parsed = urlsplit(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)
            raw_body = self._read_body()
            body_json: Any = None
            if raw_body and "json" in (self.headers.get("Content-Type") or "").lower():
                body_json = json.loads(raw_body.decode("utf-8"))

            with state.lock:
                state.recorded.append((method, self.path, body_json))

            # --- Edge data-plane routes ---
            if path.startswith("/_mabox/agent/"):
                self._handle_edge(method, path, qs, body_json, raw_body)
                return

            if method == "GET" and path == "/v1/nodes":
                self._send_json(
                    200,
                    {
                        "nodes": [
                            {
                                "id": "node-kvm-1",
                                "available_cpu": 8,
                                "available_memory_mib": 8192,
                                "schedulable": True,
                            }
                        ]
                    },
                )
                return

            if method == "GET" and path == "/v1/profiles":
                self._send_json(
                    200,
                    {"profiles": [{"name": "coding-agent", "default_vcpu_count": 2, "default_memory_mib": 1024}]},
                )
                return

            if method == "GET" and path == "/v1/audit":
                self._send_json(
                    200,
                    {
                        "events": [
                            {
                                "timestamp_unix_ms": 1_700_000_000_000,
                                "tenant": "acme",
                                "sandbox": "sb-sync",
                                "action": "sandbox.created",
                                "detail": "ok",
                            },
                            {
                                "timestamp_unix_ms": 1_700_000_000_001,
                                "tenant": "acme",
                                "sandbox": "sb-async",
                                "action": "sandbox.created",
                                "detail": "ok",
                            },
                        ]
                    },
                )
                return

            if method == "GET" and path == "/v1/edges":
                self._send_json(
                    200,
                    {
                        "edges": [
                            {
                                "edge_id": "edge-us-1",
                                "pool": "gcp-us",
                                "tunnel_addr": "10.0.0.10:9443",
                                "public_addr": "https://edge-us.mabox.dev",
                                "connected_workers": 2,
                                "last_heartbeat_unix_ms": 1_700_000_000_000,
                            }
                        ]
                    },
                )
                return

            # Paginated sandboxes
            if method == "GET" and path == "/v1/sandboxes":
                tenant = qs.get("tenant", [None])[0]
                status_filter = qs.get("status", [None])[0]
                labels_filter = qs.get("label", [])
                limit = int(qs.get("limit", ["50"])[0])
                cursor = qs.get("cursor", [None])[0]
                with state.lock:
                    items = sorted(state.sandboxes.values(), key=lambda s: (s["tenant"], s["sandbox"]))
                if tenant:
                    items = [s for s in items if s["tenant"] == tenant]
                if status_filter:
                    items = [s for s in items if s["observed"].lower() == status_filter.lower()]
                for kv in labels_filter:
                    lk, lv = kv.split("=", 1)
                    items = [
                        s
                        for s in items
                        if (s.get("policy") or {}).get("labels", {}).get(lk) == lv
                    ]
                start = int(cursor) if cursor else 0
                page = items[start : start + limit]
                next_cur = str(start + limit) if start + limit < len(items) else None
                self._send_json(200, {"sandboxes": page, "next_cursor": next_cur})
                return

            # Paginated operations
            if method == "GET" and path == "/v1/operations":
                sb_filter = qs.get("sandbox", [None])[0]
                kind_filter = qs.get("kind", [None])[0]
                limit = int(qs.get("limit", ["50"])[0])
                cursor = qs.get("cursor", [None])[0]
                with state.lock:
                    items = list(state.ops)
                if sb_filter:
                    items = [o for o in items if o["sandbox"] == sb_filter]
                if kind_filter:
                    items = [o for o in items if o["kind"].lower() == kind_filter.lower()]
                start = int(cursor) if cursor else 0
                page = items[start : start + limit]
                next_cur = str(start + limit) if start + limit < len(items) else None
                self._send_json(200, {"operations": page, "next_cursor": next_cur})
                return

            if method == "GET" and path.startswith("/v1/operation/"):
                self._send_json(200, {"operation": {"phase": "Succeeded", "error": None}})
                return

            # Exec submit, chunked NDJSON stream, and signal
            if method == "POST" and path == "/v1/exec":
                program = str(body_json["program"])
                args = list(body_json.get("args", []))
                env = dict(body_json.get("env", {}))
                sb_key = f"{body_json['tenant']}/{body_json['sandbox']}"
                with state.lock:
                    op_id = f"op-exec-{state.op_seq}"
                    state.op_seq += 1
                    sb = state.sandboxes[sb_key]
                    sb["revision"] += 1
                    state.ops.append(
                        {
                            "id": op_id,
                            "kind": "Exec",
                            "tenant": body_json["tenant"],
                            "sandbox": body_json["sandbox"],
                            "phase": "Succeeded",
                            "generation": sb["runtime_generation"],
                            "fence_token": sb["fence_token"],
                            "error": None,
                        }
                    )
                if body_json.get("wait_ms") == 0 or program in ("stream-cmd", "sleep"):
                    self._send_json(200, {"operation_id": op_id, "replayed": False, "sandbox": sb})
                    return
                if program == "fail-cmd":
                    self._send_json(
                        200,
                        {
                            "operation_id": op_id,
                            "replayed": False,
                            "sandbox": sb,
                            "phase": "Succeeded",
                            "result": {
                                "stdout": [],
                                "stderr": list(b"boom\n"),
                                "exit_code": 2,
                            },
                        },
                    )
                    return
                # Support /bin/sh fallback FS tests
                out_str = f"ran:{program}:{','.join(args)}"
                if program == "/bin/sh" and args and args[0] == "-c":
                    script = args[1]
                    target = args[3] if len(args) > 3 else ""
                    if "MABOX_FS_B64" in script:
                        with state.lock:
                            state.fs_store[target] = base64.b64decode(env["MABOX_FS_B64"])
                        out_str = ""
                    elif 'base64 "$1"' in script:
                        with state.lock:
                            out_str = base64.b64encode(state.fs_store[target]).decode("ascii")
                    elif "MISSING" in script:
                        with state.lock:
                            data = state.fs_store.get(target)
                        out_str = f"OK f {len(data)}\n" if data is not None else "MISSING\n"
                self._send_json(
                    200,
                    {
                        "operation_id": op_id,
                        "replayed": False,
                        "sandbox": sb,
                        "phase": "Succeeded",
                        "result": {
                            "stdout": list(out_str.encode("utf-8")),
                            "stderr": [],
                            "exit_code": 0,
                        },
                    },
                )
                return

            if method == "GET" and path.startswith("/v1/exec/") and path.endswith("/stream"):
                op_id = path[len("/v1/exec/") : -len("/stream")]
                self._send_chunked_ndjson(
                    [
                        {"kind": "accepted", "operation_id": op_id},
                        {"kind": "stdout", "data": list(b"chunk-one\n")},
                        {"kind": "stdout", "data": list(b"chunk-two\n")},
                        {"kind": "finished", "exit_code": 0},
                    ]
                )
                return

            if method == "POST" and path.startswith("/v1/exec/") and path.endswith("/signal"):
                op_id = path[len("/v1/exec/") : -len("/signal")]
                sig = str(body_json.get("signal", "SIGTERM"))
                with state.lock:
                    state.signals_received.append({"op_id": op_id, "signal": sig})
                self._send_json(
                    200,
                    {
                        "operation_id": op_id,
                        "signal": sig,
                        "delivered": True,
                        "pid": 1337,
                        "already_finished": False,
                    },
                )
                return

            # Control-plane direct binary FS & tar archives
            if path.startswith("/v1/sandboxes/"):
                self._handle_sandbox_subroute(method, path, qs, body_json, raw_body)
                return

            # Templates CRUD
            if path == "/v1/templates" and method == "POST":
                tid = str(body_json["template_id"])
                spec = body_json["spec"]
                rec = {
                    "tenant": body_json["tenant"],
                    "template_id": tid,
                    "alias": body_json.get("alias"),
                    "version": 1,
                    "status": "ready",
                    "base_template_id": body_json.get("base_template_id")
                    or spec.get("base_template_id"),
                    "spec": spec,
                    "rootfs_digest": "a" * 64,
                    "init_path": "/sbin/mabox-init",
                    "created_unix_ms": 1_700_000_000_000,
                    "updated_unix_ms": 1_700_000_000_000,
                }
                with state.lock:
                    state.templates[tid] = rec
                self._send_json(200, rec)
                return

            if path == "/v1/templates" and method == "GET":
                with state.lock:
                    self._send_json(200, {"templates": list(state.templates.values())})
                return

            if path.startswith("/v1/templates/"):
                rest = path[len("/v1/templates/") :]
                if rest.endswith("/prewarm"):
                    tid = rest[: -len("/prewarm")]
                    with state.lock:
                        rec = state.templates.get(tid) or next(
                            (t for t in state.templates.values() if t.get("alias") == tid), None
                        )
                    if not rec:
                        self._send_json(404, {"error": "template not found"})
                        return
                    target_nodes = (
                        2
                        if body_json and body_json.get("all_nodes")
                        else int((body_json or {}).get("target_nodes", 2))
                    )
                    warm_nodes = ["node-1", "node-2"][:target_nodes]
                    self._send_json(
                        200,
                        {
                            "tenant": rec["tenant"],
                            "template_id": rec["template_id"],
                            "pool": (body_json or {}).get("pool", "default"),
                            "primary_affinity_key": f"golden:tmpl-{rec['template_id']}:v1",
                            "target_nodes": target_nodes,
                            "desired_auto_replicas": 2,
                            "heat_launches_15m": 4,
                            "total_pool_nodes": 2,
                            "chbl_home_order": ["node-1", "node-2"],
                            "already_warm_nodes": warm_nodes if method == "GET" else [],
                            "dispatched_nodes": warm_nodes if method == "POST" else [],
                            "warm_nodes": warm_nodes,
                            "pending_nodes": [],
                            "ready": True,
                        },
                    )
                    return
                tid = rest
                with state.lock:
                    rec = state.templates.get(tid) or next(
                        (t for t in state.templates.values() if t.get("alias") == tid), None
                    )
                    if not rec:
                        self._send_json(404, {"error": "template not found"})
                        return
                    if method == "DELETE":
                        state.templates.pop(rec["template_id"], None)
                self._send_json(200, rec)
                return

            # Checkpoints CRUD
            if path == "/v1/checkpoints" and method == "GET":
                sb_filter = qs.get("sandbox", [None])[0]
                with state.lock:
                    cps = [
                        c
                        for c in state.checkpoints.values()
                        if not sb_filter or c["sandbox"] == sb_filter
                    ]
                self._send_json(200, {"checkpoints": cps})
                return

            if path.startswith("/v1/checkpoints/"):
                cp_id = path[len("/v1/checkpoints/") :]
                sb_name = qs.get("sandbox", [""])[0]
                key = f"{sb_name}/{cp_id}"
                with state.lock:
                    cp = state.checkpoints.get(key)
                    if not cp:
                        self._send_json(404, {"error": "checkpoint not found"})
                        return
                    if method == "DELETE":
                        state.checkpoints.pop(key, None)
                        self._send_json(200, {"deleted": True, "status": "deleted", "checkpoint": cp})
                        return
                self._send_json(200, cp)
                return

            # Multi-tenant API keys & Quotas
            if path == "/v1/keys" and method == "POST":
                kid = body_json.get("key_id") or "key-py-1"
                rec = {
                    "key_id": kid,
                    "tenant": body_json["tenant"],
                    "role": body_json["role"],
                    "key_prefix": "mbx_test",
                    "description": body_json.get("description", ""),
                    "created_unix_ms": 1_700_000_000_000,
                    "revoked": False,
                }
                with state.lock:
                    state.api_keys[kid] = rec
                self._send_json(200, {"key": rec, "plaintext_token": f"mbx_{kid}_secret"})
                return

            if path == "/v1/keys" and method == "GET":
                with state.lock:
                    self._send_json(200, {"keys": list(state.api_keys.values())})
                return

            if path.startswith("/v1/keys/") and method == "DELETE":
                kid = path[len("/v1/keys/") :]
                with state.lock:
                    rec = state.api_keys.get(kid)
                    if not rec:
                        self._send_json(404, {"error": "key not found"})
                        return
                    rec["revoked"] = True
                self._send_json(200, {"revoked": True, "key": rec})
                return

            if path == "/v1/quotas" and method == "GET":
                tenant = qs.get("tenant", ["default"])[0]
                self._send_json(
                    200,
                    {
                        "tenant": tenant,
                        "limits": {"max_sandboxes": 50, "max_disk_mib": 102400},
                        "usage": {"active_sandboxes": 1, "allocated_disk_mib": 1024},
                    },
                )
                return

            if path.startswith("/v1/ingress/route/") and method == "GET":
                sb_id = path[len("/v1/ingress/route/") :]
                self._send_json(
                    200,
                    {
                        "tenant": "acme",
                        "sandbox": sb_id,
                        "pool": "gcp-us",
                        "observed": "running",
                        "assigned_node": "node-kvm-1",
                        "revision": 2,
                        "runtime_generation": 1,
                        "fence_token": 1,
                    },
                )
                return

            # Lifecycle commands
            if method == "POST" and path == "/v1/command":
                self._handle_command(body_json)
                return

            self._send_json(404, {"error": f"unhandled {method} {path}"})

        def _handle_sandbox_subroute(
            self,
            method: str,
            path: str,
            qs: Dict[str, List[str]],
            body_json: Any,
            raw_body: bytes,
        ) -> None:
            parts = path.strip("/").split("/")
            # /v1/sandboxes/<id>/<sub...>
            sb_id = parts[2]
            sub = "/".join(parts[3:])

            if sub == "fork" and method == "POST":
                tenant = str(body_json.get("tenant") or (qs.get("tenant") or ["default"])[0])
                child_tenant = str(body_json.get("child_tenant") or tenant)
                count = int(body_json.get("count") or 1)
                base_id = str(body_json.get("child_sandbox") or f"fork-{sb_id}")
                with state.lock:
                    parent = state.sandboxes[f"{tenant}/{sb_id}"]
                    cp_id = body_json.get("checkpoint_id") or f"fork-ephem-{len(state.recorded)}"
                    fork_source = "checkpoint" if body_json.get("checkpoint_id") else "live"
                    children = []
                    for idx in range(count):
                        cid = base_id if count == 1 else f"{base_id}-{idx}"
                        child = json.loads(json.dumps(parent))
                        child["tenant"] = child_tenant
                        child["sandbox"] = cid
                        child["desired"] = "Running"
                        child["observed"] = "Running"
                        child["checkpoint"] = {"source_sandbox": sb_id, "checkpoint_id": cp_id}
                        child["revision"] = 1
                        if body_json.get("policy_override"):
                            child["policy"] = dict(body_json["policy_override"])
                        state.sandboxes[f"{child_tenant}/{cid}"] = child
                        children.append(child)
                self._send_json(
                    200,
                    {
                        "operation_id": f"op-live-fork-{len(state.recorded)}",
                        "replayed": False,
                        "fork_source": fork_source,
                        "ephemeral_checkpoint_id": None if fork_source == "checkpoint" else cp_id,
                        "checkpoint_ms": 12 if fork_source == "live" else 0,
                        "fork_ms": 18,
                        "sandbox": children[0],
                        "sandboxes": children,
                        "operations": [
                            {"operation_id": f"op-fork-{i}", "replayed": False, "sandbox": c}
                            for i, c in enumerate(children)
                        ],
                    },
                )
                return

            if sub == "preview-url" and method == "POST":
                port = int(body_json["port"])
                p = body_json.get("path", "/")
                self._send_json(
                    200,
                    {
                        "url": f"https://{port}-{sb_id}.gcp-us.mabox.dev{p}?mabox_token=v1.tok.{port}",
                        "host": f"{port}-{sb_id}.gcp-us.mabox.dev",
                        "pool": "gcp-us",
                        "port": port,
                        "token": f"v1.tok.{port}",
                        "expires_at_unix_s": 1_800_000_000,
                    },
                )
                return

            if sub == "agent-token" and method == "POST":
                self._send_json(
                    200,
                    {
                        "token": f"v1.agent.{sb_id}",
                        "sandbox": sb_id,
                        "pool": "gcp-us",
                        "scope": "agent",
                        "expires_at_unix_s": 1_800_000_000,
                        "edges": [],
                    },
                )
                return

            if state.disable_direct_fs and sub.startswith("fs"):
                self._send_json(501, {"error": "direct fs unsupported on backend"})
                return

            guest_path = qs.get("path", [""])[0]
            if sub == "fs" and method == "PUT":
                with state.lock:
                    state.fs_store[guest_path] = raw_body
                self._send_json(200, {"bytes": len(raw_body)})
                return
            if sub == "fs" and method == "GET":
                with state.lock:
                    data = state.fs_store.get(guest_path)
                if data is None:
                    self._send_json(404, {"error": "file not found"})
                    return
                self._send_bytes(200, "application/octet-stream", data)
                return
            if sub == "fs/stat" and method == "GET":
                with state.lock:
                    data = state.fs_store.get(guest_path)
                self._send_json(
                    200,
                    {
                        "exists": data is not None,
                        "is_dir": False,
                        "is_file": data is not None,
                        "size_bytes": len(data) if data is not None else 0,
                        "mode": 0o644,
                    },
                )
                return
            if sub == "fs/list" and method == "GET":
                prefix = guest_path.rstrip("/") + "/"
                with state.lock:
                    entries = [
                        {
                            "name": k[len(prefix) :],
                            "is_dir": False,
                            "is_file": True,
                            "size_bytes": len(v),
                            "mode": 0o644,
                        }
                        for k, v in sorted(state.fs_store.items())
                        if k.startswith(prefix) and "/" not in k[len(prefix) :]
                    ]
                self._send_json(200, {"entries": entries})
                return
            if sub == "archive" and method == "PUT":
                with state.lock:
                    state.archive_store[guest_path] = raw_body
                self._send_json(200, {"total_bytes": len(raw_body), "entries": 2})
                return
            if sub == "archive" and method == "GET":
                with state.lock:
                    data = state.archive_store.get(guest_path, b"")
                self._send_bytes(200, "application/x-tar", data)
                return

            self._send_json(404, {"error": f"unhandled sandbox subroute {sub}"})

        def _handle_edge(
            self,
            method: str,
            path: str,
            qs: Dict[str, List[str]],
            body_json: Any,
            raw_body: bytes,
        ) -> None:
            parts = path.strip("/").split("/")
            # _mabox/agent/<sb>/<sub...>
            sub = "/".join(parts[3:])
            if sub == "exec/stream" and method == "POST":
                prog = body_json["program"]
                self._send_chunked_ndjson(
                    [
                        {"kind": "accepted", "request_id": body_json["request_id"]},
                        {"kind": "stdout", "data": list(f"edge:{prog}:1\n".encode("utf-8"))},
                        {"kind": "stdout", "data": list(f"edge:{prog}:2\n".encode("utf-8"))},
                        {"kind": "finished", "exit_code": 0},
                    ]
                )
                return
            if sub == "fs/write" and method == "POST":
                data = base64.b64decode(body_json["data_base64"])
                with state.lock:
                    state.edge_fs[body_json["path"]] = data
                self._send_json(200, {"bytes": len(data)})
                return
            if sub == "fs/read" and method == "POST":
                with state.lock:
                    data = state.edge_fs[body_json["path"]]
                self._send_json(200, {"data_base64": base64.b64encode(data).decode("ascii")})
                return
            if sub == "fs/stat" and method == "POST":
                with state.lock:
                    data = state.edge_fs.get(body_json["path"])
                self._send_json(
                    200,
                    {
                        "exists": data is not None,
                        "is_dir": False,
                        "is_file": data is not None,
                        "size_bytes": len(data) if data is not None else 0,
                        "mode": 0o644,
                    },
                )
                return
            if sub == "fs/list" and method == "POST":
                with state.lock:
                    entries = [
                        {
                            "name": k.rsplit("/", 1)[-1],
                            "is_dir": False,
                            "is_file": True,
                            "size_bytes": len(v),
                            "mode": 0o644,
                        }
                        for k, v in state.edge_fs.items()
                    ]
                self._send_json(200, {"entries": entries})
                return
            self._send_json(404, {"error": f"unhandled edge route {sub}"})

        def _handle_command(self, body: Dict[str, Any]) -> None:
            op = str(body["op"])
            tenant = str(body["source_tenant"] if op == "fork" else body["tenant"])
            sandbox = str(body["source_sandbox"] if op == "fork" else body["sandbox"])
            key = f"{tenant}/{sandbox}"

            with state.lock:
                if op == "get":
                    sb = state.sandboxes.get(key)
                    if not sb:
                        self._send_json(404, {"error": "sandbox not found"})
                        return
                    self._send_json(200, sb)
                    return

                op_id = f"op-{state.op_seq}"
                state.op_seq += 1

                if op == "create":
                    policy = dict(body.get("policy") or {})
                    if body.get("labels"):
                        policy.setdefault("labels", dict(body["labels"]))
                    sb = {
                        "tenant": tenant,
                        "sandbox": sandbox,
                        "image_ref": (body.get("spec") or {}).get("image_ref", "/rootfs.ext4"),
                        "desired": "Stopped",
                        "observed": "Creating",
                        "runtime_generation": 0,
                        "fence_token": 0,
                        "assigned_node": None,
                        "checkpoint": None,
                        "revision": 1,
                        "last_activity_unix_ms": 1_700_000_000_000,
                        "lease": {
                            "expires_at_unix_ms": 1_700_000_060_000,
                            "hard_deadline_unix_ms": 1_700_000_300_000,
                            "renewal_window_ms": 30_000,
                        },
                        "policy": policy,
                    }
                    state.sandboxes[key] = sb
                    state.ops.append(
                        {
                            "id": op_id,
                            "kind": "Create",
                            "tenant": tenant,
                            "sandbox": sandbox,
                            "phase": "Succeeded",
                            "generation": 0,
                            "fence_token": 0,
                            "error": None,
                        }
                    )
                    self._send_json(200, {"operation_id": op_id, "replayed": False, "sandbox": sb})
                    return

                sb = state.sandboxes.get(key)
                if not sb:
                    self._send_json(404, {"error": "sandbox not found"})
                    return

                if op == "assign":
                    sb["assigned_node"] = body["node_id"]
                    sb["desired"] = "Running"
                    sb["observed"] = "Running"
                    sb["runtime_generation"] += 1
                    sb["revision"] += 1
                elif op == "pause":
                    cp_id = str(body["checkpoint_id"])
                    sb["desired"] = "Paused"
                    sb["observed"] = "Paused"
                    sb["checkpoint"] = {"source_sandbox": sandbox, "checkpoint_id": cp_id}
                    sb["revision"] += 1
                    state.checkpoints[f"{sandbox}/{cp_id}"] = {
                        "tenant": tenant,
                        "sandbox": sandbox,
                        "checkpoint_id": cp_id,
                        "status": "active",
                        "created_unix_ms": 1_700_000_000_000,
                    }
                elif op in ("resume", "restore"):
                    sb["desired"] = "Running"
                    sb["observed"] = "Running"
                    if op == "restore" and body.get("checkpoint_id"):
                        sb["checkpoint"] = {
                            "source_sandbox": sandbox,
                            "checkpoint_id": body["checkpoint_id"],
                        }
                    sb["revision"] += 1
                elif op == "destroy":
                    sb["desired"] = "Stopped"
                    sb["observed"] = "Stopped"
                    sb["assigned_node"] = None
                    sb["revision"] += 1
                elif op == "renew_lease":
                    sb["lease"]["expires_at_unix_ms"] += int(body.get("extension_ms", 0))
                    sb["revision"] += 1
                elif op == "fork":
                    child_tenant = str(body.get("child_tenant") or tenant)
                    child_sb = str(body["child_sandbox"])
                    child = json.loads(json.dumps(sb))
                    child["tenant"] = child_tenant
                    child["sandbox"] = child_sb
                    child["desired"] = "Paused"
                    child["observed"] = "Paused"
                    child["assigned_node"] = None
                    child["revision"] = 1
                    if body.get("policy_override"):
                        child["policy"] = dict(body["policy_override"])
                    state.sandboxes[f"{child_tenant}/{child_sb}"] = child
                    sb["revision"] += 1
                    self._send_json(
                        200, {"operation_id": op_id, "replayed": False, "sandbox": child}
                    )
                    return

                self._send_json(200, {"operation_id": op_id, "replayed": False, "sandbox": sb})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{port}"


class TestPythonSdk(unittest.TestCase):
    def test_policy_builders_and_command_normalization(self) -> None:
        wire = build_policy_wire(
            profile="coding-agent",
            pool="gcp-us",
            disk_size_mib=4096,
            network=allow_hosts(["api.github.com", "*.pypi.org"], blocked_hosts=["evil.pypi.org"]),
            secrets={"GITHUB_TOKEN": Secret.from_ref("env://GITHUB_TOKEN", ["api.github.com"])},
            mounts={
                "/workspace": Mount.memory(),
                "/repo": Mount.shadow("/artifacts/repo.ext4", hide=[".env", ".git/hooks"]),
            },
            labels={"env": "prod", "team": "agents"},
        )
        self.assertEqual(wire["profile"], "coding-agent")
        self.assertEqual(wire["pool"], "gcp-us")
        self.assertEqual(wire["disk_size_mib"], 4096)
        self.assertEqual(wire["network"]["default_egress"], "Deny")
        self.assertEqual(wire["network"]["allowed_hosts"], ["api.github.com", "*.pypi.org"])
        self.assertEqual(wire["labels"], {"env": "prod", "team": "agents"})
        self.assertEqual(len(wire["mounts"]), 2)
        self.assertEqual(wire["mounts"][1]["kind"], "shadow")
        self.assertEqual(wire["mounts"][1]["hide_paths"], [".env", ".git/hooks"])

        tap = tap_network(
            rules=[net_rule(cidr="140.82.112.0/20", protocol="tcp", port=22)],
            allowed_hosts=["api.github.com"],
        )
        self.assertEqual(tap["mode"], "tap")
        self.assertEqual(tap["default_egress"], "Deny")
        self.assertEqual(tap["rules"][0]["port_start"], 22)
        self.assertEqual(deny_all_network()["default_egress"], "Deny")
        self.assertEqual(allow_all_network()["default_egress"], "Allow")
        self.assertEqual(normalize_command("echo hi"), ("/bin/sh", ["-lc", "echo hi"]))
        self.assertEqual(normalize_command(["python3", "-V"]), ("python3", ["-V"]))

        wire_disabled = build_policy_wire(autopause={"enabled": False})
        self.assertEqual(
            wire_disabled["autopause"],
            {"enabled": False, "idle_ttl_ms": 0, "grace_period_ms": 30_000},
        )

    def test_sync_sandbox_lifecycle_streaming_fs_checkpoint_fork_tools_and_pagination(self) -> None:
        state = MockState()
        server, endpoint = start_mock_server(state)
        try:
            with Sandbox.create(
                endpoint=endpoint,
                token="test-tok",
                tenant="acme",
                sandbox_id="sb-sync",
                labels={"env": "prod", "team": "ml"},
                network=allow_hosts(["api.github.com"]),
                mounts={"/workspace": Mount.memory()},
            ) as sb:
                self.assertEqual(sb.record["observed"], "Running")
                self.assertEqual(sb.policy["labels"], {"env": "prod", "team": "ml"})

                # 1) Direct sync exec + error check
                res = sb.exec(["echo", "hello"]).wait().throw_if_failed()
                self.assertEqual(res.text(), "ran:echo:hello")
                with self.assertRaises(ExecError) as ctx:
                    sb.exec(["fail-cmd"]).wait().throw_if_failed()
                self.assertEqual(ctx.exception.exit_code, 2)

                # 2) Live HTTP/1.1 chunked NDJSON streaming
                lines = list(sb.exec(["stream-cmd"], stream=True).lines())
                self.assertEqual(lines, ["chunk-one", "chunk-two"])

                # 3) Signal / cancel / kill
                proc = sb.exec(["sleep", "60"], stream=True)
                sig_res = proc.signal("SIGTERM")
                self.assertTrue(sig_res.delivered)
                self.assertEqual(sig_res.pid, 1337)
                kill_res = proc.kill("SIGKILL")
                self.assertTrue(kill_res.delivered)

                # 4) Direct control-plane binary FS + tar archives
                raw = b"\x00\x01\xffmabox-python"
                sb.fs.write_file("/workspace/bin.dat", raw, create_parents=True, mode=0o600)
                self.assertEqual(sb.fs.read_file("/workspace/bin.dat"), raw)
                self.assertTrue(sb.fs.exists("/workspace/bin.dat"))
                entries = sb.fs.list_dir("/workspace")
                self.assertEqual([e.name for e in entries], ["bin.dat"])

                fake_tar = b"\x55" * 1024
                up = sb.fs.upload_archive("/workspace/bundle", fake_tar, create_parents=True)
                self.assertEqual(up.total_bytes, 1024)
                self.assertEqual(sb.fs.download_archive("/workspace/bundle"), fake_tar)

                # 5) Shell fallback when server returns 501 on direct FS
                state.disable_direct_fs = True
                sb.fs.write_file("/workspace/fallback.txt", "shell-fallback")
                self.assertEqual(sb.fs.read_text("/workspace/fallback.txt"), "shell-fallback")
                state.disable_direct_fs = False

                # 6) Checkpoint + fork + transaction rollback
                cp = sb.checkpoint("cp-1")
                self.assertEqual(len(sb.list_checkpoints()), 1)
                with cp.fork(sandbox_id="sb-sync-fork") as child:
                    self.assertEqual(child.record["observed"], "Running")

                with self.assertRaises(RuntimeError):
                    with sb.transaction(savepoint_id="tx-save"):
                        raise RuntimeError("boom")
                ops_sent = [b["op"] for m, p, b in state.recorded if p == "/v1/command" and b]
                self.assertIn("restore", ops_sent)

                # 7) Agent tools + MCP / OpenAI / Anthropic schema exporters
                tools = sb.as_tools()
                self.assertEqual(
                    [t.name for t in tools],
                    [
                        "sandbox_exec",
                        "sandbox_read_file",
                        "sandbox_write_file",
                        "sandbox_list_dir",
                        "sandbox_checkpoint",
                    ],
                )
                mcp_defs = to_mcp_tools(tools)
                openai_defs = to_openai_tools(tools)
                anthropic_defs = to_anthropic_tools(tools)
                self.assertEqual(mcp_defs[0]["name"], "sandbox_exec")
                self.assertEqual(openai_defs[0]["type"], "function")
                self.assertIn("input_schema", anthropic_defs[0])
                read_out = tools[1].execute({"path": "/workspace/fallback.txt"})
                self.assertEqual(read_out["content"], "shell-fallback")

                # 8) Paginated sandboxes & operations + labels filter
                page1 = sb.client.list_sandboxes(
                    tenant="acme", status="running", labels={"env": "prod"}, limit=1
                )
                self.assertEqual(len(page1["sandboxes"]), 1)
                self.assertEqual(page1["sandboxes"][0]["sandbox"], "sb-sync")

                ops_page = sb.client.list_operations(sandbox="sb-sync", kind="exec", limit=1)
                self.assertEqual(len(ops_page["operations"]), 1)
                self.assertIsNotNone(ops_page["next_cursor"])

                # 9) Templates, API Keys, Quotas, Preview URLs
                built = (
                    Template.from_image("python:3.12-slim")
                    .run_cmd("pip install httpx")
                    .env({"PYTHONUNBUFFERED": "1"})
                    .workdir("/workspace")
                    .copy("/workspace/app.py", "print('ok')\n")
                    .allow_build_hosts(["pypi.org"])
                    .build("py-tmpl", endpoint=endpoint, token="test-tok", tenant="acme", alias="py")
                )
                self.assertEqual(built["status"], "ready")
                self.assertEqual(len(Template.list(endpoint=endpoint, token="test-tok", tenant="acme")), 1)
                self.assertEqual(
                    Template.get("py", endpoint=endpoint, token="test-tok", tenant="acme")["template_id"],
                    "py-tmpl",
                )
                inc_built = (
                    Template.from_template("py-tmpl")
                    .run_cmd("pip install pydantic")
                    .allow_build_hosts(["pypi.org"])
                    .build("py-tmpl-v2", endpoint=endpoint, token="test-tok", tenant="acme")
                )
                self.assertEqual(inc_built["base_template_id"], "py-tmpl")
                self.assertEqual(inc_built["spec"]["base_template_id"], "py-tmpl")
                inc_opt = (
                    Template.from_image("python:3.12-slim")
                    .run_cmd("echo delta")
                    .build(
                        "py-tmpl-v3",
                        endpoint=endpoint,
                        token="test-tok",
                        tenant="acme",
                        base_template_id="py-tmpl-v2",
                    )
                )
                self.assertEqual(inc_opt["base_template_id"], "py-tmpl-v2")
                Template.delete("py-tmpl-v3", endpoint=endpoint, token="test-tok", tenant="acme")
                Template.delete("py-tmpl-v2", endpoint=endpoint, token="test-tok", tenant="acme")
                Template.delete("py-tmpl", endpoint=endpoint, token="test-tok", tenant="acme")

                created_key = sb.client.create_api_key(tenant="acme", role="tenant", key_id="k-py")
                self.assertEqual(created_key["key"]["key_id"], "k-py")
                self.assertEqual(len(sb.client.list_api_keys(tenant="acme")), 1)
                self.assertTrue(sb.client.revoke_api_key("k-py")["revoked"])
                self.assertEqual(sb.client.get_quotas(tenant="acme")["limits"]["max_sandboxes"], 50)

                preview = sb.get_preview_url(3000, path="/app")
                self.assertEqual(preview["port"], 3000)
                vnc = sb.get_vnc_url()
                self.assertEqual(vnc["port"], 6080)

            # Exiting `with` block must have automatically destroyed the sandbox!
            self.assertEqual(state.sandboxes["acme/sb-sync"]["observed"], "Stopped")
        finally:
            server.shutdown()
            server.server_close()

    def test_async_sandbox_lifecycle_streaming_edge_and_tools(self) -> None:
        state = MockState()
        server, endpoint = start_mock_server(state)
        try:
            async def run() -> None:
                # 1) Control-plane AsyncSandbox
                async with await AsyncSandbox.create(
                    endpoint=endpoint,
                    token="test-tok",
                    tenant="acme",
                    sandbox_id="sb-async",
                    labels={"env": "staging"},
                ) as sb:
                    res = await sb.exec(["echo", "async-hi"])
                    self.assertTrue(res.ok)
                    self.assertEqual(res.text(), "ran:echo:async-hi")

                    streamed = [line async for line in sb.exec(["stream-cmd"], stream=True).lines()]
                    self.assertEqual(streamed, ["chunk-one", "chunk-two"])

                    proc = sb.exec(["sleep", "60"], stream=True)
                    sig = await proc.cancel()
                    self.assertTrue(sig.delivered)
                    self.assertEqual(sig.signal, "SIGTERM")

                    await sb.fs.write_file("/workspace/a.bin", b"\xde\xad\xbe\xef", create_parents=True)
                    self.assertEqual(await sb.fs.read_file("/workspace/a.bin"), b"\xde\xad\xbe\xef")
                    up = await sb.fs.upload_archive("/workspace/a", b"\x42" * 512)
                    self.assertEqual(up.total_bytes, 512)
                    self.assertEqual(await sb.fs.download_archive("/workspace/a"), b"\x42" * 512)

                    with self.assertRaises(ValueError):
                        async with sb.transaction(savepoint_id="async-tx"):
                            raise ValueError("rollback-me")

                    tools = sb.as_tools()
                    exec_out = await tools[0].execute({"command": "echo tool-ok"})
                    self.assertEqual(exec_out["exit_code"], 0)

                    cp = await sb.checkpoint("cp-async-1")
                    async with await cp.fork(sandbox_id="sb-async-child") as child:
                        self.assertEqual(child.record["observed"], "Running")
                    self.assertTrue((await cp.delete())["deleted"])

                    built = await (
                        Template.from_image("alpine:3.20")
                        .run_cmd("apk add curl")
                        .auto_prewarm(True, replicas=2)
                        .abuild("alpine-async", endpoint=endpoint, token="test-tok", tenant="acme")
                    )
                    self.assertEqual(built["status"], "ready")
                    self.assertEqual(built["spec"]["auto_prewarm"], True)
                    self.assertEqual(built["spec"]["prewarm_replicas"], 2)
                    pw_sync = Template.prewarm(
                        "alpine-async",
                        endpoint=endpoint,
                        token="test-tok",
                        tenant="acme",
                        target_nodes=2,
                        wait_ms=5000,
                    )
                    self.assertTrue(pw_sync["ready"])
                    self.assertEqual(pw_sync["warm_nodes"], ["node-1", "node-2"])
                    pw_status = Template.prewarm_status(
                        "alpine-async", endpoint=endpoint, token="test-tok", tenant="acme"
                    )
                    self.assertEqual(pw_status["heat_launches_15m"], 4)
                    pw_async = await Template.aprewarm(
                        "alpine-async",
                        endpoint=endpoint,
                        token="test-tok",
                        tenant="acme",
                        target_nodes=1,
                        wait_ms=5000,
                    )
                    self.assertEqual(pw_async["warm_nodes"], ["node-1"])
                    pw_async_status = await Template.aprewarm_status(
                        "alpine-async", endpoint=endpoint, token="test-tok", tenant="acme"
                    )
                    self.assertTrue(pw_async_status["ready"])
                    self.assertEqual(
                        len(await Template.alist(endpoint=endpoint, token="test-tok", tenant="acme")),
                        1,
                    )
                    await Template.adelete("alpine-async", endpoint=endpoint, token="test-tok", tenant="acme")

                    page = await sb.client.list_sandboxes(tenant="acme", labels={"env": "staging"})
                    self.assertEqual(page["sandboxes"][0]["sandbox"], "sb-async")

                self.assertEqual(state.sandboxes["acme/sb-async"]["observed"], "Stopped")

                # 2) Direct zero-DB Edge data-plane AsyncSandbox
                async with await AsyncSandbox.create(
                    endpoint=endpoint,
                    token="test-tok",
                    edge_endpoint=endpoint,
                    edge_token="edge-tok",
                    tenant="acme",
                    sandbox_id="sb-edge-py",
                ) as edge_sb:
                    edge_lines = [line async for line in edge_sb.exec(["pytest", "-q"]).lines()]
                    self.assertEqual(edge_lines, ["edge:pytest:1", "edge:pytest:2"])
                    await edge_sb.fs.write_file("/workspace/edge.txt", "fast-edge")
                    self.assertEqual(await edge_sb.fs.read_text("/workspace/edge.txt"), "fast-edge")
                    pty_url = edge_sb.get_pty_url(program="/bin/bash", args=["-i"], cwd="/workspace")
                    self.assertIn("/_mabox/agent/sb-edge-py/pty?", pty_url)
                    self.assertTrue(pty_url.startswith("ws://"))

            asyncio.run(run())
        finally:
            server.shutdown()
            server.server_close()

    def test_ephemeral_and_local_only_policy_wire(self) -> None:
        from mabox.policy import build_policy_wire

        rl_policy = build_policy_wire(
            profile="rl",
            ephemeral=True,
            checkpoint_durability="local_only",
            disruption="destroy_on_shutdown",
            affinity_key="swe-django-1234",
        )
        self.assertEqual(
            rl_policy,
            {
                "profile": "rl",
                "ephemeral": True,
                "checkpoint_durability": "local_only",
                "disruption": "destroy_on_shutdown",
                "affinity_key": "swe-django-1234",
            },
        )
        self.assertEqual(build_policy_wire(checkpoint_durability="remote"), {})

    def test_restore_mode_cross_tier_resize_and_policy_wire(self) -> None:
        from mabox.policy import build_policy_wire

        self.assertEqual(build_policy_wire(restore_mode="disk"), {"restore_mode": "disk"})
        self.assertEqual(build_policy_wire(restore_mode="auto"), {"restore_mode": "auto"})
        self.assertEqual(build_policy_wire(restore_mode="memory"), {})

        state = MockState()
        server, endpoint = start_mock_server(state)
        try:
            with Sandbox.create(
                endpoint=endpoint,
                token="test-tok",
                tenant="acme",
                sandbox_id="sb-py-rm",
                restore_mode="auto",
            ) as sb:
                self.assertEqual(sb.policy.get("restore_mode"), "auto")
                cp = sb.checkpoint("cp-py-rm-1")
                cp.restore(
                    restore_mode="disk",
                    vcpu_count=8,
                    memory_mib=16384,
                    disk_size_mib=8192,
                )
                restore_reqs = [
                    b
                    for _, p, b in state.recorded
                    if p == "/v1/command" and b and b.get("op") == "restore"
                ]
                self.assertEqual(len(restore_reqs), 1)
                self.assertEqual(restore_reqs[0]["node_id"], "auto")
                self.assertEqual(restore_reqs[0]["restore_mode"], "disk")
                self.assertEqual(restore_reqs[0]["vcpu_count"], 8)
                self.assertEqual(restore_reqs[0]["memory_mib"], 16384)
                self.assertEqual(restore_reqs[0]["disk_size_mib"], 8192)

                with cp.fork(
                    sandbox_id="sb-py-fork-disk",
                    restore_mode="disk",
                    vcpu_count=4,
                    memory_mib=4096,
                    disk_size_mib=4096,
                ) as child:
                    self.assertEqual(child.id, "sb-py-fork-disk")
                fork_reqs = [
                    b
                    for _, p, b in state.recorded
                    if p == "/v1/command" and b and b.get("op") == "fork"
                ]
                self.assertEqual(fork_reqs[0]["restore_mode"], "disk")
                self.assertEqual(fork_reqs[0]["vcpu_count"], 4)
                self.assertEqual(fork_reqs[0]["memory_mib"], 4096)
                self.assertEqual(fork_reqs[0]["disk_size_mib"], 4096)
                assign_reqs = [
                    b
                    for _, p, b in state.recorded
                    if p == "/v1/command"
                    and b
                    and b.get("op") == "assign"
                    and b.get("sandbox") == "sb-py-fork-disk"
                ]
                self.assertEqual(assign_reqs[0]["node_id"], "auto")
        finally:
            server.shutdown()
            server.server_close()

    def test_harness_catalog_and_stdio_url_helpers(self) -> None:
        self.assertEqual(build_policy_wire(harness="codex@0.48.0"), {"harness": "codex@0.48.0"})
        self.assertEqual(
            (
                STDIO_CH_STDIN,
                STDIO_CH_STDOUT,
                STDIO_CH_STDERR,
                STDIO_CH_STDIN_EOF,
                STDIO_CH_EXIT,
                STDIO_CH_ERROR,
            ),
            (0x00, 0x01, 0x02, 0x03, 0x04, 0x05),
        )

        harnesses: Dict[str, Dict[str, Any]] = {}

        class HarnessHandler(BaseHTTPRequestHandler):
            def log_message(self, _fmt: str, *_args: Any) -> None:
                pass

            def _send(self, code: int, payload: Dict[str, Any]) -> None:
                body = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                harnesses[f"{body['id']}@{body['version']}"] = body
                self._send(200, {"harness": body})

            def do_GET(self) -> None:
                if self.path == "/v1/harnesses":
                    self._send(200, {"harnesses": list(harnesses.values())})
                    return
                if self.path.startswith("/v1/harnesses/"):
                    from urllib.parse import unquote

                    key = unquote(self.path[len("/v1/harnesses/") :])
                    found = harnesses.get(key)
                    if found:
                        self._send(200, {"harness": found})
                    else:
                        self._send(404, {"error": "not found"})
                    return
                self._send(404, {"error": "not found"})

            def do_DELETE(self) -> None:
                from urllib.parse import unquote

                key = unquote(self.path[len("/v1/harnesses/") :])
                existed = harnesses.pop(key, None) is not None
                self._send(200 if existed else 404, {"removed": 1 if existed else 0})

        srv = ThreadingHTTPServer(("127.0.0.1", 0), HarnessHandler)
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            endpoint = f"http://127.0.0.1:{srv.server_address[1]}"
            client = MaboxClient(
                endpoint=endpoint,
                edge_endpoint="https://edge.mabox.dev",
                token="admin-token",
            )
            reg = client.register_harness(
                {
                    "id": "codex",
                    "version": "0.49.0",
                    "artifacts_by_arch": {"linux/amd64": f"cas://{'a' * 64}"},
                    "acp_command": ["codex-acp"],
                }
            )
            self.assertEqual(reg["version"], "0.49.0")
            self.assertEqual(len(client.list_harnesses()), 1)
            self.assertEqual(client.get_harness("codex@0.49.0")["id"], "codex")
            self.assertEqual(client.delete_harness("codex@0.49.0")["removed"], 1)

            sb = Sandbox(
                client,
                {
                    "tenant": "acme",
                    "sandbox": "sb-acp",
                    "revision": 1,
                    "policy": {},
                },
            )
            stdio_url = sb.get_stdio_url(
                program="opencode",
                args=["acp"],
                cwd="/workspace",
                env={"RUST_LOG": "info"},
            )
            self.assertEqual(
                stdio_url,
                "wss://edge.mabox.dev/_mabox/agent/sb-acp/stdio?program=opencode&arg=acp&cwd=%2Fworkspace&env=RUST_LOG%3Dinfo",
            )
        finally:
            srv.shutdown()
            srv.server_close()

    def test_get_attestation_public_keys_sync_and_async_and_exec_attestation(self) -> None:
        sample_attestation = {
            "key_id": "ed25519-0123456789abcdef",
            "algorithm": "ed25519",
            "payload": {
                "schema_version": 1,
                "kind": "exec",
                "tenant": "acme",
                "sandbox_id": "sb-att",
                "node_id": "node-1",
                "isolation_class": "micro_vm",
                "template_digest": "cas:tmpl",
                "harness_digest": None,
                "input_checkpoint_id": None,
                "output_checkpoint_id": None,
                "command_digest": "a" * 64,
                "exit_code": 0,
                "oom_killed": False,
                "egress_hosts_observed": ["api.github.com"],
                "started_at_unix_ms": 1000,
                "finished_at_unix_ms": 1100,
            },
            "payload_sha256": "b" * 64,
            "signature_base64": "AAAA",
        }
        keys = [
            {
                "key_id": "ed25519-0123456789abcdef",
                "algorithm": "ed25519",
                "public_key_base64": "BBBB",
                "node_id": "node-1",
                "created_at_unix_ms": 1000,
            },
            {
                "key_id": "ed25519-fedcba9876543210",
                "algorithm": "ed25519",
                "public_key_base64": "CCCC",
                "node_id": "node-2",
                "created_at_unix_ms": 2000,
            },
        ]

        class AttestationHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                pass

            def _send(self, code: int, obj: Any) -> None:
                body = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                from urllib.parse import parse_qs, urlparse

                if self.path.startswith("/v1/attestations/public-keys"):
                    parsed = urlparse(self.path)
                    qs = parse_qs(parsed.query)
                    node_id = qs.get("node_id", [None])[0]
                    filtered = [k for k in keys if node_id is None or k["node_id"] == node_id]
                    self._send(200, {"keys": filtered})
                    return
                if self.path.startswith("/v1/sandbox/sb-att"):
                    self._send(
                        200,
                        {
                            "tenant": "acme",
                            "sandbox": "sb-att",
                            "observed": "Running",
                            "revision": 2,
                            "policy": {},
                        },
                    )
                    return
                self._send(404, {"error": "not found"})

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length)
                if self.path == "/v1/command":
                    self._send(
                        200,
                        {
                            "tenant": "acme",
                            "sandbox": "sb-att",
                            "observed": "Running",
                            "revision": 2,
                            "policy": {},
                        },
                    )
                    return
                if self.path == "/v1/exec":
                    self._send(
                        200,
                        {
                            "operation_id": "op-att-1",
                            "phase": "Succeeded",
                            "sandbox": {
                                "tenant": "acme",
                                "sandbox": "sb-att",
                                "observed": "Running",
                                "revision": 2,
                                "policy": {},
                            },
                            "result": {
                                "stdout": list(b"ok\n"),
                                "stderr": [],
                                "exit_code": 0,
                                "attestation": sample_attestation,
                            },
                        },
                    )
                    return
                self._send(404, {"error": "not found"})

        srv = ThreadingHTTPServer(("127.0.0.1", 0), AttestationHandler)
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            endpoint = f"http://127.0.0.1:{srv.server_address[1]}"
            client = MaboxClient(endpoint=endpoint, tenant="acme")
            all_keys = client.get_attestation_public_keys()
            self.assertEqual(len(all_keys["keys"]), 2)
            node1_keys = client.get_attestation_public_keys(node_id="node-1")
            self.assertEqual(len(node1_keys["keys"]), 1)
            self.assertEqual(node1_keys["keys"][0]["key_id"], "ed25519-0123456789abcdef")

            sb = Sandbox(
                client,
                {
                    "tenant": "acme",
                    "sandbox": "sb-att",
                    "observed": "Running",
                    "revision": 2,
                    "policy": {},
                },
            )
            res = sb.exec(["echo", "ok"]).wait()
            self.assertEqual(res.text(), "ok\n")
            self.assertIsNotNone(res.attestation)
            self.assertEqual(res.attestation["key_id"], "ed25519-0123456789abcdef")

            async def _run_async() -> None:
                aclient = AsyncMaboxClient(endpoint=endpoint, tenant="acme")
                akeys = await aclient.get_attestation_public_keys(node_id="node-2")
                self.assertEqual(len(akeys["keys"]), 1)
                self.assertEqual(akeys["keys"][0]["node_id"], "node-2")

            asyncio.run(_run_async())
        finally:
            srv.shutdown()
            srv.server_close()

    def test_live_fork_and_fork_many_issue_312(self) -> None:
        state = MockState()
        server, endpoint = start_mock_server(state)
        try:
            with Sandbox.create(
                endpoint=endpoint,
                token="test-token",
                tenant="acme",
                sandbox_id="sb-live-parent",
            ) as parent:
                # 1-step live fork (1 -> 1) directly on Running sandbox without manual checkpoint().
                with parent.fork(sandbox_id="sb-live-solo") as child:
                    self.assertEqual(child.id, "sb-live-solo")
                    self.assertEqual(child.record["observed"], "Running")

                # 1-step batch fan-out (1 -> 3) via fork_many.
                children = parent.fork_many(3, sandbox_id="sb-live-fan")
                self.assertEqual([c.id for c in children], ["sb-live-fan-0", "sb-live-fan-1", "sb-live-fan-2"])
                for c in children:
                    c.destroy()

                fork_rest_calls = [
                    (m, p, b)
                    for m, p, b in state.recorded
                    if m == "POST" and p.startswith("/v1/sandboxes/sb-live-parent/fork")
                ]
                self.assertEqual(len(fork_rest_calls), 2)
                self.assertEqual(fork_rest_calls[0][2]["count"], 1)
                self.assertEqual(fork_rest_calls[1][2]["count"], 3)

            async def _run_async() -> None:
                async with await AsyncSandbox.create(
                    endpoint=endpoint,
                    token="test-token",
                    tenant="acme",
                    sandbox_id="sb-async-parent",
                ) as ap:
                    solo = await ap.fork(sandbox_id="sb-async-solo")
                    self.assertEqual(solo.id, "sb-async-solo")
                    await solo.destroy()
                    many = await ap.fork_many(2, sandbox_id="sb-async-fan")
                    self.assertEqual([c.id for c in many], ["sb-async-fan-0", "sb-async-fan-1"])
                    for c in many:
                        await c.destroy()

            asyncio.run(_run_async())
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
