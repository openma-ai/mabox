"""End-to-end tests for automatic Linux-primary / macOS-offload Apple command routing."""

from __future__ import annotations

import asyncio
import base64
import io
import json
import os
import posixpath
import shutil
import subprocess
import tarfile
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlsplit

from mabox import (
    APPLE_TOOLS,
    AppleRouter,
    AppleRoutingConfig,
    AsyncAppleRouter,
    AsyncSandbox,
    RoutingMemory,
    Sandbox,
    build_shim_mailbox_tar,
    classify_command,
    parse_shim_request,
    resolve_macos_command,
    translate_guest_cwd,
    wrap_command_with_apple_shims,
)


class DualPoolFakeControlState:
    """In-memory multi-pool control server backed by real per-sandbox temp directories."""

    def __init__(self, root: Path, macos_bin_dir: Path) -> None:
        self.root = root
        self.macos_bin_dir = macos_bin_dir
        self.lock = threading.Lock()
        self.sandboxes: Dict[str, Dict[str, Any]] = {}
        self.sandbox_dirs: Dict[str, Path] = {}
        self.operations: Dict[str, Dict[str, Any]] = {}
        self.op_seq = 1
        self.created_by_pool: Dict[str, List[str]] = {"default": [], "macos-arm64": []}
        self.lifecycle_events: List[Tuple[str, str]] = []
        self.fail_macos_exec: bool = False

    def next_op_id(self) -> str:
        with self.lock:
            op_id = f"op-{self.op_seq}"
            self.op_seq += 1
            return op_id

    def sandbox_root(self, sb_id: str) -> Path:
        return self.sandbox_dirs[sb_id]

    def resolve_guest_path(self, sb_id: str, guest_path: str) -> Path:
        norm = posixpath.normpath(guest_path)
        if not norm.startswith("/"):
            raise ValueError(f"path must be absolute: {guest_path}")
        rel = norm.lstrip("/")
        root = self.sandbox_root(sb_id).resolve()
        target = (root / rel).resolve() if rel else root
        if target != root and root not in target.parents:
            raise ValueError(f"path escapes sandbox root: {guest_path}")
        return target


def _start_dual_pool_server(
    state: DualPoolFakeControlState,
) -> Tuple[ThreadingHTTPServer, str]:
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

        def _record_done_op(self, payload: Dict[str, Any]) -> str:
            op_id = state.next_op_id()
            with state.lock:
                state.operations[op_id] = {"operation_id": op_id, "phase": "Succeeded", **payload}
            return op_id

        def do_GET(self) -> None:
            parsed = urlsplit(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)

            if path == "/v1/nodes":
                self._send_json(
                    200,
                    {
                        "nodes": [
                            {
                                "id": "node-linux-1",
                                "pool": "default",
                                "schedulable": True,
                                "available_cpu": 32,
                                "available_memory_mib": 65536,
                            },
                            {
                                "id": "node-macos-1",
                                "pool": "macos-arm64",
                                "schedulable": True,
                                "available_cpu": 12,
                                "available_memory_mib": 16384,
                            },
                        ]
                    },
                )
                return

            if path.startswith("/v1/operation/"):
                op_id = path[len("/v1/operation/") :]
                with state.lock:
                    op = state.operations.get(op_id)
                if op is None:
                    self._send_json(404, {"error": f"unknown op {op_id}"})
                    return
                self._send_json(200, {"operation": op})
                return

            if path.startswith("/v1/exec/"):
                op_id = path[len("/v1/exec/") :]
                with state.lock:
                    op = state.operations.get(op_id)
                if op is None:
                    self._send_json(404, {"error": f"unknown exec op {op_id}"})
                    return
                self._send_json(200, {"operation": op, "phase": op["phase"], "result": op.get("result")})
                return

            if path.startswith("/v1/sandboxes/"):
                rest = path[len("/v1/sandboxes/") :]
                sb_id, _, tail = rest.partition("/")
                guest_path = (qs.get("path") or ["/"])[0]
                try:
                    host_path = state.resolve_guest_path(sb_id, guest_path)
                except Exception as err:
                    self._send_json(400, {"error": str(err)})
                    return

                if tail == "fs":
                    if not host_path.is_file():
                        self._send_json(404, {"error": f"No such file: {guest_path}"})
                        return
                    self._send_bytes(200, "application/octet-stream", host_path.read_bytes())
                    return

                if tail == "fs/stat":
                    if not host_path.exists():
                        self._send_json(
                            200,
                            {
                                "exists": False,
                                "is_dir": False,
                                "is_file": False,
                                "size_bytes": 0,
                                "mode": 0,
                            },
                        )
                        return
                    st = host_path.stat()
                    self._send_json(
                        200,
                        {
                            "exists": True,
                            "is_dir": host_path.is_dir(),
                            "is_file": host_path.is_file(),
                            "size_bytes": st.st_size if host_path.is_file() else 0,
                            "mode": st.st_mode & 0o777,
                        },
                    )
                    return

                if tail == "fs/list":
                    if not host_path.is_dir():
                        self._send_json(404, {"error": f"No such directory: {guest_path}"})
                        return
                    entries = []
                    for child in sorted(host_path.iterdir(), key=lambda p: p.name):
                        st = child.lstat()
                        entries.append(
                            {
                                "name": child.name,
                                "is_dir": child.is_dir(),
                                "is_file": child.is_file(),
                                "size_bytes": st.st_size if child.is_file() else 0,
                                "mode": st.st_mode & 0o777,
                            }
                        )
                    self._send_json(200, {"entries": entries})
                    return

                if tail == "archive":
                    if not host_path.exists():
                        self._send_json(404, {"error": f"No such path: {guest_path}"})
                        return
                    buf = io.BytesIO()
                    with tarfile.open(fileobj=buf, mode="w") as tf:
                        if host_path.is_dir():
                            for item in sorted(host_path.rglob("*")):
                                rel = item.relative_to(host_path).as_posix()
                                tf.add(item, arcname=rel, recursive=False)
                        else:
                            tf.add(host_path, arcname=host_path.name)
                    self._send_bytes(200, "application/x-tar", buf.getvalue())
                    return

            self._send_json(404, {"error": f"unhandled GET {path}"})

        def do_PUT(self) -> None:
            parsed = urlsplit(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)
            body = self._read_body()
            if not path.startswith("/v1/sandboxes/"):
                self._send_json(404, {"error": f"unhandled PUT {path}"})
                return
            rest = path[len("/v1/sandboxes/") :]
            sb_id, _, tail = rest.partition("/")
            guest_path = (qs.get("path") or ["/"])[0]
            create_parents = (qs.get("create_parents") or ["false"])[0].lower() == "true"
            host_path = state.resolve_guest_path(sb_id, guest_path)

            if tail == "fs":
                if create_parents:
                    host_path.parent.mkdir(parents=True, exist_ok=True)
                host_path.write_bytes(body)
                if "mode" in qs:
                    host_path.chmod(int(qs["mode"][0]))
                self._send_json(200, {"bytes": len(body)})
                return

            if tail == "archive":
                if create_parents:
                    host_path.mkdir(parents=True, exist_ok=True)
                entries = 0
                with tarfile.open(fileobj=io.BytesIO(body), mode="r:*") as tf:
                    for member in tf.getmembers():
                        member_dest = (host_path / member.name).resolve()
                        root = host_path.resolve()
                        if member_dest != root and root not in member_dest.parents:
                            self._send_json(400, {"error": "unsafe archive member"})
                            return
                        if member.isdir():
                            member_dest.mkdir(parents=True, exist_ok=True)
                            if member.mode:
                                member_dest.chmod(member.mode & 0o777)
                        elif member.isfile():
                            member_dest.parent.mkdir(parents=True, exist_ok=True)
                            extracted = tf.extractfile(member)
                            if extracted is not None:
                                member_dest.write_bytes(extracted.read())
                            if member.mode:
                                member_dest.chmod(member.mode & 0o777)
                        entries += 1
                self._send_json(200, {"bytes": len(body), "entries": entries})
                return

            self._send_json(404, {"error": f"unhandled PUT {path}"})

        def do_POST(self) -> None:
            parsed = urlsplit(self.path)
            path = parsed.path
            body = json.loads(self._read_body().decode("utf-8"))

            if path == "/v1/command":
                op = body["op"]
                sb_id = body["sandbox"]
                if op == "create":
                    pool = body.get("pool") or "default"
                    sb_dir = state.root / sb_id
                    sb_dir.mkdir(parents=True, exist_ok=True)
                    (sb_dir / "tmp").mkdir(exist_ok=True)
                    (sb_dir / "var" / "tmp").mkdir(parents=True, exist_ok=True)
                    rec = {
                        "tenant": body.get("tenant", "default"),
                        "sandbox": sb_id,
                        "pool": pool,
                        "spec": body.get("spec", {}),
                        "policy": body.get("policy", {}),
                        "observed": "Created",
                        "revision": 1,
                        "assigned_node": None,
                    }
                    with state.lock:
                        state.sandboxes[sb_id] = rec
                        state.sandbox_dirs[sb_id] = sb_dir
                        state.created_by_pool.setdefault(pool, []).append(sb_id)
                        state.lifecycle_events.append((sb_id, f"create:{pool}"))
                    self._send_json(200, {"sandbox": rec})
                    return

                if op == "assign":
                    with state.lock:
                        rec = state.sandboxes[sb_id]
                        rec["observed"] = "Running"
                        rec["revision"] += 1
                        rec["assigned_node"] = (
                            "node-macos-1" if rec["pool"] == "macos-arm64" else "node-linux-1"
                        )
                        state.lifecycle_events.append((sb_id, "assign"))
                    op_id = self._record_done_op({})
                    self._send_json(200, {"operation_id": op_id, "sandbox": rec})
                    return

                if op == "get":
                    with state.lock:
                        rec = dict(state.sandboxes[sb_id])
                    self._send_json(200, rec)
                    return

                if op == "pause":
                    with state.lock:
                        rec = state.sandboxes[sb_id]
                        rec["observed"] = "Paused"
                        rec["revision"] += 1
                        state.lifecycle_events.append((sb_id, "pause"))
                    op_id = self._record_done_op({})
                    self._send_json(200, {"operation_id": op_id, "sandbox": rec})
                    return

                if op == "resume":
                    with state.lock:
                        rec = state.sandboxes[sb_id]
                        rec["observed"] = "Running"
                        rec["revision"] += 1
                        state.lifecycle_events.append((sb_id, "resume"))
                    op_id = self._record_done_op({})
                    self._send_json(200, {"operation_id": op_id, "sandbox": rec})
                    return

                if op == "destroy":
                    with state.lock:
                        rec = state.sandboxes[sb_id]
                        rec["observed"] = "Stopped"
                        rec["revision"] += 1
                        state.lifecycle_events.append((sb_id, "destroy"))
                    op_id = self._record_done_op({})
                    self._send_json(200, {"operation_id": op_id, "sandbox": rec})
                    return

                self._send_json(400, {"error": f"unsupported op {op}"})
                return

            if path == "/v1/exec":
                sb_id = body["sandbox"]
                program = body["program"]
                args = body.get("args") or []
                guest_cwd = body.get("cwd") or "/"
                req_env = dict(body.get("env") or {})

                with state.lock:
                    rec = state.sandboxes[sb_id]
                    pool = rec["pool"]

                if pool == "macos-arm64" and state.fail_macos_exec:
                    self._send_json(503, {"error": "simulated macOS pool outage"})
                    return

                sb_root = state.sandbox_root(sb_id)
                host_cwd = state.resolve_guest_path(sb_id, guest_cwd)
                host_cwd.mkdir(parents=True, exist_ok=True)

                # Translate mailbox/workspace references so guest absolute paths map inside sb_root.
                proc_env = dict(os.environ)
                for k, v in req_env.items():
                    if k == "MABOX_APPLE_MAILBOX" and isinstance(v, str) and v.startswith("/"):
                        proc_env[k] = str(state.resolve_guest_path(sb_id, v))
                    elif k == "MABOX_APPLE_MAILBOX_INIT" and isinstance(v, str) and v.startswith("/"):
                        proc_env[k] = str(state.resolve_guest_path(sb_id, v))
                    else:
                        proc_env[k] = str(v)

                if pool == "macos-arm64":
                    proc_env["PATH"] = str(state.macos_bin_dir) + os.pathsep + proc_env.get("PATH", "")
                    proc_env["MABOX_FAKE_SANDBOX_ROOT"] = str(sb_root)
                else:
                    # On the simulated Linux pool, ensure real host /usr/bin Apple tools are NOT hit
                    # unless invoked through the injected PATH shim.
                    proc_env["MABOX_FAKE_SANDBOX_ROOT"] = str(sb_root)

                # Translate `/bin/rm` targeting guest absolute paths (e.g. mailbox cleanup).
                cmd = [program, *args]
                if program == "/bin/rm" and args and args[-1].startswith("/"):
                    cmd = [program, *args[:-1], str(state.resolve_guest_path(sb_id, args[-1]))]
                elif program == "/bin/mkdir" and args and args[-1].startswith("/"):
                    cmd = [program, *args[:-1], str(state.resolve_guest_path(sb_id, args[-1]))]

                completed = subprocess.run(
                    cmd,
                    cwd=str(host_cwd),
                    env=proc_env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=20,
                )
                result_obj = {
                    "exit_code": completed.returncode,
                    "stdout": list(completed.stdout),
                    "stderr": list(completed.stderr),
                }
                op_id = self._record_done_op({"result": result_obj})
                self._send_json(
                    200,
                    {
                        "operation_id": op_id,
                        "phase": "Succeeded",
                        "result": result_obj,
                    },
                )
                return

            self._send_json(404, {"error": f"unhandled POST {path}"})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{port}"


class AppleClassificationAndHelperTests(unittest.TestCase):
    def test_classify_command_direct_vs_hybrid_vs_linux(self) -> None:
        self.assertEqual(classify_command(["pytest", "-q"]).target, "linux")
        self.assertEqual(classify_command("pnpm lint && pnpm test").target, "linux")
        self.assertEqual(
            classify_command("pnpm build && xcodebuild -scheme App").target,
            "linux",
        )

        direct = classify_command(["xcodebuild", "-scheme", "MyApp"])
        self.assertEqual(direct.target, "macos")
        self.assertEqual(direct.matched_tool, "xcodebuild")
        self.assertEqual(direct.direct_macos_argv, ("xcodebuild", "-scheme", "MyApp"))

        simctl_direct = classify_command(["simctl", "list", "devices"])
        self.assertEqual(simctl_direct.target, "macos")
        self.assertEqual(simctl_direct.direct_macos_argv, ("xcrun", "simctl", "list", "devices"))

        env_wrapped = classify_command(["env", "CONFIGURATION=Release", "notarytool", "history"])
        self.assertEqual(env_wrapped.target, "macos")
        self.assertEqual(env_wrapped.direct_macos_argv, ("xcrun", "notarytool", "history"))
        self.assertEqual(env_wrapped.direct_env, {"CONFIGURATION": "Release"})

        shell_direct = classify_command("xcodebuild -version")
        self.assertEqual(shell_direct.target, "macos")
        self.assertEqual(shell_direct.direct_macos_argv, ("xcodebuild", "-version"))

    def test_resolve_macos_command_and_cwd_translation(self) -> None:
        self.assertEqual(resolve_macos_command("/usr/bin/simctl", ["boot", "all"]), ("xcrun", ["simctl", "boot", "all"]))
        self.assertEqual(resolve_macos_command("xcodebuild", ["-version"]), ("xcodebuild", ["-version"]))

        self.assertEqual(translate_guest_cwd("/workspace", "/workspace", "/macws"), "/macws")
        self.assertEqual(translate_guest_cwd("/workspace/ios/App", "/workspace", "/macws"), "/macws/ios/App")
        self.assertEqual(translate_guest_cwd("/", "/workspace", "/macws"), "/macws")
        self.assertEqual(translate_guest_cwd("/workspace/../../etc", "/workspace", "/macws"), "/macws")

    def test_parse_shim_request_and_mailbox_tar(self) -> None:
        raw = b"xcodebuild\x00/workspace/ios\x00-scheme\x00My App\x00"
        env_raw = b"CONFIGURATION=Release\x00PATH=/bad\x00DEVELOPER_DIR=/Applications/Xcode.app\x00"
        parsed = parse_shim_request(raw, env_raw=env_raw)
        self.assertEqual(parsed.tool, "xcodebuild")
        self.assertEqual(parsed.cwd, "/workspace/ios")
        self.assertEqual(parsed.args, ("-scheme", "My App"))
        self.assertEqual(
            parsed.env,
            {"CONFIGURATION": "Release", "DEVELOPER_DIR": "/Applications/Xcode.app"},
        )

        tar_bytes = build_shim_mailbox_tar()
        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:*") as tf:
            names = set(tf.getnames())
            self.assertIn("bin", names)
            self.assertIn("queue", names)
            for tool in APPLE_TOOLS:
                self.assertIn(f"bin/{tool}", names)

    def test_wrap_command_injects_inside_login_shell(self) -> None:
        cmd, env = wrap_command_with_apple_shims("pnpm build && xcodebuild -version", "/tmp/mb")
        self.assertEqual(cmd[0], "/bin/sh")
        self.assertEqual(cmd[1], "-lc")
        self.assertIn('PATH="$MABOX_APPLE_MAILBOX/bin${PATH:+:$PATH}"', cmd[2])
        self.assertTrue(cmd[2].endswith("pnpm build && xcodebuild -version"))
        self.assertEqual(env["MABOX_APPLE_MAILBOX"], "/tmp/mb")

    def test_routing_memory_persistence(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            mem_file = Path(td) / "routing-memory.json"
            mem = RoutingMemory()
            mem.record("repo::pytest", touched_apple=False, target="linux")
            mem.record("repo::sh:pnpm build && xcodebuild", touched_apple=True, tools=["xcodebuild"], target="hybrid")
            mem.save(mem_file)

            reloaded = RoutingMemory.load(mem_file)
            summary = reloaded.summary()
            self.assertEqual(summary["commands_tracked"], 2)
            self.assertEqual(summary["apple_runs"], 1)
            self.assertEqual(summary["linux_only_runs"], 1)
            self.assertAlmostEqual(summary["linux_only_ratio"], 0.5)


@unittest.skipUnless(os.name == "posix", "POSIX shell integration tests")
class DualPoolAppleRouterIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        root = Path(self._tmp.name).resolve()
        self.macos_bin = root / "fake-macos-bin"
        self.macos_bin.mkdir()

        # Fake macOS `xcodebuild`: reads input file from synced workspace, writes artifact back,
        # echoes forwarded CONFIGURATION env var and arguments.
        fake_xcodebuild = self.macos_bin / "xcodebuild"
        fake_xcodebuild.write_text(
            "#!/bin/sh\n"
            "set -eu\n"
            "mkdir -p build\n"
            "in_val=$(cat input.txt 2>/dev/null || echo none)\n"
            "printf 'mac-artifact:%s:%s:%s\\n' \"$in_val\" \"${CONFIGURATION:-unset}\" \"$*\" > build/result.txt\n"
            "printf 'MACOS_XCODEBUILD cwd=%s args=%s cfg=%s\\n' \"$(pwd)\" \"$*\" \"${CONFIGURATION:-unset}\"\n"
            "printf 'xcodebuild-stderr-ok\\n' >&2\n",
            encoding="utf-8",
        )
        fake_xcodebuild.chmod(0o755)

        # Fake macOS `xcrun`: verifies subtool normalization (e.g. `simctl` -> `xcrun simctl`).
        fake_xcrun = self.macos_bin / "xcrun"
        fake_xcrun.write_text(
            "#!/bin/sh\n"
            "printf 'MACOS_XCRUN:%s\\n' \"$*\"\n",
            encoding="utf-8",
        )
        fake_xcrun.chmod(0o755)

        self.state = DualPoolFakeControlState(root / "sandboxes", self.macos_bin)
        self.server, self.endpoint = _start_dual_pool_server(self.state)
        self.addCleanup(self.server.shutdown)
        self.addCleanup(self.server.server_close)

    def test_sync_linux_only_never_spawns_macos_and_hybrid_offloads_with_workspace_sync(self) -> None:
        cfg = AppleRoutingConfig(
            workspace_dir="/workspace",
            macos_workspace_dir="/workspace",
            macos_lifecycle="pause",
            poll_interval_secs=0.02,
        )
        with AppleRouter.open(endpoint=self.endpoint, config=cfg) as router:
            # 1. Pure Linux command -> 0 macOS sandboxes created!
            r1 = router.run(
                ["/bin/sh", "-c", "printf 'from-linux' > input.txt && echo linux-ok"],
                cwd="/workspace",
            )
            self.assertTrue(r1.ok)
            self.assertEqual(r1.target, "linux")
            self.assertEqual(r1.text().strip(), "linux-ok")
            self.assertEqual(len(self.state.created_by_pool["macos-arm64"]), 0)
            self.assertIsNone(router.macos_sandbox)

            # 2. Compound shell script: runs Linux prep, invokes nested `xcodebuild` + `simctl`,
            # then reads macOS-generated `build/result.txt` back inside Linux!
            r2 = router.run(
                "echo step1 && CONFIGURATION=Release xcodebuild -scheme Backchat && simctl list devices && cat build/result.txt",
                cwd="/workspace",
            )
            self.assertTrue(r2.ok, f"stderr={r2.stderr_text()}")
            self.assertEqual(r2.target, "hybrid")
            self.assertEqual(len(r2.offloaded_calls), 2)
            self.assertEqual(r2.offloaded_calls[0].tool, "xcodebuild")
            self.assertEqual(r2.offloaded_calls[1].tool, "simctl")
            self.assertEqual(
                r2.offloaded_calls[1].resolved_command,
                ("xcrun", "simctl", "list", "devices"),
            )
            self.assertIn("MACOS_XCODEBUILD", r2.text())
            self.assertIn("cfg=Release", r2.text())
            self.assertIn("MACOS_XCRUN:simctl list devices", r2.text())
            self.assertIn("mac-artifact:from-linux:Release:-scheme Backchat", r2.text())
            self.assertIn("xcodebuild-stderr-ok", r2.stderr_text())

            # Only 1 macOS sandbox was lazily created, and `macos_lifecycle="pause"` paused it
            # after the run finished so its 2-VM slot is freed!
            self.assertEqual(len(self.state.created_by_pool["macos-arm64"]), 1)
            mac_id = self.state.created_by_pool["macos-arm64"][0]
            self.assertEqual(self.state.sandboxes[mac_id]["observed"], "Paused")

            # 3. Direct Apple fast-path resumes the paused macOS sandbox cleanly!
            r3 = router.run(["simctl", "boot", "iPhone-16"], cwd="/workspace")
            self.assertTrue(r3.ok)
            self.assertEqual(r3.target, "macos")
            self.assertEqual(r3.text().strip(), "MACOS_XCRUN:simctl boot iPhone-16")
            self.assertEqual(len(self.state.created_by_pool["macos-arm64"]), 1)
            events = [ev for sb, ev in self.state.lifecycle_events if sb == mac_id]
            self.assertEqual(events, ["create:macos-arm64", "assign", "pause", "resume", "pause"])

            # Routing memory tracked all 3 runs accurately.
            summary = router.memory.summary()
            self.assertEqual(summary["total_runs"], 3)
            self.assertEqual(summary["linux_only_runs"], 1)
            self.assertEqual(summary["apple_runs"], 2)

        # Exiting context manager destroyed both Linux and macOS sandboxes cleanly.
        self.assertEqual(self.state.sandboxes[mac_id]["observed"], "Stopped")

    def test_ephemeral_lifecycle_and_offload_failure_unblocks_shim(self) -> None:
        cfg = AppleRoutingConfig(
            workspace_dir="/workspace",
            macos_lifecycle="ephemeral",
            poll_interval_secs=0.02,
        )
        with AppleRouter.open(endpoint=self.endpoint, config=cfg) as router:
            # First call succeeds and immediately destroys ephemeral macOS sandbox.
            r1 = router.run("echo prep && xcodebuild -version", cwd="/workspace")
            self.assertTrue(r1.ok)
            self.assertEqual(len(self.state.created_by_pool["macos-arm64"]), 1)
            first_mac = self.state.created_by_pool["macos-arm64"][0]
            self.assertEqual(self.state.sandboxes[first_mac]["observed"], "Stopped")

            # Second call simulates macOS failure -> shim unblocks with exit 125 instead of hanging!
            self.state.fail_macos_exec = True
            r2 = router.run("echo before && xcodebuild -scheme Broken", cwd="/workspace")
            self.assertFalse(r2.ok)
            self.assertEqual(r2.exit_code, 125)
            self.assertIn("Apple offload for xcodebuild failed", r2.stderr_text())

    def test_async_apple_router_end_to_end(self) -> None:
        async def scenario() -> None:
            cfg = AppleRoutingConfig(
                workspace_dir="/workspace",
                macos_lifecycle="reuse",
                poll_interval_secs=0.02,
            )
            async with await AsyncAppleRouter.open(endpoint=self.endpoint, config=cfg) as router:
                r_linux = await router.run("echo async-linux-only", cwd="/workspace")
                self.assertTrue(r_linux.ok)
                self.assertEqual(r_linux.target, "linux")
                self.assertEqual(len(self.state.created_by_pool["macos-arm64"]), 0)

                r_hybrid = await router.run(
                    "printf 'async-src' > input.txt && xcodebuild -scheme AsyncApp && cat build/result.txt",
                    cwd="/workspace",
                )
                self.assertTrue(r_hybrid.ok, r_hybrid.stderr_text())
                self.assertEqual(r_hybrid.target, "hybrid")
                self.assertIn("mac-artifact:async-src:unset:-scheme AsyncApp", r_hybrid.text())
                self.assertEqual(len(self.state.created_by_pool["macos-arm64"]), 1)

        asyncio.run(scenario())


if __name__ == "__main__":
    unittest.main()
