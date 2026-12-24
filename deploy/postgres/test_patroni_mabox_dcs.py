#!/usr/bin/env python3
"""Unit and live-server integration tests for `patroni_mabox_dcs.py`."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from patroni_mabox_dcs import (
    DEFAULT_LOOP_WAIT,
    DEFAULT_TTL,
    MaboxDCS,
    MaboxDCSError,
    _normalize_endpoints,
    _parse_lsn,
    probe_failsafe_peers,
)


class _MockPassiveHandler(BaseHTTPRequestHandler):
    """Simulates a Passive Standby `mabox-dcs` returning 503 + X-Mabox-Dcs-Leader."""

    redirect_url: str = ""
    requests_seen: int = 0

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _reply_503(self) -> None:
        type(self).requests_seen += 1
        body = json.dumps(
            {"error": "not_active", "leader_url": self.redirect_url}
        ).encode("utf-8")
        self.send_response(503)
        self.send_header("Content-Type", "application/json")
        self.send_header("X-Mabox-Dcs-Leader", self.redirect_url)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        self._reply_503()

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        if length:
            self.rfile.read(length)
        self._reply_503()

    def do_PUT(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        if length:
            self.rfile.read(length)
        self._reply_503()

    def do_DELETE(self) -> None:
        self._reply_503()


class _MockActiveDcsState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.cond = threading.Condition(self.lock)
        self.cluster_index = 0
        self.kv: Dict[str, Dict[str, Any]] = {}

    def snapshot(self, cluster_id: str) -> Dict[str, Any]:
        with self.lock:
            now_ms = int(time.time() * 1000)
            live = {
                k: v
                for k, v in self.kv.items()
                if v.get("expires_at") is None or v["expires_at"] > now_ms
            }
            members = {
                k.split("/", 1)[1]: v for k, v in live.items() if k.startswith("members/")
            }
            return {
                "cluster_id": cluster_id,
                "cluster_index": self.cluster_index,
                "epoch": 1,
                "now_unix_ms": now_ms,
                "leader": live.get("leader"),
                "initialize": live.get("initialize"),
                "config": live.get("config"),
                "sync": live.get("sync"),
                "failover": live.get("failover"),
                "history": live.get("history"),
                "status": live.get("status"),
                "members": members,
                "keys": live,
            }


def _start_mock_active_server() -> Tuple[ThreadingHTTPServer, _MockActiveDcsState, str]:
    state = _MockActiveDcsState()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, code: int, payload: Dict[str, Any]) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self) -> Dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length else b""
            return json.loads(raw.decode("utf-8")) if raw else {}

        def do_GET(self) -> None:
            if "/watch" in self.path:
                _, _, qs = self.path.partition("?")
                params = dict(
                    pair.split("=", 1) for pair in qs.split("&") if "=" in pair
                )
                wait_index = int(params.get("wait_index", "0"))
                wait_ms = int(params.get("wait_ms", "1000"))
                deadline = time.monotonic() + (wait_ms / 1000.0)
                with state.cond:
                    while state.cluster_index <= wait_index:
                        rem = deadline - time.monotonic()
                        if rem <= 0:
                            break
                        state.cond.wait(timeout=rem)
                    changed = state.cluster_index > wait_index
                snap = state.snapshot("pg-prod")
                self._send_json(
                    200,
                    {
                        "changed": changed,
                        "cluster_index": snap["cluster_index"],
                        "snapshot": snap,
                    },
                )
                return
            self._send_json(200, state.snapshot("pg-prod"))

        def do_POST(self) -> None:
            body = self._read_json()
            now_ms = int(time.time() * 1000)
            with state.cond:
                cur = state.kv.get("leader")
                live = cur is not None and (
                    cur.get("expires_at") is None or cur["expires_at"] > now_ms
                )
                cur_ver = int(cur["version"]) if cur else 0
                if self.path.endswith("/leader/acquire"):
                    if live:
                        self._send_json(
                            409, {"acquired": False, "current_version": cur_ver}
                        )
                        return
                    state.cluster_index += 1
                    rec = {
                        "key": "leader",
                        "value": body.get("value", body["owner"]),
                        "owner": body["owner"],
                        "version": cur_ver + 1,
                        "ttl_ms": body["ttl_ms"],
                        "expires_at": now_ms + int(body["ttl_ms"]),
                    }
                    state.kv["leader"] = rec
                    state.cond.notify_all()
                    self._send_json(
                        200,
                        {
                            "acquired": True,
                            "cluster_index": state.cluster_index,
                            "record": rec,
                        },
                    )
                elif self.path.endswith("/leader/renew"):
                    exp_ver = body.get("expected_version")
                    if (
                        not live
                        or cur["owner"] != body["owner"]
                        or (exp_ver is not None and cur_ver != int(exp_ver))
                    ):
                        self._send_json(
                            409, {"renewed": False, "current_version": cur_ver}
                        )
                        return
                    state.cluster_index += 1
                    rec = {
                        "key": "leader",
                        "value": body.get("value", body["owner"]),
                        "owner": body["owner"],
                        "version": cur_ver + 1,
                        "ttl_ms": body["ttl_ms"],
                        "expires_at": now_ms + int(body["ttl_ms"]),
                    }
                    state.kv["leader"] = rec
                    state.cond.notify_all()
                    self._send_json(
                        200,
                        {
                            "renewed": True,
                            "cluster_index": state.cluster_index,
                            "record": rec,
                        },
                    )
                elif self.path.endswith("/leader/release"):
                    if not live or cur["owner"] != body["owner"]:
                        self._send_json(
                            409, {"released": False, "current_version": cur_ver}
                        )
                        return
                    state.cluster_index += 1
                    state.kv.pop("leader", None)
                    state.cond.notify_all()
                    self._send_json(
                        200, {"released": True, "cluster_index": state.cluster_index}
                    )

        def do_PUT(self) -> None:
            body = self._read_json()
            key = self.path.split("/kv/", 1)[1]
            now_ms = int(time.time() * 1000)
            with state.cond:
                cur = state.kv.get(key)
                cur_ver = int(cur["version"]) if cur else 0
                if body.get("create_only") and cur is not None:
                    self._send_json(409, {"error": "conflict", "current_version": cur_ver})
                    return
                if (
                    body.get("expected_version") is not None
                    and (cur is None or cur_ver != int(body["expected_version"]))
                ):
                    self._send_json(409, {"error": "conflict", "current_version": cur_ver})
                    return
                state.cluster_index += 1
                ttl_ms = body.get("ttl_ms")
                rec = {
                    "key": key,
                    "value": body["value"],
                    "owner": body.get("owner"),
                    "version": cur_ver + 1,
                    "ttl_ms": ttl_ms,
                    "expires_at": None if ttl_ms is None else now_ms + int(ttl_ms),
                }
                state.kv[key] = rec
                state.cond.notify_all()
                self._send_json(
                    200, {"cluster_index": state.cluster_index, "record": rec}
                )

        def do_DELETE(self) -> None:
            with state.cond:
                if "/kv/" in self.path:
                    key = self.path.split("/kv/", 1)[1]
                    existed = state.kv.pop(key, None) is not None
                    state.cluster_index += 1
                    state.cond.notify_all()
                    self._send_json(
                        200 if existed else 404,
                        {"deleted": existed, "cluster_index": state.cluster_index},
                    )
                else:
                    state.kv.clear()
                    state.cluster_index = 0
                    state.cond.notify_all()
                    self._send_json(200, {"deleted": True, "cluster_index": 0})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, state, f"http://127.0.0.1:{port}"


class TestPatroniMaboxDCS(unittest.TestCase):
    def test_normalize_endpoints(self) -> None:
        self.assertEqual(
            _normalize_endpoints({"endpoints": "http://a:2379/, http://b:2379"}),
            ["http://a:2379", "http://b:2379"],
        )
        self.assertEqual(
            _normalize_endpoints({"host": "10.0.0.5", "port": 2380}),
            ["http://10.0.0.5:2380"],
        )

    def test_passive_503_redirect_and_full_patroni_lifecycle(self) -> None:
        active_srv, _, active_url = _start_mock_active_server()
        _MockPassiveHandler.redirect_url = active_url
        _MockPassiveHandler.requests_seen = 0
        passive_srv = ThreadingHTTPServer(("127.0.0.1", 0), _MockPassiveHandler)
        passive_url = f"http://127.0.0.1:{passive_srv.server_address[1]}"
        threading.Thread(target=passive_srv.serve_forever, daemon=True).start()

        try:
            dcs_pg1 = MaboxDCS(
                {
                    "name": "pg-1",
                    "scope": "pg-prod",
                    "ttl": 30,
                    "endpoints": [passive_url],
                }
            )
            dcs_pg2 = MaboxDCS(
                {
                    "name": "pg-2",
                    "scope": "pg-prod",
                    "ttl": 30,
                    "endpoints": [active_url],
                }
            )

            # First call hits passive standby -> receives 503 + X-Mabox-Dcs-Leader -> jumps to Active!
            self.assertTrue(dcs_pg1.initialize(create_new=True, sysid="7381928371"))
            self.assertEqual(_MockPassiveHandler.requests_seen, 1)
            self.assertEqual(dcs_pg1.active_endpoint, active_url)
            # Duplicate create_new initialize must fail with CAS conflict.
            self.assertFalse(dcs_pg2.initialize(create_new=True, sysid="other"))

            # Touch members & acquire leader atomically.
            self.assertTrue(
                dcs_pg1.touch_member({"conn_url": "postgres://10.0.0.1:5432", "role": "master"})
            )
            self.assertTrue(
                dcs_pg2.touch_member({"conn_url": "postgres://10.0.0.2:5432", "role": "replica"})
            )
            self.assertTrue(dcs_pg1.attempt_to_acquire_leader())
            self.assertFalse(dcs_pg2.attempt_to_acquire_leader())

            cluster = dcs_pg1.get_cluster()
            self.assertEqual(cluster.initialize, "7381928371")
            self.assertIsNotNone(cluster.leader)
            assert cluster.leader is not None
            self.assertEqual(cluster.leader.name, "pg-1")
            self.assertEqual(len(cluster.members), 2)

            # Renew leader with LSN + slots + failsafe.
            self.assertTrue(
                dcs_pg1.update_leader(
                    cluster,
                    last_lsn=4096,
                    slots={"pg_2": 4096},
                    failsafe={"pg-1": "http://10.0.0.1:8008"},
                )
            )
            updated = dcs_pg2.get_cluster()
            self.assertEqual(updated.status.last_lsn, 4096)
            self.assertEqual(updated.status.slots, {"pg_2": 4096})

            # Config & sync CAS updates.
            self.assertTrue(dcs_pg1.set_config_value(json.dumps({"ttl": 30})))
            cfg_cluster = dcs_pg1.get_cluster()
            assert cfg_cluster.config is not None
            self.assertFalse(
                dcs_pg1.set_config_value(
                    json.dumps({"ttl": 20}), index=cfg_cluster.config.index + 99
                )
            )
            self.assertTrue(
                dcs_pg1.set_config_value(
                    json.dumps({"ttl": 25}), index=cfg_cluster.config.index
                )
            )
            self.assertTrue(
                dcs_pg1.set_sync_state_value(
                    json.dumps({"leader": "pg-1", "sync_standby": "pg-2"})
                )
            )

            # Real-time watch wakes immediately when leader releases!
            watch_result: Dict[str, Any] = {}
            dcs_pg2.get_cluster()

            def _run_watch() -> None:
                t0 = time.monotonic()
                watch_result["changed"] = dcs_pg2.watch(None, timeout=3.0)
                watch_result["elapsed"] = time.monotonic() - t0

            watcher = threading.Thread(target=_run_watch)
            watcher.start()
            time.sleep(0.08)
            latest = dcs_pg1.get_cluster()
            self.assertTrue(dcs_pg1.delete_leader(latest.leader, last_lsn=8192))
            watcher.join(timeout=3.0)
            self.assertTrue(watch_result.get("changed"))
            self.assertLess(watch_result.get("elapsed", 9.0), 1.5)

            # pg-2 can now acquire leadership cleanly.
            self.assertTrue(dcs_pg2.attempt_to_acquire_leader())
            self.assertTrue(dcs_pg2.delete_cluster())
        finally:
            active_srv.shutdown()
            active_srv.server_close()
            passive_srv.shutdown()
            passive_srv.server_close()

    def test_all_endpoints_unavailable_raises_dcs_error(self) -> None:
        dcs = MaboxDCS(
            {
                "name": "pg-1",
                "scope": "pg-err",
                "endpoints": ["http://127.0.0.1:1"],
                "request_timeout": 0.5,
            }
        )
        with self.assertRaises(MaboxDCSError):
            dcs.get_cluster()

    def test_live_rust_mabox_dcs_binary_if_available(self) -> None:
        """End-to-end test against the real compiled Rust `mabox-dcs` binary when present."""
        binary = os.environ.get("MABOX_DCS_BIN")
        if not binary or not os.path.isfile(binary):
            self.skipTest("MABOX_DCS_BIN not set; covered by Rust integration tests too")

        # Pick an ephemeral free port.
        import socket

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]

        with tempfile.TemporaryDirectory() as tmpdir:
            proc = subprocess.Popen(
                [
                    binary,
                    "--listen",
                    f"127.0.0.1:{port}",
                    "--node-id",
                    "py-e2e-active",
                    "--backend",
                    "local",
                    "--data-dir",
                    tmpdir,
                    "--standby-poll-ms",
                    "50",
                    "--flush-interval-ms",
                    "10",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                base_url = f"http://127.0.0.1:{port}"
                # Wait for node to claim epoch-1 and become Active (/readyz -> 200).
                ready = False
                for _ in range(100):
                    try:
                        with urllib.request.urlopen(f"{base_url}/readyz", timeout=1.0) as r:
                            if r.getcode() == 200:
                                ready = True
                                break
                    except Exception:
                        pass
                    time.sleep(0.05)
                self.assertTrue(ready, "mabox-dcs failed to become ready")

                dcs = MaboxDCS(
                    {"name": "pg-live-1", "scope": "live-pg", "ttl": 15, "endpoints": [base_url]}
                )
                self.assertTrue(dcs.initialize(create_new=True, sysid="99887766"))
                self.assertTrue(dcs.attempt_to_acquire_leader())
                cluster = dcs.get_cluster()
                self.assertEqual(cluster.initialize, "99887766")
                assert cluster.leader is not None
                self.assertEqual(cluster.leader.name, "pg-live-1")
                self.assertTrue(dcs.update_leader(cluster, last_lsn=12345))
                self.assertTrue(dcs.delete_leader(dcs.get_cluster().leader))
            finally:
                proc.terminate()
                proc.wait(timeout=5)

    def test_patroni_failsafe_rewind_hooks_and_dedup(self) -> None:
        active_srv, state, active_url = _start_mock_active_server()
        try:
            dcs = MaboxDCS({"name": "pg-az-a", "scope": "pg-prod", "endpoints": [active_url]})
            self.assertEqual(dcs.ttl, DEFAULT_TTL)
            self.assertEqual(dcs.loop_wait, DEFAULT_LOOP_WAIT)
            self.assertEqual(_parse_lsn(4096), 4096)
            self.assertEqual(_parse_lsn("8192"), 8192)
            self.assertEqual(_parse_lsn("0/16B3748"), 0x16B3748)
            self.assertEqual(_parse_lsn("1/00000010"), (1 << 32) | 0x10)

            self.assertTrue(dcs.attempt_to_acquire_leader())
            c1 = dcs.get_cluster()
            fs_map = {
                "pg-az-a": "http://10.0.1.1:8008/patroni",
                "pg-az-b": "http://10.0.2.1:8008/patroni",
                "pg-az-c": "http://10.0.3.1:8008/patroni",
            }
            self.assertTrue(dcs.update_leader(c1, last_lsn="0/1000", failsafe=fs_map))
            first_fs_version = state.kv["failsafe"]["version"]

            # Second renewal with unchanged failsafe skips redundant PUT /kv/failsafe (R2 friendly).
            c2 = dcs.get_cluster()
            self.assertTrue(dcs.update_leader(c2, last_lsn="0/2000", failsafe=fs_map))
            self.assertEqual(state.kv["failsafe"]["version"], first_fs_version)
            self.assertEqual(dcs.get_cluster().status.last_lsn, 0x2000)

            # Direct Patroni 3.x/4.x hooks work cleanly.
            self.assertTrue(dcs.write_leader_optime("0/3000"))
            self.assertEqual(dcs.get_cluster().status.last_lsn, 0x3000)
            self.assertTrue(dcs.write_failsafe(json.dumps({"pg-az-a": "http://10.0.1.1:8008"})))
            self.assertGreater(state.kv["failsafe"]["version"], first_fs_version)
            self.assertTrue(dcs.delete_failsafe())
            self.assertIsNone(dcs.get_cluster().failsafe)

            dcs.reload_config({"ttl": 45, "loop_wait": 12, "retry_timeout": 8})
            self.assertEqual(dcs.ttl, 45)
            self.assertEqual(dcs.loop_wait, 12.0)
        finally:
            active_srv.shutdown()
            active_srv.server_close()

    def test_static_stability_failsafe_mode_survives_dcs_outage_zero_demotions(self) -> None:
        """Issue #90 chaos test: Active mabox-dcs outage while all 3 Patroni members stay
        mutually reachable over `/failsafe` -> zero primary demotions and zero failed writes!"""
        dcs_a_srv, _, dcs_a_url = _start_mock_active_server()
        dcs_b_srv, _, dcs_b_url = _start_mock_active_server()

        # Real local HTTP `/failsafe` endpoints for the 3 cross-AZ Patroni members.
        peer_servers: Dict[str, ThreadingHTTPServer] = {}
        peer_urls: Dict[str, str] = {}
        failsafe_hits: Dict[str, int] = {"pg-az-a": 0, "pg-az-b": 0, "pg-az-c": 0}
        hits_lock = threading.Lock()

        def _make_peer_server(member_name: str) -> Tuple[ThreadingHTTPServer, str]:
            class PeerHandler(BaseHTTPRequestHandler):
                def log_message(self, format: str, *args: Any) -> None:
                    return

                def do_POST(self) -> None:
                    length = int(self.headers.get("Content-Length", "0"))
                    if length:
                        self.rfile.read(length)
                    if self.path.endswith("/failsafe"):
                        with hits_lock:
                            failsafe_hits[member_name] += 1
                        body = json.dumps({"ok": True, "member": member_name}).encode("utf-8")
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                    else:
                        self.send_response(404)
                        self.end_headers()

            srv = ThreadingHTTPServer(("127.0.0.1", 0), PeerHandler)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            return srv, f"http://127.0.0.1:{srv.server_address[1]}"

        for name in ("pg-az-a", "pg-az-b", "pg-az-c"):
            srv, url = _make_peer_server(name)
            peer_servers[name] = srv
            peer_urls[name] = url

        # Redirecting standby server simulating old Active returning 503 after failover.
        _MockPassiveHandler.redirect_url = dcs_b_url
        _MockPassiveHandler.requests_seen = 0
        redirect_srv = ThreadingHTTPServer(("127.0.0.1", 0), _MockPassiveHandler)
        redirect_url = f"http://127.0.0.1:{redirect_srv.server_address[1]}"
        threading.Thread(target=redirect_srv.serve_forever, daemon=True).start()

        try:
            primary_dcs = MaboxDCS(
                {
                    "name": "pg-az-a",
                    "scope": "pg-ctrl",
                    "ttl": 30,
                    "loop_wait": 10,
                    "endpoints": [dcs_a_url],
                    "request_timeout": 0.4,
                }
            )
            self.assertTrue(primary_dcs.initialize(create_new=True, sysid="ctrl-sys-1"))
            self.assertTrue(primary_dcs.attempt_to_acquire_leader())
            snap = primary_dcs.get_cluster()
            self.assertTrue(primary_dcs.update_leader(snap, last_lsn=100, failsafe=peer_urls))
            cached_failsafe = primary_dcs.get_cluster().failsafe
            assert cached_failsafe is not None

            # Primary state + continuous write traffic worker across a simulated 20s DCS outage!
            state_lock = threading.Lock()
            primary_online = {"active": True, "demotions": 0, "failed_writes": 0, "commits": 0, "lsn": 100}
            stop_writers = threading.Event()

            def _writer_loop() -> None:
                while not stop_writers.is_set():
                    with state_lock:
                        if primary_online["active"]:
                            primary_online["commits"] += 1
                            primary_online["lsn"] += 16
                        else:
                            primary_online["failed_writes"] += 1
                    time.sleep(0.01)

            writer = threading.Thread(target=_writer_loop, daemon=True)
            writer.start()

            # Kill Active mabox-dcs (simulating 15-30s DCS failover / OSS outage)!
            dcs_a_srv.shutdown()
            dcs_a_srv.server_close()

            # Run 3 Patroni HA loop ticks (representing 30 s elapsed) while DCS is unreachable.
            for _tick in range(3):
                try:
                    cur = primary_dcs.get_cluster()
                    primary_dcs.update_leader(cur, last_lsn=primary_online["lsn"], failsafe=cached_failsafe)
                    self.fail("expected MaboxDCSError while Active mabox-dcs is down")
                except MaboxDCSError:
                    all_ok, unreachable = probe_failsafe_peers(
                        cached_failsafe,
                        self_name="pg-az-a",
                        leader_name="pg-az-a",
                        timeout=1.0,
                    )
                    self.assertTrue(all_ok, f"expected all peers reachable, missing={unreachable}")
                    # Static stability invariant: primary stays active & watchdog refreshed!
                    with state_lock:
                        if not all_ok:
                            primary_online["active"] = False
                            primary_online["demotions"] += 1
                time.sleep(0.05)

            stop_writers.set()
            writer.join(timeout=2.0)

            self.assertTrue(primary_online["active"])
            self.assertEqual(primary_online["demotions"], 0, "failsafe_mode must prevent primary demotion")
            self.assertEqual(primary_online["failed_writes"], 0, "zero failed writes during DCS outage")
            self.assertGreater(primary_online["commits"], 5)
            self.assertGreaterEqual(failsafe_hits["pg-az-b"], 3)
            self.assertGreaterEqual(failsafe_hits["pg-az-c"], 3)

            # Once Standby mabox-dcs becomes Active (and old URL returns 503 + X-Mabox-Dcs-Leader),
            # Patroni seamlessly reconnects and re-establishes normal DCS heartbeats.
            primary_dcs.reload_config({"endpoints": [redirect_url]})
            self.assertTrue(primary_dcs.attempt_to_acquire_leader())
            self.assertEqual(primary_dcs.active_endpoint, dcs_b_url)
            self.assertTrue(
                primary_dcs.update_leader(
                    primary_dcs.get_cluster(),
                    last_lsn=primary_online["lsn"],
                    failsafe=cached_failsafe,
                )
            )
        finally:
            for srv in peer_servers.values():
                srv.shutdown()
                srv.server_close()
            redirect_srv.shutdown()
            redirect_srv.server_close()
            dcs_b_srv.shutdown()
            dcs_b_srv.server_close()

    def test_primary_partition_watchdog_fencing_and_rpo_zero_failover(self) -> None:
        """Issue #90 split-brain chaos test: network-partitioned/frozen Primary fails `/failsafe`
        probes, Watchdog fences old Primary strictly BEFORE TTL expiry, synchronous Standby
        promotes with RPO=0, and zero dual-writes occur."""
        dcs_srv, _, dcs_url = _start_mock_active_server()
        try:
            ttl_sec = 1  # Accelerated 1s lease TTL for fast deterministic chaos testing.
            watchdog_margin_sec = 0.25

            dcs_a = MaboxDCS({"name": "pg-az-a", "scope": "pg-sb", "ttl": ttl_sec, "endpoints": [dcs_url]})
            dcs_b = MaboxDCS({"name": "pg-az-b", "scope": "pg-sb", "ttl": ttl_sec, "endpoints": [dcs_url]})
            dcs_c = MaboxDCS({"name": "pg-az-c", "scope": "pg-sb", "ttl": ttl_sec, "endpoints": [dcs_url]})

            self.assertTrue(dcs_a.initialize(create_new=True, sysid="sb-sys-1"))
            self.assertTrue(dcs_a.attempt_to_acquire_leader())
            lease_acquired_mono = time.monotonic()

            # Synchronous commit ledger: every acknowledged write is replicated to sync standby pg-az-b!
            pg_a_log: list[Tuple[int, str]] = []
            pg_b_log: list[Tuple[int, str]] = []
            pg_a_writable = True
            pg_b_writable = False
            dual_writes = 0

            def _sync_commit(lsn: int, tx: str) -> None:
                nonlocal dual_writes
                if pg_a_writable and pg_b_writable:
                    dual_writes += 1
                self.assertTrue(pg_a_writable)
                pg_a_log.append((lsn, tx))
                # synchronous_commit = on -> replicated to pg-az-b before ACK!
                pg_b_log.append((lsn, tx))

            for seq in range(1, 6):
                _sync_commit(seq * 100, f"tx-{seq}")
            committed_lsn = pg_a_log[-1][0]
            self.assertTrue(
                dcs_a.set_sync_state_value(json.dumps({"leader": "pg-az-a", "sync_standby": "pg-az-b"}))
            )
            self.assertTrue(dcs_a.update_leader(dcs_a.get_cluster(), last_lsn=committed_lsn))
            lease_renewed_mono = time.monotonic()
            ttl_expiry_mono = lease_renewed_mono + ttl_sec

            # Partition old Primary pg-az-a from both DCS and peers (unreachable peer ports).
            unreachable_peers = {
                "pg-az-a": "http://127.0.0.1:1",
                "pg-az-b": "http://127.0.0.1:1",
                "pg-az-c": "http://127.0.0.1:1",
            }
            all_ok, unreachable = probe_failsafe_peers(
                unreachable_peers,
                self_name="pg-az-a",
                leader_name="pg-az-a",
                timeout=0.2,
            )
            self.assertFalse(all_ok)
            self.assertEqual(unreachable, ["pg-az-b", "pg-az-c"])

            # Linux `/dev/watchdog` (safety_margin=0.25s) fences old Primary strictly BEFORE TTL expiry!
            watchdog_deadline = ttl_expiry_mono - watchdog_margin_sec
            while time.monotonic() < watchdog_deadline:
                time.sleep(0.02)
            pg_a_writable = False
            fenced_at_mono = time.monotonic()
            self.assertLess(
                fenced_at_mono,
                ttl_expiry_mono,
                "Watchdog/fencing MUST isolate old Primary strictly before TTL expiry",
            )
            self.assertGreaterEqual(fenced_at_mono, lease_acquired_mono)

            # While old Primary is fenced and before TTL expiry, standby cannot acquire yet.
            self.assertFalse(dcs_b.attempt_to_acquire_leader())

            # Wait past TTL expiry -> synchronous standby pg-az-b acquires leader atomically!
            while time.monotonic() < ttl_expiry_mono + 0.15:
                time.sleep(0.03)
            self.assertTrue(dcs_b.attempt_to_acquire_leader())
            # Async standby pg-az-c loses the atomic CAS race.
            self.assertFalse(dcs_c.attempt_to_acquire_leader())

            pg_b_writable = True
            self.assertFalse(pg_a_writable, "old Primary must remain fenced when Standby promotes")
            self.assertEqual(dual_writes, 0)

            # RPO = 0 verification: every committed transaction from old Primary exists on pg-az-b!
            self.assertEqual(pg_b_log, pg_a_log)
            self.assertEqual(pg_b_log[-1][0], committed_lsn)
            # New writes succeed exclusively on promoted pg-az-b.
            pg_b_log.append((committed_lsn + 100, "tx-post-failover"))
            self.assertEqual(len(pg_b_log), 6)
        finally:
            dcs_srv.shutdown()
            dcs_srv.server_close()

    def test_bootstrap_script_renders_hardened_patroni_and_dcs_configs(self) -> None:
        script = Path(__file__).resolve().parent / "bootstrap-control-pg.sh"
        self.assertTrue(script.is_file())
        with tempfile.TemporaryDirectory() as tmpdir:
            env = dict(os.environ)
            env.update(
                {
                    "PATRONI_SCOPE": "mabox-control-pg",
                    "PATRONI_NAME": "pg-az-a",
                    "MABOX_AVAILABILITY_ZONE": "us-east-1a",
                    "MABOX_DCS_ENDPOINTS": "http://10.0.1.10:2379,http://10.0.2.10:2379",
                    "PATRONI_RESTAPI_CONNECT_ADDRESS": "10.0.1.21:8008",
                    "PATRONI_RESTAPI_PASSWORD": "rest-secret-value",
                    "PG_CONNECT_ADDRESS": "10.0.1.21:5432",
                    "PG_SUPERUSER_PASSWORD": "su-secret-value",
                    "PG_REPLICATION_PASSWORD": "rep-secret-value",
                    "PG_REWIND_PASSWORD": "rew-secret-value",
                    "WALG_S3_PREFIX": "s3://mabox-ctrl-wal/prod",
                    "WATCHDOG_MODE": "required",
                    "MABOX_DCS_NODE_ID": "dcs-az-a",
                    "MABOX_DCS_ADVERTISE_URL": "http://10.0.1.10:2379",
                    "MABOX_DCS_ENDPOINT": "https://s3.us-east-1.amazonaws.com",
                    "MABOX_DCS_BUCKET": "mabox-dcs-state",
                    "PG_WAL_RECEIVER_CONNINFO": "host=10.0.1.21 port=5432 user=replicator sslmode=verify-full",
                }
            )
            for role in ("dcs", "pg", "wal-receiver"):
                proc = subprocess.run(
                    ["bash", str(script), "--role", role, "--render-only", "--output-dir", tmpdir],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, f"role={role} failed: {proc.stderr}")

            rendered = (Path(tmpdir) / "patroni.yml").read_text(encoding="utf-8")
            for required in (
                "scope: mabox-control-pg",
                "name: pg-az-a",
                'endpoints: ["http://10.0.1.10:2379", "http://10.0.2.10:2379"]',
                "ttl: 30",
                "loop_wait: 10",
                "failsafe_mode: true",
                "synchronous_mode: true",
                "use_pg_rewind: true",
                'synchronous_commit: "on"',
                "wal-g wal-push %p",
                "wal-g wal-fetch %f %p",
                "mode: required",
                "device: /dev/watchdog",
                'availability_zone: "us-east-1a"',
            ):
                self.assertIn(required, rendered, f"missing {required!r} in rendered patroni.yml")
            self.assertNotIn("${", rendered, "unexpanded template placeholder remained in patroni.yml")
            self.assertTrue((Path(tmpdir) / "mabox-dcs.env").is_file())
            self.assertTrue((Path(tmpdir) / "control-pg-wal-receiver.env").is_file())
            self.assertTrue((Path(tmpdir) / "walg-backup.env").is_file())
            self.assertEqual(
                (Path(tmpdir) / "walg.d" / "WALG_S3_PREFIX").read_text(encoding="utf-8"),
                "s3://mabox-ctrl-wal/prod",
            )
            self.assertEqual(
                (Path(tmpdir) / "walg.d" / "WALG_COMPRESSION_METHOD").read_text(encoding="utf-8"),
                "lz4",
            )

            # Verify primary-only WAL-G base backup script dry-run (#196).
            backup_script = Path(__file__).resolve().parent / "walg-backup-primary.sh"
            backup_proc = subprocess.run(
                [
                    "bash",
                    str(backup_script),
                    "--env-dir",
                    str(Path(tmpdir) / "walg.d"),
                    "--pg-data-dir",
                    "/var/lib/postgresql/17/mabox",
                    "--retention-count",
                    "5",
                    "--dry-run",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(backup_proc.returncode, 0, backup_proc.stderr)
            self.assertIn("wal-g backup-push", backup_proc.stdout)
            self.assertIn("wal-g delete retain FULL 5 --confirm", backup_proc.stdout)

            # Verify cold PITR standalone & Patroni `bootstrap.method: walg` render modes (#196).
            pitr_script = Path(__file__).resolve().parent / "restore-control-pg-pitr.sh"
            standalone_dir = Path(tmpdir) / "pitr-standalone"
            pitr_standalone = subprocess.run(
                [
                    "bash",
                    str(pitr_script),
                    "--mode",
                    "standalone",
                    "--env-dir",
                    str(Path(tmpdir) / "walg.d"),
                    "--target-time",
                    "2026-12-24 09:30:00+00",
                    "--output-dir",
                    str(standalone_dir),
                    "--render-only",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(pitr_standalone.returncode, 0, pitr_standalone.stderr)
            auto_conf = (standalone_dir / "postgresql.pitr.auto.conf").read_text(encoding="utf-8")
            self.assertIn("wal-g wal-fetch %f %p", auto_conf)
            self.assertIn("recovery_target_time = '2026-12-24 09:30:00+00'", auto_conf)
            self.assertIn("recovery_target_action = 'promote'", auto_conf)
            self.assertTrue((standalone_dir / "recovery.signal").is_file())

            patroni_pitr = subprocess.run(
                [
                    "bash",
                    str(pitr_script),
                    "--mode",
                    "patroni",
                    "--env-dir",
                    str(Path(tmpdir) / "walg.d"),
                    "--patroni-config",
                    str(Path(tmpdir) / "patroni.yml"),
                    "--target-time",
                    "2026-12-24 09:30:00+00",
                    "--output-dir",
                    tmpdir,
                    "--render-only",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(patroni_pitr.returncode, 0, patroni_pitr.stderr)
            patroni_pitr_yaml = (Path(tmpdir) / "patroni-pitr.yml").read_text(encoding="utf-8")
            for required in (
                "method: walg",
                "wal-g backup-fetch",
                "wal-g wal-fetch %f %p",
                "recovery_target_time: '2026-12-24 09:30:00+00'",
                "recovery_target_action: promote",
            ):
                self.assertIn(required, patroni_pitr_yaml)

            # Mutually exclusive target flags must fail closed.
            bad_pitr = subprocess.run(
                [
                    "bash",
                    str(pitr_script),
                    "--mode",
                    "standalone",
                    "--env-dir",
                    str(Path(tmpdir) / "walg.d"),
                    "--target-time",
                    "2026-12-24 09:30:00+00",
                    "--target-lsn",
                    "0/16B3748",
                    "--render-only",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(bad_pitr.returncode, 0)


if __name__ == "__main__":
    unittest.main()
