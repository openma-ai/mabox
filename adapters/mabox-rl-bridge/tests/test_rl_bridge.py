"""End-to-end Disaggregated Async RL (T + R + S) simulation tests for mabox-rl-bridge (#237)."""

from __future__ import annotations

import json
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

_REPO = Path(__file__).resolve().parents[3]
for p in (
    _REPO / "adapters" / "mabox-kv-connector" / "python",
    _REPO / "adapters" / "mabox-kv-connector" / "tests",
    _REPO / "adapters" / "mabox-rl-bridge",
):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from mabox_kv_connector import TenantNamespace
from mabox_rl_bridge import (
    DisaggregatedRlBridge,
    DisaggregatedRlBridgeConfig,
    DisaggregatedRlScaler,
    ElasticScalingConfig,
    TrajectoryPhase,
    TrajectorySample,
)
from test_kv_connector import InProcessBulkMemoryServer


class MockLifecycleUdsServer:
    """Emits #235 `mabox-node` NDJSON lifecycle events over a local Unix Domain Socket."""

    def __init__(self, sock_path: Path) -> None:
        self.sock_path = sock_path
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.bind(str(sock_path))
        self._sock.listen(4)
        self._sock.settimeout(0.1)
        self._clients: list[socket.socket] = []
        self._stop = threading.Event()
        self._seq = 0
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
                self._clients.append(conn)
            except socket.timeout:
                continue
            except OSError:
                break

    def wait_for_subscriber(self, timeout_sec: float = 3.0) -> None:
        deadline = time.monotonic() + timeout_sec
        while not self._clients and time.monotonic() < deadline:
            time.sleep(0.01)

    def publish_exec_exited(self, sandbox_id: str, operation_id: str, exit_code: int = 0) -> None:
        self._seq += 1
        # Exact `#235` `mabox-protocol::NodeLifecycleEvent::ExecExited` NDJSON schema!
        line = (
            json.dumps(
                {
                    "seq": self._seq,
                    "node_id": "node-rl-1",
                    "timestamp_unix_ms": int(time.time() * 1000),
                    "event": {
                        "type": "exec_exited",
                        "tenant": "rl-tenant",
                        "sandbox_id": sandbox_id,
                        "operation_id": operation_id,
                        "exit_code": exit_code,
                        "duration_ms": 120,
                    },
                },
                separators=(",", ":"),
            )
            + "\n"
        ).encode("utf-8")
        for c in list(self._clients):
            c.sendall(line)

    def close(self) -> None:
        self._stop.set()
        for c in self._clients:
            try:
                c.close()
            except OSError:
                pass
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)


class TestMaboxRlBridge(unittest.TestCase):
    SALT = "d" * 64

    def test_full_agentic_rl_loop_ski_rental_prefetch_pin_evict_replay_and_scaling(self) -> None:
        bulk_srv = InProcessBulkMemoryServer(auth_token="rl-secret")
        with tempfile.TemporaryDirectory(prefix="mabox-rl-") as td:
            uds_path = Path(td) / "lifecycle.sock"
            uds_srv = MockLifecycleUdsServer(uds_path)
            try:
                cfg = DisaggregatedRlBridgeConfig(
                    bulk_endpoints=[bulk_srv.endpoint],
                    namespace=TenantNamespace("rl-tenant", self.SALT),
                    model_id="qwen3-coder-30b",
                    auth_token="rl-secret",
                    offload_threshold_ms=250.0,
                    initial_policy_gen=1,
                    partial_rollout_max_staleness=0,
                    lifecycle_uds_path=uds_path,
                    prefer_native_pyo3=False,
                )
                with DisaggregatedRlBridge(cfg) as bridge:
                    uds_srv.wait_for_subscriber()

                    # 1. Store & Pin shared system prompt -> MUST survive Tier-2 LRU eviction pressure!
                    bridge.kv_client.put_kv("shared_sys_prompt", b"SYS_KV" * 1024, tag=1)
                    self.assertEqual(bridge.lifecycle.pin_shared_prefix("shared_sys_prompt"), 1)
                    bridge.kv_client.put_kv("unpinned_noise", b"NOISE" * 1024, tag=1)
                    self.assertGreaterEqual(bulk_srv.simulate_lru_pressure_evict_unpinned(), 1)
                    self.assertEqual(bridge.kv_client.batch_exists(["shared_sys_prompt", "unpinned_noise"]), [True, False])

                    # 2. Register 2 trajectories sharing the SAME sandbox_id to prove strict `#235`
                    #    `operation_id` filtering: fast tool call (<250ms stays in HBM) vs long tool call (>=250ms offloads!)
                    bridge.offload.register_trajectory(
                        "traj-fast", "sb-shared", policy_gen=1, kv_blocks={"t_fast_b0": b"FAST_KV"}
                    )
                    bridge.offload.register_trajectory(
                        "traj-long", "sb-shared", policy_gen=1, kv_blocks={"t_long_b0": b"LONG_KV" * 512}
                    )
                    t0 = 1000.0
                    bridge.offload.on_tool_call_started("traj-fast", exec_id="op-fast-1", now_monotonic=t0)
                    bridge.offload.on_tool_call_started("traj-long", exec_id="op-long-2", now_monotonic=t0)

                    # At +100ms (< 250ms threshold): ZERO premature offloads!
                    self.assertEqual(bridge.offload.evaluate_offloads(now_monotonic=t0 + 0.100), [])
                    uds_srv.publish_exec_exited("sb-shared", "op-fast-1")
                    deadline = time.monotonic() + 2.0
                    while bridge.offload.get("traj-fast").phase != TrajectoryPhase.DECODING and time.monotonic() < deadline:
                        time.sleep(0.01)
                    self.assertEqual(bridge.offload.get("traj-fast").phase, TrajectoryPhase.DECODING)
                    # Sibling trajectory on same sandbox MUST remain IN_TOOL_CALL!
                    self.assertEqual(bridge.offload.get("traj-long").phase, TrajectoryPhase.IN_TOOL_CALL)

                    # At +260ms (>= 250ms threshold): traj-long offloads to Tier-1/Tier-2!
                    self.assertEqual(
                        bridge.offload.evaluate_offloads(now_monotonic=t0 + 0.260),
                        ["traj-long"],
                    )
                    self.assertEqual(bridge.offload.get("traj-long").phase, TrajectoryPhase.OFFLOADED)

                    # Simulate Tier-1 eviction so Prefetch actually warms Tier-1 from Tier-2!
                    bulk_srv.clear_tier1_simulate_restart()
                    uds_srv.publish_exec_exited("sb-shared", "op-long-2")
                    deadline = time.monotonic() + 2.0
                    while not bridge.prefetch_pipeline.records and time.monotonic() < deadline:
                        time.sleep(0.01)
                    self.assertEqual(len(bridge.prefetch_pipeline.records), 1)
                    rec = bridge.prefetch_pipeline.records[0]
                    self.assertEqual(rec.trajectory_id, "traj-long")
                    self.assertEqual(rec.exec_id, "op-long-2")
                    self.assertFalse(rec.suppressed_stale)
                    self.assertEqual(rec.warmed_keys, 1)
                    self.assertEqual(bridge.offload.get("traj-long").phase, TrajectoryPhase.PREFETCHED)

                    # 3. Completed rollout -> Zero-Copy Replay Buffer -> Trainer (T) consumes!
                    sample = TrajectorySample(
                        trajectory_id="traj-long",
                        sandbox_id="sb-2",
                        policy_gen=1,
                        prompt_tokens=[1, 2, 3],
                        completion_tokens=[4, 5, 6, 7],
                        reward=1.0,
                    )
                    bridge.replay_buffer.publish_chunk([sample], policy_gen=1)
                    self.assertEqual(bridge.replay_buffer.pending_chunks, 1)
                    consumed = bridge.replay_buffer.consume_next_chunk()
                    self.assertEqual(consumed, [sample])

                    # 4. Policy weight sync (gen 1 -> 2): EvictByTag(1) reclaims unpinned gen-1 KV in O(1),
                    #    while pinned shared_sys_prompt stays protected until unpinned!
                    bridge.offload.register_trajectory(
                        "traj-stale", "sb-3", policy_gen=1, kv_blocks={"t_stale_b0": b"STALE"}
                    )
                    bridge.offload.on_tool_call_started("traj-stale", exec_id="ex-3", now_monotonic=t0)
                    bridge.offload.evaluate_offloads(now_monotonic=t0 + 0.300)
                    sync_rep = bridge.lifecycle.sync_policy_weights(2)
                    assert sync_rep.evict_report is not None
                    self.assertGreaterEqual(sync_rep.evict_report.reclaimed_entries, 1)
                    self.assertGreaterEqual(sync_rep.evict_report.deferred_pinned_entries, 1)
                    # Stale traj-stale ExecExited MUST suppress prefetch (INV-S47)!
                    uds_srv.publish_exec_exited("sb-3", "ex-3")
                    deadline = time.monotonic() + 2.0
                    while len(bridge.prefetch_pipeline.records) < 2 and time.monotonic() < deadline:
                        time.sleep(0.01)
                    self.assertTrue(bridge.prefetch_pipeline.records[1].suppressed_stale)
                    self.assertEqual(bridge.offload.get("traj-stale").phase, TrajectoryPhase.RECLAIMED)

                    # Unpin shared prefix -> subsequent EvictByTag(1) reclaims it cleanly
                    self.assertEqual(bridge.lifecycle.unpin_shared_prefix("shared_sys_prompt"), 0)
                    final_evict = bridge.kv_client.evict_by_tag(1)
                    self.assertGreaterEqual(final_evict.reclaimed_entries, 1)
                    self.assertEqual(bridge.kv_client.batch_exists(["shared_sys_prompt"]), [False])
            finally:
                uds_srv.close()
                bulk_srv.close()

    def test_elastic_scaling_hooks_watermarks_and_50ms_sandbox_slo(self) -> None:
        scaler = DisaggregatedRlScaler(
            ElasticScalingConfig(
                replay_low_watermark=8,
                replay_high_watermark=64,
                sandbox_target_queue_wait_ms=50.0,
            )
        )
        # Starved Trainer + high sandbox queue wait -> scale up both R and S!
        up = scaler.evaluate(
            current_rollout_workers=8,
            current_sandbox_workers=16,
            replay_pending_chunks=2,
            sandbox_queue_wait_p95_ms=120.0,
        )
        self.assertGreater(up.desired_rollout_workers, 8)
        self.assertGreater(up.desired_sandbox_workers, 16)

        # Backpressured Replay Buffer + idle sandboxes -> scale down both R and S!
        down = scaler.evaluate(
            current_rollout_workers=16,
            current_sandbox_workers=16,
            replay_pending_chunks=90,
            sandbox_queue_wait_p95_ms=3.0,
        )
        self.assertLess(down.desired_rollout_workers, 16)
        self.assertLess(down.desired_sandbox_workers, 16)


if __name__ == "__main__":
    unittest.main()
