"""Multi-rank FSDP2 DCP save -> Spot 30s SIGTERM preemption -> cross-node restore tests (#237)."""

from __future__ import annotations

import os
import signal
import sys
import tempfile
import unittest
from pathlib import Path

_REPO = Path(__file__).resolve().parents[3]
for p in (
    _REPO / "adapters" / "mabox-kv-connector" / "python",
    _REPO / "adapters" / "mabox-kv-connector" / "tests",
    _REPO / "adapters" / "mabox-torch",
):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from mabox_kv_connector import BulkPriorityClass, TenantNamespace
from mabox_torch import (
    MaboxDcpConfig,
    MaboxDcpStorageReader,
    MaboxDcpStorageWriter,
    SpotPreemptionEvacuateHook,
    load_latest_committed_manifest,
)
from test_kv_connector import InProcessBulkMemoryServer


class TestMaboxTorchDcp(unittest.TestCase):
    SALT = "c" * 64

    def test_multi_rank_dcp_save_spot_sigterm_evacuate_and_cross_node_restore(self) -> None:
        node_a_srv = InProcessBulkMemoryServer(auth_token="dcp-tok")
        node_b_srv = InProcessBulkMemoryServer(auth_token="dcp-tok")
        with tempfile.TemporaryDirectory(prefix="mabox-dcp-test-") as td:
            manifest_dir = Path(td) / "manifests"
            ns = TenantNamespace("train-org", self.SALT)
            cfg_a = MaboxDcpConfig(
                job_id="fsdp2-llama3-8b",
                world_size=4,
                namespace=ns,
                bulk_endpoints=[node_a_srv.endpoint],
                manifest_dir=manifest_dir,
                auth_token="dcp-tok",
            )

            try:
                # 1. Periodic step 100 multi-rank save across world_size=4 ranks.
                with MaboxDcpStorageWriter(cfg_a, rank=0) as writer:
                    step100_shards = {}
                    for r in range(4):
                        state = {
                            "step": 100,
                            "rank": r,
                            "model.layer0.weight": bytes([0x10 + r]) * 8192,
                            "optimizer.exp_avg": bytes([0x20 + r]) * 8192,
                        }
                        step100_shards[r] = writer.stage_rank_shard(
                            step=100, rank=r, state_dict=state
                        )
                    m100 = writer.commit_step_barrier(step=100, staged_shards=step100_shards)
                    self.assertEqual(m100.step, 100)
                    self.assertEqual(len(m100.shards), 4)

                    # 2. Simulate Spot 30s SIGTERM preemption -> emergency REALTIME step 105 evacuate!
                    hook = SpotPreemptionEvacuateHook(writer, drain_budget_ms=30_000)
                    hook.install()
                    try:
                        os.kill(os.getpid(), signal.SIGTERM)
                        self.assertTrue(hook.is_preempted)
                        self.assertEqual(writer._active_priority, BulkPriorityClass.REALTIME)

                        def emergency_save(w: MaboxDcpStorageWriter):
                            shards = {}
                            for r in range(4):
                                st = {
                                    "step": 105,
                                    "rank": r,
                                    "model.layer0.weight": bytes([0xA0 + r]) * 16384,
                                    "optimizer.exp_avg": bytes([0xB0 + r]) * 16384,
                                    "optimizer.lr": 3e-4,
                                }
                                shards[r] = w.stage_rank_shard(step=105, rank=r, state_dict=st)
                            return w.commit_step_barrier(step=105, staged_shards=shards)

                        evac = hook.run_emergency_evacuate(emergency_save)
                        self.assertTrue(evac.preempted)
                        self.assertFalse(evac.aborted_partial)
                        self.assertEqual(evac.committed_step, 105)

                        # 3. Simulate interrupted mid-save for step 106 (only 2 of 4 ranks staged)
                        #    -> MUST fail closed and leave step_105.manifest.json intact!
                        def partial_save_crash(w: MaboxDcpStorageWriter):
                            partial = {}
                            for r in range(2):
                                partial[r] = w.stage_rank_shard(
                                    step=106, rank=r, state_dict={"step": 106, "rank": r}
                                )
                            return w.commit_step_barrier(step=106, staged_shards=partial)

                        evac_partial = hook.run_emergency_evacuate(partial_save_crash)
                        self.assertTrue(evac_partial.aborted_partial)
                        self.assertIsNone(evac_partial.committed_step)
                        self.assertEqual(evac_partial.preserved_step, 105)
                    finally:
                        hook.uninstall()

                # Verify step_105 is latest committed manifest and zero step_106 manifest exists!
                latest = load_latest_committed_manifest(manifest_dir)
                assert latest is not None
                self.assertEqual(latest.step, 105)
                self.assertFalse((manifest_dir / "step_106.manifest.json").exists())

                # 4. Cross-node Hydrate on Node B reading from [node_b_srv (cold), node_a_srv (peer)]!
                cfg_b = MaboxDcpConfig(
                    job_id="fsdp2-llama3-8b",
                    world_size=4,
                    namespace=ns,
                    bulk_endpoints=[node_b_srv.endpoint, node_a_srv.endpoint],
                    manifest_dir=manifest_dir,
                    auth_token="dcp-tok",
                )
                with MaboxDcpStorageReader(cfg_b, rank=0) as reader:
                    for r in range(4):
                        restored_step, state = reader.load_rank_shard(rank=r)
                        self.assertEqual(restored_step, 105)
                        self.assertEqual(state["step"], 105)
                        self.assertEqual(state["rank"], r)
                        self.assertEqual(state["model.layer0.weight"], bytes([0xA0 + r]) * 16384)
                        self.assertEqual(state["optimizer.exp_avg"], bytes([0xB0 + r]) * 16384)
                        self.assertEqual(state["optimizer.lr"], 3e-4)

                # Verify PyTorch 2.x DCP required abstract classmethod validate_checkpoint_id:
                self.assertTrue(MaboxDcpStorageWriter.validate_checkpoint_id(manifest_dir))
                self.assertTrue(MaboxDcpStorageReader.validate_checkpoint_id("step_105"))
                self.assertFalse(MaboxDcpStorageWriter.validate_checkpoint_id(""))
                self.assertFalse(MaboxDcpStorageReader.validate_checkpoint_id(None))
            finally:
                node_a_srv.close()
                node_b_srv.close()


if __name__ == "__main__":
    unittest.main()
