"""2-Competitive Ski-Rental KV Offload controller (~250 ms break-even threshold, INV-S47)."""

from __future__ import annotations

import enum
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence

from mabox_kv_connector import BulkPriorityClass, DualPathMaboxKvClient

DEFAULT_SKI_RENTAL_OFFLOAD_THRESHOLD_MS = 250.0


class TrajectoryPhase(enum.Enum):
    DECODING = "decoding"
    IN_TOOL_CALL = "in_tool_call"
    OFFLOADED = "offloaded"
    PREFETCHED = "prefetched"
    RECLAIMED = "reclaimed"


@dataclass
class TrackedTrajectory:
    trajectory_id: str
    sandbox_id: str
    policy_gen: int
    kv_block_keys: List[str]
    phase: TrajectoryPhase = TrajectoryPhase.DECODING
    tool_call_started_monotonic: Optional[float] = None
    offloaded_at_monotonic: Optional[float] = None
    prefetched_at_monotonic: Optional[float] = None
    exec_id: Optional[str] = None
    kv_payloads_hbm: Dict[str, bytes] = field(default_factory=dict)


class SkiRentalKvOffloadController:
    """2-competitive ski-rental policy deciding when to offload idle HBM KV during tool calls.

    Holding KV in GPU HBM during a sandbox tool call pays rent proportional to
    idle duration `t`, while offloading to Tier-1/Tier-2 + prefetching back pays
    fixed buy cost `B` (break-even `offload_threshold_ms`, default `250 ms`).
    Waiting until `t >= B` before offloading guarantees total cost <= 2x offline
    optimal (`INV-S47`: zero premature offload churn on fast tool calls).
    """

    def __init__(
        self,
        kv_client: DualPathMaboxKvClient,
        *,
        offload_threshold_ms: float = DEFAULT_SKI_RENTAL_OFFLOAD_THRESHOLD_MS,
        mirror_to_tier2: bool = False,
    ) -> None:
        if offload_threshold_ms <= 0:
            raise ValueError("offload_threshold_ms must be positive")
        self.kv_client = kv_client
        self.offload_threshold_ms = offload_threshold_ms
        self.mirror_to_tier2 = mirror_to_tier2
        self._trajectories: Dict[str, TrackedTrajectory] = {}
        self._by_sandbox: Dict[str, List[str]] = {}

    def register_trajectory(
        self,
        trajectory_id: str,
        sandbox_id: str,
        policy_gen: int,
        kv_blocks: Dict[str, bytes],
    ) -> TrackedTrajectory:
        traj = TrackedTrajectory(
            trajectory_id=trajectory_id,
            sandbox_id=sandbox_id,
            policy_gen=policy_gen,
            kv_block_keys=list(kv_blocks.keys()),
            kv_payloads_hbm=dict(kv_blocks),
        )
        self._trajectories[trajectory_id] = traj
        self._by_sandbox.setdefault(sandbox_id, []).append(trajectory_id)
        return traj

    def get(self, trajectory_id: str) -> Optional[TrackedTrajectory]:
        return self._trajectories.get(trajectory_id)

    def trajectories_for_sandbox(self, sandbox_id: str) -> List[TrackedTrajectory]:
        ids = self._by_sandbox.get(sandbox_id, [])
        return [self._trajectories[i] for i in ids if i in self._trajectories]

    def on_tool_call_started(
        self,
        trajectory_id: str,
        *,
        exec_id: Optional[str] = None,
        now_monotonic: Optional[float] = None,
    ) -> TrackedTrajectory:
        traj = self._trajectories[trajectory_id]
        if traj.phase not in (TrajectoryPhase.DECODING, TrajectoryPhase.PREFETCHED):
            raise ValueError(f"cannot start tool call from phase {traj.phase}")
        traj.phase = TrajectoryPhase.IN_TOOL_CALL
        traj.exec_id = exec_id
        traj.tool_call_started_monotonic = (
            time.monotonic() if now_monotonic is None else now_monotonic
        )
        return traj

    def on_short_tool_call_finished(self, trajectory_id: str) -> TrackedTrajectory:
        """Fast tool call exited before threshold: stay resident in HBM (zero offload cost)."""
        traj = self._trajectories[trajectory_id]
        if traj.phase != TrajectoryPhase.IN_TOOL_CALL:
            raise ValueError(f"expected IN_TOOL_CALL, got {traj.phase}")
        traj.phase = TrajectoryPhase.DECODING
        traj.tool_call_started_monotonic = None
        traj.exec_id = None
        return traj

    def evaluate_offloads(
        self,
        *,
        now_monotonic: Optional[float] = None,
    ) -> List[str]:
        """Offload every `IN_TOOL_CALL` trajectory whose idle time reached `offload_threshold_ms`."""
        now = time.monotonic() if now_monotonic is None else now_monotonic
        offloaded_ids: List[str] = []
        for traj in self._trajectories.values():
            if traj.phase != TrajectoryPhase.IN_TOOL_CALL or traj.tool_call_started_monotonic is None:
                continue
            idle_ms = (now - traj.tool_call_started_monotonic) * 1000.0
            if idle_ms < self.offload_threshold_ms:
                continue
            if traj.kv_payloads_hbm:
                pairs = list(traj.kv_payloads_hbm.items())
                self.kv_client.batch_put_kv(
                    pairs,
                    priority=BulkPriorityClass.BACKGROUND,
                    prefer_tier1_mem=True,
                    mirror_to_tier2=self.mirror_to_tier2,
                    tag=traj.policy_gen,
                )
                # Release simulated/host HBM shadow copy once safely persisted in Tier-1/Tier-2.
                traj.kv_payloads_hbm.clear()
            traj.phase = TrajectoryPhase.OFFLOADED
            traj.offloaded_at_monotonic = now
            offloaded_ids.append(traj.trajectory_id)
        return offloaded_ids

    def mark_reclaimed(self, trajectory_ids: Sequence[str]) -> None:
        for tid in trajectory_ids:
            traj = self._trajectories.get(tid)
            if traj is not None:
                traj.phase = TrajectoryPhase.RECLAIMED
                traj.kv_payloads_hbm.clear()
