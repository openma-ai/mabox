"""Real `#235` `mabox-node` UDS NDJSON lifecycle event subscriber & `ExecExited -> Prefetch` pipeline."""

from __future__ import annotations

import json
import socket
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Union

from mabox_kv_connector import BulkPriorityClass, DualPathMaboxKvClient

from .lifecycle import SharedPrefixAndGenManager
from .ski_rental import SkiRentalKvOffloadController, TrajectoryPhase


@dataclass(frozen=True)
class LifecycleEventEnvelope:
    seq: int
    node_id: str
    timestamp_unix_ms: int
    event_kind: str
    event: Dict[str, Any]


@dataclass(frozen=True)
class PrefetchTriggerRecord:
    trajectory_id: str
    sandbox_id: str
    exec_id: Optional[str]
    policy_gen: int
    warmed_keys: int
    suppressed_stale: bool
    trigger_latency_ms: float


def decode_lifecycle_event_ndjson(line: Union[str, bytes]) -> LifecycleEventEnvelope:
    """Decode one NDJSON line emitted by `mabox_node::lifecycle_events` (`#235`)."""
    raw_text = line.decode("utf-8") if isinstance(line, bytes) else line
    obj = json.loads(raw_text)
    ev = obj.get("event", {})
    if not isinstance(ev, Mapping):
        raise ValueError(f"malformed lifecycle event payload: {obj!r}")
    kind = str(ev.get("kind", ev.get("type", "unknown")))
    return LifecycleEventEnvelope(
        seq=int(obj.get("seq", 0)),
        node_id=str(obj.get("node_id", "")),
        timestamp_unix_ms=int(obj.get("timestamp_unix_ms", 0)),
        event_kind=kind,
        event=dict(ev),
    )


class ExecExitedPrefetchPipeline:
    """Subscribes to `#235` `mabox-node` UDS NDJSON events and prefetches KV on `ExecExited`."""

    def __init__(
        self,
        kv_client: DualPathMaboxKvClient,
        offload_controller: SkiRentalKvOffloadController,
        lifecycle_mgr: SharedPrefixAndGenManager,
        *,
        on_event: Optional[Callable[[LifecycleEventEnvelope], None]] = None,
    ) -> None:
        self.kv_client = kv_client
        self.offload_controller = offload_controller
        self.lifecycle_mgr = lifecycle_mgr
        self.on_event = on_event
        self.records: List[PrefetchTriggerRecord] = []
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def handle_envelope(self, envelope: LifecycleEventEnvelope) -> List[PrefetchTriggerRecord]:
        """Process one lifecycle event synchronously (deterministic, testable without sockets)."""
        t0 = time.monotonic()
        if self.on_event is not None:
            self.on_event(envelope)
        if envelope.event_kind != "exec_exited":
            return []

        sandbox_id = str(envelope.event.get("sandbox_id", ""))
        # `#235` `mabox_protocol::NodeLifecycleEvent::ExecExited` serializes `operation_id`
        # (with `exec_id` accepted as an alias for custom emitters).
        exec_id = envelope.event.get("operation_id")
        if exec_id is None:
            exec_id = envelope.event.get("exec_id")
        emitted: List[PrefetchTriggerRecord] = []

        for traj in self.offload_controller.trajectories_for_sandbox(sandbox_id):
            if exec_id is not None and traj.exec_id is not None and str(exec_id) != traj.exec_id:
                continue
            if traj.phase == TrajectoryPhase.IN_TOOL_CALL:
                # Tool call finished before the 250ms ski-rental threshold -> keep in HBM!
                self.offload_controller.on_short_tool_call_finished(traj.trajectory_id)
                continue
            if traj.phase != TrajectoryPhase.OFFLOADED:
                continue

            if not self.lifecycle_mgr.can_admit_prefetch(traj.policy_gen):
                # Stale policy generation without partial-rollout admission -> suppress prefetch!
                self.offload_controller.mark_reclaimed([traj.trajectory_id])
                rec = PrefetchTriggerRecord(
                    trajectory_id=traj.trajectory_id,
                    sandbox_id=sandbox_id,
                    exec_id=str(exec_id) if exec_id is not None else None,
                    policy_gen=traj.policy_gen,
                    warmed_keys=0,
                    suppressed_stale=True,
                    trigger_latency_ms=(time.monotonic() - t0) * 1000.0,
                )
                self.records.append(rec)
                emitted.append(rec)
                continue

            warmed = self.kv_client.prefetch(
                traj.kv_block_keys,
                priority=BulkPriorityClass.REALTIME,
            )
            traj.phase = TrajectoryPhase.PREFETCHED
            traj.prefetched_at_monotonic = time.monotonic()
            rec = PrefetchTriggerRecord(
                trajectory_id=traj.trajectory_id,
                sandbox_id=sandbox_id,
                exec_id=str(exec_id) if exec_id is not None else None,
                policy_gen=traj.policy_gen,
                warmed_keys=warmed,
                suppressed_stale=False,
                trigger_latency_ms=(time.monotonic() - t0) * 1000.0,
            )
            self.records.append(rec)
            emitted.append(rec)
        return emitted

    def start_uds_subscriber(self, socket_path: Union[str, Path]) -> None:
        """Connect to `mabox-node`'s `#235` Unix Domain Socket NDJSON event stream."""
        if not hasattr(socket, "AF_UNIX"):
            raise RuntimeError("Unix domain socket lifecycle stream requires a Unix host")
        sock_path = str(socket_path)
        self._stop.clear()
        ready = threading.Event()

        def _loop() -> None:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                sock.connect(sock_path)
                sock.settimeout(0.1)
                ready.set()
                buf = bytearray()
                while not self._stop.is_set():
                    try:
                        chunk = sock.recv(65536)
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    if not chunk:
                        break
                    buf.extend(chunk)
                    while b"\n" in buf:
                        idx = buf.index(b"\n")
                        line = bytes(buf[:idx]).strip()
                        del buf[: idx + 1]
                        if not line:
                            continue
                        env = decode_lifecycle_event_ndjson(line)
                        self.handle_envelope(env)
            finally:
                ready.set()
                sock.close()

        self._thread = threading.Thread(target=_loop, name="mabox-rl-uds-events", daemon=True)
        self._thread.start()
        ready.wait(timeout=5.0)

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
