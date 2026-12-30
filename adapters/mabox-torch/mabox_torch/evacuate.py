"""Spot 30s `SIGTERM` preemption `Evacuate` hook for PyTorch DCP jobs (#232, #234, #237)."""

from __future__ import annotations

import json
import signal
import threading
import time
import urllib.request
from dataclasses import dataclass
from typing import Callable, Optional

from .dcp import MaboxDcpStorageWriter
from .manifest import GangCheckpointManifest


@dataclass(frozen=True)
class EvacuateOutcome:
    preempted: bool
    committed_step: Optional[int]
    preserved_step: Optional[int]
    elapsed_ms: float
    aborted_partial: bool
    control_notified: bool


class SpotPreemptionEvacuateHook:
    """Non-blocking `SIGTERM` handler coordinating Spot 30s emergency DCP evacuation.

    When `SIGTERM` arrives (or `trigger_preemption()` is called in tests):
    1. Immediately sets an atomic preemption latch and escalates the attached
       `MaboxDcpStorageWriter` to `BulkPriorityClass.REALTIME`.
    2. Optionally notifies `mabox-control` `POST /v1/jobs/{job_id}/evacuate`.
    3. On `maybe_evacuate(...)` at the next training step boundary (or immediately
       via `run_emergency_evacuate`), commits an atomic `step_N.manifest.json`
       within `drain_budget_ms` (default 30,000 ms) — or aborts partial staging
       fail-closed so `step_{N-1}.manifest.json` remains 100% uncorrupted.
    """

    def __init__(
        self,
        writer: MaboxDcpStorageWriter,
        *,
        drain_budget_ms: int = 30_000,
        control_url: Optional[str] = None,
        control_auth_token: Optional[str] = None,
        tenant_id: Optional[str] = None,
    ) -> None:
        if drain_budget_ms <= 0:
            raise ValueError("drain_budget_ms must be positive")
        self.writer = writer
        self.drain_budget_ms = drain_budget_ms
        self.control_url = control_url.rstrip("/") if control_url else None
        self.control_auth_token = control_auth_token
        self.tenant_id = tenant_id or writer.config.namespace.tenant_id
        self._preempted = threading.Event()
        self._preempted_at_monotonic: Optional[float] = None
        self._previous_handler: object = None

    @property
    def is_preempted(self) -> bool:
        return self._preempted.is_set()

    def remaining_budget_ms(self) -> float:
        if self._preempted_at_monotonic is None:
            return float(self.drain_budget_ms)
        elapsed_ms = (time.monotonic() - self._preempted_at_monotonic) * 1000.0
        return max(0.0, float(self.drain_budget_ms) - elapsed_ms)

    def trigger_preemption(self) -> None:
        """Mark preemption active and escalate writer QoS to `REALTIME`."""
        if not self._preempted.is_set():
            self._preempted_at_monotonic = time.monotonic()
            self._preempted.set()
            self.writer.escalate_priority_for_evacuate()

    def install(self) -> None:
        """Install a non-blocking `SIGTERM` signal handler on the main thread."""

        def _handler(_signum: int, _frame: object) -> None:
            self.trigger_preemption()

        self._previous_handler = signal.signal(signal.SIGTERM, _handler)

    def uninstall(self) -> None:
        if self._previous_handler is not None:
            signal.signal(signal.SIGTERM, self._previous_handler)  # type: ignore[arg-type]
            self._previous_handler = None

    def _notify_control_evacuate(self) -> bool:
        if not self.control_url:
            return False
        url = f"{self.control_url}/v1/jobs/{self.writer.config.job_id}/evacuate"
        payload = json.dumps(
            {
                "tenant": self.tenant_id,
                "trigger": "spot_preemption",
                "drain_budget_ms": self.drain_budget_ms,
                "storage_tier": self.writer.config.storage_tier,
            }
        ).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self.control_auth_token:
            headers["Authorization"] = f"Bearer {self.control_auth_token}"
        req = urllib.request.Request(url, data=payload, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=2.0) as resp:
                return 200 <= resp.status < 300
        except OSError:
            return False

    def run_emergency_evacuate(
        self,
        save_fn: Callable[[MaboxDcpStorageWriter], GangCheckpointManifest],
    ) -> EvacuateOutcome:
        """Execute emergency DCP save if preempted, failing closed on partial/timeout failure."""
        if not self.is_preempted:
            return EvacuateOutcome(
                preempted=False,
                committed_step=None,
                preserved_step=None,
                elapsed_ms=0.0,
                aborted_partial=False,
                control_notified=False,
            )
        t0 = time.monotonic()
        notified = self._notify_control_evacuate()
        if self.remaining_budget_ms() <= 0.0:
            preserved = self.writer.abort_partial_staging()
            return EvacuateOutcome(
                preempted=True,
                committed_step=None,
                preserved_step=preserved,
                elapsed_ms=(time.monotonic() - t0) * 1000.0,
                aborted_partial=True,
                control_notified=notified,
            )
        try:
            manifest = save_fn(self.writer)
            return EvacuateOutcome(
                preempted=True,
                committed_step=manifest.step,
                preserved_step=manifest.step,
                elapsed_ms=(time.monotonic() - t0) * 1000.0,
                aborted_partial=False,
                control_notified=notified,
            )
        except Exception:  # noqa: BLE001
            preserved = self.writer.abort_partial_staging()
            return EvacuateOutcome(
                preempted=True,
                committed_step=None,
                preserved_step=preserved,
                elapsed_ms=(time.monotonic() - t0) * 1000.0,
                aborted_partial=True,
                control_notified=notified,
            )
