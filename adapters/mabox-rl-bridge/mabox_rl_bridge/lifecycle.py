"""Shared-prefix `Pin(ref_count)` and O(1) `EvictByTag(policy_gen)` lifecycle manager (#237)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Optional

from mabox_kv_connector import DualPathMaboxKvClient, EvictByTagReport


@dataclass(frozen=True)
class PolicySyncReport:
    previous_gen: int
    current_gen: int
    evict_report: Optional[EvictByTagReport]
    partial_rollout_max_staleness: int


class SharedPrefixAndGenManager:
    """Manages shared prompt `Pin(ref_count)` survival and O(1) `EvictByTag(gen)` reclamation.

    - Calls `BulkMemory::Pin(key, lease_ttl)` for shared system/task prompts so
      pinned prefix KV blocks survive Tier-2 LRU pressure (`INV-S47`).
    - Calls `BulkMemory::EvictByTag(stale_gen)` on policy weight sync for O(1)
      generation reclamation.
    - Supports optional bounded Partial Rollout (`partial_rollout_max_staleness > 0`)
      so in-flight rollouts within `current_gen - policy_gen <= max_staleness`
      finish seamlessly across policy weight syncs.
    """

    def __init__(
        self,
        kv_client: DualPathMaboxKvClient,
        *,
        initial_policy_gen: int = 1,
        partial_rollout_max_staleness: int = 0,
    ) -> None:
        if initial_policy_gen <= 0:
            raise ValueError("initial_policy_gen must be >= 1")
        if partial_rollout_max_staleness < 0:
            raise ValueError("partial_rollout_max_staleness must be >= 0")
        self.kv_client = kv_client
        self.current_policy_gen = initial_policy_gen
        self.partial_rollout_max_staleness = partial_rollout_max_staleness
        self._pin_counts: Dict[str, int] = {}

    def pin_shared_prefix(self, block_key: str, *, lease_ttl_ms: int = 60_000) -> int:
        refs = self.kv_client.pin(block_key, lease_ttl_ms=lease_ttl_ms)
        self._pin_counts[block_key] = refs
        return refs

    def unpin_shared_prefix(self, block_key: str) -> int:
        refs = self.kv_client.unpin(block_key)
        if refs == 0:
            self._pin_counts.pop(block_key, None)
        else:
            self._pin_counts[block_key] = refs
        return refs

    def active_pin_count(self, block_key: str) -> int:
        return self._pin_counts.get(block_key, 0)

    def can_admit_prefetch(self, trajectory_policy_gen: int) -> bool:
        """Enforce INV-S47 stale-generation prefetch fence (with optional partial rollout)."""
        if trajectory_policy_gen > self.current_policy_gen:
            return False
        staleness = self.current_policy_gen - trajectory_policy_gen
        return staleness <= self.partial_rollout_max_staleness

    def sync_policy_weights(self, new_policy_gen: int) -> PolicySyncReport:
        """Advance policy generation and issue O(1) `EvictByTag` for expired generations."""
        if new_policy_gen <= self.current_policy_gen:
            raise ValueError(
                f"new_policy_gen ({new_policy_gen}) must exceed current ({self.current_policy_gen})"
            )
        prev = self.current_policy_gen
        self.current_policy_gen = new_policy_gen
        evict_target = new_policy_gen - self.partial_rollout_max_staleness - 1
        evict_rep: Optional[EvictByTagReport] = None
        if evict_target >= 1:
            evict_rep = self.kv_client.evict_by_tag(evict_target)
        return PolicySyncReport(
            previous_gen=prev,
            current_gen=new_policy_gen,
            evict_report=evict_rep,
            partial_rollout_max_staleness=self.partial_rollout_max_staleness,
        )
