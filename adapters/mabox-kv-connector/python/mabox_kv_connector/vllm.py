"""Zero-invasion vLLM V1 `KVConnectorBase_V1` adapter over `mabox` BulkMemory."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, Union

from .client import DualPathMaboxKvClient, copy_bytes_into_target
from .wire import BulkPriorityClass

try:
    from vllm.distributed.kv_transfer.kv_connector.v1.base import (  # type: ignore[import-not-found]
        KVConnectorBase_V1 as _VllmBase,
    )
except ImportError:
    class _VllmBase:  # type: ignore[no-redef]
        """Structural stand-in when `vllm` is not installed."""


def hash_prefix_block_tokens(token_ids: Sequence[int], parent_hash: str = "root") -> str:
    """Deterministic prefix-chained block hash matching radix/block KV caching."""
    h = hashlib.sha256()
    h.update(parent_hash.encode("utf-8"))
    h.update(b":")
    for tid in token_ids:
        h.update(int(tid).to_bytes(8, "big", signed=True))
    return h.hexdigest()[:32]


@dataclass
class MaboxVllmConnectorMetadata:
    """Per-step scheduler -> worker KV transfer plan."""

    requests_to_load: Dict[str, List[Tuple[str, int]]] = field(default_factory=dict)
    requests_to_save: Dict[str, List[Tuple[str, int]]] = field(default_factory=dict)


def _lookup_slot(kv_cache_slots: Any, slot_id: int) -> Tuple[bool, Any]:
    """Safely look up `slot_id` in either a `Mapping[int, Tensor]` or a `Sequence`/Tensor.

    Avoids Python's `slot_id in list_of_tensors`, which triggers PyTorch's
    `RuntimeError: Boolean value of Tensor with more than one value is ambiguous`.
    """
    if isinstance(kv_cache_slots, Mapping):
        if slot_id in kv_cache_slots:
            return True, kv_cache_slots[slot_id]
        return False, None
    if 0 <= slot_id < len(kv_cache_slots):
        return True, kv_cache_slots[slot_id]
    return False, None


class MaboxVllmKVConnectorV1(_VllmBase):
    """Thin vLLM V1 `KVConnectorBase_V1` implementation backed by `DualPathMaboxKvClient`.

    Supports both unified single-node Tier-1/Tier-2 prefix caching across worker
    restarts AND disaggregated Prefill -> Decode DualPath KV handoff.
    """

    def __init__(
        self,
        client: DualPathMaboxKvClient,
        block_size: int = 16,
        policy_gen_tag: Optional[int] = None,
        probe_layer_name: Optional[str] = None,
    ) -> None:
        if block_size <= 0:
            raise ValueError("block_size must be positive")
        self.client = client
        self.block_size = block_size
        self.policy_gen_tag = policy_gen_tag
        self.probe_layer_name = probe_layer_name
        self._pending_loads: Dict[str, List[Tuple[str, int]]] = {}
        self._pending_saves: Dict[str, List[Tuple[str, int]]] = {}
        self._finished_sending: set[str] = set()
        self._finished_recving: set[str] = set()
        self._loaded_layer_cache: Dict[str, bytes] = {}
        self._active_meta: Optional[MaboxVllmConnectorMetadata] = None

    def compute_block_keys(self, token_ids: Sequence[int]) -> List[str]:
        """Compute prefix-chained block keys for all complete `block_size` blocks."""
        keys: List[str] = []
        parent = "root"
        for start in range(0, len(token_ids) - self.block_size + 1, self.block_size):
            blk_hash = hash_prefix_block_tokens(token_ids[start : start + self.block_size], parent)
            keys.append(blk_hash)
            parent = blk_hash
        return keys

    def get_num_new_matched_tokens(
        self,
        request_id: str,
        token_ids: Sequence[int],
        num_computed_tokens: int = 0,
        *,
        layer_name: Optional[str] = None,
    ) -> Tuple[int, bool]:
        """Probe Tier-1/Tier-2 `VolatileCache` for contiguous prefix block hits."""
        all_keys = self.compute_block_keys(token_ids)
        start_blk = num_computed_tokens // self.block_size
        raw_probe_keys = all_keys[start_blk:]
        if not raw_probe_keys:
            return 0, False
        effective_layer = layer_name if layer_name is not None else self.probe_layer_name
        probe_keys = (
            [f"{effective_layer}/{k}" for k in raw_probe_keys]
            if effective_layer is not None
            else raw_probe_keys
        )
        hits = self.client.batch_exists(probe_keys)
        matched_blocks = 0
        for hit in hits:
            if not hit:
                break
            matched_blocks += 1
        return matched_blocks * self.block_size, False

    def update_state_after_alloc(
        self,
        request_id: str,
        block_keys: Sequence[str],
        slot_ids: Sequence[int],
        *,
        is_load: bool,
    ) -> None:
        pairs = list(zip(block_keys, slot_ids))
        if is_load:
            self._pending_loads[request_id] = pairs
        else:
            self._pending_saves[request_id] = pairs

    def build_connector_meta(self) -> MaboxVllmConnectorMetadata:
        meta = MaboxVllmConnectorMetadata(
            requests_to_load=dict(self._pending_loads),
            requests_to_save=dict(self._pending_saves),
        )
        self._pending_loads.clear()
        self._pending_saves.clear()
        self._active_meta = meta
        return meta

    def start_load_kv(
        self,
        forward_context: Any,
        layer_names: Sequence[str],
        meta: Optional[MaboxVllmConnectorMetadata] = None,
    ) -> int:
        """Batch-fetch all scheduled prefix KV blocks over DualPath BulkMemory (Realtime QoS)."""
        active = meta or self._active_meta
        if active is None:
            return 0
        keys_to_fetch: List[str] = []
        for pairs in active.requests_to_load.values():
            for blk_key, _slot in pairs:
                for layer in layer_names:
                    keys_to_fetch.append(f"{layer}/{blk_key}")
        if not keys_to_fetch:
            return 0
        blobs = self.client.batch_get_kv(
            keys_to_fetch,
            priority=BulkPriorityClass.REALTIME,
            promote_to_local_tier1=True,
        )
        loaded = 0
        for k, blob in zip(keys_to_fetch, blobs):
            if blob is not None:
                self._loaded_layer_cache[k] = blob
                loaded += 1
        self._finished_recving.update(active.requests_to_load.keys())
        return loaded

    def wait_for_layer_load(
        self,
        layer_name: str,
        kv_cache_slots: Union[Mapping[int, Any], Sequence[Any]],
        meta: Optional[MaboxVllmConnectorMetadata] = None,
    ) -> int:
        """Copy fetched KV tensors into preallocated layer slots."""
        active = meta or self._active_meta
        if active is None:
            return 0
        copied = 0
        for pairs in active.requests_to_load.values():
            for blk_key, slot_id in pairs:
                full_key = f"{layer_name}/{blk_key}"
                blob = self._loaded_layer_cache.pop(full_key, None)
                found, target_slot = _lookup_slot(kv_cache_slots, slot_id)
                if blob is not None and found:
                    copy_bytes_into_target(target_slot, blob)
                    copied += 1
        return copied

    def save_kv_layer(
        self,
        layer_name: str,
        kv_cache_slots: Union[Mapping[int, Any], Sequence[Any]],
        meta: Optional[MaboxVllmConnectorMetadata] = None,
        *,
        mirror_to_tier2: bool = False,
    ) -> int:
        """Stream freshly computed KV layer blocks into Tier-1/Tier-2 VolatileCache."""
        active = meta or self._active_meta
        if active is None:
            return 0
        blocks: List[Tuple[str, Any]] = []
        for pairs in active.requests_to_save.values():
            for blk_key, slot_id in pairs:
                found, slot_tensor = _lookup_slot(kv_cache_slots, slot_id)
                if found:
                    blocks.append((f"{layer_name}/{blk_key}", slot_tensor))
        if not blocks:
            return 0
        stored = self.client.batch_put_kv(
            blocks,
            priority=BulkPriorityClass.INTERACTIVE,
            prefer_tier1_mem=True,
            mirror_to_tier2=mirror_to_tier2,
            tag=self.policy_gen_tag,
        )
        self._finished_sending.update(active.requests_to_save.keys())
        return stored

    def wait_for_save(self) -> None:
        """Synchronous BulkMemory writes are already durable in Tier-1/Tier-2 upon return."""
        return None

    def get_finished(self) -> Tuple[set[str], set[str]]:
        sent = set(self._finished_sending)
        recvd = set(self._finished_recving)
        self._finished_sending.clear()
        self._finished_recving.clear()
        return sent, recvd
