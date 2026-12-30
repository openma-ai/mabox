"""Zero-invasion SGLang HiCache L3 storage backend over `mabox` BulkMemory."""

from __future__ import annotations

from typing import Any, List, Optional, Sequence, Tuple

from .client import DualPathMaboxKvClient, copy_bytes_into_target
from .wire import BulkPriorityClass, EvictByTagReport


class MaboxSglangHiCacheL3Backend:
    """Thin SGLang HiCache L3 storage backend backed by `DualPathMaboxKvClient`.

    Implements the HiCache L3 `exists / batch_exists / get / batch_get / set /
    batch_set / prefetch / pin / unpin / evict_by_tag` surface with DualPath
    Prefill/Decode access and gateway-enforced tenant key namespaces (`#233`).
    """

    def __init__(
        self,
        client: DualPathMaboxKvClient,
        *,
        default_tag: Optional[int] = None,
        mirror_to_tier2: bool = False,
    ) -> None:
        self.client = client
        self.default_tag = default_tag
        self.mirror_to_tier2 = mirror_to_tier2

    def exists(self, key: str) -> bool:
        return self.client.batch_exists([key])[0]

    def batch_exists(self, keys: Sequence[str]) -> List[bool]:
        return self.client.batch_exists(keys)

    def set(
        self,
        key: str,
        value: Any,
        *,
        tag: Optional[int] = None,
        pin_lease_ttl_ms: int = 0,
    ) -> bool:
        stored = self.client.put_kv(
            key,
            value,
            priority=BulkPriorityClass.INTERACTIVE,
            prefer_tier1_mem=True,
            mirror_to_tier2=self.mirror_to_tier2,
            tag=self.default_tag if tag is None else tag,
            pin_lease_ttl_ms=pin_lease_ttl_ms,
        )
        return stored == 1

    def batch_set(
        self,
        keys: Sequence[str],
        values: Sequence[Any],
        *,
        tag: Optional[int] = None,
        pin_lease_ttl_ms: int = 0,
    ) -> int:
        if len(keys) != len(values):
            raise ValueError("keys and values must have identical length")
        pairs: List[Tuple[str, Any]] = list(zip(keys, values))
        return self.client.batch_put_kv(
            pairs,
            priority=BulkPriorityClass.INTERACTIVE,
            prefer_tier1_mem=True,
            mirror_to_tier2=self.mirror_to_tier2,
            tag=self.default_tag if tag is None else tag,
            pin_lease_ttl_ms=pin_lease_ttl_ms,
        )

    def get(self, key: str, target_buffer: Optional[Any] = None) -> Optional[bytes]:
        got = self.client.batch_get_kv(
            [key],
            priority=BulkPriorityClass.REALTIME,
            promote_to_local_tier1=True,
        )[0]
        if got is not None and target_buffer is not None:
            copy_bytes_into_target(target_buffer, got)
        return got

    def batch_get(
        self,
        keys: Sequence[str],
        target_buffers: Optional[Sequence[Any]] = None,
    ) -> List[Optional[bytes]]:
        fetched = self.client.batch_get_kv(
            keys,
            priority=BulkPriorityClass.REALTIME,
            promote_to_local_tier1=True,
        )
        if target_buffers is not None:
            if len(target_buffers) != len(keys):
                raise ValueError("target_buffers must match keys length")
            for buf, blob in zip(target_buffers, fetched):
                if blob is not None and buf is not None:
                    copy_bytes_into_target(buf, blob)
        return fetched

    def prefetch(self, keys: Sequence[str]) -> int:
        return self.client.prefetch(keys, priority=BulkPriorityClass.REALTIME)

    def pin(self, key: str, lease_ttl_ms: int = 30_000) -> int:
        return self.client.pin(key, lease_ttl_ms=lease_ttl_ms)

    def unpin(self, key: str) -> int:
        return self.client.unpin(key)

    def evict_by_tag(self, tag: int) -> EvictByTagReport:
        return self.client.evict_by_tag(tag)
