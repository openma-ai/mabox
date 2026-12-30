"""DualPath Tier-1/Tier-2 KV cache client with optional Rust PyO3 acceleration."""

from __future__ import annotations

import ctypes
from dataclasses import dataclass
from typing import Any, Optional, Sequence, Union

from .namespace import TenantNamespace, validate_key_component
from .wire import (
    BulkMemoryWireClient,
    BulkPriorityClass,
    BulkPutItem,
    EvictByTagReport,
)

try:
    from . import _native as _NATIVE_EXT  # type: ignore[attr-defined]
except ImportError:
    _NATIVE_EXT = None


def tensor_or_buffer_to_memoryview(obj: Any) -> memoryview:
    """Zero-copy view of a PyTorch CPU/pinned tensor, NumPy array, or buffer as uint8 memoryview."""
    if isinstance(obj, (bytes, bytearray, memoryview)):
        view = memoryview(obj)
        return view if view.format == "B" else view.cast("B")

    # Duck-typed PyTorch Tensor support (zero hard dependency on `torch`!).
    if hasattr(obj, "data_ptr") and hasattr(obj, "numel") and hasattr(obj, "element_size"):
        if hasattr(obj, "is_cuda") and obj.is_cuda:
            obj = obj.detach().to("cpu", non_blocking=False)
        if hasattr(obj, "is_contiguous") and not obj.is_contiguous():
            obj = obj.contiguous()
        nbytes = int(obj.numel()) * int(obj.element_size())
        if nbytes == 0:
            return memoryview(b"")
        ptr = int(obj.data_ptr())
        arr = (ctypes.c_ubyte * nbytes).from_address(ptr)
        view = memoryview(arr)
        return view if view.format == "B" else view.cast("B")

    view = memoryview(obj)
    return view if view.format == "B" else view.cast("B")


def copy_bytes_into_target(target: Any, data: Union[bytes, bytearray, memoryview]) -> None:
    """Write fetched KV bytes directly into a preallocated pinned tensor or bytearray."""
    dst = tensor_or_buffer_to_memoryview(target)
    if dst.format != "B":
        dst = dst.cast("B")
    src = memoryview(data)
    if src.format != "B":
        src = src.cast("B")
    if len(dst) != len(src):
        raise ValueError(f"target buffer size {len(dst)} != fetched KV size {len(src)}")
    dst[:] = src


@dataclass(frozen=True)
class DualPathKvClientConfig:
    endpoints: Sequence[str]
    namespace: TenantNamespace
    model_id: str
    role: str = "unified"
    auth_token: Optional[str] = None
    verify_crc32c: bool = True
    prefer_native_pyo3: bool = True
    timeout_sec: float = 30.0


class DualPathMaboxKvClient:
    """DualPath Prefill/Decode KV cache client over `mabox` BulkMemory + VolatileCache.

    Automatically accelerates through the compiled Rust PyO3 `cdylib` (`_native`)
    when available, and seamlessly falls back to the zero-copy `memoryview`
    binary `MBBM` v1 wire client when running pure Python.
    """

    def __init__(self, config: DualPathKvClientConfig) -> None:
        validate_key_component(config.model_id)
        if not config.endpoints:
            raise ValueError("DualPathKvClientConfig requires at least one BulkMemory endpoint")
        self.config = config
        self._native: Any = None
        self._clients: list[BulkMemoryWireClient] = []

        if config.prefer_native_pyo3 and _NATIVE_EXT is not None:
            self._native = _NATIVE_EXT.NativeKvConnector(
                list(config.endpoints),
                config.namespace.tenant_id,
                config.namespace.cache_salt,
                config.model_id,
                config.role,
                config.auth_token,
                config.verify_crc32c,
            )
        else:
            for ep in config.endpoints:
                self._clients.append(
                    BulkMemoryWireClient(
                        ep,
                        auth_token=config.auth_token,
                        verify_crc32c=config.verify_crc32c,
                        timeout_sec=config.timeout_sec,
                    )
                )

    @property
    def using_native_pyo3(self) -> bool:
        return self._native is not None

    def close(self) -> None:
        for client in self._clients:
            client.close()
        self._clients.clear()
        self._native = None

    def __enter__(self) -> "DualPathMaboxKvClient":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _full_key(self, block_key: str) -> str:
        return self.config.namespace.kv_key(self.config.model_id, block_key)

    def put_kv(
        self,
        block_key: str,
        tensor_or_buf: Any,
        *,
        priority: Union[BulkPriorityClass, str] = BulkPriorityClass.INTERACTIVE,
        prefer_tier1_mem: bool = True,
        mirror_to_tier2: bool = False,
        tag: Optional[int] = None,
        pin_lease_ttl_ms: int = 0,
    ) -> int:
        prio = BulkPriorityClass.parse(priority)
        view = tensor_or_buffer_to_memoryview(tensor_or_buf)
        if self._native is not None:
            return int(
                self._native.put_buffer(
                    block_key,
                    view,
                    prio.name.lower(),
                    prefer_tier1_mem,
                    mirror_to_tier2,
                    tag,
                    pin_lease_ttl_ms if pin_lease_ttl_ms > 0 else None,
                )
            )
        item = BulkPutItem(
            key=self._full_key(block_key),
            data=view,
            tag=tag,
            pin_lease_ttl_ms=pin_lease_ttl_ms,
        )
        stored = self._clients[0].batch_put([item], prio, prefer_tier1_mem)
        if mirror_to_tier2:
            for peer in self._clients[1:]:
                peer.batch_put([item], BulkPriorityClass.BACKGROUND, False)
        return stored

    def batch_put_kv(
        self,
        blocks: Sequence[tuple[str, Any]],
        *,
        priority: Union[BulkPriorityClass, str] = BulkPriorityClass.INTERACTIVE,
        prefer_tier1_mem: bool = True,
        mirror_to_tier2: bool = False,
        tag: Optional[int] = None,
        pin_lease_ttl_ms: int = 0,
    ) -> int:
        prio = BulkPriorityClass.parse(priority)
        if self._native is not None:
            total = 0
            for block_key, buf in blocks:
                total += self.put_kv(
                    block_key,
                    buf,
                    priority=prio,
                    prefer_tier1_mem=prefer_tier1_mem,
                    mirror_to_tier2=mirror_to_tier2,
                    tag=tag,
                    pin_lease_ttl_ms=pin_lease_ttl_ms,
                )
            return total
        items = [
            BulkPutItem(
                key=self._full_key(k),
                data=tensor_or_buffer_to_memoryview(buf),
                tag=tag,
                pin_lease_ttl_ms=pin_lease_ttl_ms,
            )
            for k, buf in blocks
        ]
        stored = self._clients[0].batch_put(items, prio, prefer_tier1_mem)
        if mirror_to_tier2:
            for peer in self._clients[1:]:
                peer.batch_put(items, BulkPriorityClass.BACKGROUND, False)
        return stored

    def batch_exists(self, block_keys: Sequence[str]) -> list[bool]:
        if self._native is not None:
            return list(self._native.batch_exists(list(block_keys)))
        full_keys = [self._full_key(k) for k in block_keys]
        found = [False] * len(block_keys)
        for client in self._clients:
            missing = [i for i, ok in enumerate(found) if not ok]
            if not missing:
                break
            hits = client.batch_exists([full_keys[i] for i in missing], BulkPriorityClass.REALTIME)
            for idx, hit in zip(missing, hits):
                if hit:
                    found[idx] = True
        return found

    def batch_get_kv(
        self,
        block_keys: Sequence[str],
        *,
        priority: Union[BulkPriorityClass, str] = BulkPriorityClass.REALTIME,
        promote_to_local_tier1: bool = True,
    ) -> list[Optional[bytes]]:
        prio = BulkPriorityClass.parse(priority)
        if self._native is not None:
            return list(
                self._native.batch_get(list(block_keys), prio.name.lower(), promote_to_local_tier1)
            )
        full_keys = [self._full_key(k) for k in block_keys]
        results: list[Optional[bytes]] = [None] * len(block_keys)
        to_promote: list[BulkPutItem] = []

        for ep_idx, client in enumerate(self._clients):
            missing = [i for i, val in enumerate(results) if val is None]
            if not missing:
                break
            fetched = client.batch_get([full_keys[i] for i in missing], prio)
            for idx, payload in zip(missing, fetched):
                if payload is not None:
                    results[idx] = payload
                    if ep_idx > 0 and promote_to_local_tier1:
                        to_promote.append(BulkPutItem(key=full_keys[idx], data=payload))

        if to_promote and self._clients:
            self._clients[0].batch_put(to_promote, BulkPriorityClass.INTERACTIVE, True)
        return results

    def prefetch(
        self,
        block_keys: Sequence[str],
        *,
        priority: Union[BulkPriorityClass, str] = BulkPriorityClass.REALTIME,
    ) -> int:
        prio = BulkPriorityClass.parse(priority)
        if self._native is not None:
            return int(self._native.prefetch(list(block_keys), prio.name.lower()))
        full_keys = [self._full_key(k) for k in block_keys]
        return sum(client.prefetch(full_keys, prio) for client in self._clients)

    def pin(self, block_key: str, lease_ttl_ms: int = 30_000) -> int:
        if self._native is not None:
            return int(self._native.pin(block_key, lease_ttl_ms))
        return self._clients[0].pin(self._full_key(block_key), lease_ttl_ms)

    def unpin(self, block_key: str) -> int:
        if self._native is not None:
            return int(self._native.unpin(block_key))
        return self._clients[0].unpin(self._full_key(block_key))

    def evict_by_tag(self, tag: int) -> EvictByTagReport:
        if self._native is not None:
            new_gen, entries, nbytes, deferred = self._native.evict_by_tag(tag)
            return EvictByTagReport(new_gen, entries, nbytes, deferred)
        new_gen = 0
        entries = 0
        nbytes = 0
        deferred = 0
        for client in self._clients:
            r = client.evict_by_tag(tag)
            new_gen = max(new_gen, r.new_tag_gen)
            entries += r.reclaimed_entries
            nbytes += r.reclaimed_bytes
            deferred += r.deferred_pinned_entries
        return EvictByTagReport(new_gen, entries, nbytes, deferred)
