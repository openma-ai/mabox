"""PyTorch Distributed Checkpoint (DCP) StorageWriter / StorageReader over mabox BulkMemory.

Streams sharded FSDP2 / Torchtitan / `verl` model weights and optimizer states
over `mabox` `BulkMemory` (`MBBM` v1 striped TCP -> Tier-2 `WriteBack`) and
commits atomic `step_N.manifest.json` barriers strictly after all `0..world_size`
ranks stage SHA-256-verified shards (`INV-S44` / `INV-S47`).
"""

from __future__ import annotations

import base64
import io
import json
import pickle
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from mabox_kv_connector.namespace import TenantNamespace, validate_key_component
from mabox_kv_connector.wire import (
    BulkMemoryWireClient,
    BulkPriorityClass,
    BulkPutItem,
)

from .manifest import (
    GangCheckpointManifest,
    RankCheckpointShard,
    commit_manifest_barrier_atomic,
    load_latest_committed_manifest,
    sha256_hex,
)

try:
    from torch.distributed.checkpoint.storage import (  # type: ignore[import-not-found]
        StorageReader as _TorchStorageReader,
        StorageWriter as _TorchStorageWriter,
    )
except ImportError:
    class _TorchStorageWriter:  # type: ignore[no-redef]
        """Structural PyTorch DCP StorageWriter base when `torch` is not installed."""

    class _TorchStorageReader:  # type: ignore[no-redef]
        """Structural PyTorch DCP StorageReader base when `torch` is not installed."""

try:
    import torch as _TORCH  # type: ignore[import-not-found]
except ImportError:
    _TORCH = None

_SHARD_MAGIC = b"MBDCP001"


def encode_rank_state_dict(state_dict: Mapping[str, Any]) -> bytes:
    """Serialize a rank's sharded model/optimizer state dict into a self-describing byte blob.

    Uses `torch.save` when `torch` is installed (preserving exact tensor dtypes,
    strides, and optimizer state dicts), or a clean binary container otherwise.
    """
    if _TORCH is not None:
        buf = io.BytesIO()
        _TORCH.save(dict(state_dict), buf)
        return _SHARD_MAGIC + b"\x01" + buf.getvalue()

    # Zero-dependency deterministic binary format for pure-Python / non-torch hosts.
    out = bytearray(_SHARD_MAGIC + b"\x00")
    keys = sorted(state_dict.keys())
    out.extend(struct.pack(">I", len(keys)))
    for k in keys:
        k_bytes = k.encode("utf-8")
        val = state_dict[k]
        if isinstance(val, (bytes, bytearray, memoryview)):
            raw = bytes(val)
            kind = 1
        else:
            raw = json.dumps(val, sort_keys=True, separators=(",", ":")).encode("utf-8")
            kind = 2
        out.extend(struct.pack(">HBI", len(k_bytes), kind, len(raw)))
        out.extend(k_bytes)
        out.extend(raw)
    return bytes(out)


def decode_rank_state_dict(payload: bytes) -> Dict[str, Any]:
    """Deserialize a rank shard produced by `encode_rank_state_dict`."""
    if len(payload) < 9 or payload[:8] != _SHARD_MAGIC:
        raise ValueError("corrupt mabox-torch DCP shard header")
    mode = payload[8]
    body = payload[9:]
    if mode == 1:
        if _TORCH is None:
            raise RuntimeError("torch is required to load a torch-encoded DCP shard")
        return dict(_TORCH.load(io.BytesIO(body), map_location="cpu", weights_only=False))
    if mode != 0:
        raise ValueError(f"unsupported mabox-torch DCP shard mode {mode}")
    count = struct.unpack(">I", body[:4])[0]
    pos = 4
    result: Dict[str, Any] = {}
    for _ in range(count):
        klen, kind, vlen = struct.unpack(">HBI", body[pos : pos + 7])
        pos += 7
        key = body[pos : pos + klen].decode("utf-8")
        pos += klen
        raw = body[pos : pos + vlen]
        pos += vlen
        if kind == 1:
            result[key] = raw
        elif kind == 2:
            result[key] = json.loads(raw.decode("utf-8"))
        else:
            raise ValueError(f"unknown value kind {kind}")
    return result


@dataclass(frozen=True)
class MaboxDcpConfig:
    job_id: str
    world_size: int
    namespace: TenantNamespace
    bulk_endpoints: Sequence[str]
    manifest_dir: Path
    auth_token: Optional[str] = None
    epoch: int = 1
    verify_crc32c: bool = True
    priority: BulkPriorityClass = BulkPriorityClass.BACKGROUND
    storage_tier: str = "tier2_writeback_nvme"
    timeout_sec: float = 30.0


class MaboxDcpStorageWriter(_TorchStorageWriter):
    """PyTorch DCP `StorageWriter` streaming sharded rank checkpoints over `BulkMemory`.

    Supports both:
    - Direct high-level multi-rank API (`stage_rank_shard` + `commit_step_barrier`);
    - Native PyTorch `torch.distributed.checkpoint.save(..., storage_writer=writer)`
      lifecycle hooks (`reset`, `set_up_storage_writer`, `prepare_local_plan`,
      `prepare_global_plan`, `write_data`, `finish`).
    """

    def __init__(self, config: MaboxDcpConfig, rank: int = 0) -> None:
        validate_key_component(config.job_id)
        if config.world_size <= 0 or rank < 0 or rank >= config.world_size:
            raise ValueError(f"invalid rank {rank} for world_size={config.world_size}")
        if not config.bulk_endpoints:
            raise ValueError("MaboxDcpConfig requires at least one BulkMemory endpoint")
        self.config = config
        self.rank = rank
        self._active_step: int = 0
        self._active_priority: BulkPriorityClass = config.priority
        self._staged_shards: Dict[int, RankCheckpointShard] = {}
        self._last_committed: Optional[GangCheckpointManifest] = load_latest_committed_manifest(
            config.manifest_dir
        )
        self._clients: List[BulkMemoryWireClient] = [
            BulkMemoryWireClient(
                ep,
                auth_token=config.auth_token,
                verify_crc32c=config.verify_crc32c,
                timeout_sec=config.timeout_sec,
            )
            for ep in config.bulk_endpoints
        ]

    def close(self) -> None:
        for c in self._clients:
            c.close()
        self._clients.clear()

    def __enter__(self) -> "MaboxDcpStorageWriter":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def escalate_priority_for_evacuate(self) -> None:
        """Escalate BulkMemory QoS to `REALTIME` during a Spot 30s preemption drain."""
        self._active_priority = BulkPriorityClass.REALTIME

    def shard_bulk_key(self, step: int, rank: int) -> str:
        return self.config.namespace.scoped_key(
            "dcp", f"{self.config.job_id}/step-{step}/rank-{rank}"
        )

    def stage_rank_shard(
        self,
        *,
        step: int,
        rank: int,
        state_dict: Mapping[str, Any],
        priority: Optional[BulkPriorityClass] = None,
    ) -> RankCheckpointShard:
        """Stream one rank's sharded model/optimizer state to Tier-2 WriteBack over BulkMemory."""
        if step <= 0:
            raise ValueError("checkpoint step must be >= 1")
        if rank < 0 or rank >= self.config.world_size:
            raise ValueError(f"rank {rank} out of bounds 0..{self.config.world_size}")
        payload = encode_rank_state_dict(state_dict)
        digest = sha256_hex(payload)
        bulk_key = self.shard_bulk_key(step, rank)
        prio = priority or self._active_priority
        item = BulkPutItem(key=bulk_key, data=payload, tag=step)
        stored = self._clients[0].batch_put([item], priority=prio, prefer_tier1_mem=False)
        if stored != 1:
            raise IOError(f"BulkMemory failed to store DCP shard {bulk_key}")
        for peer in self._clients[1:]:
            peer.batch_put([item], priority=BulkPriorityClass.BACKGROUND, prefer_tier1_mem=False)

        shard = RankCheckpointShard(
            rank=rank,
            digest_sha256=digest,
            size_bytes=len(payload),
            uri=f"tier2://writeback/{self.config.job_id}/step-{step}/rank-{rank}/{digest}",
            bulk_key=bulk_key,
        )
        self._active_step = step
        self._staged_shards[rank] = shard
        return shard

    def commit_step_barrier(
        self,
        *,
        step: int,
        staged_shards: Optional[Mapping[int, RankCheckpointShard]] = None,
        dcp_metadata: Any = None,
    ) -> GangCheckpointManifest:
        """Atomically publish `step_N.manifest.json` ONLY when all `world_size` ranks staged."""
        shards = staged_shards if staged_shards is not None else self._staged_shards
        meta_b64: Optional[str] = None
        if dcp_metadata is not None:
            meta_b64 = base64.b64encode(pickle.dumps(dcp_metadata)).decode("ascii")
        manifest = commit_manifest_barrier_atomic(
            self.config.manifest_dir,
            job_id=self.config.job_id,
            world_size=self.config.world_size,
            epoch=self.config.epoch,
            step=step,
            staged_shards=shards,
            storage_tier=self.config.storage_tier,
            dcp_metadata_b64=meta_b64,
            previous=self._last_committed,
        )
        self._last_committed = manifest
        self._staged_shards.clear()
        return manifest

    def abort_partial_staging(self) -> Optional[int]:
        """Abort an interrupted mid-save barrier without touching the last committed step."""
        self._staged_shards.clear()
        return self._last_committed.step if self._last_committed is not None else None

    # --- Native torch.distributed.checkpoint.StorageWriter lifecycle hooks ---

    @classmethod
    def validate_checkpoint_id(cls, checkpoint_id: Any) -> bool:
        """Validate a PyTorch 2.x DCP `checkpoint_id` (path or step identifier)."""
        return checkpoint_id is not None and bool(str(checkpoint_id).strip())

    def reset(self, checkpoint_id: Any = None) -> None:
        if checkpoint_id is not None:
            try:
                self._active_step = int(str(checkpoint_id).split("step_")[-1])
            except ValueError:
                self._active_step = (self._last_committed.step if self._last_committed else 0) + 1
        else:
            self._active_step = (self._last_committed.step if self._last_committed else 0) + 1
        self._staged_shards.clear()

    def set_up_storage_writer(self, is_coordinator: bool, *args: Any, **kwargs: Any) -> None:
        self._is_coordinator = is_coordinator

    def prepare_local_plan(self, plan: Any) -> Any:
        return plan

    def prepare_global_plan(self, plans: List[Any]) -> List[Any]:
        return plans

    def write_data(self, plan: Any, planner: Any) -> Any:
        """Stream all planned items for this rank into a single BulkMemory shard."""
        raw_items: Dict[str, Any] = {}
        for item in getattr(plan, "items", []):
            tensor_or_bytes = planner.resolve_data(item)
            raw_items[str(item.index.fqn)] = tensor_or_bytes
        shard = self.stage_rank_shard(
            step=self._active_step,
            rank=self.rank,
            state_dict=raw_items,
        )
        if _TORCH is not None:
            fut = _TORCH.futures.Future()
            fut.set_result([shard])
            return fut
        return [shard]

    def finish(self, metadata: Any, results: List[List[RankCheckpointShard]]) -> None:
        all_shards: Dict[int, RankCheckpointShard] = {}
        for rank_res in results:
            for shard in rank_res:
                all_shards[shard.rank] = shard
        self.commit_step_barrier(
            step=self._active_step,
            staged_shards=all_shards,
            dcp_metadata=metadata,
        )


class MaboxDcpStorageReader(_TorchStorageReader):
    """Cross-node PyTorch DCP `StorageReader` hydrating verified rank shards over `BulkMemory`."""

    def __init__(self, config: MaboxDcpConfig, rank: int = 0) -> None:
        validate_key_component(config.job_id)
        if config.world_size <= 0 or rank < 0 or rank >= config.world_size:
            raise ValueError(f"invalid rank {rank} for world_size={config.world_size}")
        if not config.bulk_endpoints:
            raise ValueError("MaboxDcpConfig requires at least one BulkMemory endpoint")
        self.config = config
        self.rank = rank
        self._clients: List[BulkMemoryWireClient] = [
            BulkMemoryWireClient(
                ep,
                auth_token=config.auth_token,
                verify_crc32c=config.verify_crc32c,
                timeout_sec=config.timeout_sec,
            )
            for ep in config.bulk_endpoints
        ]

    def close(self) -> None:
        for c in self._clients:
            c.close()
        self._clients.clear()

    def __enter__(self) -> "MaboxDcpStorageReader":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def latest_manifest(self) -> GangCheckpointManifest:
        manifest = load_latest_committed_manifest(self.config.manifest_dir)
        if manifest is None:
            raise FileNotFoundError(
                f"no committed step_N.manifest.json found in {self.config.manifest_dir}"
            )
        return manifest

    def _fetch_verified_shard(self, shard: RankCheckpointShard) -> bytes:
        for client in self._clients:
            blobs = client.batch_get([shard.bulk_key], priority=BulkPriorityClass.REALTIME)
            if blobs and blobs[0] is not None:
                data = blobs[0]
                actual = sha256_hex(data)
                if actual != shard.digest_sha256:
                    raise IOError(
                        f"DCP shard SHA-256 mismatch for rank {shard.rank}: "
                        f"expected={shard.digest_sha256}, actual={actual}"
                    )
                if len(data) != shard.size_bytes:
                    raise IOError(
                        f"DCP shard size mismatch for rank {shard.rank}: "
                        f"expected={shard.size_bytes}, actual={len(data)}"
                    )
                return data
        raise FileNotFoundError(
            f"DCP shard {shard.bulk_key} (rank {shard.rank}) not found on any BulkMemory peer"
        )

    def load_rank_shard(
        self,
        rank: Optional[int] = None,
        manifest: Optional[GangCheckpointManifest] = None,
    ) -> Tuple[int, Dict[str, Any]]:
        """Hydrate and SHA-256-verify a rank's checkpoint state from the latest committed manifest."""
        target_rank = self.rank if rank is None else rank
        m = manifest or self.latest_manifest()
        shard = next((s for s in m.shards if s.rank == target_rank), None)
        if shard is None:
            raise KeyError(f"rank {target_rank} missing from manifest step {m.step}")
        payload = self._fetch_verified_shard(shard)
        return m.step, decode_rank_state_dict(payload)

    # --- Native torch.distributed.checkpoint.StorageReader lifecycle hooks ---

    @classmethod
    def validate_checkpoint_id(cls, checkpoint_id: Any) -> bool:
        """Validate a PyTorch 2.x DCP `checkpoint_id` (path or step identifier)."""
        return checkpoint_id is not None and bool(str(checkpoint_id).strip())

    def reset(self, checkpoint_id: Any = None) -> None:
        self._manifest = self.latest_manifest()

    def read_metadata(self, *args: Any, **kwargs: Any) -> Any:
        m = getattr(self, "_manifest", None) or self.latest_manifest()
        if m.dcp_metadata_b64 is not None:
            return pickle.loads(base64.b64decode(m.dcp_metadata_b64))
        return m

    def set_up_storage_reader(
        self, metadata: Any, is_coordinator: bool, *args: Any, **kwargs: Any
    ) -> None:
        self._is_coordinator = is_coordinator

    def prepare_local_plan(self, plan: Any) -> Any:
        return plan

    def prepare_global_plan(self, plans: List[Any]) -> List[Any]:
        return plans

    def read_data(self, plan: Any, planner: Any) -> Any:
        _step, state = self.load_rank_shard(self.rank)
        for req in getattr(plan, "items", []):
            fqn = str(req.storage_index.fqn)
            if fqn in state:
                tensor = planner.resolve_data(req)
                if hasattr(tensor, "copy_") and hasattr(state[fqn], "to"):
                    tensor.copy_(state[fqn])
                planner.commit_tensor(req, state[fqn])
        if _TORCH is not None:
            fut = _TORCH.futures.Future()
            fut.set_result(None)
            return fut
        return None
