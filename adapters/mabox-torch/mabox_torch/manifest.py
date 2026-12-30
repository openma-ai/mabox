"""Crash-safe atomic `step_N.manifest.json` barrier persistence (#234, INV-S44 / INV-S47).

Matches `mabox_protocol::{GangCheckpointManifestWire, GangCheckpointShardWire}`
JSON schema byte-for-byte so checkpoints committed by `mabox-torch` are directly
consumable by `mabox-control` `/v1/jobs/{job_id}/checkpoint-shard` and `mabox-node`.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional

_MANIFEST_RE = re.compile(r"^step_(\d+)\.manifest\.json$")


@dataclass(frozen=True)
class RankCheckpointShard:
    rank: int
    digest_sha256: str
    size_bytes: int
    uri: str
    bulk_key: str

    def to_wire_dict(self) -> Dict[str, Any]:
        return {
            "rank": self.rank,
            "digest_sha256": self.digest_sha256,
            "size_bytes": self.size_bytes,
            "uri": self.uri,
            "bulk_key": self.bulk_key,
        }

    @classmethod
    def from_wire_dict(cls, raw: Mapping[str, Any]) -> "RankCheckpointShard":
        return cls(
            rank=int(raw["rank"]),
            digest_sha256=str(raw["digest_sha256"]),
            size_bytes=int(raw["size_bytes"]),
            uri=str(raw["uri"]),
            bulk_key=str(raw.get("bulk_key", "")),
        )


@dataclass(frozen=True)
class GangCheckpointManifest:
    job_id: str
    world_size: int
    epoch: int
    step: int
    storage_tier: str
    committed_unix_ms: int
    shards: List[RankCheckpointShard]
    dcp_metadata_b64: Optional[str] = None

    def to_wire_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "job_id": self.job_id,
            "world_size": self.world_size,
            "epoch": self.epoch,
            "step": self.step,
            "storage_tier": self.storage_tier,
            "committed_unix_ms": self.committed_unix_ms,
            "shards": [s.to_wire_dict() for s in self.shards],
        }
        if self.dcp_metadata_b64 is not None:
            out["dcp_metadata_b64"] = self.dcp_metadata_b64
        return out

    @classmethod
    def from_wire_dict(cls, raw: Mapping[str, Any]) -> "GangCheckpointManifest":
        return cls(
            job_id=str(raw["job_id"]),
            world_size=int(raw["world_size"]),
            epoch=int(raw["epoch"]),
            step=int(raw["step"]),
            storage_tier=str(raw["storage_tier"]),
            committed_unix_ms=int(raw["committed_unix_ms"]),
            shards=[RankCheckpointShard.from_wire_dict(s) for s in raw["shards"]],
            dcp_metadata_b64=raw.get("dcp_metadata_b64"),
        )


def gang_manifest_filename(step: int) -> str:
    return f"step_{step}.manifest.json"


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def validate_manifest_barrier(
    manifest: GangCheckpointManifest,
    previous: Optional[GangCheckpointManifest] = None,
) -> None:
    """Enforce INV-S44 / INV-S47 fail-closed before publishing or loading a manifest."""
    if not manifest.job_id or manifest.world_size <= 0 or manifest.step <= 0:
        raise ValueError("invalid manifest job_id, world_size, or step")
    if previous is not None and manifest.step <= previous.step:
        raise ValueError(
            f"non-monotonic checkpoint step {manifest.step} <= previous {previous.step} (INV-S44)"
        )
    if len(manifest.shards) != manifest.world_size:
        raise ValueError(
            f"incomplete multi-rank barrier: got {len(manifest.shards)} shards, "
            f"expected world_size={manifest.world_size} (INV-S47)"
        )
    seen_ranks = set()
    for shard in manifest.shards:
        if shard.rank < 0 or shard.rank >= manifest.world_size:
            raise ValueError(f"shard rank {shard.rank} out of bounds 0..{manifest.world_size}")
        if shard.rank in seen_ranks:
            raise ValueError(f"duplicate shard for rank {shard.rank}")
        seen_ranks.add(shard.rank)
        if len(shard.digest_sha256) != 64 or shard.size_bytes <= 0:
            raise ValueError(f"corrupt shard metadata for rank {shard.rank}")


def commit_manifest_barrier_atomic(
    manifest_dir: Path,
    *,
    job_id: str,
    world_size: int,
    epoch: int,
    step: int,
    staged_shards: Mapping[int, RankCheckpointShard],
    storage_tier: str = "tier2_writeback_nvme",
    dcp_metadata_b64: Optional[str] = None,
    previous: Optional[GangCheckpointManifest] = None,
) -> GangCheckpointManifest:
    """Atomically write-temp + fsync + rename `step_N.manifest.json` after all ranks stage."""
    ordered = [staged_shards[r] for r in sorted(staged_shards.keys())]
    manifest = GangCheckpointManifest(
        job_id=job_id,
        world_size=world_size,
        epoch=epoch,
        step=step,
        storage_tier=storage_tier,
        committed_unix_ms=int(time.time() * 1000),
        shards=ordered,
        dcp_metadata_b64=dcp_metadata_b64,
    )
    validate_manifest_barrier(manifest, previous=previous)

    manifest_dir.mkdir(parents=True, exist_ok=True)
    target = manifest_dir / gang_manifest_filename(step)
    tmp_path = manifest_dir / f".{gang_manifest_filename(step)}.{os.getpid()}.tmp"
    encoded = json.dumps(manifest.to_wire_dict(), sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    try:
        with open(tmp_path, "wb") as f:
            f.write(encoded)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, target)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise
    return manifest


def load_latest_committed_manifest(manifest_dir: Path) -> Optional[GangCheckpointManifest]:
    """Return the highest-step valid committed `step_N.manifest.json`, ignoring `.tmp` files."""
    if not manifest_dir.is_dir():
        return None
    best_step = -1
    best_path: Optional[Path] = None
    for entry in manifest_dir.iterdir():
        if not entry.is_file():
            continue
        m = _MANIFEST_RE.match(entry.name)
        if not m:
            continue
        step = int(m.group(1))
        if step > best_step:
            best_step = step
            best_path = entry
    if best_path is None:
        return None
    raw = json.loads(best_path.read_text(encoding="utf-8"))
    manifest = GangCheckpointManifest.from_wire_dict(raw)
    validate_manifest_barrier(manifest)
    return manifest
