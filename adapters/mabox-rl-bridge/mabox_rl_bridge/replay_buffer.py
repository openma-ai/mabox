"""Zero-copy columnar Replay Buffer over Tier-1/Tier-2 `VolatileCache` + `BulkMemory` (#237)."""

from __future__ import annotations

import io
import json
import struct
import time
from collections import deque
from dataclasses import dataclass
from typing import Deque, Dict, List, Optional, Sequence

from mabox_kv_connector import (
    BulkPriorityClass,
    DualPathMaboxKvClient,
    crc32c_castagnoli,
)

try:
    import pyarrow as _PA  # type: ignore[import-not-found]
    import pyarrow.ipc as _PA_IPC  # type: ignore[import-not-found]
except ImportError:
    _PA = None
    _PA_IPC = None

_CHUNK_MAGIC = b"MBRLARR1"


@dataclass(frozen=True)
class TrajectorySample:
    trajectory_id: str
    sandbox_id: str
    policy_gen: int
    prompt_tokens: List[int]
    completion_tokens: List[int]
    reward: float
    done: bool = True


def encode_replay_chunk(samples: Sequence[TrajectorySample]) -> bytes:
    """Encode completed rollouts into an immutable Arrow IPC stream (or compact columnar chunk)."""
    if not samples:
        raise ValueError("replay chunk must contain at least one TrajectorySample")
    if _PA is not None and _PA_IPC is not None:
        table = _PA.table(
            {
                "trajectory_id": [s.trajectory_id for s in samples],
                "sandbox_id": [s.sandbox_id for s in samples],
                "policy_gen": [s.policy_gen for s in samples],
                "prompt_tokens": [s.prompt_tokens for s in samples],
                "completion_tokens": [s.completion_tokens for s in samples],
                "reward": [float(s.reward) for s in samples],
                "done": [bool(s.done) for s in samples],
            }
        )
        sink = io.BytesIO()
        with _PA_IPC.new_stream(sink, table.schema) as writer:
            writer.write_table(table)
        payload = sink.getvalue()
        crc = crc32c_castagnoli(payload)
        return _CHUNK_MAGIC + struct.pack(">BII", 1, len(payload), crc) + payload

    # Zero-dependency deterministic columnar fallback with CRC32C integrity header.
    columns: Dict[str, List[object]] = {
        "trajectory_id": [s.trajectory_id for s in samples],
        "sandbox_id": [s.sandbox_id for s in samples],
        "policy_gen": [s.policy_gen for s in samples],
        "prompt_tokens": [s.prompt_tokens for s in samples],
        "completion_tokens": [s.completion_tokens for s in samples],
        "reward": [float(s.reward) for s in samples],
        "done": [bool(s.done) for s in samples],
    }
    payload = json.dumps(columns, separators=(",", ":")).encode("utf-8")
    crc = crc32c_castagnoli(payload)
    return _CHUNK_MAGIC + struct.pack(">BII", 0, len(payload), crc) + payload


def decode_replay_chunk(raw: bytes) -> List[TrajectorySample]:
    """Decode and CRC32C-verify an immutable replay chunk written by `encode_replay_chunk`."""
    if len(raw) < 17 or raw[:8] != _CHUNK_MAGIC:
        raise ValueError("corrupt mabox-rl-bridge replay chunk magic")
    mode, plen, expected_crc = struct.unpack(">BII", raw[8:17])
    payload = raw[17 : 17 + plen]
    if len(payload) != plen or crc32c_castagnoli(payload) != expected_crc:
        raise ValueError("replay chunk CRC32C mismatch or truncated payload")

    if mode == 1:
        if _PA is None or _PA_IPC is None:
            raise RuntimeError("pyarrow is required to decode an Arrow IPC replay chunk")
        with _PA_IPC.open_stream(io.BytesIO(payload)) as reader:
            table = reader.read_all()
        cols = table.to_pydict()
    elif mode == 0:
        cols = json.loads(payload.decode("utf-8"))
    else:
        raise ValueError(f"unsupported replay chunk mode {mode}")

    n = len(cols["trajectory_id"])
    return [
        TrajectorySample(
            trajectory_id=str(cols["trajectory_id"][i]),
            sandbox_id=str(cols["sandbox_id"][i]),
            policy_gen=int(cols["policy_gen"][i]),
            prompt_tokens=[int(t) for t in cols["prompt_tokens"][i]],
            completion_tokens=[int(t) for t in cols["completion_tokens"][i]],
            reward=float(cols["reward"][i]),
            done=bool(cols["done"][i]),
        )
        for i in range(n)
    ]


class ZeroCopyReplayBuffer:
    """Streams completed immutable columnar trajectory chunks from Rollout (R) to Trainer (T)."""

    def __init__(self, kv_client: DualPathMaboxKvClient) -> None:
        self.kv_client = kv_client
        self._chunk_queue: Deque[str] = deque()
        self._seq = 0

    @property
    def pending_chunks(self) -> int:
        return len(self._chunk_queue)

    def publish_chunk(
        self,
        samples: Sequence[TrajectorySample],
        *,
        policy_gen: int,
    ) -> str:
        """Write an immutable columnar chunk into Tier-1/Tier-2 VolatileCache tagged with `policy_gen`."""
        self._seq += 1
        chunk_key = f"replay/gen-{policy_gen}/chunk-{self._seq:08d}-{int(time.time() * 1000)}"
        encoded = encode_replay_chunk(samples)
        self.kv_client.put_kv(
            chunk_key,
            encoded,
            priority=BulkPriorityClass.INTERACTIVE,
            prefer_tier1_mem=True,
            tag=policy_gen,
        )
        self._chunk_queue.append(chunk_key)
        return chunk_key

    def consume_next_chunk(self) -> Optional[List[TrajectorySample]]:
        """Stream and decode the next unconsumed replay chunk for Trainer (T)."""
        while self._chunk_queue:
            chunk_key = self._chunk_queue.popleft()
            blobs = self.kv_client.batch_get_kv(
                [chunk_key],
                priority=BulkPriorityClass.INTERACTIVE,
                promote_to_local_tier1=False,
            )
            if blobs and blobs[0] is not None:
                return decode_replay_chunk(blobs[0])
        return None
