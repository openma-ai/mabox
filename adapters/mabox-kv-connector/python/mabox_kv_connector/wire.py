"""Persistent binary `BulkMemory` MBBM v1 TCP wire client (#231, #268).

Speaks byte-for-byte native `MBBM` v1 binary protocol directly to `mabox-node`'s
`BulkMemory` server (including CRC32C Castagnoli verification, explicit `QoS`
priority classes, `BatchPut`, `BatchGet`, `BatchExists`, `Prefetch`, `Pin`,
`Unpin`, `EvictByTag`, and striped transfers for payloads >= 4 MiB).
"""

from __future__ import annotations

import enum
import itertools
import socket
import struct
from dataclasses import dataclass
from typing import Optional, Sequence, Tuple, Union

BULK_MEMORY_MAGIC = b"MBBM"
BULK_MEMORY_VERSION = 1
BULK_FRAME_HEADER_STRUCT = struct.Struct(">4sBBBBQII")
BULK_FRAME_HEADER_BYTES = 24
MAX_BULK_FRAME_PAYLOAD_BYTES = 128 * 1024 * 1024
STRIPED_AUTO_PROMOTE_BYTES = 4 * 1024 * 1024
STRIPED_CHUNK_BYTES = 4 * 1024 * 1024

BULK_FLAG_HAS_CRC32C = 0x01
BULK_FLAG_PREFER_TIER1_MEM = 0x02

_TRANSFER_ID_COUNTER = itertools.count(1)


class BulkPriorityClass(enum.IntEnum):
    """Explicit QoS priority class matching `mabox_protocol::BulkPriorityClass`."""

    REALTIME = 0
    INTERACTIVE = 1
    BACKGROUND = 2

    @classmethod
    def parse(cls, value: Union["BulkPriorityClass", str, int]) -> "BulkPriorityClass":
        if isinstance(value, cls):
            return value
        if isinstance(value, int):
            return cls(value)
        lowered = str(value).strip().lower()
        mapping = {
            "realtime": cls.REALTIME,
            "interactive": cls.INTERACTIVE,
            "background": cls.BACKGROUND,
        }
        if lowered not in mapping:
            raise ValueError(
                f"invalid BulkPriorityClass {value!r}: expected realtime|interactive|background"
            )
        return mapping[lowered]


class BulkOpcode(enum.IntEnum):
    AUTH = 1
    BATCH_PUT = 2
    BATCH_GET = 3
    BATCH_EXISTS = 4
    PREFETCH = 5
    PIN = 6
    UNPIN = 7
    EVICT_BY_TAG = 8
    STRIPE_PUT_BEGIN = 9
    STRIPE_PUT_CHUNK = 10
    STRIPE_PUT_COMMIT = 11
    STRIPE_GET_RANGE = 12
    RESPONSE_OK = 128
    RESPONSE_ERR = 129


def _make_crc32c_table() -> Tuple[int, ...]:
    poly = 0x82F63B78
    table = []
    for i in range(256):
        crc = i
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ poly
            else:
                crc >>= 1
        table.append(crc)
    return tuple(table)


_CRC32C_TABLE = _make_crc32c_table()

try:
    from . import _native as _NATIVE_WIRE_EXT  # type: ignore[attr-defined]

    _NATIVE_CRC32C = getattr(_NATIVE_WIRE_EXT, "crc32c", None)
except ImportError:
    _NATIVE_CRC32C = None


def crc32c_castagnoli(data: Union[bytes, bytearray, memoryview]) -> int:
    """Compute IEEE/Castagnoli CRC32C matching `mabox_storage::crc32c_castagnoli`.

    Automatically accelerates via compiled Rust `_native.crc32c` when installed,
    and falls back cleanly to a pure-Python Castagnoli table otherwise.
    """
    if _NATIVE_CRC32C is not None:
        return int(_NATIVE_CRC32C(data))
    view = memoryview(data)
    if view.format != "B":
        view = view.cast("B")
    crc = 0xFFFFFFFF
    table = _CRC32C_TABLE
    for b in view:
        crc = table[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return crc ^ 0xFFFFFFFF


@dataclass(frozen=True)
class BulkPutItem:
    key: str
    data: Union[bytes, bytearray, memoryview]
    tag: Optional[int] = None
    pin_lease_ttl_ms: int = 0


@dataclass(frozen=True)
class EvictByTagReport:
    new_tag_gen: int
    reclaimed_entries: int
    reclaimed_bytes: int
    deferred_pinned_entries: int


def parse_host_port(endpoint: str) -> Tuple[str, int]:
    """Parse `host:port` or `[ipv6]:port` into `(host, port)`."""
    text = endpoint.strip()
    if text.startswith("["):
        end = text.find("]")
        if end < 0 or end + 2 > len(text) or text[end + 1] != ":":
            raise ValueError(f"invalid IPv6 endpoint {endpoint!r}")
        return text[1:end], int(text[end + 2 :])
    if ":" not in text:
        raise ValueError(f"invalid host:port endpoint {endpoint!r}")
    host, port_s = text.rsplit(":", 1)
    return host, int(port_s)


def _encode_string_u16(out: bytearray, value: str) -> None:
    raw = value.encode("utf-8")
    if len(raw) > 0xFFFF:
        raise ValueError(f"BulkMemory key exceeds u16 length: {len(raw)}")
    out.extend(struct.pack(">H", len(raw)))
    out.extend(raw)


def _recv_exact(sock: socket.socket, length: int) -> bytearray:
    buf = bytearray(length)
    view = memoryview(buf)
    received = 0
    while received < length:
        n = sock.recv_into(view[received:], length - received)
        if n == 0:
            raise ConnectionError(
                f"unexpected EOF on BulkMemory socket (read {received}/{length} bytes)"
            )
        received += n
    return buf


class BulkMemoryWireClient:
    """Zero-dependency persistent binary `MBBM` v1 TCP client."""

    def __init__(
        self,
        endpoint: str,
        auth_token: Optional[str] = None,
        verify_crc32c: bool = True,
        timeout_sec: float = 30.0,
    ) -> None:
        self.endpoint = endpoint
        self.auth_token = auth_token
        self.verify_crc32c = verify_crc32c
        self.timeout_sec = timeout_sec
        self._next_req_id = 1
        self._sock = self._connect_and_auth()

    def _connect_and_auth(self) -> socket.socket:
        host, port = parse_host_port(self.endpoint)
        sock = socket.create_connection((host, port), timeout=self.timeout_sec)
        sock.settimeout(self.timeout_sec)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if self.auth_token is not None:
            self._sock = sock
            self._roundtrip(
                BulkOpcode.AUTH,
                BulkPriorityClass.REALTIME,
                0,
                self.auth_token.encode("utf-8"),
            )
        return sock

    def close(self) -> None:
        if getattr(self, "_sock", None) is not None:
            try:
                self._sock.close()
            finally:
                self._sock = None  # type: ignore[assignment]

    def __enter__(self) -> "BulkMemoryWireClient":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _roundtrip(
        self,
        opcode: BulkOpcode,
        priority: BulkPriorityClass,
        flags: int,
        payload: Union[bytes, bytearray, memoryview],
    ) -> bytes:
        req_id = self._next_req_id
        self._next_req_id += 1
        view = memoryview(payload)
        if view.format != "B":
            view = view.cast("B")
        if len(view) > MAX_BULK_FRAME_PAYLOAD_BYTES:
            raise ValueError(
                f"BulkMemory payload {len(view)} exceeds limit {MAX_BULK_FRAME_PAYLOAD_BYTES}"
            )
        crc = crc32c_castagnoli(view) if (flags & BULK_FLAG_HAS_CRC32C) else 0
        header = BULK_FRAME_HEADER_STRUCT.pack(
            BULK_MEMORY_MAGIC,
            BULK_MEMORY_VERSION,
            int(opcode),
            int(priority),
            flags,
            req_id,
            len(view),
            crc,
        )
        self._sock.sendall(header)
        if len(view) > 0:
            self._sock.sendall(view)

        raw_hdr = _recv_exact(self._sock, BULK_FRAME_HEADER_BYTES)
        magic, version, resp_op, _resp_prio, resp_flags, resp_req_id, resp_len, resp_crc = (
            BULK_FRAME_HEADER_STRUCT.unpack(raw_hdr)
        )
        if magic != BULK_MEMORY_MAGIC or version != BULK_MEMORY_VERSION:
            raise IOError(f"invalid BulkMemory response frame header: magic={magic!r} v={version}")
        if resp_req_id != req_id:
            raise IOError(f"BulkMemory req_id mismatch: expected {req_id}, got {resp_req_id}")
        if resp_len > MAX_BULK_FRAME_PAYLOAD_BYTES:
            raise IOError(f"BulkMemory response length {resp_len} exceeds limit")
        resp_body = bytes(_recv_exact(self._sock, resp_len)) if resp_len > 0 else b""
        if (resp_flags & BULK_FLAG_HAS_CRC32C) and crc32c_castagnoli(resp_body) != resp_crc:
            raise IOError("BulkMemory response CRC32C checksum mismatch")
        if resp_op == int(BulkOpcode.RESPONSE_ERR):
            raise IOError(f"BulkMemory server error: {resp_body.decode('utf-8', errors='replace')}")
        if resp_op != int(BulkOpcode.RESPONSE_OK):
            raise IOError(f"unexpected BulkMemory response opcode: {resp_op}")
        return resp_body

    def put_striped(
        self,
        item: BulkPutItem,
        priority: BulkPriorityClass = BulkPriorityClass.INTERACTIVE,
        prefer_tier1_mem: bool = True,
    ) -> int:
        """Stream a large object (>= 4 MiB) using `StripePutBegin/Chunk/Commit`."""
        view = memoryview(item.data)
        if view.format != "B":
            view = view.cast("B")
        total_len = len(view)
        chunk_size = STRIPED_CHUNK_BYTES
        num_chunks = max(1, (total_len + chunk_size - 1) // chunk_size)
        transfer_id = next(_TRANSFER_ID_COUNTER)
        flags = (BULK_FLAG_HAS_CRC32C if self.verify_crc32c else 0) | (
            BULK_FLAG_PREFER_TIER1_MEM if prefer_tier1_mem else 0
        )

        begin = bytearray()
        begin.extend(struct.pack(">Q", transfer_id))
        _encode_string_u16(begin, item.key)
        begin.extend(struct.pack(">QI", total_len, num_chunks))
        if item.tag is not None:
            begin.extend(struct.pack(">BQ", 1, item.tag))
        else:
            begin.extend(struct.pack(">BQ", 0, 0))
        begin.extend(struct.pack(">Q", item.pin_lease_ttl_ms))
        self._roundtrip(BulkOpcode.STRIPE_PUT_BEGIN, priority, flags, begin)

        chunk_crcs = bytearray()
        for idx in range(num_chunks):
            offset = idx * chunk_size
            chunk = view[offset : min(total_len, offset + chunk_size)]
            frame_body = bytearray()
            frame_body.extend(struct.pack(">QIQI", transfer_id, idx, offset, len(chunk)))
            frame_body.extend(chunk)
            chunk_crc = crc32c_castagnoli(frame_body) if self.verify_crc32c else 0
            chunk_crcs.extend(struct.pack(">I", chunk_crc))
            self._roundtrip(
                BulkOpcode.STRIPE_PUT_CHUNK,
                priority,
                BULK_FLAG_HAS_CRC32C if self.verify_crc32c else 0,
                frame_body,
            )

        commit = bytearray()
        commit.extend(struct.pack(">QB", transfer_id, 0))
        if self.verify_crc32c:
            commit.extend(struct.pack(">BI", 1, crc32c_castagnoli(chunk_crcs)))
        else:
            commit.extend(struct.pack(">BI", 0, 0))
        resp = self._roundtrip(
            BulkOpcode.STRIPE_PUT_COMMIT,
            priority,
            BULK_FLAG_HAS_CRC32C if self.verify_crc32c else 0,
            commit,
        )
        return struct.unpack(">I", resp[:4])[0] if len(resp) >= 4 else 1

    def get_striped(
        self,
        key: str,
        priority: BulkPriorityClass = BulkPriorityClass.REALTIME,
    ) -> Optional[bytes]:
        """Fetch an object via `StripeGetRange`, supporting >4 MiB payloads."""
        flags = BULK_FLAG_HAS_CRC32C if self.verify_crc32c else 0
        offset = 0
        total_len: Optional[int] = None
        out = bytearray()
        while True:
            body = bytearray()
            _encode_string_u16(body, key)
            body.extend(struct.pack(">QI", offset, STRIPED_CHUNK_BYTES))
            resp = self._roundtrip(BulkOpcode.STRIPE_GET_RANGE, priority, flags, body)
            if not resp or resp[0] == 0:
                return None
            total_len, chunk_len = struct.unpack(">QI", resp[1:13])
            out.extend(resp[13 : 13 + chunk_len])
            offset += chunk_len
            if offset >= total_len or chunk_len == 0:
                break
        return bytes(out)

    def batch_put(
        self,
        items: Sequence[BulkPutItem],
        priority: BulkPriorityClass = BulkPriorityClass.INTERACTIVE,
        prefer_tier1_mem: bool = True,
    ) -> int:
        if any(len(memoryview(i.data).cast("B")) >= STRIPED_AUTO_PROMOTE_BYTES for i in items):
            stored = 0
            for item in items:
                if len(memoryview(item.data).cast("B")) >= STRIPED_AUTO_PROMOTE_BYTES:
                    stored += self.put_striped(item, priority, prefer_tier1_mem)
                else:
                    stored += self.batch_put([item], priority, prefer_tier1_mem)
            return stored

        body = bytearray()
        body.extend(struct.pack(">I", len(items)))
        for item in items:
            view = memoryview(item.data)
            if view.format != "B":
                view = view.cast("B")
            _encode_string_u16(body, item.key)
            if item.tag is not None:
                body.extend(struct.pack(">BQ", 1, item.tag))
            else:
                body.extend(struct.pack(">BQ", 0, 0))
            body.extend(struct.pack(">QI", item.pin_lease_ttl_ms, len(view)))
            body.extend(view)
        flags = (BULK_FLAG_HAS_CRC32C if self.verify_crc32c else 0) | (
            BULK_FLAG_PREFER_TIER1_MEM if prefer_tier1_mem else 0
        )
        resp = self._roundtrip(BulkOpcode.BATCH_PUT, priority, flags, body)
        return struct.unpack(">I", resp[:4])[0]

    def batch_get(
        self,
        keys: Sequence[str],
        priority: BulkPriorityClass = BulkPriorityClass.REALTIME,
    ) -> list[Optional[bytes]]:
        if len(keys) == 1:
            return [self.get_striped(keys[0], priority)]
        body = bytearray()
        body.extend(struct.pack(">I", len(keys)))
        for k in keys:
            _encode_string_u16(body, k)
        flags = BULK_FLAG_HAS_CRC32C if self.verify_crc32c else 0
        resp = self._roundtrip(BulkOpcode.BATCH_GET, priority, flags, body)
        count = struct.unpack(">I", resp[0:4])[0]
        pos = 4
        out: list[Optional[bytes]] = []
        for _ in range(count):
            present = resp[pos]
            pos += 1
            if present:
                blen = struct.unpack(">I", resp[pos : pos + 4])[0]
                pos += 4
                out.append(resp[pos : pos + blen])
                pos += blen
            else:
                out.append(None)
        return out

    def batch_exists(
        self,
        keys: Sequence[str],
        priority: BulkPriorityClass = BulkPriorityClass.REALTIME,
    ) -> list[bool]:
        body = bytearray()
        body.extend(struct.pack(">I", len(keys)))
        for k in keys:
            _encode_string_u16(body, k)
        resp = self._roundtrip(BulkOpcode.BATCH_EXISTS, priority, 0, body)
        count = struct.unpack(">I", resp[0:4])[0]
        return [resp[4 + i] != 0 for i in range(count)]

    def prefetch(
        self,
        keys: Sequence[str],
        priority: BulkPriorityClass = BulkPriorityClass.REALTIME,
    ) -> int:
        body = bytearray()
        body.extend(struct.pack(">I", len(keys)))
        for k in keys:
            _encode_string_u16(body, k)
        resp = self._roundtrip(BulkOpcode.PREFETCH, priority, 0, body)
        return struct.unpack(">I", resp[:4])[0]

    def pin(self, key: str, lease_ttl_ms: int) -> int:
        body = bytearray()
        _encode_string_u16(body, key)
        body.extend(struct.pack(">Q", max(1, lease_ttl_ms)))
        resp = self._roundtrip(BulkOpcode.PIN, BulkPriorityClass.INTERACTIVE, 0, body)
        return struct.unpack(">I", resp[:4])[0]

    def unpin(self, key: str) -> int:
        body = bytearray()
        _encode_string_u16(body, key)
        resp = self._roundtrip(BulkOpcode.UNPIN, BulkPriorityClass.INTERACTIVE, 0, body)
        return struct.unpack(">I", resp[:4])[0]

    def evict_by_tag(self, tag: int) -> EvictByTagReport:
        resp = self._roundtrip(
            BulkOpcode.EVICT_BY_TAG,
            BulkPriorityClass.INTERACTIVE,
            0,
            struct.pack(">Q", tag),
        )
        new_gen, entries, nbytes, deferred = struct.unpack(">QQQQ", resp[:32])
        return EvictByTagReport(
            new_tag_gen=new_gen,
            reclaimed_entries=entries,
            reclaimed_bytes=nbytes,
            deferred_pinned_entries=deferred,
        )
