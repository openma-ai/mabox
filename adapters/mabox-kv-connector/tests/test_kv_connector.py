"""Unit and loopback protocol tests for mabox-kv-connector (#237)."""

from __future__ import annotations

import os
import socket
import struct
import sys
import threading
import unittest
from pathlib import Path
from typing import Dict, Optional, Tuple

_PKG_ROOT = Path(__file__).resolve().parent.parent / "python"
if str(_PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(_PKG_ROOT))

from mabox_kv_connector import (
    BULK_MEMORY_MAGIC,
    BULK_MEMORY_VERSION,
    BulkMemoryWireClient,
    BulkOpcode,
    BulkPriorityClass,
    BulkPutItem,
    DualPathKvClientConfig,
    DualPathMaboxKvClient,
    MaboxSglangHiCacheL3Backend,
    MaboxVllmKVConnectorV1,
    TenantNamespace,
    crc32c_castagnoli,
    tensor_or_buffer_to_memoryview,
)
from mabox_kv_connector.wire import (
    BULK_FLAG_HAS_CRC32C,
    BULK_FRAME_HEADER_BYTES,
    BULK_FRAME_HEADER_STRUCT,
)


class InProcessBulkMemoryServer:
    """Minimal MBBM v1 binary TCP server for deterministic Python CI tests.

    Mirrors `mabox-node/src/bulk_memory.rs` wire framing byte-for-byte including
    Auth, BatchPut, BatchGet, BatchExists, Prefetch, Pin, Unpin, EvictByTag,
    StripePutBegin/Chunk/Commit, and StripeGetRange.
    """

    def __init__(self, auth_token: Optional[str] = "test-secret") -> None:
        self.auth_token = auth_token
        self.tier1: Dict[str, Tuple[bytes, Optional[int]]] = {}
        self.tier2: Dict[str, Tuple[bytes, Optional[int]]] = {}
        self.pins: Dict[str, int] = {}
        self.tag_gen: int = 0
        self.staging: Dict[int, dict] = {}
        self.prefetched_keys: list[str] = []
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(16)
        self._sock.settimeout(0.1)
        host, port = self._sock.getsockname()
        self.endpoint = f"{host}:{port}"
        self._thread = threading.Thread(target=self._serve_loop, daemon=True)
        self._thread.start()

    def clear_tier1_simulate_restart(self) -> None:
        with self._lock:
            self.tier1.clear()

    def simulate_lru_pressure_evict_unpinned(self) -> int:
        with self._lock:
            evicted = 0
            for k in list(self.tier2.keys()):
                if self.pins.get(k, 0) == 0:
                    del self.tier2[k]
                    self.tier1.pop(k, None)
                    evicted += 1
            return evicted

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)

    def _serve_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle_conn, args=(conn,), daemon=True)
            t.start()

    def _recv_exact(self, conn: socket.socket, n: int) -> Optional[bytes]:
        buf = bytearray(n)
        view = memoryview(buf)
        got = 0
        while got < n:
            try:
                r = conn.recv_into(view[got:], n - got)
            except OSError:
                return None
            if r == 0:
                return None
            got += r
        return bytes(buf)

    def _send(self, conn: socket.socket, req_id: int, prio: int, op: BulkOpcode, flags: int, body: bytes) -> None:
        crc = crc32c_castagnoli(body) if (flags & BULK_FLAG_HAS_CRC32C) else 0
        hdr = BULK_FRAME_HEADER_STRUCT.pack(
            BULK_MEMORY_MAGIC, BULK_MEMORY_VERSION, int(op), prio, flags, req_id, len(body), crc
        )
        conn.sendall(hdr + body)

    def _handle_conn(self, conn: socket.socket) -> None:
        with conn:
            authed = self.auth_token is None
            while not self._stop.is_set():
                raw_hdr = self._recv_exact(conn, BULK_FRAME_HEADER_BYTES)
                if raw_hdr is None:
                    return
                magic, ver, op, prio, flags, req_id, plen, crc = BULK_FRAME_HEADER_STRUCT.unpack(raw_hdr)
                if magic != BULK_MEMORY_MAGIC or ver != BULK_MEMORY_VERSION:
                    return
                payload = self._recv_exact(conn, plen) if plen > 0 else b""
                if payload is None:
                    return
                if (flags & BULK_FLAG_HAS_CRC32C) and crc32c_castagnoli(payload) != crc:
                    self._send(conn, req_id, prio, BulkOpcode.RESPONSE_ERR, 0, b"crc mismatch")
                    continue
                if op == int(BulkOpcode.AUTH):
                    if payload.decode("utf-8") == self.auth_token:
                        authed = True
                        self._send(conn, req_id, prio, BulkOpcode.RESPONSE_OK, 0, b"")
                    else:
                        self._send(conn, req_id, prio, BulkOpcode.RESPONSE_ERR, 0, b"unauthorized")
                        return
                    continue
                if not authed:
                    self._send(conn, req_id, prio, BulkOpcode.RESPONSE_ERR, 0, b"auth required")
                    continue
                try:
                    resp = self._dispatch(op, flags, payload)
                    self._send(conn, req_id, prio, BulkOpcode.RESPONSE_OK, flags & BULK_FLAG_HAS_CRC32C, resp)
                except Exception as exc:  # noqa: BLE001
                    self._send(conn, req_id, prio, BulkOpcode.RESPONSE_ERR, 0, str(exc).encode("utf-8"))

    def _read_str(self, buf: bytes, pos: int) -> Tuple[str, int]:
        n = struct.unpack(">H", buf[pos : pos + 2])[0]
        pos += 2
        return buf[pos : pos + n].decode("utf-8"), pos + n

    def _dispatch(self, op: int, flags: int, buf: bytes) -> bytes:
        with self._lock:
            if op == int(BulkOpcode.BATCH_PUT):
                cnt = struct.unpack(">I", buf[:4])[0]
                pos = 4
                for _ in range(cnt):
                    key, pos = self._read_str(buf, pos)
                    has_tag, tag_val = struct.unpack(">BQ", buf[pos : pos + 9])
                    pos += 9
                    pin_ttl = struct.unpack(">Q", buf[pos : pos + 8])[0]
                    pos += 8
                    dlen = struct.unpack(">I", buf[pos : pos + 4])[0]
                    pos += 4
                    data = buf[pos : pos + dlen]
                    pos += dlen
                    tag = tag_val if has_tag else None
                    self.tier1[key] = (data, tag)
                    self.tier2[key] = (data, tag)
                    if pin_ttl > 0:
                        self.pins[key] = self.pins.get(key, 0) + 1
                return struct.pack(">I", cnt)

            if op == int(BulkOpcode.BATCH_GET):
                cnt = struct.unpack(">I", buf[:4])[0]
                pos = 4
                out = bytearray(struct.pack(">I", cnt))
                for _ in range(cnt):
                    key, pos = self._read_str(buf, pos)
                    entry = self.tier1.get(key) or self.tier2.get(key)
                    if entry is not None:
                        out.append(1)
                        out.extend(struct.pack(">I", len(entry[0])))
                        out.extend(entry[0])
                    else:
                        out.append(0)
                return bytes(out)

            if op == int(BulkOpcode.BATCH_EXISTS):
                cnt = struct.unpack(">I", buf[:4])[0]
                pos = 4
                out = bytearray(struct.pack(">I", cnt))
                for _ in range(cnt):
                    key, pos = self._read_str(buf, pos)
                    out.append(1 if (key in self.tier1 or key in self.tier2) else 0)
                return bytes(out)

            if op == int(BulkOpcode.PREFETCH):
                cnt = struct.unpack(">I", buf[:4])[0]
                pos = 4
                warmed = 0
                for _ in range(cnt):
                    key, pos = self._read_str(buf, pos)
                    self.prefetched_keys.append(key)
                    if key not in self.tier1 and key in self.tier2:
                        self.tier1[key] = self.tier2[key]
                        warmed += 1
                return struct.pack(">I", warmed)

            if op == int(BulkOpcode.PIN):
                key, pos = self._read_str(buf, 0)
                if key not in self.tier2:
                    raise KeyError(f"missing key {key}")
                self.pins[key] = self.pins.get(key, 0) + 1
                return struct.pack(">I", self.pins[key])

            if op == int(BulkOpcode.UNPIN):
                key, pos = self._read_str(buf, 0)
                cur = self.pins.get(key, 0)
                if cur == 0:
                    raise ValueError("pin underflow")
                self.pins[key] = cur - 1
                return struct.pack(">I", cur - 1)

            if op == int(BulkOpcode.EVICT_BY_TAG):
                tag = struct.unpack(">Q", buf[:8])[0]
                self.tag_gen += 1
                reclaimed = 0
                reclaimed_bytes = 0
                deferred = 0
                for k, (blob, ktag) in list(self.tier2.items()):
                    if ktag == tag:
                        if self.pins.get(k, 0) > 0:
                            deferred += 1
                        else:
                            del self.tier2[k]
                            self.tier1.pop(k, None)
                            reclaimed += 1
                            reclaimed_bytes += len(blob)
                return struct.pack(">QQQQ", self.tag_gen, reclaimed, reclaimed_bytes, deferred)

            if op == int(BulkOpcode.STRIPE_PUT_BEGIN):
                tid = struct.unpack(">Q", buf[:8])[0]
                key, pos = self._read_str(buf, 8)
                total_len, chunks = struct.unpack(">QI", buf[pos : pos + 12])
                pos += 12
                has_tag, tag_val = struct.unpack(">BQ", buf[pos : pos + 9])
                pos += 9
                pin_ttl = struct.unpack(">Q", buf[pos : pos + 8])[0]
                self.staging[tid] = {
                    "key": key,
                    "total_len": total_len,
                    "chunks": [None] * chunks,
                    "tag": tag_val if has_tag else None,
                    "pin_ttl": pin_ttl,
                }
                return b""

            if op == int(BulkOpcode.STRIPE_PUT_CHUNK):
                tid, idx, offset, dlen = struct.unpack(">QIQI", buf[:24])
                self.staging[tid]["chunks"][idx] = buf[24 : 24 + dlen]
                return b""

            if op == int(BulkOpcode.STRIPE_PUT_COMMIT):
                tid, abort = struct.unpack(">QB", buf[:9])
                st = self.staging.pop(tid)
                if abort:
                    return struct.pack(">I", 0)
                assembled = b"".join(st["chunks"])
                self.tier1[st["key"]] = (assembled, st["tag"])
                self.tier2[st["key"]] = (assembled, st["tag"])
                if st["pin_ttl"] > 0:
                    self.pins[st["key"]] = self.pins.get(st["key"], 0) + 1
                return struct.pack(">I", 1)

            if op == int(BulkOpcode.STRIPE_GET_RANGE):
                key, pos = self._read_str(buf, 0)
                offset, max_len = struct.unpack(">QI", buf[pos : pos + 12])
                entry = self.tier1.get(key) or self.tier2.get(key)
                if entry is None:
                    return b"\x00"
                blob = entry[0]
                chunk = blob[offset : offset + max_len]
                return b"\x01" + struct.pack(">QI", len(blob), len(chunk)) + chunk

            raise ValueError(f"unsupported opcode {op}")


class TestMaboxKvConnector(unittest.TestCase):
    SALT_A = "a" * 64
    SALT_B = "b" * 64

    def test_crc32c_standard_vector(self) -> None:
        # RFC 3720 / iSCSI standard Castagnoli test vector for b"123456789"
        self.assertEqual(crc32c_castagnoli(b"123456789"), 0xE3069283)

    def test_tenant_namespace_fail_closed(self) -> None:
        ns = TenantNamespace("acme-ai", self.SALT_A)
        self.assertEqual(
            ns.kv_key("llama3-8b", "blk_001"),
            f"t/acme-ai/s/{self.SALT_A}/kv/llama3-8b/blk_001",
        )
        for bad_tenant in ["", "a/../b", "tenant/slash", "has space"]:
            with self.assertRaises(ValueError):
                TenantNamespace(bad_tenant, self.SALT_A)
        for bad_salt in ["", "a" * 63, "A" * 64, "g" * 64]:
            with self.assertRaises(ValueError):
                TenantNamespace("acme", bad_salt)
        for bad_key in ["", "/leading", "a/../b", "has\x00null"]:
            with self.assertRaises(ValueError):
                ns.kv_key("llama3-8b", bad_key)

    def test_dualpath_vllm_and_sglang_restart_and_tenant_isolation(self) -> None:
        srv_p = InProcessBulkMemoryServer(auth_token="tok-1")
        srv_d = InProcessBulkMemoryServer(auth_token="tok-1")
        try:
            ns_a = TenantNamespace("tenant-a", self.SALT_A)
            ns_b = TenantNamespace("tenant-b", self.SALT_B)

            # Prefill node writes via vLLM V1 KVConnectorBase_V1
            p_client = DualPathMaboxKvClient(
                DualPathKvClientConfig(
                    endpoints=[srv_p.endpoint],
                    namespace=ns_a,
                    model_id="qwen3-32b",
                    role="prefill",
                    auth_token="tok-1",
                    prefer_native_pyo3=False,
                )
            )
            d_client = DualPathMaboxKvClient(
                DualPathKvClientConfig(
                    endpoints=[srv_d.endpoint, srv_p.endpoint],
                    namespace=ns_a,
                    model_id="qwen3-32b",
                    role="decode",
                    auth_token="tok-1",
                    prefer_native_pyo3=False,
                )
            )
            b_client = DualPathMaboxKvClient(
                DualPathKvClientConfig(
                    endpoints=[srv_d.endpoint, srv_p.endpoint],
                    namespace=ns_b,
                    model_id="qwen3-32b",
                    role="decode",
                    auth_token="tok-1",
                    prefer_native_pyo3=False,
                )
            )

            vllm_p = MaboxVllmKVConnectorV1(p_client, block_size=4, policy_gen_tag=1)
            tokens = [101, 202, 303, 404, 505, 606, 707, 808]
            blk_keys = vllm_p.compute_block_keys(tokens)
            self.assertEqual(len(blk_keys), 2)

            # Save both block keys and layer tensors from Prefill
            src_slots = {0: bytearray(b"\x11" * 4096), 1: bytearray(b"\x22" * 4096)}
            vllm_p.update_state_after_alloc("req-1", blk_keys, [0, 1], is_load=False)
            meta_p = vllm_p.build_connector_meta()
            self.assertEqual(vllm_p.save_kv_layer("layer_0", src_slots, meta_p), 2)
            # Also register block index keys for prefix probing
            p_client.batch_put_kv([(k, b"idx") for k in blk_keys], tag=1)
            sent, _ = vllm_p.get_finished()
            self.assertEqual(sent, {"req-1"})

            # Decode node probes DualPath [srv_d, srv_p] -> matches all 8 tokens & loads layer_0!
            vllm_d = MaboxVllmKVConnectorV1(d_client, block_size=4)
            matched, _ = vllm_d.get_num_new_matched_tokens("req-2", tokens)
            self.assertEqual(matched, 8)
            vllm_d.update_state_after_alloc("req-2", blk_keys, [10, 11], is_load=True)
            meta_d = vllm_d.build_connector_meta()
            self.assertEqual(vllm_d.start_load_kv(None, ["layer_0"], meta_d), 2)
            dst_slots = {10: bytearray(4096), 11: bytearray(4096)}
            self.assertEqual(vllm_d.wait_for_layer_load("layer_0", dst_slots, meta_d), 2)
            self.assertEqual(dst_slots[10], src_slots[0])
            self.assertEqual(dst_slots[11], src_slots[1])

            # Tenant B sees 0 matched tokens on exact same endpoints (INV-SEC13)!
            vllm_b = MaboxVllmKVConnectorV1(b_client, block_size=4)
            self.assertEqual(vllm_b.get_num_new_matched_tokens("req-b", tokens), (0, False))

            # SGLang HiCache L3 backend: worker restart survival + Pin LRU protection + EvictByTag
            sglang = MaboxSglangHiCacheL3Backend(p_client, default_tag=7)
            big_blob = os.urandom(5 * 1024 * 1024)  # > 4 MiB triggers striped transfer!
            self.assertTrue(sglang.set("shared_sys_prompt", big_blob, pin_lease_ttl_ms=60_000))
            self.assertTrue(sglang.set("ephemeral_turn", b"turn-payload"))
            # Simulate worker restart (Tier-1 cleared, Tier-2 persists)
            srv_p.clear_tier1_simulate_restart()
            self.assertEqual(sglang.prefetch(["shared_sys_prompt"]), 1)
            out_buf = bytearray(len(big_blob))
            got = sglang.get("shared_sys_prompt", target_buffer=out_buf)
            self.assertEqual(got, big_blob)
            self.assertEqual(bytes(out_buf), big_blob)

            # Under LRU pressure, pinned shared_sys_prompt survives while unpinned ephemeral_turn is evicted
            evicted_lru = srv_p.simulate_lru_pressure_evict_unpinned()
            self.assertGreaterEqual(evicted_lru, 1)
            self.assertTrue(sglang.exists("shared_sys_prompt"))
            self.assertFalse(sglang.exists("ephemeral_turn"))

            # Unpin + EvictByTag(7) reclaims immediately
            self.assertEqual(sglang.unpin("shared_sys_prompt"), 0)
            rep = sglang.evict_by_tag(7)
            self.assertGreaterEqual(rep.reclaimed_entries, 1)
            self.assertFalse(sglang.exists("shared_sys_prompt"))

            p_client.close()
            d_client.close()
            b_client.close()
        finally:
            srv_p.close()
            srv_d.close()

    def test_duck_typed_pinned_tensor_memoryview_and_sequence_slots(self) -> None:
        buf = bytearray(b"ABCDEFGH")

        class FakePinnedTensor:
            is_cuda = False

            def is_contiguous(self) -> bool:
                return True

            def numel(self) -> int:
                return len(buf)

            def element_size(self) -> int:
                return 1

            def data_ptr(self) -> int:
                import ctypes

                return ctypes.addressof((ctypes.c_ubyte * len(buf)).from_buffer(buf))

            def __eq__(self, _other: object) -> bool:
                # Mirror real PyTorch multi-element Tensor.__bool__ failure if `slot_id in list` is called!
                raise RuntimeError("Boolean value of Tensor with more than one value is ambiguous")

        tensor = FakePinnedTensor()
        view = tensor_or_buffer_to_memoryview(tensor)
        self.assertEqual(view.format, "B")
        self.assertEqual(bytes(view), b"ABCDEFGH")

        # Regression test: copy_bytes_into_target MUST succeed on ctypes-backed data_ptr() (`<B` -> `B`)!
        from mabox_kv_connector.client import copy_bytes_into_target

        copy_bytes_into_target(tensor, b"12345678")
        self.assertEqual(bytes(buf), b"12345678")

        # Regression test: vLLM save_kv_layer / wait_for_layer_load MUST accept Sequence[Tensor]
        # and probe_layer_name without calling `slot_id in list_of_tensors`!
        srv = InProcessBulkMemoryServer(auth_token="tok-seq")
        try:
            ns = TenantNamespace("tenant-seq", self.SALT_A)
            client = DualPathMaboxKvClient(
                DualPathKvClientConfig(
                    endpoints=[srv.endpoint],
                    namespace=ns,
                    model_id="seq-model",
                    auth_token="tok-seq",
                    prefer_native_pyo3=False,
                )
            )
            vllm = MaboxVllmKVConnectorV1(client, block_size=4, probe_layer_name="layer_0")
            keys = vllm.compute_block_keys([1, 2, 3, 4])
            vllm.update_state_after_alloc("req-seq", keys, [0], is_load=False)
            vllm.build_connector_meta()
            self.assertEqual(vllm.save_kv_layer("layer_0", [tensor]), 1)
            self.assertEqual(vllm.get_num_new_matched_tokens("req-seq-2", [1, 2, 3, 4]), (4, False))

            buf[:] = b"\x00" * 8
            vllm.update_state_after_alloc("req-seq-2", keys, [0], is_load=True)
            vllm.build_connector_meta()
            self.assertEqual(vllm.start_load_kv(None, ["layer_0"]), 1)
            self.assertEqual(vllm.wait_for_layer_load("layer_0", [tensor]), 1)
            self.assertEqual(bytes(buf), b"12345678")
            client.close()
        finally:
            srv.close()


if __name__ == "__main__":
    unittest.main()
