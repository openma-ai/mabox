"""Unit & local HTTP tests for MotherDuck-style Hybrid Dual Execution client (#174)."""

from __future__ import annotations

import hashlib
import hmac
import http.server
import json
import sys
import threading
import unittest
from pathlib import Path

_REPO = Path(__file__).resolve().parents[3]
_PKG = _REPO / "adapters" / "mabox-lance"
if str(_PKG) not in sys.path:
    sys.path.insert(0, str(_PKG))

from mabox_lance.hybrid import (
    MaboxHybridClient,
    columnar_response_to_dict_columns,
    parse_mabox_lake_uri,
    verify_query_attestation,
)


def _sign_receipt(payload: dict, secret: bytes, key_id: str = "mabox-duck-host-k1") -> dict:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return {
        "key_id": key_id,
        "algorithm": "hmac-sha256",
        "payload": payload,
        "payload_sha256": hashlib.sha256(canonical).hexdigest(),
        "signature_hex": hmac.new(secret, canonical, hashlib.sha256).hexdigest(),
    }


class TestMaboxHybridClient(unittest.TestCase):
    def test_mabox_uri_validation_and_attestation_verification(self) -> None:
        u1 = parse_mabox_lake_uri("mabox://acme/warehouse")
        self.assertEqual(u1.tenant, "acme")
        self.assertEqual(u1.lake_id, "warehouse")
        self.assertEqual(u1.branch, "main")
        self.assertEqual(u1.to_canonical_uri(), "mabox://acme/warehouse")

        u2 = parse_mabox_lake_uri("mabox://acme/warehouse@pr-7")
        self.assertEqual(u2.branch, "pr-7")
        self.assertEqual(u2.to_canonical_uri(), "mabox://acme/warehouse@pr-7")

        for bad in (
            "s3://acme/warehouse",
            "mabox://user:pass@acme/warehouse",
            "mabox://acme/warehouse?x=1",
            "mabox://../warehouse",
            "mabox://acme/warehouse/extra",
        ):
            with self.assertRaises(ValueError):
                parse_mabox_lake_uri(bad)

        secret = b"test-hmac-secret-174"
        payload = {"lake_id": "warehouse", "replica_id": "replica-a", "rows_returned": 2}
        receipt = _sign_receipt(payload, secret)
        self.assertTrue(verify_query_attestation(receipt, secret=secret))
        self.assertFalse(verify_query_attestation(receipt, secret=b"wrong-secret"))

        tampered = dict(receipt)
        tampered["payload"] = {"lake_id": "warehouse", "replica_id": "replica-a", "rows_returned": 999}
        self.assertFalse(verify_query_attestation(tampered, secret=secret))

    def test_hybrid_client_local_vs_cloud_pushdown_and_attestation_gate(self) -> None:
        secret = b"server-signing-key-174"
        captured: list[tuple[str, dict]] = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                captured.append((self.path, body))
                scan_bytes = int(body.get("estimated_remote_scan_bytes", 0))
                if scan_bytes <= 4 * 1024 * 1024:
                    resp = {
                        "plan": {"route": "local_only", "remote_uri": body.get("remote_uri")},
                        "columnar_result": None,
                        "attestation": None,
                    }
                else:
                    att = _sign_receipt(
                        {
                            "lake_id": "sales",
                            "replica_id": "replica-b",
                            "rows_returned": 2,
                        },
                        secret,
                    )
                    resp = {
                        "plan": {
                            "route": "cloud_pushdown_arrow_stream",
                            "remote_uri": body.get("remote_uri"),
                        },
                        "columnar_result": {
                            "row_count": 2,
                            "schema": [
                                {"name": "region", "data_type": "utf8", "nullable": False},
                                {"name": "total", "data_type": "int64", "nullable": False},
                            ],
                            "columns": [
                                {"type": "utf8", "values": ["eu", "us"]},
                                {"type": "int64", "values": [250, 400]},
                            ],
                        },
                        "attestation": att,
                    }
                raw = json.dumps(resp).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            client = MaboxHybridClient(
                server_url=f"http://127.0.0.1:{port}",
                lake_uri="mabox://acme/sales",
                role="readonly",
                auth_token="tok-174",
                attestation_secret=secret,
            )
            plan_local, col_local = client.execute_pushdown(
                sql="SELECT region, SUM(amount) FROM orders GROUP BY region",
                estimated_remote_scan_bytes=1024 * 1024,
            )
            self.assertEqual(plan_local["route"], "local_only")
            self.assertIsNone(col_local)

            plan_cloud, col_cloud = client.execute_pushdown(
                sql="SELECT region, SUM(amount) FROM orders GROUP BY region",
                estimated_remote_scan_bytes=256 * 1024 * 1024,
            )
            self.assertEqual(plan_cloud["route"], "cloud_pushdown_arrow_stream")
            assert col_cloud is not None
            cols = columnar_response_to_dict_columns(col_cloud)
            self.assertEqual(cols, {"region": ["eu", "us"], "total": [250, 400]})

            # Wrong secret MUST fail closed with PermissionError (`INV-SEC15`)
            bad_client = MaboxHybridClient(
                server_url=f"http://127.0.0.1:{port}",
                lake_uri="mabox://acme/sales",
                attestation_secret=b"tampered-secret",
            )
            with self.assertRaises(PermissionError):
                bad_client.execute_pushdown(
                    sql="SELECT 1",
                    estimated_remote_scan_bytes=256 * 1024 * 1024,
                )
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
