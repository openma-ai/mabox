"""Unit tests for ADR-014 IsolationRequirement, Dormant policy fields, and Serverless Services clients."""

from __future__ import annotations

import asyncio
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Tuple

from mabox import (
    AsyncMaboxClient,
    IsolationRequirement,
    MaboxClient,
    build_policy_wire,
)


class _ServiceMockServer:
    def __init__(self) -> None:
        self.recorded: List[Tuple[str, str, Any]] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def _handle(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length) if length > 0 else b""
                body = json.loads(raw.decode("utf-8")) if raw else None
                outer.recorded.append((self.command, self.path, body))

                if self.command == "POST" and self.path == "/v1/services":
                    payload: Dict[str, Any] = {
                        "service": {
                            "tenant": "acme",
                            "service_id": "inference",
                            "domains": ["inference.acme.apps.mabox.dev"],
                            "route_version": 1,
                        },
                        "revision": {
                            "revision_id": "rev-gpu-1",
                            "template_id": "vllm-l4",
                            "port": 8000,
                        },
                    }
                elif self.command == "GET" and self.path == "/v1/services?tenant=acme":
                    payload = {"services": [{"tenant": "acme", "service_id": "inference"}]}
                elif self.command == "GET" and self.path == "/v1/services/inference?tenant=acme":
                    payload = {
                        "service": {"tenant": "acme", "service_id": "inference", "route_version": 2},
                        "revisions": [{"revision_id": "rev-gpu-1"}],
                        "replicas": [],
                    }
                elif self.command == "POST" and self.path == "/v1/services/inference/traffic":
                    payload = {
                        "tenant": "acme",
                        "service_id": "inference",
                        "traffic": body["traffic"],
                        "route_version": 3,
                    }
                elif self.command == "GET" and self.path == "/v1/services/inference/replicas?tenant=acme":
                    payload = {"replicas": [{"sandbox_id": "sb-gpu-1", "health_state": "ready"}]}
                elif self.command == "POST" and self.path == "/v1/services/inference/scale-demand":
                    payload = {"revision_id": "rev-gpu-1", "scale_up_delta": 1, "drain_delta": 0}
                elif self.command == "GET" and self.path == "/v1/ingress/service-route?host=inference.acme.apps.mabox.dev":
                    payload = {"service_id": "inference", "host": "inference.acme.apps.mabox.dev", "route_version": 3}
                elif self.command == "DELETE" and self.path == "/v1/services/inference?tenant=acme":
                    payload = {"tenant": "acme", "service_id": "inference"}
                elif self.command == "POST" and self.path == "/v1/sandboxes/sb-preview-1/promote":
                    payload = {
                        "mode": body.get("mode", "isolate"),
                        "tenant": body.get("tenant", "acme"),
                        "sandbox_id": "sb-preview-1",
                        "template_id": f"promote-{body['service_id']}-rev-2",
                        "service": {
                            "tenant": "acme",
                            "service_id": body["service_id"],
                            "traffic": [
                                {"revision_id": "rev-1", "weight": 90},
                                {"revision_id": "rev-2", "weight": 10},
                            ],
                            "route_version": 2,
                        },
                        "revision": {
                            "revision_id": "rev-2",
                            "port": body.get("port", 8080),
                        },
                    }
                else:
                    self.send_response(404)
                    self.end_headers()
                    self.wfile.write(b'{"error":"not found"}')
                    return

                encoded = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)

            def do_GET(self) -> None:
                self._handle()

            def do_POST(self) -> None:
                self._handle()

            def do_DELETE(self) -> None:
                self._handle()

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.endpoint = f"http://127.0.0.1:{self._server.server_address[1]}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> _ServiceMockServer:
        self._thread.start()
        return self

    def __exit__(self, *args: Any) -> None:
        self._server.shutdown()
        self._server.server_close()


class TestAdr014ServicesSdk(unittest.TestCase):
    def test_build_policy_wire_encodes_isolation_gpu_and_dormant(self) -> None:
        wire = build_policy_wire(
            pool="gpu-l4",
            isolation=IsolationRequirement(
                min_class="user_kernel",
                max_class="micro_vm",
                upgrade_policy="auto_upgrade",
                required_capabilities=("invoke_http", "gpu_nvidia", "sub_core_cpu"),
            ),
            cpu_millicores=500,
            gpu_count=1,
            lazy_compute=True,
            dormant_idle_ms=60_000,
        )
        self.assertEqual(wire["pool"], "gpu-l4")
        self.assertEqual(
            wire["isolation"],
            {
                "min_class": "user_kernel",
                "max_class": "micro_vm",
                "upgrade_policy": "auto_upgrade",
                "required_capabilities": ["invoke_http", "gpu_nvidia", "sub_core_cpu"],
            },
        )
        self.assertEqual(wire["cpu_millicores"], 500)
        self.assertEqual(wire["gpu_count"], 1)
        self.assertTrue(wire["lazy_compute"])
        self.assertEqual(wire["dormant_idle_ms"], 60_000)

    def test_sync_and_async_services_clients_round_trip(self) -> None:
        with _ServiceMockServer() as mock:
            client = MaboxClient(endpoint=mock.endpoint, tenant="acme")
            deployed = client.services.deploy(
                "inference",
                domains=["inference.acme.apps.mabox.dev"],
                default_isolation=IsolationRequirement(min_class="user_kernel"),
                revision={"revision_id": "rev-gpu-1", "template_id": "vllm-l4", "port": 8000},
            )
            self.assertEqual(deployed["service"]["service_id"], "inference")
            self.assertEqual(len(client.services.list()), 1)
            self.assertEqual(client.services.get("inference")["service"]["route_version"], 2)
            shifted = client.services.set_traffic(
                "inference",
                [{"revision_id": "rev-gpu-1", "weight": 100}],
            )
            self.assertEqual(shifted["route_version"], 3)
            self.assertEqual(client.services.replicas("inference")[0]["sandbox_id"], "sb-gpu-1")
            decision = client.services.report_scale_demand(
                "inference",
                edge_id="edge-1",
                revision_id="rev-gpu-1",
                queued=2,
            )
            self.assertEqual(decision["scale_up_delta"], 1)
            route = client.services.resolve_route("inference.acme.apps.mabox.dev")
            self.assertEqual(route["service_id"], "inference")
            deleted = client.services.delete("inference")
            self.assertEqual(deleted["service_id"], "inference")

            async def _exercise_async() -> None:
                aclient = AsyncMaboxClient(endpoint=mock.endpoint, tenant="acme")
                listed = await aclient.services.list()
                self.assertEqual(len(listed), 1)
                detail = await aclient.services.get("inference")
                self.assertEqual(detail["service"]["service_id"], "inference")
                rt = await aclient.services.resolve_route("inference.acme.apps.mabox.dev")
                self.assertEqual(rt["route_version"], 3)

            asyncio.run(_exercise_async())

    def test_sync_and_async_promote_sandbox_round_trip(self) -> None:
        with _ServiceMockServer() as mock:
            client = MaboxClient(endpoint=mock.endpoint, tenant="acme")
            res = client.promote_sandbox(
                "sb-preview-1",
                service_id="shop",
                mode="isolate",
                canary_percent=10,
                manifest_path=".mabox/output/manifest.json",
                min_isolation="micro_vm",
                require_live_smoke=True,
            )
            self.assertEqual(res["mode"], "isolate")
            self.assertEqual(res["service"]["service_id"], "shop")
            self.assertEqual(res["service"]["route_version"], 2)
            self.assertEqual(mock.recorded[-1][1], "/v1/sandboxes/sb-preview-1/promote")
            self.assertEqual(mock.recorded[-1][2]["canary_percent"], 10)
            self.assertEqual(mock.recorded[-1][2]["min_isolation"], "micro_vm")
            self.assertTrue(mock.recorded[-1][2]["require_live_smoke"])

            async def _exercise_async() -> None:
                aclient = AsyncMaboxClient(endpoint=mock.endpoint, tenant="acme")
                svc_res = await aclient.promote_sandbox(
                    "sb-preview-1",
                    service_id="ml-api",
                    mode="service",
                    checkpoint_id="cp-prod-1",
                    port=9000,
                    scaling={"min_replicas": 0, "max_replicas": 4},
                )
                self.assertEqual(svc_res["mode"], "service")
                self.assertEqual(svc_res["revision"]["port"], 9000)

            asyncio.run(_exercise_async())


if __name__ == "__main__":
    unittest.main()
