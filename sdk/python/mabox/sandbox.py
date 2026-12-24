"""Sync and asyncio clients, `Sandbox`, `AsyncSandbox`, and `Checkpoint`
handles with full feature parity to `@mabox/sdk`."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import secrets
import ssl
import time
from contextlib import asynccontextmanager, contextmanager
from typing import (
    Any,
    AsyncIterator,
    Dict,
    Iterator,
    List,
    Mapping,
    Optional,
    Tuple,
    Union,
)
from urllib.parse import quote, urlencode

from .errors import MaboxApiError, MaboxError
from .exec import (
    AsyncExecProcess,
    ExecCommand,
    ExecProcess,
    ExecResult,
    ExecSignalResult,
    normalize_command,
)
from .fs import (
    ArchiveTransferResult,
    AsyncSandboxFS,
    DirEntry,
    PathStat,
    SandboxFS,
)
from .http_transport import (
    async_request_bytes,
    async_request_json,
    async_stream_ndjson,
    build_ssl_context,
    sync_request_bytes,
    sync_request_json,
    sync_stream_ndjson,
)
from .policy import IsolationRequirement, Mount, MountConfig, SecretConfig, build_policy_wire
from .services import AsyncServicesClient, ServicesClient
from .tools import AgentTool, build_async_tools, build_sync_tools


def _random_id(prefix: str) -> str:
    return f"{prefix}-{secrets.token_hex(6)}"


def _now_unix_ms() -> int:
    return int(time.time() * 1000)


def _build_query(params: List[Tuple[str, str]]) -> str:
    return urlencode(params)


STDIO_CH_STDIN = 0x00
STDIO_CH_STDOUT = 0x01
STDIO_CH_STDERR = 0x02
STDIO_CH_STDIN_EOF = 0x03
STDIO_CH_EXIT = 0x04
STDIO_CH_ERROR = 0x05


def _build_stdio_url(
    edge_endpoint: Optional[str],
    sandbox_id: str,
    *,
    program: str,
    args: Optional[List[str]] = None,
    cwd: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
) -> str:
    if not edge_endpoint:
        raise MaboxError("get_stdio_url requires edge_endpoint to be configured")
    if not program or not program.strip():
        raise MaboxError("get_stdio_url requires a non-empty program")
    ws_base = edge_endpoint
    if ws_base.startswith("https://"):
        ws_base = "wss://" + ws_base[len("https://") :]
    elif ws_base.startswith("http://"):
        ws_base = "ws://" + ws_base[len("http://") :]
    params: List[Tuple[str, str]] = [("program", program)]
    for arg in args or []:
        params.append(("arg", arg))
    if cwd:
        params.append(("cwd", cwd))
    if env:
        for k, v in env.items():
            params.append(("env", f"{k}={v}"))
    qs = _build_query(params)
    return f"{ws_base}/_mabox/agent/{quote(sandbox_id, safe='')}/stdio?{qs}"


def _build_pty_url(
    edge_endpoint: Optional[str],
    sandbox_id: str,
    *,
    program: Optional[str] = None,
    args: Optional[List[str]] = None,
    cwd: Optional[str] = None,
    mode: Optional[str] = None,
) -> str:
    if not edge_endpoint:
        raise MaboxError("get_pty_url requires edge_endpoint to be configured")
    ws_base = edge_endpoint
    if ws_base.startswith("https://"):
        ws_base = "wss://" + ws_base[len("https://") :]
    elif ws_base.startswith("http://"):
        ws_base = "ws://" + ws_base[len("http://") :]
    params: List[Tuple[str, str]] = []
    if program:
        params.append(("program", program))
    for arg in args or []:
        params.append(("arg", arg))
    if cwd:
        params.append(("cwd", cwd))
    if mode:
        params.append(("mode", mode))
    qs = _build_query(params)
    suffix = f"?{qs}" if qs else ""
    return f"{ws_base}/_mabox/agent/{quote(sandbox_id, safe='')}/pty{suffix}"


class _BaseClientConfig:
    def __init__(
        self,
        *,
        endpoint: Optional[str] = None,
        token: Optional[str] = None,
        edge_endpoint: Optional[str] = None,
        edge_token: Optional[str] = None,
        tenant: Optional[str] = None,
        default_wait_ms: int = 15_000,
        timeout_secs: float = 60.0,
        ssl_context: Optional[ssl.SSLContext] = None,
    ) -> None:
        raw_endpoint = endpoint or os.environ.get("MABOX_ENDPOINT") or "http://127.0.0.1:8080"
        self.endpoint = raw_endpoint.rstrip("/")
        self.token = token if token is not None else os.environ.get("MABOX_CONTROL_API_TOKEN")
        self.edge_endpoint = edge_endpoint.rstrip("/") if edge_endpoint else None
        self.edge_token = edge_token if edge_token is not None else self.token
        self.tenant = tenant or os.environ.get("MABOX_TENANT") or "default"
        self.default_wait_ms = default_wait_ms
        self.timeout_secs = timeout_secs
        self.ssl_context = ssl_context or build_ssl_context()

    def _headers(self, extra: Optional[Mapping[str, str]] = None) -> Dict[str, str]:
        hdrs: Dict[str, str] = {"content-type": "application/json"}
        if self.token:
            hdrs["authorization"] = f"Bearer {self.token}"
        if extra:
            hdrs.update(extra)
        return hdrs

    def _edge_headers(self, extra: Optional[Mapping[str, str]] = None) -> Dict[str, str]:
        hdrs: Dict[str, str] = {"content-type": "application/json"}
        if self.edge_token:
            hdrs["authorization"] = f"Bearer {self.edge_token}"
        if extra:
            hdrs.update(extra)
        return hdrs


# =============================================================================
# Synchronous Client & Drivers
# =============================================================================


class MaboxClient(_BaseClientConfig):
    """Synchronous HTTP client for `mabox-control-server` and `mabox-edge-proxy`."""

    @property
    def services(self) -> ServicesClient:
        return ServicesClient(self)

    def promote_sandbox(
        self,
        sandbox_id: str,
        *,
        service_id: str,
        mode: str = "isolate",
        revision_id: Optional[str] = None,
        canary_percent: Optional[int] = None,
        manifest_path: Optional[str] = None,
        workdir: Optional[str] = None,
        port: Optional[int] = None,
        domains: Optional[Sequence[str]] = None,
        pool: Optional[str] = None,
        auth_mode: Optional[str] = None,
        min_isolation: Optional[str] = None,
        policy: Optional[Mapping[str, Any]] = None,
        scaling: Optional[Mapping[str, Any]] = None,
        checkpoint_id: Optional[str] = None,
        smoke_timeout_ms: Optional[int] = None,
        require_live_smoke: bool = False,
        wait_ms: Optional[int] = None,
        tenant: Optional[str] = None,
    ) -> Dict[str, Any]:
        return self.services.promote_sandbox(
            sandbox_id,
            service_id=service_id,
            mode=mode,
            revision_id=revision_id,
            canary_percent=canary_percent,
            manifest_path=manifest_path,
            workdir=workdir,
            port=port,
            domains=domains,
            pool=pool,
            auth_mode=auth_mode,
            min_isolation=min_isolation,
            policy=policy,
            scaling=scaling,
            checkpoint_id=checkpoint_id,
            smoke_timeout_ms=smoke_timeout_ms,
            require_live_smoke=require_live_smoke,
            wait_ms=wait_ms,
            tenant=tenant,
        )

    def request(
        self,
        method: str,
        path: str,
        payload: Optional[Any] = None,
        *,
        extra_headers: Optional[Mapping[str, str]] = None,
    ) -> Any:
        return sync_request_json(
            self.endpoint,
            method,
            path,
            headers=self._headers(extra_headers),
            payload=payload,
            timeout=self.timeout_secs,
            ssl_context=self.ssl_context,
        )

    def request_bytes(
        self,
        method: str,
        path: str,
        *,
        body: Optional[bytes] = None,
        content_type: Optional[str] = None,
        accept: Optional[str] = None,
    ) -> bytes:
        hdrs: Dict[str, str] = {}
        if self.token:
            hdrs["authorization"] = f"Bearer {self.token}"
        if content_type:
            hdrs["content-type"] = content_type
        if accept:
            hdrs["accept"] = accept
        return sync_request_bytes(
            self.endpoint,
            method,
            path,
            headers=hdrs,
            body=body,
            timeout=max(self.timeout_secs, 120.0),
            ssl_context=self.ssl_context,
        )

    def upload_bytes(
        self,
        method: str,
        path: str,
        body: bytes,
        *,
        content_type: str = "application/octet-stream",
    ) -> Any:
        raw = self.request_bytes(method, path, body=body, content_type=content_type)
        text = raw.decode("utf-8").strip()
        return json.loads(text) if text else {}

    def edge_request(self, method: str, path: str, payload: Optional[Any] = None) -> Any:
        if not self.edge_endpoint:
            raise MaboxError("edge_endpoint is not configured on MaboxClient")
        return sync_request_json(
            self.edge_endpoint,
            method,
            path,
            headers=self._edge_headers(),
            payload=payload,
            timeout=self.timeout_secs,
            ssl_context=self.ssl_context,
        )

    def stream_ndjson(
        self,
        path: str,
        *,
        method: str = "GET",
        payload: Optional[Any] = None,
        use_edge: bool = False,
    ) -> Iterator[Dict[str, Any]]:
        base = self.edge_endpoint if use_edge else self.endpoint
        if not base:
            raise MaboxError("edge_endpoint is not configured on MaboxClient")
        hdrs = self._edge_headers({"accept": "application/x-ndjson"}) if use_edge else self._headers({"accept": "application/x-ndjson"})
        return sync_stream_ndjson(
            base,
            method,
            path,
            headers=hdrs,
            payload=payload,
            timeout=max(self.timeout_secs, 120.0),
            ssl_context=self.ssl_context,
        )

    def command(self, payload: Mapping[str, Any]) -> Any:
        return self.request("POST", "/v1/command", dict(payload))

    def list_profiles(self) -> List[Dict[str, Any]]:
        return list(self.request("GET", "/v1/profiles").get("profiles", []))

    def list_harnesses(self) -> List[Dict[str, Any]]:
        return list(self.request("GET", "/v1/harnesses").get("harnesses", []))

    def get_harness(self, id_or_ref: str) -> Dict[str, Any]:
        return dict(self.request("GET", f"/v1/harnesses/{quote(id_or_ref, safe='')}")["harness"])

    def register_harness(self, manifest: Mapping[str, Any]) -> Dict[str, Any]:
        return dict(self.request("POST", "/v1/harnesses", dict(manifest))["harness"])

    def delete_harness(self, id_or_ref: str) -> Dict[str, Any]:
        return dict(self.request("DELETE", f"/v1/harnesses/{quote(id_or_ref, safe='')}"))

    def list_sandboxes(
        self,
        *,
        tenant: Optional[str] = None,
        status: Optional[str] = None,
        node: Optional[str] = None,
        labels: Optional[Mapping[str, str]] = None,
        limit: Optional[int] = None,
        cursor: Optional[str] = None,
    ) -> Dict[str, Any]:
        params: List[Tuple[str, str]] = []
        if tenant is not None:
            params.append(("tenant", tenant))
        if status is not None:
            params.append(("status", status))
        if node is not None:
            params.append(("node", node))
        if labels:
            for k, v in labels.items():
                params.append(("label", f"{k}={v}"))
        if limit is not None:
            params.append(("limit", str(limit)))
        if cursor is not None:
            params.append(("cursor", cursor))
        qs = _build_query(params)
        return self.request("GET", f"/v1/sandboxes?{qs}" if qs else "/v1/sandboxes")

    def list_operations(
        self,
        *,
        tenant: Optional[str] = None,
        sandbox: Optional[str] = None,
        kind: Optional[str] = None,
        phase: Optional[str] = None,
        limit: Optional[int] = None,
        cursor: Optional[str] = None,
    ) -> Dict[str, Any]:
        params: List[Tuple[str, str]] = []
        if tenant is not None:
            params.append(("tenant", tenant))
        if sandbox is not None:
            params.append(("sandbox", sandbox))
        if kind is not None:
            params.append(("kind", kind))
        if phase is not None:
            params.append(("phase", phase))
        if limit is not None:
            params.append(("limit", str(limit)))
        if cursor is not None:
            params.append(("cursor", cursor))
        qs = _build_query(params)
        return self.request("GET", f"/v1/operations?{qs}" if qs else "/v1/operations")

    def select_healthy_node(self, vcpu_count: int = 1, memory_mib: int = 256) -> str:
        try:
            res = self.request("GET", "/v1/nodes")
            nodes = res.get("nodes", [])
            candidates = [
                n
                for n in nodes
                if n.get("schedulable")
                and int(n.get("available_cpu", 0)) >= vcpu_count
                and int(n.get("available_memory_mib", 0)) >= memory_mib
            ]
            candidates.sort(
                key=lambda n: (
                    -int(n.get("available_memory_mib", 0)),
                    -int(n.get("available_cpu", 0)),
                    str(n.get("id", "")),
                )
            )
            if candidates:
                return str(candidates[0]["id"])
            if nodes:
                raise MaboxError(
                    f"no schedulable mabox worker node has headroom for {vcpu_count} vCPU / {memory_mib} MiB"
                )
        except MaboxApiError as err:
            if err.status not in (404, 405):
                raise
        state = self.request("GET", "/v1/state")
        nodes_raw = state.get("nodes", [])
        if isinstance(nodes_raw, list) and nodes_raw:
            first = nodes_raw[0]
            node_id = first.get("id") or first.get("node_id")
            if node_id:
                return str(node_id)
        elif isinstance(nodes_raw, dict) and nodes_raw:
            return str(next(iter(nodes_raw.keys())))
        raise MaboxError("no registered mabox worker nodes available")

    def wait_for_operation(self, operation_id: str, timeout_ms: int) -> Dict[str, Any]:
        deadline = time.monotonic() + (timeout_ms / 1000.0)
        while True:
            remaining_ms = max(0, int((deadline - time.monotonic()) * 1000))
            wait_ms = min(remaining_ms, self.default_wait_ms)
            query = f"?wait_ms={wait_ms}" if wait_ms > 0 else ""
            res = self.request("GET", f"/v1/operation/{quote(operation_id, safe='')}{query}")
            op = res.get("operation", {})
            if op.get("phase") != "Pending":
                return op
            if time.monotonic() >= deadline:
                raise MaboxError(
                    f"timed out waiting for operation {operation_id} after {timeout_ms}ms"
                )
            time.sleep(0.025)

    def wait_for_observed_state(
        self, tenant: str, sandbox: str, expected: str, timeout_ms: int
    ) -> Dict[str, Any]:
        deadline = time.monotonic() + (timeout_ms / 1000.0)
        while True:
            record: Dict[str, Any] = self.command(
                {"op": "get", "tenant": tenant, "sandbox": sandbox}
            )
            observed = record.get("observed")
            if observed == expected:
                return record
            if observed == "Failed":
                raise MaboxError(
                    f"sandbox {sandbox} entered Failed while waiting for {expected}"
                )
            if time.monotonic() >= deadline:
                raise MaboxError(
                    f"timed out waiting for sandbox {sandbox} to reach {expected} (observed={observed})"
                )
            time.sleep(0.04)

    def signal_exec(
        self,
        operation_id: str,
        signal: str = "SIGTERM",
        *,
        wait_ms: Optional[int] = None,
    ) -> ExecSignalResult:
        payload: Dict[str, Any] = {"signal": signal}
        if wait_ms is not None:
            payload["wait_ms"] = wait_ms
        res = self.request(
            "POST", f"/v1/exec/{quote(operation_id, safe='')}/signal", payload
        )
        return ExecSignalResult.from_wire(res)

    def audit_events(self) -> List[Dict[str, Any]]:
        return list(self.request("GET", "/v1/audit").get("events", []))

    def metering_usage(
        self,
        *,
        tenant: Optional[str] = None,
        from_unix_ms: Optional[int] = None,
        to_unix_ms: Optional[int] = None,
    ) -> Dict[str, Any]:
        params: List[Tuple[str, str]] = []
        if tenant is not None:
            params.append(("tenant", tenant))
        if from_unix_ms is not None:
            params.append(("from_unix_ms", str(from_unix_ms)))
        if to_unix_ms is not None:
            params.append(("to_unix_ms", str(to_unix_ms)))
        qs = _build_query(params)
        return self.request("GET", f"/v1/metering/usage?{qs}" if qs else "/v1/metering/usage")

    def defrag_nodes(self, **options: Any) -> Dict[str, Any]:
        return self.request("POST", "/v1/nodes/defrag", options)

    def rebalance_nodes(self, **options: Any) -> Dict[str, Any]:
        return self.request("POST", "/v1/nodes/rebalance", options)

    def prewarm_nodes(self, **options: Any) -> Dict[str, Any]:
        """Asynchronously pre-stages upcoming batch artifacts onto CHBL Home nodes (`POST /v1/nodes/prewarm`)."""
        payload = dict(options)
        payload.setdefault("tenant", self.tenant)
        return self.request("POST", "/v1/nodes/prewarm", payload)

    def claim_pending(self) -> Dict[str, Any]:
        return self.request("POST", "/v1/nodes/claim-pending", {})

    def reconcile_autoscaler(self, **options: Any) -> Dict[str, Any]:
        return self.request("POST", "/v1/autoscaler/reconcile", options)

    def get_ingress_route(self, sandbox_id: str) -> Dict[str, Any]:
        return self.request("GET", f"/v1/ingress/route/{quote(sandbox_id, safe='')}")

    def create_preview_url(
        self,
        sandbox_id: str,
        port: int,
        *,
        path: Optional[str] = None,
        ttl_secs: Optional[int] = None,
        scheme: Optional[str] = None,
        tenant: Optional[str] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"tenant": tenant or self.tenant, "port": port}
        if path is not None:
            payload["path"] = path
        if ttl_secs is not None:
            payload["ttl_secs"] = ttl_secs
        if scheme is not None:
            payload["scheme"] = scheme
        return self.request(
            "POST", f"/v1/sandboxes/{quote(sandbox_id, safe='')}/preview-url", payload
        )

    def list_edges(self, pool: Optional[str] = None) -> List[Dict[str, Any]]:
        qs = f"?pool={quote(pool, safe='')}" if pool else ""
        return list(self.request("GET", f"/v1/edges{qs}").get("edges", []))

    def create_agent_token(
        self,
        sandbox_id: str,
        *,
        ttl_secs: Optional[int] = None,
        tenant: Optional[str] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"tenant": tenant or self.tenant}
        if ttl_secs is not None:
            payload["ttl_secs"] = ttl_secs
        return self.request(
            "POST", f"/v1/sandboxes/{quote(sandbox_id, safe='')}/agent-token", payload
        )

    def get_attestation_public_keys(self, *, node_id: Optional[str] = None) -> Dict[str, Any]:
        """Fetches active and rotated Ed25519 attestation public keys (`GET /v1/attestations/public-keys`)."""
        qs = f"?node_id={quote(node_id, safe='')}" if node_id else ""
        return self.request("GET", f"/v1/attestations/public-keys{qs}")

    def list_checkpoints(
        self, *, tenant: Optional[str] = None, sandbox: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        params = [("tenant", tenant or self.tenant)]
        if sandbox:
            params.append(("sandbox", sandbox))
        return list(self.request("GET", f"/v1/checkpoints?{_build_query(params)}").get("checkpoints", []))

    def get_checkpoint(
        self, sandbox: str, checkpoint_id: str, *, tenant: Optional[str] = None
    ) -> Dict[str, Any]:
        params = _build_query([("tenant", tenant or self.tenant), ("sandbox", sandbox)])
        return self.request(
            "GET", f"/v1/checkpoints/{quote(checkpoint_id, safe='')}?{params}"
        )

    def delete_checkpoint(
        self,
        sandbox: str,
        checkpoint_id: str,
        *,
        tenant: Optional[str] = None,
        wait_ms: Optional[int] = None,
    ) -> Dict[str, Any]:
        params: List[Tuple[str, str]] = [
            ("tenant", tenant or self.tenant),
            ("sandbox", sandbox),
        ]
        if wait_ms is not None:
            params.append(("wait_ms", str(wait_ms)))
        return self.request(
            "DELETE",
            f"/v1/checkpoints/{quote(checkpoint_id, safe='')}?{_build_query(params)}",
        )

    def create_api_key(
        self,
        *,
        tenant: Optional[str] = None,
        role: str = "tenant",
        key_id: Optional[str] = None,
        description: Optional[str] = None,
        expires_in_secs: Optional[int] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"tenant": tenant or self.tenant, "role": role}
        if key_id:
            payload["key_id"] = key_id
        if description:
            payload["description"] = description
        if expires_in_secs is not None:
            payload["expires_in_secs"] = expires_in_secs
        return self.request("POST", "/v1/keys", payload)

    def list_api_keys(self, *, tenant: Optional[str] = None) -> List[Dict[str, Any]]:
        qs = f"?{_build_query([('tenant', tenant)])}" if tenant else ""
        return list(self.request("GET", f"/v1/keys{qs}").get("keys", []))

    def revoke_api_key(self, key_id: str) -> Dict[str, Any]:
        return self.request("DELETE", f"/v1/keys/{quote(key_id, safe='')}")

    def get_quotas(self, *, tenant: Optional[str] = None) -> Dict[str, Any]:
        params = _build_query([("tenant", tenant or self.tenant)])
        return self.request("GET", f"/v1/quotas?{params}")


class _SyncControlFsDriver:
    fallback_on_unsupported = True

    def __init__(self, client: MaboxClient, tenant: str, sandbox_id: str) -> None:
        self._client = client
        self._tenant = tenant
        self._sandbox_id = sandbox_id

    def read_file(self, path: str, max_bytes: Optional[int] = None) -> bytes:
        params: List[Tuple[str, str]] = [("tenant", self._tenant), ("path", path)]
        if max_bytes is not None:
            params.append(("max_bytes", str(max_bytes)))
        return self._client.request_bytes(
            "GET",
            f"/v1/sandboxes/{quote(self._sandbox_id, safe='')}/fs?{_build_query(params)}",
            accept="application/octet-stream",
        )

    def write_file(
        self, path: str, data: bytes, *, create_parents: bool = False, mode: Optional[int] = None
    ) -> None:
        params: List[Tuple[str, str]] = [("tenant", self._tenant), ("path", path)]
        if create_parents:
            params.append(("create_parents", "true"))
        if mode is not None:
            params.append(("mode", str(mode)))
        self._client.upload_bytes(
            "PUT",
            f"/v1/sandboxes/{quote(self._sandbox_id, safe='')}/fs?{_build_query(params)}",
            data,
            content_type="application/octet-stream",
        )

    def stat(self, path: str) -> PathStat:
        params = _build_query([("tenant", self._tenant), ("path", path)])
        res = self._client.request(
            "GET", f"/v1/sandboxes/{quote(self._sandbox_id, safe='')}/fs/stat?{params}"
        )
        return PathStat(
            exists=bool(res.get("exists", False)),
            is_dir=bool(res.get("is_dir", False)),
            is_file=bool(res.get("is_file", False)),
            size_bytes=int(res.get("size_bytes", 0)),
            mode=int(res.get("mode", 0)),
        )

    def list_dir(self, path: str) -> List[DirEntry]:
        params = _build_query([("tenant", self._tenant), ("path", path)])
        res = self._client.request(
            "GET", f"/v1/sandboxes/{quote(self._sandbox_id, safe='')}/fs/list?{params}"
        )
        return [
            DirEntry(
                name=str(e["name"]),
                is_dir=bool(e.get("is_dir", False)),
                is_file=bool(e.get("is_file", False)),
                size_bytes=int(e.get("size_bytes", 0)),
                mode=int(e.get("mode", 0)),
            )
            for e in res.get("entries", [])
        ]

    def upload_archive(
        self,
        dest_dir: str,
        tar_bytes: bytes,
        *,
        create_parents: bool = False,
        max_bytes: Optional[int] = None,
        wait_ms: Optional[int] = None,
    ) -> ArchiveTransferResult:
        params: List[Tuple[str, str]] = [("tenant", self._tenant), ("path", dest_dir)]
        if create_parents:
            params.append(("create_parents", "true"))
        if max_bytes is not None:
            params.append(("max_bytes", str(max_bytes)))
        if wait_ms is not None:
            params.append(("wait_ms", str(wait_ms)))
        res = self._client.upload_bytes(
            "PUT",
            f"/v1/sandboxes/{quote(self._sandbox_id, safe='')}/archive?{_build_query(params)}",
            tar_bytes,
            content_type="application/x-tar",
        )
        return ArchiveTransferResult(
            total_bytes=int(res.get("total_bytes", 0)),
            entries=int(res.get("entries", 0)),
        )

    def download_archive(
        self,
        remote_path: str,
        *,
        max_bytes: Optional[int] = None,
        wait_ms: Optional[int] = None,
    ) -> bytes:
        params: List[Tuple[str, str]] = [("tenant", self._tenant), ("path", remote_path)]
        if max_bytes is not None:
            params.append(("max_bytes", str(max_bytes)))
        if wait_ms is not None:
            params.append(("wait_ms", str(wait_ms)))
        return self._client.request_bytes(
            "GET",
            f"/v1/sandboxes/{quote(self._sandbox_id, safe='')}/archive?{_build_query(params)}",
            accept="application/x-tar",
        )


class _SyncEdgeFsDriver:
    fallback_on_unsupported = False

    def __init__(self, client: MaboxClient, sandbox_id: str) -> None:
        self._client = client
        self._sandbox_id = sandbox_id

    def read_file(self, path: str, max_bytes: Optional[int] = None) -> bytes:
        payload: Dict[str, Any] = {"path": path}
        if max_bytes is not None:
            payload["max_bytes"] = max_bytes
        res = self._client.edge_request(
            "POST", f"/_mabox/agent/{quote(self._sandbox_id, safe='')}/fs/read", payload
        )
        if "data_base64" in res:
            return base64.b64decode(res["data_base64"])
        return bytes(res.get("data", []))

    def write_file(
        self, path: str, data: bytes, *, create_parents: bool = False, mode: Optional[int] = None
    ) -> None:
        payload: Dict[str, Any] = {
            "path": path,
            "data_base64": base64.b64encode(data).decode("ascii"),
            "create_parents": create_parents,
        }
        if mode is not None:
            payload["mode"] = mode
        self._client.edge_request(
            "POST", f"/_mabox/agent/{quote(self._sandbox_id, safe='')}/fs/write", payload
        )

    def stat(self, path: str) -> PathStat:
        res = self._client.edge_request(
            "POST", f"/_mabox/agent/{quote(self._sandbox_id, safe='')}/fs/stat", {"path": path}
        )
        return PathStat(
            exists=bool(res.get("exists", False)),
            is_dir=bool(res.get("is_dir", False)),
            is_file=bool(res.get("is_file", False)),
            size_bytes=int(res.get("size_bytes", 0)),
            mode=int(res.get("mode", 0)),
        )

    def list_dir(self, path: str) -> List[DirEntry]:
        res = self._client.edge_request(
            "POST", f"/_mabox/agent/{quote(self._sandbox_id, safe='')}/fs/list", {"path": path}
        )
        return [
            DirEntry(
                name=str(e["name"]),
                is_dir=bool(e.get("is_dir", False)),
                is_file=bool(e.get("is_file", False)),
                size_bytes=int(e.get("size_bytes", 0)),
                mode=int(e.get("mode", 0)),
            )
            for e in res.get("entries", [])
        ]

    def upload_archive(
        self,
        dest_dir: str,
        tar_bytes: bytes,
        *,
        create_parents: bool = False,
        max_bytes: Optional[int] = None,
        wait_ms: Optional[int] = None,
    ) -> ArchiveTransferResult:
        if not self._client.edge_endpoint:
            raise MaboxError("edge_endpoint is not configured")
        params: List[Tuple[str, str]] = [("path", dest_dir)]
        if create_parents:
            params.append(("create_parents", "true"))
        if max_bytes is not None:
            params.append(("max_bytes", str(max_bytes)))
        raw = sync_request_bytes(
            self._client.edge_endpoint,
            "PUT",
            f"/_mabox/agent/{quote(self._sandbox_id, safe='')}/archive?{_build_query(params)}",
            headers=self._client._edge_headers({"content-type": "application/x-tar"}),
            body=tar_bytes,
            timeout=120.0,
            ssl_context=self._client.ssl_context,
        )
        res = json.loads(raw.decode("utf-8")) if raw.strip() else {}
        return ArchiveTransferResult(
            total_bytes=int(res.get("total_bytes", 0)),
            entries=int(res.get("entries", 0)),
        )

    def download_archive(
        self,
        remote_path: str,
        *,
        max_bytes: Optional[int] = None,
        wait_ms: Optional[int] = None,
    ) -> bytes:
        if not self._client.edge_endpoint:
            raise MaboxError("edge_endpoint is not configured")
        params: List[Tuple[str, str]] = [("path", remote_path)]
        if max_bytes is not None:
            params.append(("max_bytes", str(max_bytes)))
        return sync_request_bytes(
            self._client.edge_endpoint,
            "GET",
            f"/_mabox/agent/{quote(self._sandbox_id, safe='')}/archive?{_build_query(params)}",
            headers=self._client._edge_headers({"accept": "application/x-tar"}),
            timeout=120.0,
            ssl_context=self._client.ssl_context,
        )


class _SyncControlExecDriver:
    def __init__(
        self,
        sandbox: Sandbox,
        program: str,
        args: List[str],
        *,
        cwd: Optional[str] = None,
        env: Optional[Mapping[str, str]] = None,
        timeout_ms: Optional[int] = None,
        wait_ms: Optional[int] = None,
        stream: bool = False,
        idempotency_key: Optional[str] = None,
    ) -> None:
        self._sandbox = sandbox
        self._program = program
        self._args = args
        self._cwd = cwd
        self._env = dict(env) if env else {}
        self._timeout_ms = timeout_ms
        self._wait_ms = wait_ms
        self._stream = stream
        self._idempotency_key = idempotency_key or _random_id("exec")

    def start(self, prefer_stream: bool = False) -> Tuple[str, Optional[ExecResult]]:
        effective_wait = (
            0
            if (self._stream or prefer_stream)
            else (
                self._wait_ms
                if self._wait_ms is not None
                else self._sandbox.client.default_wait_ms
            )
        )
        payload: Dict[str, Any] = {
            "tenant": self._sandbox.tenant,
            "sandbox": self._sandbox.id,
            "expected_revision": self._sandbox.record["revision"],
            "idempotency_key": self._idempotency_key,
            "request_id": _now_unix_ms() & 0x7FFF_FFFF,
            "program": self._program,
            "args": self._args,
            "wait_ms": effective_wait,
        }
        if self._cwd is not None:
            payload["cwd"] = self._cwd
        if self._env:
            payload["env"] = self._env
        if self._timeout_ms is not None:
            payload["timeout_ms"] = self._timeout_ms

        res = self._sandbox.client.request("POST", "/v1/exec", payload)
        if "sandbox" in res:
            self._sandbox._record = res["sandbox"]
        op_id = str(res["operation_id"])
        phase = res.get("phase")
        if phase == "Succeeded" and res.get("result") is not None:
            r = res["result"]
            return op_id, ExecResult(
                operation_id=op_id,
                stdout=bytes(r.get("stdout", [])),
                stderr=bytes(r.get("stderr", [])),
                exit_code=int(r.get("exit_code", 0)),
                attestation=r.get("attestation"),
            )
        if phase == "Failed":
            raise MaboxError(str(res.get("error") or f"exec operation {op_id} failed"))
        return op_id, None

    def stream(self, operation_id: str) -> Iterator[Dict[str, Any]]:
        wait_ms = self._wait_ms if self._wait_ms is not None else self._sandbox.client.default_wait_ms
        return self._sandbox.client.stream_ndjson(
            f"/v1/exec/{quote(operation_id, safe='')}/stream?wait_ms={wait_ms}"
        )

    def await_result(self, operation_id: str) -> ExecResult:
        budget = max(self._timeout_ms or 60_000, self._sandbox.client.default_wait_ms)
        deadline = time.monotonic() + (budget / 1000.0)
        while True:
            remaining = max(0, int((deadline - time.monotonic()) * 1000))
            wait_ms = min(remaining, self._sandbox.client.default_wait_ms)
            res = self._sandbox.client.request(
                "GET", f"/v1/exec/{quote(operation_id, safe='')}?wait_ms={wait_ms}"
            )
            phase = res.get("operation", {}).get("phase") or res.get("phase")
            if phase == "Succeeded" and res.get("result") is not None:
                r = res["result"]
                return ExecResult(
                    operation_id=operation_id,
                    stdout=bytes(r.get("stdout", [])),
                    stderr=bytes(r.get("stderr", [])),
                    exit_code=int(r.get("exit_code", 0)),
                    attestation=r.get("attestation"),
                )
            if phase == "Failed":
                err = res.get("operation", {}).get("error") or res.get("error")
                raise MaboxError(str(err or f"exec {operation_id} failed"))
            if time.monotonic() >= deadline:
                raise MaboxError(f"timed out waiting for exec {operation_id}")
            time.sleep(0.025)

    def signal(
        self, operation_id: str, signal: str, wait_ms: Optional[int] = None
    ) -> ExecSignalResult:
        return self._sandbox.client.signal_exec(operation_id, signal, wait_ms=wait_ms)


class _SyncEdgeExecDriver:
    def __init__(
        self,
        sandbox: Sandbox,
        program: str,
        args: List[str],
        *,
        cwd: Optional[str] = None,
        env: Optional[Mapping[str, str]] = None,
        timeout_ms: Optional[int] = None,
    ) -> None:
        self._sandbox = sandbox
        self._program = program
        self._args = args
        self._cwd = cwd
        self._env = dict(env) if env else {}
        self._timeout_ms = timeout_ms
        self._request_id = _now_unix_ms() & 0x7FFF_FFFF

    def start(self, prefer_stream: bool = False) -> Tuple[str, Optional[ExecResult]]:
        return f"edge-{self._request_id}", None

    def stream(self, operation_id: str) -> Iterator[Dict[str, Any]]:
        payload: Dict[str, Any] = {
            "request_id": self._request_id,
            "program": self._program,
            "args": self._args,
        }
        if self._cwd is not None:
            payload["cwd"] = self._cwd
        if self._env:
            payload["env"] = self._env
        if self._timeout_ms is not None:
            payload["timeout_ms"] = self._timeout_ms
        return self._sandbox.client.stream_ndjson(
            f"/_mabox/agent/{quote(self._sandbox.id, safe='')}/exec/stream",
            method="POST",
            payload=payload,
            use_edge=True,
        )

    def await_result(self, operation_id: str) -> ExecResult:
        raise MaboxError(f"edge stream unavailable for {operation_id}")

    def signal(
        self, operation_id: str, signal: str, wait_ms: Optional[int] = None
    ) -> ExecSignalResult:
        res = self._sandbox.client.edge_request(
            "POST",
            f"/_mabox/agent/{quote(self._sandbox.id, safe='')}/exec/signal",
            {"request_id": self._request_id, "signal": signal},
        )
        return ExecSignalResult.from_wire(res)


class Checkpoint:
    """Synchronous handle to a committed point-in-time VM checkpoint."""

    def __init__(self, sandbox: Sandbox, checkpoint_id: str) -> None:
        self.sandbox = sandbox
        self.id = checkpoint_id

    @property
    def sandbox_id(self) -> str:
        return self.sandbox.id

    def fork(
        self,
        *,
        sandbox_id: Optional[str] = None,
        node_id: Optional[str] = None,
        tenant: Optional[str] = None,
        policy_override: Optional[Mapping[str, Any]] = None,
        restore_mode: Optional[str] = None,
        vcpu_count: Optional[int] = None,
        memory_mib: Optional[int] = None,
        disk_size_mib: Optional[int] = None,
        ready_timeout_ms: int = 30_000,
    ) -> Sandbox:
        return self.sandbox.fork(
            sandbox_id=sandbox_id,
            checkpoint_id=self.id,
            node_id=node_id,
            tenant=tenant,
            policy_override=policy_override,
            restore_mode=restore_mode,
            vcpu_count=vcpu_count,
            memory_mib=memory_mib,
            disk_size_mib=disk_size_mib,
            ready_timeout_ms=ready_timeout_ms,
        )

    def restore(
        self,
        *,
        node_id: Optional[str] = None,
        restore_mode: Optional[str] = None,
        vcpu_count: Optional[int] = None,
        memory_mib: Optional[int] = None,
        disk_size_mib: Optional[int] = None,
        timeout_ms: int = 30_000,
    ) -> Dict[str, Any]:
        return self.sandbox.restore(
            self.id,
            node_id=node_id,
            restore_mode=restore_mode,
            vcpu_count=vcpu_count,
            memory_mib=memory_mib,
            disk_size_mib=disk_size_mib,
            timeout_ms=timeout_ms,
        )

    def delete(self, *, wait_ms: Optional[int] = None) -> Dict[str, Any]:
        return self.sandbox.client.delete_checkpoint(
            self.sandbox.id, self.id, tenant=self.sandbox.tenant, wait_ms=wait_ms
        )


class Sandbox:
    """Synchronous handle to a running or paused mabox microVM sandbox.

    Supports deterministic cleanup via `with Sandbox.create(...) as sb:`.
    """

    def __init__(self, client: MaboxClient, record: Dict[str, Any]) -> None:
        self.client = client
        self._record = record
        direct_fs: Any = (
            _SyncEdgeFsDriver(client, self.id)
            if client.edge_endpoint
            else _SyncControlFsDriver(client, self.tenant, self.id)
        )
        self.fs = SandboxFS(self.exec, direct_fs)

    @property
    def id(self) -> str:
        return str(self._record["sandbox"])

    @property
    def tenant(self) -> str:
        return str(self._record["tenant"])

    @property
    def record(self) -> Dict[str, Any]:
        return self._record

    @property
    def policy(self) -> Dict[str, Any]:
        return dict(self._record.get("policy") or {})

    @classmethod
    def from_record(cls, client: MaboxClient, record: Dict[str, Any]) -> Sandbox:
        return cls(client, record)

    @classmethod
    def create(
        cls,
        *,
        endpoint: Optional[str] = None,
        token: Optional[str] = None,
        edge_endpoint: Optional[str] = None,
        edge_token: Optional[str] = None,
        tenant: Optional[str] = None,
        default_wait_ms: int = 15_000,
        sandbox_id: Optional[str] = None,
        node_id: Optional[str] = None,
        pool: Optional[str] = None,
        template: Optional[str] = None,
        image_ref: str = "/rootfs.ext4",
        profile: Optional[str] = None,
        harness: Optional[str] = None,
        vcpu_count: int = 1,
        memory_mib: int = 256,
        disk_size_mib: Optional[int] = None,
        ephemeral: Optional[bool] = None,
        checkpoint_durability: Optional[str] = None,
        restore_mode: Optional[str] = None,
        disruption: Optional[str] = None,
        affinity_key: Optional[str] = None,
        hard_ttl_ms: Optional[int] = None,
        lease_ttl_ms: Optional[int] = None,
        renewal_window_ms: int = 30_000,
        autopause: Optional[Mapping[str, Any]] = None,
        network: Optional[Mapping[str, Any]] = None,
        secrets: Optional[Mapping[str, SecretConfig]] = None,
        mounts: Optional[Mapping[str, MountConfig]] = None,
        labels: Optional[Mapping[str, str]] = None,
        isolation: Optional[Union[IsolationRequirement, Mapping[str, Any]]] = None,
        cpu_millicores: Optional[int] = None,
        gpu_count: Optional[int] = None,
        lazy_compute: Optional[bool] = None,
        dormant_idle_ms: Optional[int] = None,
        ready_timeout_ms: int = 30_000,
        queue_if_unavailable: bool = False,
    ) -> Sandbox:
        client = MaboxClient(
            endpoint=endpoint,
            token=token,
            edge_endpoint=edge_endpoint,
            edge_token=edge_token,
            tenant=tenant,
            default_wait_ms=default_wait_ms,
        )
        sb_id = sandbox_id or _random_id("sb")
        target_node = (
            (node_id or "auto")
            if (queue_if_unavailable or pool)
            else (node_id or client.select_healthy_node(vcpu_count, memory_mib))
        )
        policy = build_policy_wire(
            profile=profile,
            harness=harness,
            pool=pool,
            disk_size_mib=disk_size_mib,
            ephemeral=ephemeral,
            checkpoint_durability=checkpoint_durability,
            restore_mode=restore_mode,
            disruption=disruption,
            affinity_key=affinity_key,
            network=network,
            secrets=secrets,
            mounts=mounts,
            autopause=autopause,
            labels=labels,
            isolation=isolation,
            cpu_millicores=cpu_millicores,
            gpu_count=gpu_count,
            lazy_compute=lazy_compute,
            dormant_idle_ms=dormant_idle_ms,
        )
        spec: Dict[str, Any] = {
            "image_ref": image_ref,
            "vcpu_count": vcpu_count,
            "memory_mib": memory_mib,
            "renewal_window_ms": renewal_window_ms,
        }
        if disk_size_mib is not None:
            spec["disk_size_mib"] = disk_size_mib
        if hard_ttl_ms is not None:
            spec["hard_ttl_ms"] = hard_ttl_ms
        if lease_ttl_ms is not None:
            spec["lease_ttl_ms"] = lease_ttl_ms

        create_payload: Dict[str, Any] = {
            "op": "create",
            "tenant": client.tenant,
            "sandbox": sb_id,
            "spec": spec,
            "policy": policy,
            "idempotency_key": _random_id("create"),
            "now_unix_ms": _now_unix_ms(),
        }
        if template:
            create_payload["template"] = template
        if profile:
            create_payload["profile"] = profile
        if pool:
            create_payload["pool"] = pool
        if labels:
            create_payload["labels"] = dict(labels)

        created = client.command(create_payload)
        assign_payload: Dict[str, Any] = {
            "op": "assign",
            "tenant": client.tenant,
            "sandbox": sb_id,
            "node_id": target_node,
            "expected_revision": created["sandbox"]["revision"],
            "idempotency_key": _random_id("assign"),
        }
        if queue_if_unavailable:
            assign_payload["queue_if_unavailable"] = True
        assigned = client.command(assign_payload)
        if not assigned.get("queued"):
            op_res = client.wait_for_operation(assigned["operation_id"], ready_timeout_ms)
            if op_res.get("phase") == "Failed":
                raise MaboxError(str(op_res.get("error") or f"assign failed for {sb_id}"))
        target_observed = "Dormant" if lazy_compute else "Running"
        running = client.wait_for_observed_state(
            client.tenant, sb_id, target_observed, ready_timeout_ms
        )
        return cls(client, running)

    def refresh(self) -> Dict[str, Any]:
        self._record = self.client.command(
            {"op": "get", "tenant": self.tenant, "sandbox": self.id}
        )
        return self._record

    def promote(
        self,
        *,
        service_id: str,
        mode: str = "isolate",
        revision_id: Optional[str] = None,
        canary_percent: Optional[int] = None,
        manifest_path: Optional[str] = None,
        workdir: Optional[str] = None,
        port: Optional[int] = None,
        domains: Optional[Sequence[str]] = None,
        pool: Optional[str] = None,
        auth_mode: Optional[str] = None,
        min_isolation: Optional[str] = None,
        policy: Optional[Mapping[str, Any]] = None,
        scaling: Optional[Mapping[str, Any]] = None,
        checkpoint_id: Optional[str] = None,
        smoke_timeout_ms: Optional[int] = None,
        require_live_smoke: bool = False,
        wait_ms: Optional[int] = None,
    ) -> Dict[str, Any]:
        return self.client.promote_sandbox(
            self.id,
            service_id=service_id,
            mode=mode,
            revision_id=revision_id,
            canary_percent=canary_percent,
            manifest_path=manifest_path,
            workdir=workdir,
            port=port,
            domains=domains,
            pool=pool,
            auth_mode=auth_mode,
            min_isolation=min_isolation,
            policy=policy,
            scaling=scaling,
            checkpoint_id=checkpoint_id,
            smoke_timeout_ms=smoke_timeout_ms,
            require_live_smoke=require_live_smoke,
            wait_ms=wait_ms,
            tenant=self.tenant,
        )

    def exec(
        self,
        command: ExecCommand,
        *,
        cwd: Optional[str] = None,
        env: Optional[Mapping[str, str]] = None,
        timeout_ms: Optional[int] = None,
        wait_ms: Optional[int] = None,
        stream: bool = False,
        idempotency_key: Optional[str] = None,
    ) -> ExecProcess:
        program, args = normalize_command(command)
        if self.client.edge_endpoint:
            driver: Any = _SyncEdgeExecDriver(
                self, program, args, cwd=cwd, env=env, timeout_ms=timeout_ms
            )
        else:
            driver = _SyncControlExecDriver(
                self,
                program,
                args,
                cwd=cwd,
                env=env,
                timeout_ms=timeout_ms,
                wait_ms=wait_ms,
                stream=stream,
                idempotency_key=idempotency_key,
            )
        return ExecProcess(driver)

    def signal_exec(
        self,
        operation_id: str,
        signal: str = "SIGTERM",
        *,
        wait_ms: Optional[int] = None,
    ) -> ExecSignalResult:
        return self.client.signal_exec(operation_id, signal, wait_ms=wait_ms)

    def pause(self, checkpoint_id: Optional[str] = None, *, timeout_ms: int = 30_000) -> Checkpoint:
        cp_id = checkpoint_id or _random_id("cp")
        res = self.client.command(
            {
                "op": "pause",
                "tenant": self.tenant,
                "sandbox": self.id,
                "checkpoint_id": cp_id,
                "expected_revision": self._record["revision"],
                "idempotency_key": _random_id("pause"),
            }
        )
        op_res = self.client.wait_for_operation(res["operation_id"], timeout_ms)
        if op_res.get("phase") == "Failed":
            raise MaboxError(str(op_res.get("error") or f"pause failed for {self.id}"))
        self._record = self.client.wait_for_observed_state(self.tenant, self.id, "Paused", timeout_ms)
        return Checkpoint(self, cp_id)

    def resume(self, *, timeout_ms: int = 30_000) -> Dict[str, Any]:
        res = self.client.command(
            {
                "op": "resume",
                "tenant": self.tenant,
                "sandbox": self.id,
                "expected_revision": self._record["revision"],
                "idempotency_key": _random_id("resume"),
            }
        )
        op_res = self.client.wait_for_operation(res["operation_id"], timeout_ms)
        if op_res.get("phase") == "Failed":
            raise MaboxError(str(op_res.get("error") or f"resume failed for {self.id}"))
        self._record = self.client.wait_for_observed_state(self.tenant, self.id, "Running", timeout_ms)
        return self._record

    def restore(
        self,
        checkpoint_id: Optional[str] = None,
        *,
        node_id: Optional[str] = None,
        restore_mode: Optional[str] = None,
        vcpu_count: Optional[int] = None,
        memory_mib: Optional[int] = None,
        disk_size_mib: Optional[int] = None,
        policy_override: Optional[Mapping[str, Any]] = None,
        timeout_ms: int = 30_000,
    ) -> Dict[str, Any]:
        resizing = (
            vcpu_count is not None
            or memory_mib is not None
            or disk_size_mib is not None
            or policy_override is not None
        )
        target_node = (
            node_id
            or (
                "auto"
                if (restore_mode in ("disk", "auto") or resizing)
                else (self._record.get("assigned_node") or "auto")
            )
        )
        payload: Dict[str, Any] = {
            "op": "restore",
            "tenant": self.tenant,
            "sandbox": self.id,
            "node_id": target_node,
            "expected_revision": self._record["revision"],
            "idempotency_key": _random_id("restore"),
        }
        if checkpoint_id:
            payload["checkpoint_id"] = checkpoint_id
        if restore_mode:
            payload["restore_mode"] = restore_mode
        if vcpu_count is not None:
            payload["vcpu_count"] = int(vcpu_count)
        if memory_mib is not None:
            payload["memory_mib"] = int(memory_mib)
        if disk_size_mib is not None:
            payload["disk_size_mib"] = int(disk_size_mib)
        if policy_override is not None:
            payload["policy_override"] = dict(policy_override)
        res = self.client.command(payload)
        op_res = self.client.wait_for_operation(res["operation_id"], timeout_ms)
        if op_res.get("phase") == "Failed":
            raise MaboxError(str(op_res.get("error") or f"restore failed for {self.id}"))
        self._record = self.client.wait_for_observed_state(self.tenant, self.id, "Running", timeout_ms)
        return self._record

    def checkpoint(
        self, checkpoint_id: Optional[str] = None, *, timeout_ms: int = 30_000
    ) -> Checkpoint:
        cp = self.pause(checkpoint_id, timeout_ms=timeout_ms)
        self.resume(timeout_ms=timeout_ms)
        return cp

    def get_attestation_public_keys(self, *, node_id: Optional[str] = None) -> Dict[str, Any]:
        """Fetches active and rotated Ed25519 attestation public keys (`GET /v1/attestations/public-keys`)."""
        qs = f"?node_id={quote(node_id, safe='')}" if node_id else ""
        return self.request("GET", f"/v1/attestations/public-keys{qs}")

    def list_checkpoints(self) -> List[Dict[str, Any]]:
        return self.client.list_checkpoints(tenant=self.tenant, sandbox=self.id)

    def get_checkpoint(self, checkpoint_id: str) -> Dict[str, Any]:
        return self.client.get_checkpoint(self.id, checkpoint_id, tenant=self.tenant)

    def fork(
        self,
        *,
        sandbox_id: Optional[str] = None,
        checkpoint_id: Optional[str] = None,
        node_id: Optional[str] = None,
        tenant: Optional[str] = None,
        policy_override: Optional[Mapping[str, Any]] = None,
        restore_mode: Optional[str] = None,
        vcpu_count: Optional[int] = None,
        memory_mib: Optional[int] = None,
        disk_size_mib: Optional[int] = None,
        live: Optional[bool] = None,
        ready_timeout_ms: int = 30_000,
    ) -> Sandbox:
        """Forks an independent CoW child sandbox.

        When `checkpoint_id` is omitted on a live `Running` sandbox, invokes the
        server-side 1-step live fork (`POST /v1/sandboxes/{id}/fork`) with
        automatic zero-orphan ephemeral checkpoint reclamation.
        """
        if checkpoint_id is None or live is True:
            children = self.fork_many(
                1,
                sandbox_id=sandbox_id,
                checkpoint_id=checkpoint_id,
                node_id=node_id,
                tenant=tenant,
                policy_override=policy_override,
                restore_mode=restore_mode,
                vcpu_count=vcpu_count,
                memory_mib=memory_mib,
                disk_size_mib=disk_size_mib,
                live=live,
                ready_timeout_ms=ready_timeout_ms,
            )
            return children[0]
        child_id = sandbox_id or _random_id("sb-fork")
        child_tenant = tenant or self.tenant
        fork_payload: Dict[str, Any] = {
            "op": "fork",
            "source_tenant": self.tenant,
            "source_sandbox": self.id,
            "child_tenant": child_tenant,
            "child_sandbox": child_id,
            "expected_revision": self._record["revision"],
            "idempotency_key": _random_id("fork"),
            "now_unix_ms": _now_unix_ms(),
            "checkpoint_id": checkpoint_id,
        }
        if restore_mode:
            fork_payload["restore_mode"] = restore_mode
        if vcpu_count is not None:
            fork_payload["vcpu_count"] = int(vcpu_count)
        if memory_mib is not None:
            fork_payload["memory_mib"] = int(memory_mib)
        if disk_size_mib is not None:
            fork_payload["disk_size_mib"] = int(disk_size_mib)
        if policy_override:
            fork_payload["policy_override"] = (
                build_policy_wire(**policy_override)
                if any(
                    k in policy_override
                    for k in ("disk_size_mib", "secrets", "mounts", "labels", "restore_mode")
                )
                else dict(policy_override)
            )
        forked = self.client.command(fork_payload)
        resizing = (
            vcpu_count is not None
            or memory_mib is not None
            or disk_size_mib is not None
        )
        target_node = (
            node_id
            or (
                "auto"
                if (restore_mode in ("disk", "auto") or resizing)
                else (
                    self._record.get("assigned_node")
                    or self.client.select_healthy_node()
                )
            )
        )
        assigned = self.client.command(
            {
                "op": "assign",
                "tenant": child_tenant,
                "sandbox": child_id,
                "node_id": target_node,
                "expected_revision": forked["sandbox"]["revision"],
                "idempotency_key": _random_id("assign"),
            }
        )
        op_res = self.client.wait_for_operation(assigned["operation_id"], ready_timeout_ms)
        if op_res.get("phase") == "Failed":
            raise MaboxError(str(op_res.get("error") or f"fork assign failed for {child_id}"))
        running = self.client.wait_for_observed_state(
            child_tenant, child_id, "Running", ready_timeout_ms
        )
        return Sandbox(self.client, running)

    def fork_many(
        self,
        count: int,
        *,
        sandbox_id: Optional[str] = None,
        checkpoint_id: Optional[str] = None,
        node_id: Optional[str] = None,
        tenant: Optional[str] = None,
        policy_override: Optional[Mapping[str, Any]] = None,
        restore_mode: Optional[str] = None,
        vcpu_count: Optional[int] = None,
        memory_mib: Optional[int] = None,
        disk_size_mib: Optional[int] = None,
        live: Optional[bool] = None,
        ready_timeout_ms: int = 30_000,
    ) -> List[Sandbox]:
        """Atomically live-forks `count` independent CoW child sandboxes in 1 call."""
        if count < 1:
            raise ValueError("count must be >= 1")
        child_tenant = tenant or self.tenant
        body: Dict[str, Any] = {
            "tenant": self.tenant,
            "child_tenant": child_tenant,
            "count": int(count),
            "idempotency_key": _random_id("fork"),
            "now_unix_ms": _now_unix_ms(),
            "assign": True,
            "wait_ms": int(ready_timeout_ms),
        }
        if sandbox_id:
            body["child_sandbox"] = sandbox_id
        if checkpoint_id:
            body["checkpoint_id"] = checkpoint_id
        if node_id:
            body["node_id"] = node_id
        if live is not None:
            body["live"] = bool(live)
        if restore_mode:
            body["restore_mode"] = restore_mode
        if vcpu_count is not None:
            body["vcpu_count"] = int(vcpu_count)
        if memory_mib is not None:
            body["memory_mib"] = int(memory_mib)
        if disk_size_mib is not None:
            body["disk_size_mib"] = int(disk_size_mib)
        if policy_override:
            body["policy_override"] = (
                build_policy_wire(**policy_override)
                if any(
                    k in policy_override
                    for k in ("disk_size_mib", "secrets", "mounts", "labels", "restore_mode")
                )
                else dict(policy_override)
            )
        resp = self.client.request(
            "POST",
            f"/v1/sandboxes/{quote(self.id, safe='')}/fork?tenant={quote(self.tenant, safe='')}",
            body,
        )
        records = resp.get("sandboxes") or ([resp["sandbox"]] if "sandbox" in resp else [])
        out: List[Sandbox] = []
        for rec in records:
            if rec.get("observed") != "Running":
                rec = self.client.wait_for_observed_state(
                    rec.get("tenant", child_tenant),
                    rec["sandbox"],
                    "Running",
                    ready_timeout_ms,
                )
            out.append(Sandbox(self.client, rec))
        return out

    @contextmanager
    def transaction(self, *, savepoint_id: Optional[str] = None) -> Iterator[Checkpoint]:
        """Snapshots a savepoint before entering the block and rolls back automatically on error."""
        savepoint = self.checkpoint(savepoint_id or _random_id("tx"))
        try:
            yield savepoint
        except BaseException:
            self.restore(savepoint.id)
            raise

    def renew_lease(self, extension_ms: int) -> Dict[str, Any]:
        res = self.client.command(
            {
                "op": "renew_lease",
                "tenant": self.tenant,
                "sandbox": self.id,
                "extension_ms": extension_ms,
                "expected_revision": self._record["revision"],
                "idempotency_key": _random_id("renew"),
                "now_unix_ms": _now_unix_ms(),
            }
        )
        self._record = res["sandbox"]
        return self._record

    def destroy(self, *, timeout_ms: int = 30_000) -> Dict[str, Any]:
        if self._record.get("observed") == "Stopped":
            return self._record
        res = self.client.command(
            {
                "op": "destroy",
                "tenant": self.tenant,
                "sandbox": self.id,
                "expected_revision": self._record["revision"],
                "idempotency_key": _random_id("destroy"),
            }
        )
        op_res = self.client.wait_for_operation(res["operation_id"], timeout_ms)
        if op_res.get("phase") == "Failed":
            raise MaboxError(str(op_res.get("error") or f"destroy failed for {self.id}"))
        self._record = self.client.wait_for_observed_state(self.tenant, self.id, "Stopped", timeout_ms)
        return self._record

    def audit(self) -> List[Dict[str, Any]]:
        return [
            e
            for e in self.client.audit_events()
            if e.get("tenant") == self.tenant and e.get("sandbox") == self.id
        ]

    def get_preview_url(
        self,
        port: int,
        *,
        path: Optional[str] = None,
        ttl_secs: Optional[int] = None,
        scheme: Optional[str] = None,
    ) -> Dict[str, Any]:
        return self.client.create_preview_url(
            self.id, port, path=path, ttl_secs=ttl_secs, scheme=scheme, tenant=self.tenant
        )

    def get_vnc_url(
        self,
        *,
        port: int = 6080,
        path: str = "/vnc.html",
        ttl_secs: Optional[int] = None,
    ) -> Dict[str, Any]:
        return self.get_preview_url(port, path=path, ttl_secs=ttl_secs)

    def get_pty_url(
        self,
        *,
        program: Optional[str] = None,
        args: Optional[List[str]] = None,
        cwd: Optional[str] = None,
        mode: Optional[str] = None,
    ) -> str:
        return _build_pty_url(
            self.client.edge_endpoint,
            self.id,
            program=program,
            args=args,
            cwd=cwd,
            mode=mode,
        )

    def get_stdio_url(
        self,
        *,
        program: str,
        args: Optional[List[str]] = None,
        cwd: Optional[str] = None,
        env: Optional[Mapping[str, str]] = None,
    ) -> str:
        return _build_stdio_url(
            self.client.edge_endpoint,
            self.id,
            program=program,
            args=args,
            cwd=cwd,
            env=env,
        )

    def as_tools(self) -> List[AgentTool]:
        return build_sync_tools(self)

    def __enter__(self) -> Sandbox:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.destroy()


# =============================================================================
# Asyncio Client & Drivers
# =============================================================================


class AsyncMaboxClient(_BaseClientConfig):
    """Native `asyncio` HTTP client for `mabox-control-server` and `mabox-edge-proxy`."""

    @property
    def services(self) -> AsyncServicesClient:
        return AsyncServicesClient(self)

    async def promote_sandbox(
        self,
        sandbox_id: str,
        *,
        service_id: str,
        mode: str = "isolate",
        revision_id: Optional[str] = None,
        canary_percent: Optional[int] = None,
        manifest_path: Optional[str] = None,
        workdir: Optional[str] = None,
        port: Optional[int] = None,
        domains: Optional[Sequence[str]] = None,
        pool: Optional[str] = None,
        auth_mode: Optional[str] = None,
        min_isolation: Optional[str] = None,
        policy: Optional[Mapping[str, Any]] = None,
        scaling: Optional[Mapping[str, Any]] = None,
        checkpoint_id: Optional[str] = None,
        smoke_timeout_ms: Optional[int] = None,
        require_live_smoke: bool = False,
        wait_ms: Optional[int] = None,
        tenant: Optional[str] = None,
    ) -> Dict[str, Any]:
        return await self.services.promote_sandbox(
            sandbox_id,
            service_id=service_id,
            mode=mode,
            revision_id=revision_id,
            canary_percent=canary_percent,
            manifest_path=manifest_path,
            workdir=workdir,
            port=port,
            domains=domains,
            pool=pool,
            auth_mode=auth_mode,
            min_isolation=min_isolation,
            policy=policy,
            scaling=scaling,
            checkpoint_id=checkpoint_id,
            smoke_timeout_ms=smoke_timeout_ms,
            require_live_smoke=require_live_smoke,
            wait_ms=wait_ms,
            tenant=tenant,
        )

    async def request(
        self,
        method: str,
        path: str,
        payload: Optional[Any] = None,
        *,
        extra_headers: Optional[Mapping[str, str]] = None,
    ) -> Any:
        return await async_request_json(
            self.endpoint,
            method,
            path,
            headers=self._headers(extra_headers),
            payload=payload,
            timeout=self.timeout_secs,
            ssl_context=self.ssl_context,
        )

    async def request_bytes(
        self,
        method: str,
        path: str,
        *,
        body: Optional[bytes] = None,
        content_type: Optional[str] = None,
        accept: Optional[str] = None,
    ) -> bytes:
        hdrs: Dict[str, str] = {}
        if self.token:
            hdrs["authorization"] = f"Bearer {self.token}"
        if content_type:
            hdrs["content-type"] = content_type
        if accept:
            hdrs["accept"] = accept
        return await async_request_bytes(
            self.endpoint,
            method,
            path,
            headers=hdrs,
            body=body,
            timeout=max(self.timeout_secs, 120.0),
            ssl_context=self.ssl_context,
        )

    async def upload_bytes(
        self,
        method: str,
        path: str,
        body: bytes,
        *,
        content_type: str = "application/octet-stream",
    ) -> Any:
        raw = await self.request_bytes(method, path, body=body, content_type=content_type)
        text = raw.decode("utf-8").strip()
        return json.loads(text) if text else {}

    async def edge_request(self, method: str, path: str, payload: Optional[Any] = None) -> Any:
        if not self.edge_endpoint:
            raise MaboxError("edge_endpoint is not configured on AsyncMaboxClient")
        return await async_request_json(
            self.edge_endpoint,
            method,
            path,
            headers=self._edge_headers(),
            payload=payload,
            timeout=self.timeout_secs,
            ssl_context=self.ssl_context,
        )

    def stream_ndjson(
        self,
        path: str,
        *,
        method: str = "GET",
        payload: Optional[Any] = None,
        use_edge: bool = False,
    ) -> AsyncIterator[Dict[str, Any]]:
        base = self.edge_endpoint if use_edge else self.endpoint
        if not base:
            raise MaboxError("edge_endpoint is not configured on AsyncMaboxClient")
        hdrs = (
            self._edge_headers({"accept": "application/x-ndjson"})
            if use_edge
            else self._headers({"accept": "application/x-ndjson"})
        )
        return async_stream_ndjson(
            base,
            method,
            path,
            headers=hdrs,
            payload=payload,
            timeout=max(self.timeout_secs, 120.0),
            ssl_context=self.ssl_context,
        )

    async def command(self, payload: Mapping[str, Any]) -> Any:
        return await self.request("POST", "/v1/command", dict(payload))

    async def list_profiles(self) -> List[Dict[str, Any]]:
        res = await self.request("GET", "/v1/profiles")
        return list(res.get("profiles", []))

    async def list_harnesses(self) -> List[Dict[str, Any]]:
        res = await self.request("GET", "/v1/harnesses")
        return list(res.get("harnesses", []))

    async def get_harness(self, id_or_ref: str) -> Dict[str, Any]:
        res = await self.request("GET", f"/v1/harnesses/{quote(id_or_ref, safe='')}")
        return dict(res["harness"])

    async def register_harness(self, manifest: Mapping[str, Any]) -> Dict[str, Any]:
        res = await self.request("POST", "/v1/harnesses", dict(manifest))
        return dict(res["harness"])

    async def delete_harness(self, id_or_ref: str) -> Dict[str, Any]:
        return dict(await self.request("DELETE", f"/v1/harnesses/{quote(id_or_ref, safe='')}"))

    async def list_sandboxes(
        self,
        *,
        tenant: Optional[str] = None,
        status: Optional[str] = None,
        node: Optional[str] = None,
        labels: Optional[Mapping[str, str]] = None,
        limit: Optional[int] = None,
        cursor: Optional[str] = None,
    ) -> Dict[str, Any]:
        params: List[Tuple[str, str]] = []
        if tenant is not None:
            params.append(("tenant", tenant))
        if status is not None:
            params.append(("status", status))
        if node is not None:
            params.append(("node", node))
        if labels:
            for k, v in labels.items():
                params.append(("label", f"{k}={v}"))
        if limit is not None:
            params.append(("limit", str(limit)))
        if cursor is not None:
            params.append(("cursor", cursor))
        qs = _build_query(params)
        return await self.request("GET", f"/v1/sandboxes?{qs}" if qs else "/v1/sandboxes")

    async def list_operations(
        self,
        *,
        tenant: Optional[str] = None,
        sandbox: Optional[str] = None,
        kind: Optional[str] = None,
        phase: Optional[str] = None,
        limit: Optional[int] = None,
        cursor: Optional[str] = None,
    ) -> Dict[str, Any]:
        params: List[Tuple[str, str]] = []
        if tenant is not None:
            params.append(("tenant", tenant))
        if sandbox is not None:
            params.append(("sandbox", sandbox))
        if kind is not None:
            params.append(("kind", kind))
        if phase is not None:
            params.append(("phase", phase))
        if limit is not None:
            params.append(("limit", str(limit)))
        if cursor is not None:
            params.append(("cursor", cursor))
        qs = _build_query(params)
        return await self.request("GET", f"/v1/operations?{qs}" if qs else "/v1/operations")

    async def select_healthy_node(self, vcpu_count: int = 1, memory_mib: int = 256) -> str:
        try:
            res = await self.request("GET", "/v1/nodes")
            nodes = res.get("nodes", [])
            candidates = [
                n
                for n in nodes
                if n.get("schedulable")
                and int(n.get("available_cpu", 0)) >= vcpu_count
                and int(n.get("available_memory_mib", 0)) >= memory_mib
            ]
            candidates.sort(
                key=lambda n: (
                    -int(n.get("available_memory_mib", 0)),
                    -int(n.get("available_cpu", 0)),
                    str(n.get("id", "")),
                )
            )
            if candidates:
                return str(candidates[0]["id"])
            if nodes:
                raise MaboxError(
                    f"no schedulable mabox worker node has headroom for {vcpu_count} vCPU / {memory_mib} MiB"
                )
        except MaboxApiError as err:
            if err.status not in (404, 405):
                raise
        state = await self.request("GET", "/v1/state")
        nodes_raw = state.get("nodes", [])
        if isinstance(nodes_raw, list) and nodes_raw:
            first = nodes_raw[0]
            node_id = first.get("id") or first.get("node_id")
            if node_id:
                return str(node_id)
        elif isinstance(nodes_raw, dict) and nodes_raw:
            return str(next(iter(nodes_raw.keys())))
        raise MaboxError("no registered mabox worker nodes available")

    async def wait_for_operation(self, operation_id: str, timeout_ms: int) -> Dict[str, Any]:
        deadline = time.monotonic() + (timeout_ms / 1000.0)
        while True:
            remaining_ms = max(0, int((deadline - time.monotonic()) * 1000))
            wait_ms = min(remaining_ms, self.default_wait_ms)
            query = f"?wait_ms={wait_ms}" if wait_ms > 0 else ""
            res = await self.request(
                "GET", f"/v1/operation/{quote(operation_id, safe='')}{query}"
            )
            op = res.get("operation", {})
            if op.get("phase") != "Pending":
                return op
            if time.monotonic() >= deadline:
                raise MaboxError(
                    f"timed out waiting for operation {operation_id} after {timeout_ms}ms"
                )
            await asyncio.sleep(0.025)

    async def wait_for_observed_state(
        self, tenant: str, sandbox: str, expected: str, timeout_ms: int
    ) -> Dict[str, Any]:
        deadline = time.monotonic() + (timeout_ms / 1000.0)
        while True:
            record: Dict[str, Any] = await self.command(
                {"op": "get", "tenant": tenant, "sandbox": sandbox}
            )
            observed = record.get("observed")
            if observed == expected:
                return record
            if observed == "Failed":
                raise MaboxError(
                    f"sandbox {sandbox} entered Failed while waiting for {expected}"
                )
            if time.monotonic() >= deadline:
                raise MaboxError(
                    f"timed out waiting for sandbox {sandbox} to reach {expected} (observed={observed})"
                )
            await asyncio.sleep(0.04)

    async def signal_exec(
        self,
        operation_id: str,
        signal: str = "SIGTERM",
        *,
        wait_ms: Optional[int] = None,
    ) -> ExecSignalResult:
        payload: Dict[str, Any] = {"signal": signal}
        if wait_ms is not None:
            payload["wait_ms"] = wait_ms
        res = await self.request(
            "POST", f"/v1/exec/{quote(operation_id, safe='')}/signal", payload
        )
        return ExecSignalResult.from_wire(res)

    async def audit_events(self) -> List[Dict[str, Any]]:
        return list((await self.request("GET", "/v1/audit")).get("events", []))

    async def metering_usage(
        self,
        *,
        tenant: Optional[str] = None,
        from_unix_ms: Optional[int] = None,
        to_unix_ms: Optional[int] = None,
    ) -> Dict[str, Any]:
        params: List[Tuple[str, str]] = []
        if tenant is not None:
            params.append(("tenant", tenant))
        if from_unix_ms is not None:
            params.append(("from_unix_ms", str(from_unix_ms)))
        if to_unix_ms is not None:
            params.append(("to_unix_ms", str(to_unix_ms)))
        qs = _build_query(params)
        return await self.request(
            "GET", f"/v1/metering/usage?{qs}" if qs else "/v1/metering/usage"
        )

    async def defrag_nodes(self, **options: Any) -> Dict[str, Any]:
        return await self.request("POST", "/v1/nodes/defrag", options)

    async def rebalance_nodes(self, **options: Any) -> Dict[str, Any]:
        return await self.request("POST", "/v1/nodes/rebalance", options)

    async def prewarm_nodes(self, **options: Any) -> Dict[str, Any]:
        """Asynchronously pre-stages upcoming batch artifacts onto CHBL Home nodes (`POST /v1/nodes/prewarm`)."""
        payload = dict(options)
        payload.setdefault("tenant", self.tenant)
        return await self.request("POST", "/v1/nodes/prewarm", payload)

    async def claim_pending(self) -> Dict[str, Any]:
        return await self.request("POST", "/v1/nodes/claim-pending", {})

    async def reconcile_autoscaler(self, **options: Any) -> Dict[str, Any]:
        return await self.request("POST", "/v1/autoscaler/reconcile", options)

    async def get_ingress_route(self, sandbox_id: str) -> Dict[str, Any]:
        return await self.request("GET", f"/v1/ingress/route/{quote(sandbox_id, safe='')}")

    async def create_preview_url(
        self,
        sandbox_id: str,
        port: int,
        *,
        path: Optional[str] = None,
        ttl_secs: Optional[int] = None,
        scheme: Optional[str] = None,
        tenant: Optional[str] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"tenant": tenant or self.tenant, "port": port}
        if path is not None:
            payload["path"] = path
        if ttl_secs is not None:
            payload["ttl_secs"] = ttl_secs
        if scheme is not None:
            payload["scheme"] = scheme
        return await self.request(
            "POST", f"/v1/sandboxes/{quote(sandbox_id, safe='')}/preview-url", payload
        )

    async def list_edges(self, pool: Optional[str] = None) -> List[Dict[str, Any]]:
        qs = f"?pool={quote(pool, safe='')}" if pool else ""
        return list((await self.request("GET", f"/v1/edges{qs}")).get("edges", []))

    async def create_agent_token(
        self,
        sandbox_id: str,
        *,
        ttl_secs: Optional[int] = None,
        tenant: Optional[str] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"tenant": tenant or self.tenant}
        if ttl_secs is not None:
            payload["ttl_secs"] = ttl_secs
        return await self.request(
            "POST", f"/v1/sandboxes/{quote(sandbox_id, safe='')}/agent-token", payload
        )

    async def get_attestation_public_keys(
        self, *, node_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """Fetches active and rotated Ed25519 attestation public keys (`GET /v1/attestations/public-keys`)."""
        qs = f"?node_id={quote(node_id, safe='')}" if node_id else ""
        return await self.request("GET", f"/v1/attestations/public-keys{qs}")

    async def list_checkpoints(
        self, *, tenant: Optional[str] = None, sandbox: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        params = [("tenant", tenant or self.tenant)]
        if sandbox:
            params.append(("sandbox", sandbox))
        res = await self.request("GET", f"/v1/checkpoints?{_build_query(params)}")
        return list(res.get("checkpoints", []))

    async def get_checkpoint(
        self, sandbox: str, checkpoint_id: str, *, tenant: Optional[str] = None
    ) -> Dict[str, Any]:
        params = _build_query([("tenant", tenant or self.tenant), ("sandbox", sandbox)])
        return await self.request(
            "GET", f"/v1/checkpoints/{quote(checkpoint_id, safe='')}?{params}"
        )

    async def delete_checkpoint(
        self,
        sandbox: str,
        checkpoint_id: str,
        *,
        tenant: Optional[str] = None,
        wait_ms: Optional[int] = None,
    ) -> Dict[str, Any]:
        params: List[Tuple[str, str]] = [
            ("tenant", tenant or self.tenant),
            ("sandbox", sandbox),
        ]
        if wait_ms is not None:
            params.append(("wait_ms", str(wait_ms)))
        return await self.request(
            "DELETE",
            f"/v1/checkpoints/{quote(checkpoint_id, safe='')}?{_build_query(params)}",
        )

    async def create_api_key(
        self,
        *,
        tenant: Optional[str] = None,
        role: str = "tenant",
        key_id: Optional[str] = None,
        description: Optional[str] = None,
        expires_in_secs: Optional[int] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"tenant": tenant or self.tenant, "role": role}
        if key_id:
            payload["key_id"] = key_id
        if description:
            payload["description"] = description
        if expires_in_secs is not None:
            payload["expires_in_secs"] = expires_in_secs
        return await self.request("POST", "/v1/keys", payload)

    async def list_api_keys(self, *, tenant: Optional[str] = None) -> List[Dict[str, Any]]:
        qs = f"?{_build_query([('tenant', tenant)])}" if tenant else ""
        return list((await self.request("GET", f"/v1/keys{qs}")).get("keys", []))

    async def revoke_api_key(self, key_id: str) -> Dict[str, Any]:
        return await self.request("DELETE", f"/v1/keys/{quote(key_id, safe='')}")

    async def get_quotas(self, *, tenant: Optional[str] = None) -> Dict[str, Any]:
        params = _build_query([("tenant", tenant or self.tenant)])
        return await self.request("GET", f"/v1/quotas?{params}")


class _AsyncControlFsDriver:
    fallback_on_unsupported = True

    def __init__(self, client: AsyncMaboxClient, tenant: str, sandbox_id: str) -> None:
        self._client = client
        self._tenant = tenant
        self._sandbox_id = sandbox_id

    async def read_file(self, path: str, max_bytes: Optional[int] = None) -> bytes:
        params: List[Tuple[str, str]] = [("tenant", self._tenant), ("path", path)]
        if max_bytes is not None:
            params.append(("max_bytes", str(max_bytes)))
        return await self._client.request_bytes(
            "GET",
            f"/v1/sandboxes/{quote(self._sandbox_id, safe='')}/fs?{_build_query(params)}",
            accept="application/octet-stream",
        )

    async def write_file(
        self, path: str, data: bytes, *, create_parents: bool = False, mode: Optional[int] = None
    ) -> None:
        params: List[Tuple[str, str]] = [("tenant", self._tenant), ("path", path)]
        if create_parents:
            params.append(("create_parents", "true"))
        if mode is not None:
            params.append(("mode", str(mode)))
        await self._client.upload_bytes(
            "PUT",
            f"/v1/sandboxes/{quote(self._sandbox_id, safe='')}/fs?{_build_query(params)}",
            data,
            content_type="application/octet-stream",
        )

    async def stat(self, path: str) -> PathStat:
        params = _build_query([("tenant", self._tenant), ("path", path)])
        res = await self._client.request(
            "GET", f"/v1/sandboxes/{quote(self._sandbox_id, safe='')}/fs/stat?{params}"
        )
        return PathStat(
            exists=bool(res.get("exists", False)),
            is_dir=bool(res.get("is_dir", False)),
            is_file=bool(res.get("is_file", False)),
            size_bytes=int(res.get("size_bytes", 0)),
            mode=int(res.get("mode", 0)),
        )

    async def list_dir(self, path: str) -> List[DirEntry]:
        params = _build_query([("tenant", self._tenant), ("path", path)])
        res = await self._client.request(
            "GET", f"/v1/sandboxes/{quote(self._sandbox_id, safe='')}/fs/list?{params}"
        )
        return [
            DirEntry(
                name=str(e["name"]),
                is_dir=bool(e.get("is_dir", False)),
                is_file=bool(e.get("is_file", False)),
                size_bytes=int(e.get("size_bytes", 0)),
                mode=int(e.get("mode", 0)),
            )
            for e in res.get("entries", [])
        ]

    async def upload_archive(
        self,
        dest_dir: str,
        tar_bytes: bytes,
        *,
        create_parents: bool = False,
        max_bytes: Optional[int] = None,
        wait_ms: Optional[int] = None,
    ) -> ArchiveTransferResult:
        params: List[Tuple[str, str]] = [("tenant", self._tenant), ("path", dest_dir)]
        if create_parents:
            params.append(("create_parents", "true"))
        if max_bytes is not None:
            params.append(("max_bytes", str(max_bytes)))
        if wait_ms is not None:
            params.append(("wait_ms", str(wait_ms)))
        res = await self._client.upload_bytes(
            "PUT",
            f"/v1/sandboxes/{quote(self._sandbox_id, safe='')}/archive?{_build_query(params)}",
            tar_bytes,
            content_type="application/x-tar",
        )
        return ArchiveTransferResult(
            total_bytes=int(res.get("total_bytes", 0)),
            entries=int(res.get("entries", 0)),
        )

    async def download_archive(
        self,
        remote_path: str,
        *,
        max_bytes: Optional[int] = None,
        wait_ms: Optional[int] = None,
    ) -> bytes:
        params: List[Tuple[str, str]] = [("tenant", self._tenant), ("path", remote_path)]
        if max_bytes is not None:
            params.append(("max_bytes", str(max_bytes)))
        if wait_ms is not None:
            params.append(("wait_ms", str(wait_ms)))
        return await self._client.request_bytes(
            "GET",
            f"/v1/sandboxes/{quote(self._sandbox_id, safe='')}/archive?{_build_query(params)}",
            accept="application/x-tar",
        )


class _AsyncEdgeFsDriver:
    fallback_on_unsupported = False

    def __init__(self, client: AsyncMaboxClient, sandbox_id: str) -> None:
        self._client = client
        self._sandbox_id = sandbox_id

    async def read_file(self, path: str, max_bytes: Optional[int] = None) -> bytes:
        payload: Dict[str, Any] = {"path": path}
        if max_bytes is not None:
            payload["max_bytes"] = max_bytes
        res = await self._client.edge_request(
            "POST", f"/_mabox/agent/{quote(self._sandbox_id, safe='')}/fs/read", payload
        )
        if "data_base64" in res:
            return base64.b64decode(res["data_base64"])
        return bytes(res.get("data", []))

    async def write_file(
        self, path: str, data: bytes, *, create_parents: bool = False, mode: Optional[int] = None
    ) -> None:
        payload: Dict[str, Any] = {
            "path": path,
            "data_base64": base64.b64encode(data).decode("ascii"),
            "create_parents": create_parents,
        }
        if mode is not None:
            payload["mode"] = mode
        await self._client.edge_request(
            "POST", f"/_mabox/agent/{quote(self._sandbox_id, safe='')}/fs/write", payload
        )

    async def stat(self, path: str) -> PathStat:
        res = await self._client.edge_request(
            "POST", f"/_mabox/agent/{quote(self._sandbox_id, safe='')}/fs/stat", {"path": path}
        )
        return PathStat(
            exists=bool(res.get("exists", False)),
            is_dir=bool(res.get("is_dir", False)),
            is_file=bool(res.get("is_file", False)),
            size_bytes=int(res.get("size_bytes", 0)),
            mode=int(res.get("mode", 0)),
        )

    async def list_dir(self, path: str) -> List[DirEntry]:
        res = await self._client.edge_request(
            "POST", f"/_mabox/agent/{quote(self._sandbox_id, safe='')}/fs/list", {"path": path}
        )
        return [
            DirEntry(
                name=str(e["name"]),
                is_dir=bool(e.get("is_dir", False)),
                is_file=bool(e.get("is_file", False)),
                size_bytes=int(e.get("size_bytes", 0)),
                mode=int(e.get("mode", 0)),
            )
            for e in res.get("entries", [])
        ]

    async def upload_archive(
        self,
        dest_dir: str,
        tar_bytes: bytes,
        *,
        create_parents: bool = False,
        max_bytes: Optional[int] = None,
        wait_ms: Optional[int] = None,
    ) -> ArchiveTransferResult:
        if not self._client.edge_endpoint:
            raise MaboxError("edge_endpoint is not configured")
        params: List[Tuple[str, str]] = [("path", dest_dir)]
        if create_parents:
            params.append(("create_parents", "true"))
        if max_bytes is not None:
            params.append(("max_bytes", str(max_bytes)))
        raw = await async_request_bytes(
            self._client.edge_endpoint,
            "PUT",
            f"/_mabox/agent/{quote(self._sandbox_id, safe='')}/archive?{_build_query(params)}",
            headers=self._client._edge_headers({"content-type": "application/x-tar"}),
            body=tar_bytes,
            timeout=120.0,
            ssl_context=self._client.ssl_context,
        )
        res = json.loads(raw.decode("utf-8")) if raw.strip() else {}
        return ArchiveTransferResult(
            total_bytes=int(res.get("total_bytes", 0)),
            entries=int(res.get("entries", 0)),
        )

    async def download_archive(
        self,
        remote_path: str,
        *,
        max_bytes: Optional[int] = None,
        wait_ms: Optional[int] = None,
    ) -> bytes:
        if not self._client.edge_endpoint:
            raise MaboxError("edge_endpoint is not configured")
        params: List[Tuple[str, str]] = [("path", remote_path)]
        if max_bytes is not None:
            params.append(("max_bytes", str(max_bytes)))
        return await async_request_bytes(
            self._client.edge_endpoint,
            "GET",
            f"/_mabox/agent/{quote(self._sandbox_id, safe='')}/archive?{_build_query(params)}",
            headers=self._client._edge_headers({"accept": "application/x-tar"}),
            timeout=120.0,
            ssl_context=self._client.ssl_context,
        )


class _AsyncControlExecDriver:
    def __init__(
        self,
        sandbox: AsyncSandbox,
        program: str,
        args: List[str],
        *,
        cwd: Optional[str] = None,
        env: Optional[Mapping[str, str]] = None,
        timeout_ms: Optional[int] = None,
        wait_ms: Optional[int] = None,
        stream: bool = False,
        idempotency_key: Optional[str] = None,
    ) -> None:
        self._sandbox = sandbox
        self._program = program
        self._args = args
        self._cwd = cwd
        self._env = dict(env) if env else {}
        self._timeout_ms = timeout_ms
        self._wait_ms = wait_ms
        self._stream = stream
        self._idempotency_key = idempotency_key or _random_id("exec")

    async def start(self, prefer_stream: bool = False) -> Tuple[str, Optional[ExecResult]]:
        effective_wait = (
            0
            if (self._stream or prefer_stream)
            else (
                self._wait_ms
                if self._wait_ms is not None
                else self._sandbox.client.default_wait_ms
            )
        )
        payload: Dict[str, Any] = {
            "tenant": self._sandbox.tenant,
            "sandbox": self._sandbox.id,
            "expected_revision": self._sandbox.record["revision"],
            "idempotency_key": self._idempotency_key,
            "request_id": _now_unix_ms() & 0x7FFF_FFFF,
            "program": self._program,
            "args": self._args,
            "wait_ms": effective_wait,
        }
        if self._cwd is not None:
            payload["cwd"] = self._cwd
        if self._env:
            payload["env"] = self._env
        if self._timeout_ms is not None:
            payload["timeout_ms"] = self._timeout_ms

        res = await self._sandbox.client.request("POST", "/v1/exec", payload)
        if "sandbox" in res:
            self._sandbox._record = res["sandbox"]
        op_id = str(res["operation_id"])
        phase = res.get("phase")
        if phase == "Succeeded" and res.get("result") is not None:
            r = res["result"]
            return op_id, ExecResult(
                operation_id=op_id,
                stdout=bytes(r.get("stdout", [])),
                stderr=bytes(r.get("stderr", [])),
                exit_code=int(r.get("exit_code", 0)),
                attestation=r.get("attestation"),
            )
        if phase == "Failed":
            raise MaboxError(str(res.get("error") or f"exec operation {op_id} failed"))
        return op_id, None

    def stream(self, operation_id: str) -> AsyncIterator[Dict[str, Any]]:
        wait_ms = self._wait_ms if self._wait_ms is not None else self._sandbox.client.default_wait_ms
        return self._sandbox.client.stream_ndjson(
            f"/v1/exec/{quote(operation_id, safe='')}/stream?wait_ms={wait_ms}"
        )

    async def await_result(self, operation_id: str) -> ExecResult:
        budget = max(self._timeout_ms or 60_000, self._sandbox.client.default_wait_ms)
        deadline = time.monotonic() + (budget / 1000.0)
        while True:
            remaining = max(0, int((deadline - time.monotonic()) * 1000))
            wait_ms = min(remaining, self._sandbox.client.default_wait_ms)
            res = await self._sandbox.client.request(
                "GET", f"/v1/exec/{quote(operation_id, safe='')}?wait_ms={wait_ms}"
            )
            phase = res.get("operation", {}).get("phase") or res.get("phase")
            if phase == "Succeeded" and res.get("result") is not None:
                r = res["result"]
                return ExecResult(
                    operation_id=operation_id,
                    stdout=bytes(r.get("stdout", [])),
                    stderr=bytes(r.get("stderr", [])),
                    exit_code=int(r.get("exit_code", 0)),
                    attestation=r.get("attestation"),
                )
            if phase == "Failed":
                err = res.get("operation", {}).get("error") or res.get("error")
                raise MaboxError(str(err or f"exec {operation_id} failed"))
            if time.monotonic() >= deadline:
                raise MaboxError(f"timed out waiting for exec {operation_id}")
            await asyncio.sleep(0.025)

    async def signal(
        self, operation_id: str, signal: str, wait_ms: Optional[int] = None
    ) -> ExecSignalResult:
        return await self._sandbox.client.signal_exec(operation_id, signal, wait_ms=wait_ms)


class _AsyncEdgeExecDriver:
    def __init__(
        self,
        sandbox: AsyncSandbox,
        program: str,
        args: List[str],
        *,
        cwd: Optional[str] = None,
        env: Optional[Mapping[str, str]] = None,
        timeout_ms: Optional[int] = None,
    ) -> None:
        self._sandbox = sandbox
        self._program = program
        self._args = args
        self._cwd = cwd
        self._env = dict(env) if env else {}
        self._timeout_ms = timeout_ms
        self._request_id = _now_unix_ms() & 0x7FFF_FFFF

    async def start(self, prefer_stream: bool = False) -> Tuple[str, Optional[ExecResult]]:
        return f"edge-{self._request_id}", None

    def stream(self, operation_id: str) -> AsyncIterator[Dict[str, Any]]:
        payload: Dict[str, Any] = {
            "request_id": self._request_id,
            "program": self._program,
            "args": self._args,
        }
        if self._cwd is not None:
            payload["cwd"] = self._cwd
        if self._env:
            payload["env"] = self._env
        if self._timeout_ms is not None:
            payload["timeout_ms"] = self._timeout_ms
        return self._sandbox.client.stream_ndjson(
            f"/_mabox/agent/{quote(self._sandbox.id, safe='')}/exec/stream",
            method="POST",
            payload=payload,
            use_edge=True,
        )

    async def await_result(self, operation_id: str) -> ExecResult:
        raise MaboxError(f"edge stream unavailable for {operation_id}")

    async def signal(
        self, operation_id: str, signal: str, wait_ms: Optional[int] = None
    ) -> ExecSignalResult:
        res = await self._sandbox.client.edge_request(
            "POST",
            f"/_mabox/agent/{quote(self._sandbox.id, safe='')}/exec/signal",
            {"request_id": self._request_id, "signal": signal},
        )
        return ExecSignalResult.from_wire(res)


class AsyncCheckpoint:
    """Asyncio handle to a committed point-in-time VM checkpoint."""

    def __init__(self, sandbox: AsyncSandbox, checkpoint_id: str) -> None:
        self.sandbox = sandbox
        self.id = checkpoint_id

    @property
    def sandbox_id(self) -> str:
        return self.sandbox.id

    async def fork(
        self,
        *,
        sandbox_id: Optional[str] = None,
        node_id: Optional[str] = None,
        tenant: Optional[str] = None,
        policy_override: Optional[Mapping[str, Any]] = None,
        restore_mode: Optional[str] = None,
        vcpu_count: Optional[int] = None,
        memory_mib: Optional[int] = None,
        disk_size_mib: Optional[int] = None,
        ready_timeout_ms: int = 30_000,
    ) -> AsyncSandbox:
        return await self.sandbox.fork(
            sandbox_id=sandbox_id,
            checkpoint_id=self.id,
            node_id=node_id,
            tenant=tenant,
            policy_override=policy_override,
            restore_mode=restore_mode,
            vcpu_count=vcpu_count,
            memory_mib=memory_mib,
            disk_size_mib=disk_size_mib,
            ready_timeout_ms=ready_timeout_ms,
        )

    async def restore(
        self,
        *,
        node_id: Optional[str] = None,
        restore_mode: Optional[str] = None,
        vcpu_count: Optional[int] = None,
        memory_mib: Optional[int] = None,
        disk_size_mib: Optional[int] = None,
        timeout_ms: int = 30_000,
    ) -> Dict[str, Any]:
        return await self.sandbox.restore(
            self.id,
            node_id=node_id,
            restore_mode=restore_mode,
            vcpu_count=vcpu_count,
            memory_mib=memory_mib,
            disk_size_mib=disk_size_mib,
            timeout_ms=timeout_ms,
        )

    async def delete(self, *, wait_ms: Optional[int] = None) -> Dict[str, Any]:
        return await self.sandbox.client.delete_checkpoint(
            self.sandbox.id, self.id, tenant=self.sandbox.tenant, wait_ms=wait_ms
        )


class AsyncSandbox:
    """Asyncio handle to a running or paused mabox microVM sandbox.

    Supports deterministic cleanup via `async with await AsyncSandbox.create(...) as sb:`.
    """

    def __init__(self, client: AsyncMaboxClient, record: Dict[str, Any]) -> None:
        self.client = client
        self._record = record
        direct_fs: Any = (
            _AsyncEdgeFsDriver(client, self.id)
            if client.edge_endpoint
            else _AsyncControlFsDriver(client, self.tenant, self.id)
        )
        self.fs = AsyncSandboxFS(self.exec, direct_fs)

    @property
    def id(self) -> str:
        return str(self._record["sandbox"])

    @property
    def tenant(self) -> str:
        return str(self._record["tenant"])

    @property
    def record(self) -> Dict[str, Any]:
        return self._record

    @property
    def policy(self) -> Dict[str, Any]:
        return dict(self._record.get("policy") or {})

    @classmethod
    def from_record(cls, client: AsyncMaboxClient, record: Dict[str, Any]) -> AsyncSandbox:
        return cls(client, record)

    @classmethod
    async def create(
        cls,
        *,
        endpoint: Optional[str] = None,
        token: Optional[str] = None,
        edge_endpoint: Optional[str] = None,
        edge_token: Optional[str] = None,
        tenant: Optional[str] = None,
        default_wait_ms: int = 15_000,
        sandbox_id: Optional[str] = None,
        node_id: Optional[str] = None,
        pool: Optional[str] = None,
        template: Optional[str] = None,
        image_ref: str = "/rootfs.ext4",
        profile: Optional[str] = None,
        harness: Optional[str] = None,
        vcpu_count: int = 1,
        memory_mib: int = 256,
        disk_size_mib: Optional[int] = None,
        ephemeral: Optional[bool] = None,
        checkpoint_durability: Optional[str] = None,
        restore_mode: Optional[str] = None,
        disruption: Optional[str] = None,
        affinity_key: Optional[str] = None,
        hard_ttl_ms: Optional[int] = None,
        lease_ttl_ms: Optional[int] = None,
        renewal_window_ms: int = 30_000,
        autopause: Optional[Mapping[str, Any]] = None,
        network: Optional[Mapping[str, Any]] = None,
        secrets: Optional[Mapping[str, SecretConfig]] = None,
        mounts: Optional[Mapping[str, MountConfig]] = None,
        labels: Optional[Mapping[str, str]] = None,
        isolation: Optional[Union[IsolationRequirement, Mapping[str, Any]]] = None,
        cpu_millicores: Optional[int] = None,
        gpu_count: Optional[int] = None,
        lazy_compute: Optional[bool] = None,
        dormant_idle_ms: Optional[int] = None,
        ready_timeout_ms: int = 30_000,
        queue_if_unavailable: bool = False,
    ) -> AsyncSandbox:
        client = AsyncMaboxClient(
            endpoint=endpoint,
            token=token,
            edge_endpoint=edge_endpoint,
            edge_token=edge_token,
            tenant=tenant,
            default_wait_ms=default_wait_ms,
        )
        sb_id = sandbox_id or _random_id("sb")
        target_node = (
            (node_id or "auto")
            if (queue_if_unavailable or pool)
            else (node_id or await client.select_healthy_node(vcpu_count, memory_mib))
        )
        policy = build_policy_wire(
            profile=profile,
            harness=harness,
            pool=pool,
            disk_size_mib=disk_size_mib,
            ephemeral=ephemeral,
            checkpoint_durability=checkpoint_durability,
            restore_mode=restore_mode,
            disruption=disruption,
            affinity_key=affinity_key,
            network=network,
            secrets=secrets,
            mounts=mounts,
            autopause=autopause,
            labels=labels,
            isolation=isolation,
            cpu_millicores=cpu_millicores,
            gpu_count=gpu_count,
            lazy_compute=lazy_compute,
            dormant_idle_ms=dormant_idle_ms,
        )
        spec: Dict[str, Any] = {
            "image_ref": image_ref,
            "vcpu_count": vcpu_count,
            "memory_mib": memory_mib,
            "renewal_window_ms": renewal_window_ms,
        }
        if disk_size_mib is not None:
            spec["disk_size_mib"] = disk_size_mib
        if hard_ttl_ms is not None:
            spec["hard_ttl_ms"] = hard_ttl_ms
        if lease_ttl_ms is not None:
            spec["lease_ttl_ms"] = lease_ttl_ms

        create_payload: Dict[str, Any] = {
            "op": "create",
            "tenant": client.tenant,
            "sandbox": sb_id,
            "spec": spec,
            "policy": policy,
            "idempotency_key": _random_id("create"),
            "now_unix_ms": _now_unix_ms(),
        }
        if template:
            create_payload["template"] = template
        if profile:
            create_payload["profile"] = profile
        if pool:
            create_payload["pool"] = pool
        if labels:
            create_payload["labels"] = dict(labels)

        created = await client.command(create_payload)
        assign_payload: Dict[str, Any] = {
            "op": "assign",
            "tenant": client.tenant,
            "sandbox": sb_id,
            "node_id": target_node,
            "expected_revision": created["sandbox"]["revision"],
            "idempotency_key": _random_id("assign"),
        }
        if queue_if_unavailable:
            assign_payload["queue_if_unavailable"] = True
        assigned = await client.command(assign_payload)
        if not assigned.get("queued"):
            op_res = await client.wait_for_operation(assigned["operation_id"], ready_timeout_ms)
            if op_res.get("phase") == "Failed":
                raise MaboxError(str(op_res.get("error") or f"assign failed for {sb_id}"))
        target_observed = "Dormant" if lazy_compute else "Running"
        running = await client.wait_for_observed_state(
            client.tenant, sb_id, target_observed, ready_timeout_ms
        )
        return cls(client, running)

    async def refresh(self) -> Dict[str, Any]:
        self._record = await self.client.command(
            {"op": "get", "tenant": self.tenant, "sandbox": self.id}
        )
        return self._record

    async def promote(
        self,
        *,
        service_id: str,
        mode: str = "isolate",
        revision_id: Optional[str] = None,
        canary_percent: Optional[int] = None,
        manifest_path: Optional[str] = None,
        workdir: Optional[str] = None,
        port: Optional[int] = None,
        domains: Optional[Sequence[str]] = None,
        pool: Optional[str] = None,
        auth_mode: Optional[str] = None,
        min_isolation: Optional[str] = None,
        policy: Optional[Mapping[str, Any]] = None,
        scaling: Optional[Mapping[str, Any]] = None,
        checkpoint_id: Optional[str] = None,
        smoke_timeout_ms: Optional[int] = None,
        require_live_smoke: bool = False,
        wait_ms: Optional[int] = None,
    ) -> Dict[str, Any]:
        return await self.client.promote_sandbox(
            self.id,
            service_id=service_id,
            mode=mode,
            revision_id=revision_id,
            canary_percent=canary_percent,
            manifest_path=manifest_path,
            workdir=workdir,
            port=port,
            domains=domains,
            pool=pool,
            auth_mode=auth_mode,
            min_isolation=min_isolation,
            policy=policy,
            scaling=scaling,
            checkpoint_id=checkpoint_id,
            smoke_timeout_ms=smoke_timeout_ms,
            require_live_smoke=require_live_smoke,
            wait_ms=wait_ms,
            tenant=self.tenant,
        )

    def exec(
        self,
        command: ExecCommand,
        *,
        cwd: Optional[str] = None,
        env: Optional[Mapping[str, str]] = None,
        timeout_ms: Optional[int] = None,
        wait_ms: Optional[int] = None,
        stream: bool = False,
        idempotency_key: Optional[str] = None,
    ) -> AsyncExecProcess:
        program, args = normalize_command(command)
        if self.client.edge_endpoint:
            driver: Any = _AsyncEdgeExecDriver(
                self, program, args, cwd=cwd, env=env, timeout_ms=timeout_ms
            )
        else:
            driver = _AsyncControlExecDriver(
                self,
                program,
                args,
                cwd=cwd,
                env=env,
                timeout_ms=timeout_ms,
                wait_ms=wait_ms,
                stream=stream,
                idempotency_key=idempotency_key,
            )
        return AsyncExecProcess(driver)

    async def signal_exec(
        self,
        operation_id: str,
        signal: str = "SIGTERM",
        *,
        wait_ms: Optional[int] = None,
    ) -> ExecSignalResult:
        return await self.client.signal_exec(operation_id, signal, wait_ms=wait_ms)

    async def pause(
        self, checkpoint_id: Optional[str] = None, *, timeout_ms: int = 30_000
    ) -> AsyncCheckpoint:
        cp_id = checkpoint_id or _random_id("cp")
        res = await self.client.command(
            {
                "op": "pause",
                "tenant": self.tenant,
                "sandbox": self.id,
                "checkpoint_id": cp_id,
                "expected_revision": self._record["revision"],
                "idempotency_key": _random_id("pause"),
            }
        )
        op_res = await self.client.wait_for_operation(res["operation_id"], timeout_ms)
        if op_res.get("phase") == "Failed":
            raise MaboxError(str(op_res.get("error") or f"pause failed for {self.id}"))
        self._record = await self.client.wait_for_observed_state(
            self.tenant, self.id, "Paused", timeout_ms
        )
        return AsyncCheckpoint(self, cp_id)

    async def resume(self, *, timeout_ms: int = 30_000) -> Dict[str, Any]:
        res = await self.client.command(
            {
                "op": "resume",
                "tenant": self.tenant,
                "sandbox": self.id,
                "expected_revision": self._record["revision"],
                "idempotency_key": _random_id("resume"),
            }
        )
        op_res = await self.client.wait_for_operation(res["operation_id"], timeout_ms)
        if op_res.get("phase") == "Failed":
            raise MaboxError(str(op_res.get("error") or f"resume failed for {self.id}"))
        self._record = await self.client.wait_for_observed_state(
            self.tenant, self.id, "Running", timeout_ms
        )
        return self._record

    async def restore(
        self,
        checkpoint_id: Optional[str] = None,
        *,
        node_id: Optional[str] = None,
        restore_mode: Optional[str] = None,
        vcpu_count: Optional[int] = None,
        memory_mib: Optional[int] = None,
        disk_size_mib: Optional[int] = None,
        policy_override: Optional[Mapping[str, Any]] = None,
        timeout_ms: int = 30_000,
    ) -> Dict[str, Any]:
        resizing = (
            vcpu_count is not None
            or memory_mib is not None
            or disk_size_mib is not None
            or policy_override is not None
        )
        target_node = (
            node_id
            or (
                "auto"
                if (restore_mode in ("disk", "auto") or resizing)
                else (self._record.get("assigned_node") or "auto")
            )
        )
        payload: Dict[str, Any] = {
            "op": "restore",
            "tenant": self.tenant,
            "sandbox": self.id,
            "node_id": target_node,
            "expected_revision": self._record["revision"],
            "idempotency_key": _random_id("restore"),
        }
        if checkpoint_id:
            payload["checkpoint_id"] = checkpoint_id
        if restore_mode:
            payload["restore_mode"] = restore_mode
        if vcpu_count is not None:
            payload["vcpu_count"] = int(vcpu_count)
        if memory_mib is not None:
            payload["memory_mib"] = int(memory_mib)
        if disk_size_mib is not None:
            payload["disk_size_mib"] = int(disk_size_mib)
        if policy_override is not None:
            payload["policy_override"] = dict(policy_override)
        res = await self.client.command(payload)
        op_res = await self.client.wait_for_operation(res["operation_id"], timeout_ms)
        if op_res.get("phase") == "Failed":
            raise MaboxError(str(op_res.get("error") or f"restore failed for {self.id}"))
        self._record = await self.client.wait_for_observed_state(
            self.tenant, self.id, "Running", timeout_ms
        )
        return self._record

    async def checkpoint(
        self, checkpoint_id: Optional[str] = None, *, timeout_ms: int = 30_000
    ) -> AsyncCheckpoint:
        cp = await self.pause(checkpoint_id, timeout_ms=timeout_ms)
        await self.resume(timeout_ms=timeout_ms)
        return cp

    async def get_attestation_public_keys(
        self, *, node_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """Fetches active and rotated Ed25519 attestation public keys (`GET /v1/attestations/public-keys`)."""
        qs = f"?node_id={quote(node_id, safe='')}" if node_id else ""
        return await self.request("GET", f"/v1/attestations/public-keys{qs}")

    async def list_checkpoints(self) -> List[Dict[str, Any]]:
        return await self.client.list_checkpoints(tenant=self.tenant, sandbox=self.id)

    async def get_checkpoint(self, checkpoint_id: str) -> Dict[str, Any]:
        return await self.client.get_checkpoint(self.id, checkpoint_id, tenant=self.tenant)

    async def fork(
        self,
        *,
        sandbox_id: Optional[str] = None,
        checkpoint_id: Optional[str] = None,
        node_id: Optional[str] = None,
        tenant: Optional[str] = None,
        policy_override: Optional[Mapping[str, Any]] = None,
        restore_mode: Optional[str] = None,
        vcpu_count: Optional[int] = None,
        memory_mib: Optional[int] = None,
        disk_size_mib: Optional[int] = None,
        live: Optional[bool] = None,
        ready_timeout_ms: int = 30_000,
    ) -> AsyncSandbox:
        """Async 1-step live fork directly on a running sandbox (or from `checkpoint_id`)."""
        if checkpoint_id is None or live is True:
            children = await self.fork_many(
                1,
                sandbox_id=sandbox_id,
                checkpoint_id=checkpoint_id,
                node_id=node_id,
                tenant=tenant,
                policy_override=policy_override,
                restore_mode=restore_mode,
                vcpu_count=vcpu_count,
                memory_mib=memory_mib,
                disk_size_mib=disk_size_mib,
                live=live,
                ready_timeout_ms=ready_timeout_ms,
            )
            return children[0]
        child_id = sandbox_id or _random_id("sb-fork")
        child_tenant = tenant or self.tenant
        fork_payload: Dict[str, Any] = {
            "op": "fork",
            "source_tenant": self.tenant,
            "source_sandbox": self.id,
            "child_tenant": child_tenant,
            "child_sandbox": child_id,
            "expected_revision": self._record["revision"],
            "idempotency_key": _random_id("fork"),
            "now_unix_ms": _now_unix_ms(),
            "checkpoint_id": checkpoint_id,
        }
        if restore_mode:
            fork_payload["restore_mode"] = restore_mode
        if vcpu_count is not None:
            fork_payload["vcpu_count"] = int(vcpu_count)
        if memory_mib is not None:
            fork_payload["memory_mib"] = int(memory_mib)
        if disk_size_mib is not None:
            fork_payload["disk_size_mib"] = int(disk_size_mib)
        if policy_override:
            fork_payload["policy_override"] = (
                build_policy_wire(**policy_override)
                if any(
                    k in policy_override
                    for k in ("disk_size_mib", "secrets", "mounts", "labels", "restore_mode")
                )
                else dict(policy_override)
            )
        forked = await self.client.command(fork_payload)
        resizing = (
            vcpu_count is not None
            or memory_mib is not None
            or disk_size_mib is not None
        )
        target_node = (
            node_id
            or (
                "auto"
                if (restore_mode in ("disk", "auto") or resizing)
                else (
                    self._record.get("assigned_node")
                    or await self.client.select_healthy_node()
                )
            )
        )
        assigned = await self.client.command(
            {
                "op": "assign",
                "tenant": child_tenant,
                "sandbox": child_id,
                "node_id": target_node,
                "expected_revision": forked["sandbox"]["revision"],
                "idempotency_key": _random_id("assign"),
            }
        )
        op_res = await self.client.wait_for_operation(assigned["operation_id"], ready_timeout_ms)
        if op_res.get("phase") == "Failed":
            raise MaboxError(str(op_res.get("error") or f"fork assign failed for {child_id}"))
        running = await self.client.wait_for_observed_state(
            child_tenant, child_id, "Running", ready_timeout_ms
        )
        return AsyncSandbox(self.client, running)

    async def fork_many(
        self,
        count: int,
        *,
        sandbox_id: Optional[str] = None,
        checkpoint_id: Optional[str] = None,
        node_id: Optional[str] = None,
        tenant: Optional[str] = None,
        policy_override: Optional[Mapping[str, Any]] = None,
        restore_mode: Optional[str] = None,
        vcpu_count: Optional[int] = None,
        memory_mib: Optional[int] = None,
        disk_size_mib: Optional[int] = None,
        live: Optional[bool] = None,
        ready_timeout_ms: int = 30_000,
    ) -> List[AsyncSandbox]:
        """Atomically live-forks `count` independent async CoW sandboxes in 1 call."""
        if count < 1:
            raise ValueError("count must be >= 1")
        child_tenant = tenant or self.tenant
        body: Dict[str, Any] = {
            "tenant": self.tenant,
            "child_tenant": child_tenant,
            "count": int(count),
            "idempotency_key": _random_id("fork"),
            "now_unix_ms": _now_unix_ms(),
            "assign": True,
            "wait_ms": int(ready_timeout_ms),
        }
        if sandbox_id:
            body["child_sandbox"] = sandbox_id
        if checkpoint_id:
            body["checkpoint_id"] = checkpoint_id
        if node_id:
            body["node_id"] = node_id
        if live is not None:
            body["live"] = bool(live)
        if restore_mode:
            body["restore_mode"] = restore_mode
        if vcpu_count is not None:
            body["vcpu_count"] = int(vcpu_count)
        if memory_mib is not None:
            body["memory_mib"] = int(memory_mib)
        if disk_size_mib is not None:
            body["disk_size_mib"] = int(disk_size_mib)
        if policy_override:
            body["policy_override"] = (
                build_policy_wire(**policy_override)
                if any(
                    k in policy_override
                    for k in ("disk_size_mib", "secrets", "mounts", "labels", "restore_mode")
                )
                else dict(policy_override)
            )
        resp = await self.client.request(
            "POST",
            f"/v1/sandboxes/{quote(self.id, safe='')}/fork?tenant={quote(self.tenant, safe='')}",
            body,
        )
        records = resp.get("sandboxes") or ([resp["sandbox"]] if "sandbox" in resp else [])
        out: List[AsyncSandbox] = []
        for rec in records:
            if rec.get("observed") != "Running":
                rec = await self.client.wait_for_observed_state(
                    rec.get("tenant", child_tenant),
                    rec["sandbox"],
                    "Running",
                    ready_timeout_ms,
                )
            out.append(AsyncSandbox(self.client, rec))
        return out

    @asynccontextmanager
    async def transaction(
        self, *, savepoint_id: Optional[str] = None
    ) -> AsyncIterator[AsyncCheckpoint]:
        """Async savepoint context manager that automatically restores on exception."""
        savepoint = await self.checkpoint(savepoint_id or _random_id("tx"))
        try:
            yield savepoint
        except BaseException:
            await self.restore(savepoint.id)
            raise

    async def renew_lease(self, extension_ms: int) -> Dict[str, Any]:
        res = await self.client.command(
            {
                "op": "renew_lease",
                "tenant": self.tenant,
                "sandbox": self.id,
                "extension_ms": extension_ms,
                "expected_revision": self._record["revision"],
                "idempotency_key": _random_id("renew"),
                "now_unix_ms": _now_unix_ms(),
            }
        )
        self._record = res["sandbox"]
        return self._record

    async def destroy(self, *, timeout_ms: int = 30_000) -> Dict[str, Any]:
        if self._record.get("observed") == "Stopped":
            return self._record
        res = await self.client.command(
            {
                "op": "destroy",
                "tenant": self.tenant,
                "sandbox": self.id,
                "expected_revision": self._record["revision"],
                "idempotency_key": _random_id("destroy"),
            }
        )
        op_res = await self.client.wait_for_operation(res["operation_id"], timeout_ms)
        if op_res.get("phase") == "Failed":
            raise MaboxError(str(op_res.get("error") or f"destroy failed for {self.id}"))
        self._record = await self.client.wait_for_observed_state(
            self.tenant, self.id, "Stopped", timeout_ms
        )
        return self._record

    async def audit(self) -> List[Dict[str, Any]]:
        return [
            e
            for e in await self.client.audit_events()
            if e.get("tenant") == self.tenant and e.get("sandbox") == self.id
        ]

    async def get_preview_url(
        self,
        port: int,
        *,
        path: Optional[str] = None,
        ttl_secs: Optional[int] = None,
        scheme: Optional[str] = None,
    ) -> Dict[str, Any]:
        return await self.client.create_preview_url(
            self.id, port, path=path, ttl_secs=ttl_secs, scheme=scheme, tenant=self.tenant
        )

    async def get_vnc_url(
        self,
        *,
        port: int = 6080,
        path: str = "/vnc.html",
        ttl_secs: Optional[int] = None,
    ) -> Dict[str, Any]:
        return await self.get_preview_url(port, path=path, ttl_secs=ttl_secs)

    def get_pty_url(
        self,
        *,
        program: Optional[str] = None,
        args: Optional[List[str]] = None,
        cwd: Optional[str] = None,
        mode: Optional[str] = None,
    ) -> str:
        return _build_pty_url(
            self.client.edge_endpoint,
            self.id,
            program=program,
            args=args,
            cwd=cwd,
            mode=mode,
        )

    def get_stdio_url(
        self,
        *,
        program: str,
        args: Optional[List[str]] = None,
        cwd: Optional[str] = None,
        env: Optional[Mapping[str, str]] = None,
    ) -> str:
        return _build_stdio_url(
            self.client.edge_endpoint,
            self.id,
            program=program,
            args=args,
            cwd=cwd,
            env=env,
        )

    def as_tools(self) -> List[AgentTool]:
        return build_async_tools(self)

    async def __aenter__(self) -> AsyncSandbox:
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.destroy()
