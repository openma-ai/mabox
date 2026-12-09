"""Sync and asyncio Serverless Services clients (ADR-014 `/v1/services*`)."""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional, Sequence, Union
from urllib.parse import quote, urlencode

from .policy import IsolationRequirement


def _serialize_isolation(
    isolation: Optional[Union[IsolationRequirement, Mapping[str, Any]]],
) -> Optional[Dict[str, Any]]:
    if isolation is None:
        return None
    if isinstance(isolation, IsolationRequirement):
        return isolation.to_wire()
    return dict(isolation)


def _serialize_revision(revision: Mapping[str, Any]) -> Dict[str, Any]:
    out = dict(revision)
    if "revisionId" in out and "revision_id" not in out:
        out["revision_id"] = out.pop("revisionId")
    if "templateId" in out and "template_id" not in out:
        out["template_id"] = out.pop("templateId")
    if "vcpuCount" in out and "vcpu_count" not in out:
        out["vcpu_count"] = out.pop("vcpuCount")
    if "memoryMib" in out and "memory_mib" not in out:
        out["memory_mib"] = out.pop("memoryMib")
    if "imageRef" in out and "image_ref" not in out:
        out["image_ref"] = out.pop("imageRef")
    return out


class ServicesClient:
    """Synchronous client for ADR-014 Serverless Services."""

    def __init__(self, client: Any) -> None:
        self._client = client

    def deploy(
        self,
        service_id: str,
        *,
        tenant: Optional[str] = None,
        pool: Optional[str] = None,
        domains: Optional[Sequence[str]] = None,
        traffic: Optional[Sequence[Mapping[str, Any]]] = None,
        auth_mode: Optional[str] = None,
        default_isolation: Optional[Union[IsolationRequirement, Mapping[str, Any]]] = None,
        revision: Optional[Mapping[str, Any]] = None,
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = {
            "tenant": tenant or self._client.tenant,
            "service_id": service_id,
        }
        if pool:
            body["pool"] = pool
        if domains is not None:
            body["domains"] = list(domains)
        if traffic is not None:
            body["traffic"] = [dict(t) for t in traffic]
        if auth_mode:
            body["auth_mode"] = auth_mode
        iso = _serialize_isolation(default_isolation)
        if iso is not None:
            body["default_isolation"] = iso
        if revision is not None:
            body["revision"] = _serialize_revision(revision)
        return self._client.request("POST", "/v1/services", body)

    def list(self, *, tenant: Optional[str] = None) -> List[Dict[str, Any]]:
        resolved_tenant = tenant or self._client.tenant
        qs = f"?{urlencode({'tenant': resolved_tenant})}" if resolved_tenant else ""
        res = self._client.request("GET", f"/v1/services{qs}")
        return list(res.get("services") or [])

    def get(self, service_id: str, *, tenant: Optional[str] = None) -> Dict[str, Any]:
        resolved_tenant = tenant or self._client.tenant
        qs = f"?{urlencode({'tenant': resolved_tenant})}" if resolved_tenant else ""
        return self._client.request("GET", f"/v1/services/{quote(service_id, safe='')}{qs}")

    def publish_revision(
        self,
        service_id: str,
        revision: Mapping[str, Any],
        *,
        tenant: Optional[str] = None,
    ) -> Dict[str, Any]:
        body = _serialize_revision(revision)
        body["tenant"] = tenant or self._client.tenant
        return self._client.request(
            "POST",
            f"/v1/services/{quote(service_id, safe='')}/revisions",
            body,
        )

    def set_traffic(
        self,
        service_id: str,
        targets: Sequence[Mapping[str, Any]],
        *,
        tenant: Optional[str] = None,
    ) -> Dict[str, Any]:
        return self._client.request(
            "POST",
            f"/v1/services/{quote(service_id, safe='')}/traffic",
            {
                "tenant": tenant or self._client.tenant,
                "traffic": [dict(t) for t in targets],
            },
        )

    def replicas(
        self,
        service_id: str,
        *,
        tenant: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        resolved_tenant = tenant or self._client.tenant
        qs = f"?{urlencode({'tenant': resolved_tenant})}" if resolved_tenant else ""
        res = self._client.request(
            "GET",
            f"/v1/services/{quote(service_id, safe='')}/replicas{qs}",
        )
        return list(res.get("replicas") or [])

    def upsert_replica(
        self,
        service_id: str,
        *,
        revision_id: str,
        sandbox_id: str,
        node_id: Optional[str] = None,
        isolation_class: Optional[str] = None,
        health_state: Optional[str] = None,
        tenant: Optional[str] = None,
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = {
            "tenant": tenant or self._client.tenant,
            "revision_id": revision_id,
            "sandbox_id": sandbox_id,
        }
        if node_id is not None:
            body["node_id"] = node_id
        if isolation_class is not None:
            body["isolation_class"] = isolation_class
        if health_state is not None:
            body["health_state"] = health_state
        return self._client.request(
            "POST",
            f"/v1/services/{quote(service_id, safe='')}/replicas",
            body,
        )

    def report_scale_demand(
        self,
        service_id: str,
        *,
        edge_id: str,
        revision_id: str,
        inflight: int = 0,
        queued: int = 0,
        observed_unix_ms: Optional[int] = None,
        tenant: Optional[str] = None,
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = {
            "tenant": tenant or self._client.tenant,
            "edge_id": edge_id,
            "revision_id": revision_id,
            "inflight": int(inflight),
            "queued": int(queued),
        }
        if observed_unix_ms is not None:
            body["observed_unix_ms"] = int(observed_unix_ms)
        return self._client.request(
            "POST",
            f"/v1/services/{quote(service_id, safe='')}/scale-demand",
            body,
        )

    def resolve_route(self, host: str) -> Dict[str, Any]:
        return self._client.request(
            "GET",
            f"/v1/ingress/service-route?{urlencode({'host': host})}",
        )

    def delete(self, service_id: str, *, tenant: Optional[str] = None) -> Dict[str, Any]:
        resolved_tenant = tenant or self._client.tenant
        qs = f"?{urlencode({'tenant': resolved_tenant})}" if resolved_tenant else ""
        return self._client.request("DELETE", f"/v1/services/{quote(service_id, safe='')}{qs}")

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
        body: Dict[str, Any] = {
            "tenant": tenant or self._client.tenant,
            "service_id": service_id,
            "mode": mode,
        }
        if revision_id is not None:
            body["revision_id"] = revision_id
        if canary_percent is not None:
            body["canary_percent"] = int(canary_percent)
        if manifest_path is not None:
            body["manifest_path"] = manifest_path
        if workdir is not None:
            body["workdir"] = workdir
        if port is not None:
            body["port"] = int(port)
        if domains is not None:
            body["domains"] = list(domains)
        if pool is not None:
            body["pool"] = pool
        if auth_mode is not None:
            body["auth_mode"] = auth_mode
        if min_isolation is not None:
            body["min_isolation"] = min_isolation
        if policy is not None:
            body["policy"] = dict(policy)
        if scaling is not None:
            body["scaling"] = dict(scaling)
        if checkpoint_id is not None:
            body["checkpoint_id"] = checkpoint_id
        if smoke_timeout_ms is not None:
            body["smoke_timeout_ms"] = int(smoke_timeout_ms)
        if require_live_smoke:
            body["require_live_smoke"] = True
        if wait_ms is not None:
            body["wait_ms"] = int(wait_ms)
        return self._client.request(
            "POST",
            f"/v1/sandboxes/{quote(sandbox_id, safe='')}/promote",
            body,
        )


class AsyncServicesClient:
    """Native `asyncio` client for ADR-014 Serverless Services."""

    def __init__(self, client: Any) -> None:
        self._client = client

    async def deploy(
        self,
        service_id: str,
        *,
        tenant: Optional[str] = None,
        pool: Optional[str] = None,
        domains: Optional[Sequence[str]] = None,
        traffic: Optional[Sequence[Mapping[str, Any]]] = None,
        auth_mode: Optional[str] = None,
        default_isolation: Optional[Union[IsolationRequirement, Mapping[str, Any]]] = None,
        revision: Optional[Mapping[str, Any]] = None,
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = {
            "tenant": tenant or self._client.tenant,
            "service_id": service_id,
        }
        if pool:
            body["pool"] = pool
        if domains is not None:
            body["domains"] = list(domains)
        if traffic is not None:
            body["traffic"] = [dict(t) for t in traffic]
        if auth_mode:
            body["auth_mode"] = auth_mode
        iso = _serialize_isolation(default_isolation)
        if iso is not None:
            body["default_isolation"] = iso
        if revision is not None:
            body["revision"] = _serialize_revision(revision)
        return await self._client.request("POST", "/v1/services", body)

    async def list(self, *, tenant: Optional[str] = None) -> List[Dict[str, Any]]:
        resolved_tenant = tenant or self._client.tenant
        qs = f"?{urlencode({'tenant': resolved_tenant})}" if resolved_tenant else ""
        res = await self._client.request("GET", f"/v1/services{qs}")
        return list(res.get("services") or [])

    async def get(self, service_id: str, *, tenant: Optional[str] = None) -> Dict[str, Any]:
        resolved_tenant = tenant or self._client.tenant
        qs = f"?{urlencode({'tenant': resolved_tenant})}" if resolved_tenant else ""
        return await self._client.request("GET", f"/v1/services/{quote(service_id, safe='')}{qs}")

    async def publish_revision(
        self,
        service_id: str,
        revision: Mapping[str, Any],
        *,
        tenant: Optional[str] = None,
    ) -> Dict[str, Any]:
        body = _serialize_revision(revision)
        body["tenant"] = tenant or self._client.tenant
        return await self._client.request(
            "POST",
            f"/v1/services/{quote(service_id, safe='')}/revisions",
            body,
        )

    async def set_traffic(
        self,
        service_id: str,
        targets: Sequence[Mapping[str, Any]],
        *,
        tenant: Optional[str] = None,
    ) -> Dict[str, Any]:
        return await self._client.request(
            "POST",
            f"/v1/services/{quote(service_id, safe='')}/traffic",
            {
                "tenant": tenant or self._client.tenant,
                "traffic": [dict(t) for t in targets],
            },
        )

    async def replicas(
        self,
        service_id: str,
        *,
        tenant: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        resolved_tenant = tenant or self._client.tenant
        qs = f"?{urlencode({'tenant': resolved_tenant})}" if resolved_tenant else ""
        res = await self._client.request(
            "GET",
            f"/v1/services/{quote(service_id, safe='')}/replicas{qs}",
        )
        return list(res.get("replicas") or [])

    async def upsert_replica(
        self,
        service_id: str,
        *,
        revision_id: str,
        sandbox_id: str,
        node_id: Optional[str] = None,
        isolation_class: Optional[str] = None,
        health_state: Optional[str] = None,
        tenant: Optional[str] = None,
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = {
            "tenant": tenant or self._client.tenant,
            "revision_id": revision_id,
            "sandbox_id": sandbox_id,
        }
        if node_id is not None:
            body["node_id"] = node_id
        if isolation_class is not None:
            body["isolation_class"] = isolation_class
        if health_state is not None:
            body["health_state"] = health_state
        return await self._client.request(
            "POST",
            f"/v1/services/{quote(service_id, safe='')}/replicas",
            body,
        )

    async def report_scale_demand(
        self,
        service_id: str,
        *,
        edge_id: str,
        revision_id: str,
        inflight: int = 0,
        queued: int = 0,
        observed_unix_ms: Optional[int] = None,
        tenant: Optional[str] = None,
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = {
            "tenant": tenant or self._client.tenant,
            "edge_id": edge_id,
            "revision_id": revision_id,
            "inflight": int(inflight),
            "queued": int(queued),
        }
        if observed_unix_ms is not None:
            body["observed_unix_ms"] = int(observed_unix_ms)
        return await self._client.request(
            "POST",
            f"/v1/services/{quote(service_id, safe='')}/scale-demand",
            body,
        )

    async def resolve_route(self, host: str) -> Dict[str, Any]:
        return await self._client.request(
            "GET",
            f"/v1/ingress/service-route?{urlencode({'host': host})}",
        )

    async def delete(self, service_id: str, *, tenant: Optional[str] = None) -> Dict[str, Any]:
        resolved_tenant = tenant or self._client.tenant
        qs = f"?{urlencode({'tenant': resolved_tenant})}" if resolved_tenant else ""
        return await self._client.request(
            "DELETE",
            f"/v1/services/{quote(service_id, safe='')}{qs}",
        )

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
        body: Dict[str, Any] = {
            "tenant": tenant or self._client.tenant,
            "service_id": service_id,
            "mode": mode,
        }
        if revision_id is not None:
            body["revision_id"] = revision_id
        if canary_percent is not None:
            body["canary_percent"] = int(canary_percent)
        if manifest_path is not None:
            body["manifest_path"] = manifest_path
        if workdir is not None:
            body["workdir"] = workdir
        if port is not None:
            body["port"] = int(port)
        if domains is not None:
            body["domains"] = list(domains)
        if pool is not None:
            body["pool"] = pool
        if auth_mode is not None:
            body["auth_mode"] = auth_mode
        if min_isolation is not None:
            body["min_isolation"] = min_isolation
        if policy is not None:
            body["policy"] = dict(policy)
        if scaling is not None:
            body["scaling"] = dict(scaling)
        if checkpoint_id is not None:
            body["checkpoint_id"] = checkpoint_id
        if smoke_timeout_ms is not None:
            body["smoke_timeout_ms"] = int(smoke_timeout_ms)
        if require_live_smoke:
            body["require_live_smoke"] = True
        if wait_ms is not None:
            body["wait_ms"] = int(wait_ms)
        return await self._client.request(
            "POST",
            f"/v1/sandboxes/{quote(sandbox_id, safe='')}/promote",
            body,
        )
