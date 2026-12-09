"""Fluent immutable OCI template builder (sync & asyncio) matching `@mabox/sdk`."""

from __future__ import annotations

import base64
import time
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Union
from urllib.parse import quote

from .errors import MaboxError
from .exec import ExecCommand, normalize_command


class Template:
    """Fluent OCI-backed sandbox template builder with sync & async build/CRUD methods."""

    def __init__(
        self,
        *,
        base_image: str = "",
        base_template_id: Optional[str] = None,
        isolation_class: Optional[str] = None,
        steps: Sequence[Dict[str, Any]] = (),
        vcpu_count: int = 1,
        memory_mib: int = 512,
        disk_size_mib: Optional[int] = None,
        arch: Optional[str] = None,
        pool: Optional[str] = None,
        build_allowed_hosts: Sequence[str] = (),
        registry_auth_ref: Optional[str] = None,
        bake_snapshot: bool = True,
        profile: Optional[str] = None,
        auto_prewarm: bool = False,
        prewarm_replicas: Optional[int] = None,
    ) -> None:
        self._base_image = base_image
        self._base_template_id = base_template_id
        self._isolation_class = isolation_class
        self._steps = list(steps)
        self._vcpu_count = vcpu_count
        self._memory_mib = memory_mib
        self._disk_size_mib = disk_size_mib
        self._arch = arch
        self._pool = pool
        self._build_allowed_hosts = list(build_allowed_hosts)
        self._registry_auth_ref = registry_auth_ref
        self._bake_snapshot = bake_snapshot
        self._profile = profile
        self._auto_prewarm = auto_prewarm
        self._prewarm_replicas = prewarm_replicas

    @classmethod
    def from_image(cls, image: str) -> Template:
        """Starts a template from any public/private OCI image or `cas://` rootfs."""
        return cls(base_image=image)

    @classmethod
    def from_template(cls, base_template_id: str, *, base_image: str = "") -> Template:
        """Starts an incremental template by CoW-forking from an existing `Ready` parent template."""
        return cls(base_image=base_image, base_template_id=base_template_id)

    def _clone(self, **overrides: Any) -> Template:
        return Template(
            base_image=overrides.get("base_image", self._base_image),
            base_template_id=overrides["base_template_id"]
            if "base_template_id" in overrides
            else self._base_template_id,
            isolation_class=overrides["isolation_class"]
            if "isolation_class" in overrides
            else self._isolation_class,
            steps=overrides.get("steps", self._steps),
            vcpu_count=overrides.get("vcpu_count", self._vcpu_count),
            memory_mib=overrides.get("memory_mib", self._memory_mib),
            disk_size_mib=overrides["disk_size_mib"]
            if "disk_size_mib" in overrides
            else self._disk_size_mib,
            arch=overrides["arch"] if "arch" in overrides else self._arch,
            pool=overrides["pool"] if "pool" in overrides else self._pool,
            build_allowed_hosts=overrides.get(
                "build_allowed_hosts", self._build_allowed_hosts
            ),
            registry_auth_ref=overrides["registry_auth_ref"]
            if "registry_auth_ref" in overrides
            else self._registry_auth_ref,
            bake_snapshot=overrides.get("bake_snapshot", self._bake_snapshot),
            profile=overrides["profile"] if "profile" in overrides else self._profile,
            auto_prewarm=overrides.get("auto_prewarm", self._auto_prewarm),
            prewarm_replicas=overrides["prewarm_replicas"]
            if "prewarm_replicas" in overrides
            else self._prewarm_replicas,
        )

    def run_cmd(
        self,
        cmd: str,
        *,
        cwd: Optional[str] = None,
        env: Optional[Mapping[str, str]] = None,
    ) -> Template:
        step: Dict[str, Any] = {"kind": "run", "cmd": cmd}
        if cwd:
            step["cwd"] = cwd
        if env:
            step["env"] = dict(env)
        return self._clone(steps=[*self._steps, step])

    def env(self, vars_map: Mapping[str, str]) -> Template:
        return self._clone(steps=[*self._steps, {"kind": "env", "vars": dict(vars_map)}])

    def workdir(self, path: str) -> Template:
        return self._clone(steps=[*self._steps, {"kind": "workdir", "path": path}])

    def copy(
        self,
        dest: str,
        content: Union[str, bytes, bytearray],
        *,
        mode: Optional[int] = None,
    ) -> Template:
        raw = content.encode("utf-8") if isinstance(content, str) else bytes(content)
        step: Dict[str, Any] = {
            "kind": "copy",
            "dest": dest,
            "content_base64": base64.b64encode(raw).decode("ascii"),
        }
        if mode is not None:
            step["mode"] = mode
        return self._clone(steps=[*self._steps, step])

    def start_cmd(self, command: ExecCommand, *, cwd: Optional[str] = None) -> Template:
        program, args = normalize_command(command)
        step: Dict[str, Any] = {"kind": "start_cmd", "args": [program, *args]}
        if cwd:
            step["cwd"] = cwd
        return self._clone(steps=[*self._steps, step])

    def ready_cmd(self, cmd: str, *, timeout_ms: Optional[int] = None) -> Template:
        step: Dict[str, Any] = {"kind": "ready_cmd", "cmd": cmd}
        if timeout_ms is not None:
            step["timeout_ms"] = timeout_ms
        return self._clone(steps=[*self._steps, step])

    def allow_build_hosts(self, hosts: Union[str, Iterable[str]]) -> Template:
        extra = [hosts] if isinstance(hosts, str) else list(hosts)
        return self._clone(build_allowed_hosts=[*self._build_allowed_hosts, *extra])

    def registry_auth(self, secret_ref: str) -> Template:
        return self._clone(registry_auth_ref=secret_ref)

    def resources(
        self,
        *,
        vcpu_count: Optional[int] = None,
        memory_mib: Optional[int] = None,
        disk_size_mib: Optional[int] = None,
    ) -> Template:
        updates: Dict[str, Any] = {}
        if vcpu_count is not None:
            updates["vcpu_count"] = vcpu_count
        if memory_mib is not None:
            updates["memory_mib"] = memory_mib
        if disk_size_mib is not None:
            updates["disk_size_mib"] = disk_size_mib
        return self._clone(**updates)

    def arch(self, arch: str) -> Template:
        return self._clone(arch=arch)

    def pool(self, pool: str) -> Template:
        return self._clone(pool=pool)

    def profile(self, profile: str) -> Template:
        return self._clone(profile=profile)

    def no_snapshot(self) -> Template:
        return self._clone(bake_snapshot=False)

    def auto_prewarm(
        self, enabled: bool = True, *, replicas: Optional[int] = None
    ) -> Template:
        updates: Dict[str, Any] = {"auto_prewarm": enabled}
        if replicas is not None:
            updates["prewarm_replicas"] = replicas
        return self._clone(**updates)

    def base_template(self, base_template_id: str) -> Template:
        """Configures incremental CoW baking from an existing `Ready` parent template."""
        return self._clone(base_template_id=base_template_id)

    def isolation_class(self, isolation_class: str) -> Template:
        """Pins target isolation class (`micro_vm`, `user_kernel`, `container`, `isolate`)."""
        return self._clone(isolation_class=isolation_class)

    def to_spec(self) -> Dict[str, Any]:
        spec: Dict[str, Any] = {
            "base_image": self._base_image,
            "vcpu_count": self._vcpu_count,
            "memory_mib": self._memory_mib,
            "bake_snapshot": self._bake_snapshot,
        }
        if self._base_template_id:
            spec["base_template_id"] = self._base_template_id
        if self._isolation_class:
            spec["isolation_class"] = self._isolation_class
        if self._steps:
            spec["steps"] = list(self._steps)
        if self._disk_size_mib is not None:
            spec["disk_size_mib"] = self._disk_size_mib
        if self._arch:
            spec["arch"] = self._arch
        if self._pool:
            spec["pool"] = self._pool
        if self._build_allowed_hosts:
            spec["build_network_allowed_hosts"] = list(self._build_allowed_hosts)
        if self._registry_auth_ref:
            spec["registry_auth_ref"] = self._registry_auth_ref
        if self._profile:
            spec["profile"] = self._profile
        if self._auto_prewarm:
            spec["auto_prewarm"] = True
        if self._prewarm_replicas is not None:
            spec["prewarm_replicas"] = self._prewarm_replicas
        return spec

    def build(
        self,
        template_id: str,
        *,
        endpoint: Optional[str] = None,
        token: Optional[str] = None,
        tenant: Optional[str] = None,
        alias: Optional[str] = None,
        timeout_ms: int = 600_000,
        wait: Optional[bool] = None,
        build: bool = True,
        base_template_id: Optional[str] = None,
        rootfs_digest: Optional[str] = None,
        golden_snapshot: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Synchronously submits and waits for a template build."""
        from .sandbox import MaboxClient

        client = MaboxClient(endpoint=endpoint, token=token, tenant=tenant)
        should_wait = build if wait is None else wait
        initial_wait = min(timeout_ms, client.default_wait_ms) if should_wait else 0
        post_path = f"/v1/templates?wait_ms={initial_wait}" if initial_wait > 0 else "/v1/templates"
        spec = self.to_spec()
        resolved_base = base_template_id or spec.get("base_template_id")
        if (
            base_template_id
            and spec.get("base_template_id")
            and base_template_id != spec["base_template_id"]
        ):
            raise ValueError(
                f"conflicting base_template_id ({base_template_id} vs {spec['base_template_id']})"
            )
        if resolved_base:
            spec["base_template_id"] = resolved_base
        payload: Dict[str, Any] = {
            "tenant": client.tenant,
            "template_id": template_id,
            "spec": spec,
            "build": build,
        }
        if resolved_base:
            payload["base_template_id"] = resolved_base
        if alias:
            payload["alias"] = alias
        if rootfs_digest:
            payload["rootfs_digest"] = rootfs_digest
        if golden_snapshot:
            payload["golden_snapshot"] = golden_snapshot

        record: Dict[str, Any] = client.request("POST", post_path, payload)
        if should_wait:
            deadline = time.monotonic() + (timeout_ms / 1000.0)
            while record.get("status") in ("pending", "building"):
                remaining_ms = int((deadline - time.monotonic()) * 1000)
                if remaining_ms <= 0:
                    raise MaboxError(
                        f"timed out waiting for template {template_id} build after {timeout_ms}ms"
                    )
                poll_wait = min(remaining_ms, client.default_wait_ms)
                record = client.request(
                    "GET",
                    f"/v1/templates/{quote(template_id, safe='')}?tenant={quote(client.tenant, safe='')}&wait_ms={poll_wait}",
                )
            if record.get("status") == "failed":
                raise MaboxError(str(record.get("error") or f"template {template_id} build failed"))
        return record

    async def abuild(
        self,
        template_id: str,
        *,
        endpoint: Optional[str] = None,
        token: Optional[str] = None,
        tenant: Optional[str] = None,
        alias: Optional[str] = None,
        timeout_ms: int = 600_000,
        wait: Optional[bool] = None,
        build: bool = True,
        base_template_id: Optional[str] = None,
        rootfs_digest: Optional[str] = None,
        golden_snapshot: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Asynchronously submits and waits for a template build."""
        from .sandbox import AsyncMaboxClient

        client = AsyncMaboxClient(endpoint=endpoint, token=token, tenant=tenant)
        should_wait = build if wait is None else wait
        initial_wait = min(timeout_ms, client.default_wait_ms) if should_wait else 0
        post_path = f"/v1/templates?wait_ms={initial_wait}" if initial_wait > 0 else "/v1/templates"
        spec = self.to_spec()
        resolved_base = base_template_id or spec.get("base_template_id")
        if (
            base_template_id
            and spec.get("base_template_id")
            and base_template_id != spec["base_template_id"]
        ):
            raise ValueError(
                f"conflicting base_template_id ({base_template_id} vs {spec['base_template_id']})"
            )
        if resolved_base:
            spec["base_template_id"] = resolved_base
        payload: Dict[str, Any] = {
            "tenant": client.tenant,
            "template_id": template_id,
            "spec": spec,
            "build": build,
        }
        if resolved_base:
            payload["base_template_id"] = resolved_base
        if alias:
            payload["alias"] = alias
        if rootfs_digest:
            payload["rootfs_digest"] = rootfs_digest
        if golden_snapshot:
            payload["golden_snapshot"] = golden_snapshot

        record: Dict[str, Any] = await client.request("POST", post_path, payload)
        if should_wait:
            deadline = time.monotonic() + (timeout_ms / 1000.0)
            while record.get("status") in ("pending", "building"):
                remaining_ms = int((deadline - time.monotonic()) * 1000)
                if remaining_ms <= 0:
                    raise MaboxError(
                        f"timed out waiting for template {template_id} build after {timeout_ms}ms"
                    )
                poll_wait = min(remaining_ms, client.default_wait_ms)
                record = await client.request(
                    "GET",
                    f"/v1/templates/{quote(template_id, safe='')}?tenant={quote(client.tenant, safe='')}&wait_ms={poll_wait}",
                )
            if record.get("status") == "failed":
                raise MaboxError(str(record.get("error") or f"template {template_id} build failed"))
        return record

    @staticmethod
    def list(
        *,
        endpoint: Optional[str] = None,
        token: Optional[str] = None,
        tenant: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        from .sandbox import MaboxClient

        client = MaboxClient(endpoint=endpoint, token=token, tenant=tenant)
        res = client.request("GET", f"/v1/templates?tenant={quote(client.tenant, safe='')}")
        return list(res.get("templates", []))

    @staticmethod
    async def alist(
        *,
        endpoint: Optional[str] = None,
        token: Optional[str] = None,
        tenant: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        from .sandbox import AsyncMaboxClient

        client = AsyncMaboxClient(endpoint=endpoint, token=token, tenant=tenant)
        res = await client.request("GET", f"/v1/templates?tenant={quote(client.tenant, safe='')}")
        return list(res.get("templates", []))

    @staticmethod
    def get(
        template_id: str,
        *,
        endpoint: Optional[str] = None,
        token: Optional[str] = None,
        tenant: Optional[str] = None,
        wait_ms: Optional[int] = None,
    ) -> Dict[str, Any]:
        from .sandbox import MaboxClient

        client = MaboxClient(endpoint=endpoint, token=token, tenant=tenant)
        wq = f"&wait_ms={wait_ms}" if wait_ms else ""
        return client.request(
            "GET",
            f"/v1/templates/{quote(template_id, safe='')}?tenant={quote(client.tenant, safe='')}{wq}",
        )

    @staticmethod
    async def aget(
        template_id: str,
        *,
        endpoint: Optional[str] = None,
        token: Optional[str] = None,
        tenant: Optional[str] = None,
        wait_ms: Optional[int] = None,
    ) -> Dict[str, Any]:
        from .sandbox import AsyncMaboxClient

        client = AsyncMaboxClient(endpoint=endpoint, token=token, tenant=tenant)
        wq = f"&wait_ms={wait_ms}" if wait_ms else ""
        return await client.request(
            "GET",
            f"/v1/templates/{quote(template_id, safe='')}?tenant={quote(client.tenant, safe='')}{wq}",
        )

    @staticmethod
    def delete(
        template_id: str,
        *,
        endpoint: Optional[str] = None,
        token: Optional[str] = None,
        tenant: Optional[str] = None,
    ) -> Dict[str, Any]:
        from .sandbox import MaboxClient

        client = MaboxClient(endpoint=endpoint, token=token, tenant=tenant)
        return client.request(
            "DELETE",
            f"/v1/templates/{quote(template_id, safe='')}?tenant={quote(client.tenant, safe='')}",
        )

    @staticmethod
    async def adelete(
        template_id: str,
        *,
        endpoint: Optional[str] = None,
        token: Optional[str] = None,
        tenant: Optional[str] = None,
    ) -> Dict[str, Any]:
        from .sandbox import AsyncMaboxClient

        client = AsyncMaboxClient(endpoint=endpoint, token=token, tenant=tenant)
        return await client.request(
            "DELETE",
            f"/v1/templates/{quote(template_id, safe='')}?tenant={quote(client.tenant, safe='')}",
        )

    @staticmethod
    def prewarm(
        template_id: str,
        *,
        endpoint: Optional[str] = None,
        token: Optional[str] = None,
        tenant: Optional[str] = None,
        pool: Optional[str] = None,
        target_nodes: Optional[int] = None,
        all_nodes: bool = False,
        include_memory: bool = True,
        wait_ms: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Pre-warms a template onto its top CHBL Home nodes (zero warm VM RAM)."""
        from .sandbox import MaboxClient

        client = MaboxClient(endpoint=endpoint, token=token, tenant=tenant)
        wq = f"&wait_ms={wait_ms}" if wait_ms else ""
        payload: Dict[str, Any] = {
            "tenant": client.tenant,
            "include_memory": include_memory,
        }
        if pool:
            payload["pool"] = pool
        if target_nodes is not None:
            payload["target_nodes"] = target_nodes
        if all_nodes:
            payload["all_nodes"] = True
        return client.request(
            "POST",
            f"/v1/templates/{quote(template_id, safe='')}/prewarm?tenant={quote(client.tenant, safe='')}{wq}",
            payload,
        )

    @staticmethod
    async def aprewarm(
        template_id: str,
        *,
        endpoint: Optional[str] = None,
        token: Optional[str] = None,
        tenant: Optional[str] = None,
        pool: Optional[str] = None,
        target_nodes: Optional[int] = None,
        all_nodes: bool = False,
        include_memory: bool = True,
        wait_ms: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Asynchronously pre-warms a template onto its top CHBL Home nodes."""
        from .sandbox import AsyncMaboxClient

        client = AsyncMaboxClient(endpoint=endpoint, token=token, tenant=tenant)
        wq = f"&wait_ms={wait_ms}" if wait_ms else ""
        payload: Dict[str, Any] = {
            "tenant": client.tenant,
            "include_memory": include_memory,
        }
        if pool:
            payload["pool"] = pool
        if target_nodes is not None:
            payload["target_nodes"] = target_nodes
        if all_nodes:
            payload["all_nodes"] = True
        return await client.request(
            "POST",
            f"/v1/templates/{quote(template_id, safe='')}/prewarm?tenant={quote(client.tenant, safe='')}{wq}",
            payload,
        )

    @staticmethod
    def prewarm_status(
        template_id: str,
        *,
        endpoint: Optional[str] = None,
        token: Optional[str] = None,
        tenant: Optional[str] = None,
        pool: Optional[str] = None,
    ) -> Dict[str, Any]:
        from .sandbox import MaboxClient

        client = MaboxClient(endpoint=endpoint, token=token, tenant=tenant)
        pq = f"&pool={quote(pool, safe='')}" if pool else ""
        return client.request(
            "GET",
            f"/v1/templates/{quote(template_id, safe='')}/prewarm?tenant={quote(client.tenant, safe='')}{pq}",
        )

    @staticmethod
    async def aprewarm_status(
        template_id: str,
        *,
        endpoint: Optional[str] = None,
        token: Optional[str] = None,
        tenant: Optional[str] = None,
        pool: Optional[str] = None,
    ) -> Dict[str, Any]:
        from .sandbox import AsyncMaboxClient

        client = AsyncMaboxClient(endpoint=endpoint, token=token, tenant=tenant)
        pq = f"&pool={quote(pool, safe='')}" if pool else ""
        return await client.request(
            "GET",
            f"/v1/templates/{quote(template_id, safe='')}/prewarm?tenant={quote(client.tenant, safe='')}{pq}",
        )
