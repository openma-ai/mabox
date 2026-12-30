"""Shared DuckDB + LanceDB OSS/R2 lakehouse layout & WORM MountSpec builder (#116, #174)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

DEFAULT_BRANCH = "main"
DEFAULT_DUCK_MOUNT_PATH = "/mnt/lake"
DEFAULT_LANCE_MOUNT_PATH = "/mnt/lance"
DEFAULT_LANCE_BRANCH_MOUNT_PATH = "/mnt/lance-branch"

_IDENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def validate_lake_identifier(field: str, value: str) -> str:
    """Fail-closed validation matching `crates/mabox-duck/src/config.rs::validate_identifier`."""
    if not value or ".." in value or "/" in value or "\\" in value or not _IDENT_RE.match(value):
        raise ValueError(
            f"invalid {field} {value!r}: must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,63}}$ without '..'"
        )
    return value


@dataclass(frozen=True)
class SharedLakehouseLayout:
    """Canonical shared OSS/R2 prefix layout uniting DuckDB (`ducklake/`) and LanceDB (`lance/`)."""

    tenant: str
    lake_id: str
    endpoint: str
    bucket: str
    region: Optional[str] = None
    addressing_style: str = "auto"

    def __post_init__(self) -> None:
        validate_lake_identifier("tenant", self.tenant)
        validate_lake_identifier("lake_id", self.lake_id)
        if not self.endpoint or not self.endpoint.startswith(("https://", "http://")):
            raise ValueError(f"invalid object store endpoint {self.endpoint!r}")
        if not self.bucket or "/" in self.bucket or ".." in self.bucket:
            raise ValueError(f"invalid object store bucket {self.bucket!r}")
        if self.addressing_style not in ("auto", "path", "virtual_hosted"):
            raise ValueError(f"invalid addressing_style {self.addressing_style!r}")

    @property
    def lake_root_prefix(self) -> str:
        return f"lake/{self.tenant}/{self.lake_id}/"

    @property
    def ducklake_main_prefix(self) -> str:
        return f"{self.lake_root_prefix}ducklake/"

    @property
    def lance_main_prefix(self) -> str:
        return f"{self.lake_root_prefix}lance/"

    def ducklake_branch_prefix(self, branch: str = DEFAULT_BRANCH) -> str:
        validate_lake_identifier("branch", branch)
        if branch == DEFAULT_BRANCH:
            return self.ducklake_main_prefix
        return f"{self.lake_root_prefix}branches/{branch}/"

    def lance_branch_prefix(self, branch: str = DEFAULT_BRANCH) -> str:
        validate_lake_identifier("branch", branch)
        if branch == DEFAULT_BRANCH:
            return self.lance_main_prefix
        return f"{self.lake_root_prefix}lance_branches/{branch}/"

    def _worm_object_store_mount(
        self, mount_path: str, prefix: str, *, read_only: bool
    ) -> Dict[str, Any]:
        obj: Dict[str, Any] = {
            "endpoint": self.endpoint,
            "bucket": self.bucket,
            "prefix": prefix,
            "addressing_style": self.addressing_style,
            "sync_mode": "write_through",
            "permissions": {
                "allow_create": not read_only,
                "allow_overwrite": False,
                "allow_delete": False,
                "max_append_bytes": 0,
            },
            "use_if_match": True,
            "fuse_passthrough": "auto",
            "shared_nvme_cache_pool": "az_peer_cas",
        }
        if self.region:
            obj["region"] = self.region
        return {
            "mount_path": mount_path,
            "kind": "object_store",
            "read_only": read_only,
            "object_store": obj,
        }

    def build_dual_engine_mounts(
        self, *, branch: str = DEFAULT_BRANCH, read_only: bool = False
    ) -> List[Dict[str, Any]]:
        """Build WORM `mabox-vfs` MountSpecs for co-located DuckDB + LanceDB in one sandbox."""
        validate_lake_identifier("branch", branch)
        mounts = [
            self._worm_object_store_mount(
                DEFAULT_DUCK_MOUNT_PATH, self.lake_root_prefix, read_only=read_only
            )
        ]
        if branch == DEFAULT_BRANCH:
            mounts.append(
                self._worm_object_store_mount(
                    DEFAULT_LANCE_MOUNT_PATH, self.lance_main_prefix, read_only=read_only
                )
            )
        else:
            # Main Lance fragments stay strictly read-only; branch commits stay isolated!
            mounts.append(
                self._worm_object_store_mount(
                    DEFAULT_LANCE_MOUNT_PATH, self.lance_main_prefix, read_only=True
                )
            )
            mounts.append(
                self._worm_object_store_mount(
                    DEFAULT_LANCE_BRANCH_MOUNT_PATH,
                    self.lance_branch_prefix(branch),
                    read_only=read_only,
                )
            )
        return mounts
