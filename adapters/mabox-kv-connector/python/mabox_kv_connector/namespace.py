"""Gateway-enforced tenant-partitioned key namespaces (#233, INV-SEC13)."""

from __future__ import annotations

import re
from dataclasses import dataclass

_TENANT_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_CACHE_SALT_RE = re.compile(r"^[0-9a-f]{64}$")


def validate_tenant_namespace(tenant_id: str, cache_salt: str) -> None:
    """Validate `(tenant_id, cache_salt)` fail-closed per INV-SEC13."""
    if not isinstance(tenant_id, str) or not _TENANT_ID_RE.match(tenant_id) or ".." in tenant_id:
        raise ValueError(
            f"invalid tenant_id {tenant_id!r}: must be 1..=128 ASCII [A-Za-z0-9._-] without '..'"
        )
    if not isinstance(cache_salt, str) or not _CACHE_SALT_RE.match(cache_salt):
        raise ValueError(
            "invalid cache_salt: must be a 64-hex-char lowercase 256-bit gateway salt (INV-SEC13)"
        )


def validate_key_component(key: str) -> None:
    """Validate a key suffix against traversal and non-printable bytes fail-closed."""
    if (
        not isinstance(key, str)
        or not key
        or len(key) > 512
        or key.startswith("/")
        or ".." in key
        or "\x00" in key
        or any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in key)
    ):
        raise ValueError(f"invalid key component {key!r}")


@dataclass(frozen=True)
class TenantNamespace:
    """Immutable, validated `(tenant_id, cache_salt)` namespace prefix."""

    tenant_id: str
    cache_salt: str

    def __post_init__(self) -> None:
        validate_tenant_namespace(self.tenant_id, self.cache_salt)

    def kv_key(self, model_id: str, block_key: str) -> str:
        """Format `t/{tenant}/s/{salt}/kv/{model_id}/{block_key}`."""
        validate_key_component(model_id)
        validate_key_component(block_key)
        return f"t/{self.tenant_id}/s/{self.cache_salt}/kv/{model_id}/{block_key}"

    def scoped_key(self, scope: str, key: str) -> str:
        """Format `t/{tenant}/s/{salt}/{scope}/{key}` for DCP or RL Replay keys."""
        validate_key_component(scope)
        validate_key_component(key)
        return f"t/{self.tenant_id}/s/{self.cache_salt}/{scope}/{key}"
