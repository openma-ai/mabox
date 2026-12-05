"""Declarative network, secret, mount, autopause, and label policy builders
matching the wire schema of `@mabox/sdk` and `mabox-control-server`."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Union


@dataclass(frozen=True)
class IsolationRequirement:
    """Declarative ADR-014 isolation tier & capability contract.

    Tiers (weakest -> strongest): `"isolate"`, `"container"`, `"user_kernel"`, `"micro_vm"`.
    """

    min_class: str = "micro_vm"
    max_class: Optional[str] = None
    upgrade_policy: str = "auto_upgrade"  # "auto_upgrade" | "pin_exact"
    required_capabilities: Sequence[str] = field(default_factory=tuple)
    allow_shared_kernel: bool = False

    def to_wire(self) -> Dict[str, Any]:
        wire: Dict[str, Any] = {
            "min_class": self.min_class,
            "upgrade_policy": self.upgrade_policy,
        }
        if self.max_class is not None:
            wire["max_class"] = self.max_class
        if self.required_capabilities:
            wire["required_capabilities"] = list(self.required_capabilities)
        if self.allow_shared_kernel:
            wire["allow_shared_kernel"] = True
        return wire


@dataclass(frozen=True)
class NetworkRule:
    """One validated L3 CIDR firewall rule for built-in `virtio-net`/TAP networking."""

    direction: str  # "Ingress" | "Egress"
    action: str  # "Allow" | "Deny"
    cidr: str
    port_start: int = 0
    port_end: int = 0
    protocol: str = "any"

    def to_wire(self) -> Dict[str, Any]:
        return {
            "direction": self.direction,
            "action": self.action,
            "cidr": self.cidr,
            "port_start": self.port_start,
            "port_end": self.port_end,
            "protocol": self.protocol,
        }


@dataclass(frozen=True)
class SecretConfig:
    """Placeholder-injected secret binding bound to explicit destination hostnames."""

    hosts: Sequence[str]
    secret_ref: str
    placeholder: Optional[str] = None


@dataclass(frozen=True)
class MountConfig:
    """Declarative sandbox filesystem mount configuration."""

    kind: str  # "host_path" | "memory" | "shadow" | "volume"
    source: str
    read_only: bool
    write_mode: str  # "read_write" | "read_only" | "ephemeral"
    hide_paths: Sequence[str] = field(default_factory=tuple)


def allow_hosts(
    hosts: Union[str, Iterable[str]],
    *,
    blocked_hosts: Optional[Iterable[str]] = None,
    allow_private_ips: bool = False,
    default_ingress: str = "Deny",
) -> Dict[str, Any]:
    """Restricts outbound traffic to explicit hostnames or `*.domain` wildcards.

    Private and cloud metadata IPs stay blocked by default after DNS resolution
    to prevent SSRF and DNS rebinding.
    """
    allowed = [hosts] if isinstance(hosts, str) else list(hosts)
    wire: Dict[str, Any] = {
        "default_ingress": default_ingress,
        "default_egress": "Deny",
        "rules": [],
        "allowed_hosts": allowed,
    }
    if blocked_hosts:
        blocked = list(blocked_hosts)
        if blocked:
            wire["blocked_hosts"] = blocked
    if allow_private_ips:
        wire["allow_private_ips"] = True
    return wire


def deny_all_network() -> Dict[str, Any]:
    """Blocks all inbound and outbound network traffic for the sandbox."""
    return {
        "default_ingress": "Deny",
        "default_egress": "Deny",
        "rules": [],
        "allowed_hosts": [],
    }


def allow_all_network(
    *,
    blocked_hosts: Optional[Iterable[str]] = None,
    allow_private_ips: bool = False,
) -> Dict[str, Any]:
    """Permits outbound HTTP/HTTPS access except blocked hosts and private/metadata IPs."""
    wire: Dict[str, Any] = {
        "default_ingress": "Deny",
        "default_egress": "Allow",
        "rules": [],
    }
    if blocked_hosts:
        blocked = list(blocked_hosts)
        if blocked:
            wire["blocked_hosts"] = blocked
    if allow_private_ips:
        wire["allow_private_ips"] = True
    return wire


def net_rule(
    *,
    cidr: str,
    direction: str = "Egress",
    action: str = "Allow",
    protocol: str = "any",
    port: Optional[int] = None,
    port_start: Optional[int] = None,
    port_end: Optional[int] = None,
) -> Dict[str, Any]:
    """Builds a validated L3 CIDR firewall rule wire dict for `tap_network()`."""
    start = port if port is not None else (port_start if port_start is not None else 0)
    end = port if port is not None else (port_end if port_end is not None else start)
    return NetworkRule(
        direction=direction,
        action=action,
        cidr=cidr,
        port_start=start,
        port_end=end,
        protocol=protocol,
    ).to_wire()


def tap_network(
    *,
    default_egress: Optional[str] = None,
    default_ingress: str = "Deny",
    rules: Optional[Sequence[Union[NetworkRule, Mapping[str, Any]]]] = None,
    allowed_hosts: Optional[Iterable[str]] = None,
    blocked_hosts: Optional[Iterable[str]] = None,
    allow_private_ips: bool = False,
) -> Dict[str, Any]:
    """Enables built-in Firecracker `virtio-net`/TAP L3 networking with native
    `nftables` CIDR/port firewalling and optional concurrent L7 secret injection."""
    wire_rules: List[Dict[str, Any]] = []
    if rules:
        for rule in rules:
            if isinstance(rule, NetworkRule):
                wire_rules.append(rule.to_wire())
            else:
                wire_rules.append(dict(rule))
    resolved_egress = default_egress if default_egress is not None else ("Deny" if wire_rules else "Allow")
    wire: Dict[str, Any] = {
        "default_ingress": default_ingress,
        "default_egress": resolved_egress,
        "mode": "tap",
        "rules": wire_rules,
    }
    if allowed_hosts:
        allowed = list(allowed_hosts)
        if allowed:
            wire["allowed_hosts"] = allowed
    if blocked_hosts:
        blocked = list(blocked_hosts)
        if blocked:
            wire["blocked_hosts"] = blocked
    if allow_private_ips:
        wire["allow_private_ips"] = True
    return wire


class Mount:
    """Declarative filesystem mount builders matching `@mabox/sdk`."""

    @staticmethod
    def memory() -> MountConfig:
        """Pure ephemeral tmpfs/memory workspace discarded on sandbox destroy."""
        return MountConfig(
            kind="memory",
            source="",
            read_only=False,
            write_mode="ephemeral",
            hide_paths=(),
        )

    @staticmethod
    def readonly(source: str) -> MountConfig:
        """Strictly read-only mount backed by a host artifact or storage reference."""
        return MountConfig(
            kind="host_path",
            source=source,
            read_only=True,
            write_mode="read_only",
            hide_paths=(),
        )

    @staticmethod
    def host_path(source: str, *, read_only: bool = False) -> MountConfig:
        """Read-write or read-only host/storage reference mount."""
        return MountConfig(
            kind="host_path",
            source=source,
            read_only=read_only,
            write_mode="read_only" if read_only else "read_write",
            hide_paths=(),
        )

    @staticmethod
    def shadow(
        source: str,
        *,
        hide: Optional[Iterable[str]] = None,
        write_mode: str = "ephemeral",
    ) -> MountConfig:
        """Shadow overlay mount hiding sensitive subpaths (e.g. `.env`, `.git/hooks`)."""
        return MountConfig(
            kind="shadow",
            source=source,
            read_only=(write_mode == "read_only"),
            write_mode=write_mode,
            hide_paths=tuple(hide) if hide else (),
        )

    @staticmethod
    def volume(volume_id: str, *, read_only: bool = False) -> MountConfig:
        """Durable control-plane persistent volume (`/v1/volumes`)."""
        return MountConfig(
            kind="volume",
            source=volume_id,
            read_only=read_only,
            write_mode="read_only" if read_only else "read_write",
            hide_paths=(),
        )


class Secret:
    """Helper for defining placeholder-injected secrets bound to explicit hosts."""

    @staticmethod
    def from_ref(
        secret_ref: str,
        hosts: Union[str, Iterable[str]],
        *,
        placeholder: Optional[str] = None,
    ) -> SecretConfig:
        host_list = [hosts] if isinstance(hosts, str) else list(hosts)
        return SecretConfig(
            hosts=tuple(host_list),
            secret_ref=secret_ref,
            placeholder=placeholder,
        )


def build_policy_wire(
    *,
    profile: Optional[str] = None,
    pool: Optional[str] = None,
    disk_size_mib: Optional[int] = None,
    ephemeral: Optional[bool] = None,
    checkpoint_durability: Optional[str] = None,
    restore_mode: Optional[str] = None,
    disruption: Optional[str] = None,
    affinity_key: Optional[str] = None,
    network: Optional[Mapping[str, Any]] = None,
    secrets: Optional[Mapping[str, SecretConfig]] = None,
    mounts: Optional[Mapping[str, MountConfig]] = None,
    autopause: Optional[Mapping[str, Any]] = None,
    labels: Optional[Mapping[str, str]] = None,
    isolation: Optional[Union[IsolationRequirement, Mapping[str, Any]]] = None,
    cpu_millicores: Optional[int] = None,
    gpu_count: Optional[int] = None,
    lazy_compute: Optional[bool] = None,
    dormant_idle_ms: Optional[int] = None,
) -> Dict[str, Any]:
    """Serializes Python policy options into the `SandboxPolicy` control-plane wire JSON."""
    policy: Dict[str, Any] = {}
    if profile:
        policy["profile"] = profile
    if pool:
        policy["pool"] = pool
    if disk_size_mib is not None:
        policy["disk_size_mib"] = disk_size_mib
    if ephemeral:
        policy["ephemeral"] = True
    if checkpoint_durability and checkpoint_durability != "remote":
        policy["checkpoint_durability"] = checkpoint_durability
    if restore_mode and restore_mode != "memory":
        policy["restore_mode"] = restore_mode
    if disruption:
        policy["disruption"] = disruption
    if affinity_key:
        policy["affinity_key"] = affinity_key
    if autopause:
        enabled = bool(autopause.get("enabled", True))
        default_idle = 60_000 if enabled else 0
        idle = autopause.get("idle_ttl_ms", autopause.get("idleTtlMs", default_idle))
        grace = autopause.get("grace_period_ms", autopause.get("gracePeriodMs", 30_000))
        policy["autopause"] = {
            "enabled": enabled,
            "idle_ttl_ms": int(idle),
            "grace_period_ms": int(grace),
        }
    if network:
        policy["network"] = dict(network)
    if secrets:
        secret_list = []
        for env_name, cfg in secrets.items():
            entry: Dict[str, Any] = {
                "env_name": env_name,
                "allowed_hosts": list(cfg.hosts),
                "secret_ref": cfg.secret_ref,
            }
            if cfg.placeholder:
                entry["placeholder"] = cfg.placeholder
            secret_list.append(entry)
        if secret_list:
            policy["secrets"] = secret_list
    if mounts:
        mount_list = []
        for idx, (mount_path, cfg) in enumerate(mounts.items()):
            entry = {
                "name": f"mount-{idx}",
                "source": cfg.source,
                "mount_path": mount_path,
                "read_only": cfg.read_only,
                "kind": cfg.kind,
                "write_mode": cfg.write_mode,
            }
            if cfg.hide_paths:
                entry["hide_paths"] = list(cfg.hide_paths)
            mount_list.append(entry)
        if mount_list:
            policy["mounts"] = mount_list
    if labels:
        policy["labels"] = dict(labels)
    if isolation is not None:
        policy["isolation"] = (
            isolation.to_wire()
            if isinstance(isolation, IsolationRequirement)
            else dict(isolation)
        )
    if cpu_millicores is not None:
        policy["cpu_millicores"] = int(cpu_millicores)
    if gpu_count is not None:
        policy["gpu_count"] = int(gpu_count)
    if lazy_compute is not None:
        policy["lazy_compute"] = bool(lazy_compute)
    if dormant_idle_ms is not None:
        policy["dormant_idle_ms"] = int(dormant_idle_ms)
    return policy
