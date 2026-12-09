#!/usr/bin/env python3
"""Patroni AbstractDCS adapter backed by `mabox-dcs` (SlateDB on OSS).

Drop-in Distributed Configuration Store driver for Patroni 3.x / 4.x with zero
third-party Python dependencies beyond the standard library (and optional
`patroni.dcs` runtime imports when loaded inside Patroni).

Features:
- Automatic Active-Standby failover using HTTP `503` + `X-Mabox-Dcs-Leader`
  leader-hint redirects across 2+ AZ `mabox-dcs` replicas.
- Server-authoritative monotonic TTLs for `leader` and `members/{name}` keys.
- Linearizable CAS (`create_only`, `expected_version`, `expected_owner`) for
  cluster initialization, dynamic config, sync state, and leader handoff.
- Real-time long-polling `watch` woken strictly after `SlateDB` OSS durable
  commit (`await_durable: true`).
"""

from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple, Union

try:
    from patroni.dcs import (  # type: ignore[import-not-found]
        AbstractDCS,
        Cluster,
        ClusterConfig,
        Failover,
        Leader,
        Member,
        Status,
        SyncState,
        TimelineHistory,
    )
    from patroni.exceptions import DCSError  # type: ignore[import-not-found]

    HAS_PATRONI = True
except ImportError:  # pragma: no cover - fallback for standalone unit testing
    HAS_PATRONI = False

    class DCSError(Exception):
        """Fallback Patroni DCSError when `patroni` package is not installed."""

    @dataclass
    class Member:  # type: ignore[no-redef]
        version: int
        name: str
        session: Optional[str]
        data: Dict[str, Any]

        @classmethod
        def from_node(
            cls, version: int, name: str, session: Optional[str], value: str
        ) -> "Member":
            try:
                parsed = json.loads(value) if value else {}
            except ValueError:
                parsed = {"raw": value}
            return cls(version=version, name=name, session=session, data=parsed)

    @dataclass
    class Leader:  # type: ignore[no-redef]
        index: int
        session: Optional[str]
        member: Member

        @property
        def name(self) -> str:
            return self.member.name

    @dataclass
    class ClusterConfig:  # type: ignore[no-redef]
        index: int
        data: Dict[str, Any]
        modify_index: int

        @classmethod
        def from_node(
            cls, index: int, value: str, modify_index: Optional[int] = None
        ) -> "ClusterConfig":
            parsed = json.loads(value) if value else {}
            return cls(
                index=index,
                data=parsed,
                modify_index=index if modify_index is None else modify_index,
            )

    @dataclass
    class SyncState:  # type: ignore[no-redef]
        index: int
        leader: Optional[str]
        sync_standby: Optional[str]
        quorum: int = 0

        @classmethod
        def from_node(cls, index: int, value: Optional[str]) -> "SyncState":
            if not value:
                return cls(index=index, leader=None, sync_standby=None, quorum=0)
            parsed = json.loads(value)
            return cls(
                index=index,
                leader=parsed.get("leader"),
                sync_standby=parsed.get("sync_standby"),
                quorum=int(parsed.get("quorum", 0)),
            )

        @classmethod
        def empty(cls, index: int = 0) -> "SyncState":
            return cls(index=index, leader=None, sync_standby=None, quorum=0)

    @dataclass
    class Failover:  # type: ignore[no-redef]
        index: int
        leader: Optional[str]
        candidate: Optional[str]
        scheduled_at: Optional[str]

        @classmethod
        def from_node(cls, index: int, value: Optional[str]) -> "Failover":
            if not value:
                return cls(index=index, leader=None, candidate=None, scheduled_at=None)
            parsed = json.loads(value)
            return cls(
                index=index,
                leader=parsed.get("leader"),
                candidate=parsed.get("candidate"),
                scheduled_at=parsed.get("scheduled_at"),
            )

    @dataclass
    class TimelineHistory:  # type: ignore[no-redef]
        index: int
        value: str
        lines: List[Any] = field(default_factory=list)

        @classmethod
        def from_node(cls, index: int, value: str) -> "TimelineHistory":
            try:
                lines = json.loads(value) if value else []
            except ValueError:
                lines = []
            return cls(index=index, value=value, lines=lines)

    @dataclass
    class Status:  # type: ignore[no-redef]
        last_lsn: int
        slots: Dict[str, int]
        retain_slots: List[str] = field(default_factory=list)

        @classmethod
        def from_node(cls, value: Optional[str]) -> "Status":
            if not value:
                return cls(last_lsn=0, slots={})
            parsed = json.loads(value)
            return cls(
                last_lsn=int(parsed.get("optime", 0)),
                slots=dict(parsed.get("slots", {})),
                retain_slots=list(parsed.get("retain_slots", [])),
            )

        @classmethod
        def empty(cls) -> "Status":
            return cls(last_lsn=0, slots={})

    @dataclass
    class Cluster:  # type: ignore[no-redef]
        initialize: Optional[str]
        config: Optional[ClusterConfig]
        leader: Optional[Leader]
        status: Status
        members: List[Member]
        failover: Optional[Failover]
        sync: SyncState
        history: Optional[TimelineHistory]
        failsafe: Optional[Dict[str, str]] = None

    class AbstractDCS:  # type: ignore[no-redef]
        """Minimal standalone base matching Patroni's `AbstractDCS` contract."""

        def __init__(self, config: Dict[str, Any]) -> None:
            self._name: str = str(config["name"])
            self._scope: str = str(config["scope"])
            self._ttl: int = int(config.get("ttl", 30))
            self._retry_timeout: float = float(config.get("retry_timeout", 10))
            self._loop_wait: float = float(config.get("loop_wait", 10))
            self._cluster: Optional[Cluster] = None
            self._last_seen: float = 0.0
            self.event = threading.Event()

        @property
        def name(self) -> str:
            return self._name

        @property
        def scope(self) -> str:
            return self._scope

        @property
        def ttl(self) -> int:
            return self._ttl

        def set_ttl(self, ttl: int) -> bool:
            ttl_int = int(ttl)
            if ttl_int != self._ttl:
                self._ttl = ttl_int
                return True
            return False

        def set_retry_timeout(self, retry_timeout: float) -> None:
            self._retry_timeout = float(retry_timeout)

        def get_cluster(self, force: bool = False) -> Cluster:
            cluster = self._load_cluster("", self._cluster_loader)
            self._cluster = cluster
            self._last_seen = time.monotonic()
            return cluster

        def _load_cluster(self, path: str, loader: Callable[[Any], Cluster]) -> Cluster:
            raise NotImplementedError

        def _cluster_loader(self, data: Any) -> Cluster:
            raise NotImplementedError


class MaboxDCSError(DCSError):
    """Error raised when all `mabox-dcs` endpoints are unavailable or fail."""


DEFAULT_LOOP_WAIT: float = 10.0
DEFAULT_TTL: int = 30
DEFAULT_RETRY_TIMEOUT: float = 10.0


def _parse_lsn(raw: Union[int, str]) -> int:
    """Convert a Patroni LSN (integer, decimal string, or PostgreSQL `X/Y` hex string) to int."""
    if isinstance(raw, int):
        return raw
    text = str(raw).strip()
    if "/" in text:
        hi_hex, lo_hex = text.split("/", 1)
        return (int(hi_hex, 16) << 32) | int(lo_hex, 16)
    return int(text)


def probe_failsafe_peers(
    failsafe_members: Dict[str, str],
    self_name: str,
    leader_name: str,
    timeout: float = 2.0,
) -> Tuple[bool, List[str]]:
    """Execute Patroni `failsafe_mode` peer reachability probes against all peer REST APIs.

    Returns `(all_peers_reachable, unreachable_peer_names)`. A Primary stays online
    during a DCS outage ONLY when every other member listed in `failsafe_members`
    acknowledges `POST {api_url}/failsafe` with HTTP 200.
    """
    peers = [
        (name, url.rstrip("/"))
        for name, url in sorted(failsafe_members.items())
        if name != self_name
    ]
    if not peers:
        return True, []

    unreachable: List[str] = []
    payload = json.dumps({"name": leader_name}).encode("utf-8")
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    for peer_name, base_url in peers:
        url = base_url if base_url.endswith("/failsafe") else f"{base_url}/failsafe"
        req = urllib.request.Request(url, data=payload, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=max(0.2, float(timeout))) as resp:
                if int(resp.getcode()) != 200:
                    unreachable.append(peer_name)
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError):
            unreachable.append(peer_name)
    return len(unreachable) == 0, unreachable


def _normalize_endpoints(config: Dict[str, Any]) -> List[str]:
    """Extract normalized HTTP base URLs from Patroni DCS configuration."""
    raw = config.get("endpoints") or config.get("hosts")
    urls: List[str] = []
    if isinstance(raw, str):
        items: Iterable[str] = [part.strip() for part in raw.split(",") if part.strip()]
    elif isinstance(raw, (list, tuple)):
        items = [str(item).strip() for item in raw if str(item).strip()]
    elif config.get("host"):
        host = str(config["host"]).strip()
        port = config.get("port", 2379)
        if "://" in host:
            items = [host]
        else:
            scheme = str(config.get("protocol", "http"))
            items = [f"{scheme}://{host}:{port}"]
    else:
        items = ["http://127.0.0.1:2379"]

    for item in items:
        url = item if "://" in item else f"http://{item}"
        url = url.rstrip("/")
        if url not in urls:
            urls.append(url)
    return urls


class MaboxDCS(AbstractDCS):
    """Patroni `AbstractDCS` implementation targeting Active-Standby `mabox-dcs`."""

    def __init__(self, config: Dict[str, Any], mpp: Any = None) -> None:
        normalized_cfg = dict(config)
        normalized_cfg.setdefault("ttl", DEFAULT_TTL)
        normalized_cfg.setdefault("loop_wait", DEFAULT_LOOP_WAIT)
        normalized_cfg.setdefault("retry_timeout", DEFAULT_RETRY_TIMEOUT)
        if HAS_PATRONI:
            if mpp is None:
                from patroni.postgresql.mpp import Null  # type: ignore[import-not-found]

                mpp = Null({})
            super().__init__(normalized_cfg, mpp)
            self._scope: str = str(normalized_cfg["scope"])
            self._ttl: int = int(normalized_cfg["ttl"])
            self._retry_timeout: float = float(normalized_cfg["retry_timeout"])
            self._loop_wait: float = float(normalized_cfg["loop_wait"])
        else:
            super().__init__(normalized_cfg)
        self._endpoints: List[str] = _normalize_endpoints(normalized_cfg)
        self._active_idx: int = 0
        self._request_timeout: float = float(normalized_cfg.get("request_timeout", 5.0))
        self._last_cluster_index: int = 0
        self._cluster_id: str = urllib.parse.quote(str(normalized_cfg["scope"]), safe="")
        self._last_published_failsafe: Optional[Tuple[int, str]] = None

    @property
    def name(self) -> str:
        return str(self._name)

    @property
    def scope(self) -> str:
        return str(self._scope)

    @property
    def ttl(self) -> int:
        return int(self._ttl)

    def set_ttl(self, ttl: int) -> bool:
        ttl_int = int(ttl)
        if ttl_int != self._ttl:
            self._ttl = ttl_int
            return True
        return False

    def set_retry_timeout(self, retry_timeout: float) -> None:
        self._retry_timeout = float(retry_timeout)

    @property
    def loop_wait(self) -> float:
        return float(getattr(self, "_loop_wait", DEFAULT_LOOP_WAIT))

    def set_loop_wait(self, loop_wait: float) -> None:
        self._loop_wait = max(1.0, float(loop_wait))

    def reload_config(self, config: Any) -> None:
        """Apply Patroni dynamic DCS configuration updates (ttl, loop_wait, retry_timeout, endpoints)."""
        if "ttl" in config:
            self.set_ttl(int(config["ttl"]))
        if "loop_wait" in config:
            self.set_loop_wait(float(config["loop_wait"]))
            if HAS_PATRONI and hasattr(self, "_set_loop_wait"):
                self._set_loop_wait(int(config["loop_wait"]))
        if "retry_timeout" in config:
            self.set_retry_timeout(float(config["retry_timeout"]))
        dcs_section = config
        if isinstance(config, dict) or hasattr(config, "get"):
            nested = config.get("mabox_dcs") or config.get("maboxdcs")
            if isinstance(nested, dict):
                dcs_section = nested
        if any(k in dcs_section for k in ("endpoints", "hosts", "host")):
            new_endpoints = _normalize_endpoints(dcs_section)
            if new_endpoints:
                current_active = self.active_endpoint
                self._endpoints = new_endpoints
                self._active_idx = (
                    new_endpoints.index(current_active) if current_active in new_endpoints else 0
                )

    @property
    def endpoints(self) -> List[str]:
        return list(self._endpoints)

    @property
    def active_endpoint(self) -> str:
        return self._endpoints[self._active_idx]

    @property
    def last_cluster_index(self) -> int:
        return self._last_cluster_index

    def _ttl_ms(self) -> int:
        return max(1000, int(self.ttl) * 1000)

    def _request(
        self,
        method: str,
        path: str,
        payload: Optional[Dict[str, Any]] = None,
        timeout: Optional[float] = None,
    ) -> Tuple[int, Dict[str, Any]]:
        """Execute an HTTP/JSON call with automatic `503` Active-leader failover."""
        req_timeout = self._request_timeout if timeout is None else max(1.0, float(timeout))
        body_bytes = None if payload is None else json.dumps(payload).encode("utf-8")
        headers = {"Accept": "application/json"}
        if body_bytes is not None:
            headers["Content-Type"] = "application/json"

        tried: List[str] = []
        queue: List[str] = [
            self._endpoints[(self._active_idx + offset) % len(self._endpoints)]
            for offset in range(len(self._endpoints))
        ]
        last_err: Optional[str] = None

        while queue:
            base_url = queue.pop(0)
            if base_url in tried:
                continue
            tried.append(base_url)

            url = f"{base_url}{path}"
            req = urllib.request.Request(url, data=body_bytes, headers=headers, method=method)
            try:
                with urllib.request.urlopen(req, timeout=req_timeout) as resp:
                    status = int(resp.getcode())
                    raw = resp.read()
                    parsed = json.loads(raw.decode("utf-8")) if raw else {}
                    if isinstance(parsed, dict) and "cluster_index" in parsed:
                        try:
                            self._last_cluster_index = max(
                                self._last_cluster_index, int(parsed["cluster_index"])
                            )
                        except (TypeError, ValueError):
                            pass
                    self._remember_active(base_url)
                    return status, parsed
            except urllib.error.HTTPError as exc:
                status = int(exc.code)
                raw = exc.read()
                try:
                    parsed = json.loads(raw.decode("utf-8")) if raw else {}
                except ValueError:
                    parsed = {"error": raw.decode("utf-8", errors="replace")}

                if status in (404, 409):
                    self._remember_active(base_url)
                    return status, parsed

                if status == 503:
                    hint = exc.headers.get("X-Mabox-Dcs-Leader") if exc.headers else None
                    if not hint and isinstance(parsed, dict):
                        hint = parsed.get("leader_url")
                    if hint:
                        hint_url = str(hint).rstrip("/")
                        if hint_url not in tried and hint_url not in queue:
                            queue.insert(0, hint_url)
                    last_err = f"503 from {base_url}: {parsed.get('error', 'not_active')}"
                    continue

                last_err = f"HTTP {status} from {base_url}: {parsed}"
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                last_err = f"transport error to {base_url}: {exc}"

        raise MaboxDCSError(f"mabox-dcs request {method} {path} failed: {last_err}")

    def _remember_active(self, base_url: str) -> None:
        normalized = base_url.rstrip("/")
        if normalized not in self._endpoints:
            self._endpoints.append(normalized)
        self._active_idx = self._endpoints.index(normalized)

    def _cluster_path(self, suffix: str = "") -> str:
        return f"/v1/clusters/{self._cluster_id}{suffix}"

    def _kv_path(self, key: str) -> str:
        encoded = "/".join(urllib.parse.quote(seg, safe="") for seg in key.split("/"))
        return self._cluster_path(f"/kv/{encoded}")

    def _build_cluster_from_snapshot(self, snap: Dict[str, Any]) -> Cluster:
        self._last_cluster_index = int(snap.get("cluster_index", 0))

        init_node = snap.get("initialize")
        initialize = str(init_node["value"]) if init_node else None

        cfg_node = snap.get("config")
        config_obj = (
            ClusterConfig.from_node(int(cfg_node["version"]), str(cfg_node["value"]))
            if cfg_node
            else None
        )

        members_map: Dict[str, Member] = {}
        for name, node in sorted((snap.get("members") or {}).items()):
            member = Member.from_node(
                int(node["version"]),
                name,
                node.get("owner"),
                str(node.get("value", "")),
            )
            members_map[name] = member

        leader_node = snap.get("leader")
        leader_obj: Optional[Leader] = None
        if leader_node:
            leader_name = str(leader_node.get("owner") or leader_node.get("value"))
            leader_member = members_map.get(leader_name) or Member.from_node(
                int(leader_node["version"]), leader_name, leader_name, "{}"
            )
            leader_obj = Leader(int(leader_node["version"]), leader_name, leader_member)

        sync_node = snap.get("sync")
        sync_obj = (
            SyncState.from_node(int(sync_node["version"]), str(sync_node["value"]))
            if sync_node
            else (SyncState.empty(None) if HAS_PATRONI else SyncState.empty(0))
        )

        failover_node = snap.get("failover")
        failover_obj = (
            Failover.from_node(int(failover_node["version"]), str(failover_node["value"]))
            if failover_node
            else None
        )

        history_node = snap.get("history")
        history_obj = (
            TimelineHistory.from_node(int(history_node["version"]), str(history_node["value"]))
            if history_node
            else None
        )

        status_node = snap.get("status")
        status_obj = (
            Status.from_node(str(status_node["value"])) if status_node else Status.empty()
        )

        failsafe_node = (snap.get("keys") or {}).get("failsafe")
        failsafe_obj: Optional[Dict[str, str]] = None
        if failsafe_node:
            try:
                failsafe_obj = json.loads(str(failsafe_node["value"]))
            except ValueError:
                failsafe_obj = None

        return Cluster(
            initialize=initialize,
            config=config_obj,
            leader=leader_obj,
            status=status_obj,
            members=list(members_map.values()),
            failover=failover_obj,
            sync=sync_obj,
            history=history_obj,
            failsafe=failsafe_obj,
        )

    def _cluster_loader(self, data: Any) -> Cluster:
        if not isinstance(data, dict):
            raise MaboxDCSError(f"unexpected cluster snapshot payload: {type(data)!r}")
        return self._build_cluster_from_snapshot(data)

    def _postgresql_cluster_loader(self, path: Any) -> Cluster:
        return self._cluster_loader(path)

    def _mpp_cluster_loader(self, path: Any) -> Dict[int, Cluster]:
        return {}

    def _load_cluster(self, path: str, loader: Callable[[Any], Any]) -> Any:
        status, data = self._request("GET", self._cluster_path())
        if status != 200:
            raise MaboxDCSError(f"failed to load cluster snapshot: HTTP {status} {data}")
        return loader(data)

    def initialize(self, create_new: bool = True, sysid: str = "") -> bool:
        status, _ = self._request(
            "PUT",
            self._kv_path("initialize"),
            {"value": sysid, "create_only": bool(create_new)},
        )
        return status == 200

    def cancel_initialization(self) -> bool:
        status, _ = self._request("DELETE", self._kv_path("initialize"))
        return status in (200, 404)

    def attempt_to_acquire_leader(self, permanent: bool = False) -> bool:
        self._last_published_failsafe = None
        if permanent:
            status, _ = self._request(
                "PUT",
                self._kv_path("leader"),
                {"value": self.name, "owner": self.name, "create_only": True},
            )
            return status == 200
        status, data = self._request(
            "POST",
            self._cluster_path("/leader/acquire"),
            {"owner": self.name, "value": self.name, "ttl_ms": self._ttl_ms()},
        )
        return status == 200 and bool(data.get("acquired", False))

    def take_leader(self) -> bool:
        """Unconditionally claim leadership (used by Patroni switchover / forced promotion)."""
        self._last_published_failsafe = None
        status, _ = self._request(
            "PUT",
            self._kv_path("leader"),
            {"value": self.name, "owner": self.name, "ttl_ms": self._ttl_ms()},
        )
        return status == 200

    def _write_failsafe(self, value: str) -> bool:
        status, _ = self._request(
            "PUT",
            self._kv_path("failsafe"),
            {"value": value, "owner": self.name},
        )
        if status == 200:
            self._last_published_failsafe = None
        return status == 200

    def write_failsafe(self, value: Union[str, Dict[str, str]]) -> bool:
        """Persist Patroni `failsafe_mode` member REST API map to `mabox-dcs`."""
        if isinstance(value, dict):
            if HAS_PATRONI:
                super().write_failsafe(value)
                return True
            return self._write_failsafe(json.dumps(value, sort_keys=True))
        return self._write_failsafe(value)

    def delete_failsafe(self) -> bool:
        """Remove Patroni `failsafe` key when disabling failsafe mode or resetting cluster."""
        self._last_published_failsafe = None
        status, _ = self._request("DELETE", self._kv_path("failsafe"))
        return status in (200, 404)

    def _write_status(self, value: str) -> bool:
        status, _ = self._request(
            "PUT",
            self._kv_path("status"),
            {"value": value, "owner": self.name},
        )
        return status == 200

    def write_status(self, value: Union[str, Dict[str, Any]]) -> bool:
        """Persist Patroni cluster `status` JSON (`optime`, `slots`, `retain_slots`)."""
        if isinstance(value, dict):
            if HAS_PATRONI:
                super().write_status(value)
                return True
            return self._write_status(json.dumps(value, sort_keys=True))
        return self._write_status(value)

    def _write_leader_optime(self, last_lsn: str) -> bool:
        return self._write_status(json.dumps({"optime": _parse_lsn(last_lsn)}, sort_keys=True))

    def write_leader_optime(self, last_lsn: Union[int, str]) -> bool:
        """Publish primary WAL LSN (`optime`) for synchronous standby & `pg_rewind` safety."""
        parsed = _parse_lsn(last_lsn)
        if HAS_PATRONI:
            super().write_leader_optime(parsed)
            return True
        return self._write_leader_optime(str(parsed))

    @staticmethod
    def _extract_leader_version(leader: Any) -> Optional[int]:
        if leader is None:
            return None
        ver = getattr(leader, "version", None)
        if ver is None:
            ver = getattr(leader, "index", None)
        if ver is None and hasattr(leader, "leader") and leader.leader is not None:
            ver = getattr(leader.leader, "version", None)
            if ver is None:
                ver = getattr(leader.leader, "index", None)
        return int(ver) if ver is not None else None

    def _update_leader(
        self,
        leader: Union[Leader, Cluster],
        last_lsn: Optional[Union[int, str]] = None,
        slots: Optional[Dict[str, int]] = None,
        failsafe: Optional[Dict[str, str]] = None,
    ) -> bool:
        expected_version = self._extract_leader_version(leader)
        body: Dict[str, Any] = {
            "owner": self.name,
            "value": self.name,
            "ttl_ms": self._ttl_ms(),
        }
        if expected_version is not None:
            body["expected_version"] = int(expected_version)

        status, data = self._request("POST", self._cluster_path("/leader/renew"), body)
        if status != 200 or not data.get("renewed", False):
            self._last_published_failsafe = None
            return False

        new_leader_version = int((data.get("record") or {}).get("version", 0))

        if last_lsn is not None or slots is not None:
            status_payload: Dict[str, Any] = {}
            if last_lsn is not None:
                status_payload["optime"] = _parse_lsn(last_lsn)
            if slots is not None:
                status_payload["slots"] = slots
            self._write_status(json.dumps(status_payload, sort_keys=True))
        if failsafe is not None:
            encoded_failsafe = json.dumps(failsafe, sort_keys=True)
            prev_ver = expected_version if expected_version is not None else -1
            if self._last_published_failsafe != (int(prev_ver), encoded_failsafe):
                if self._write_failsafe(encoded_failsafe):
                    self._last_published_failsafe = (new_leader_version, encoded_failsafe)
            else:
                self._last_published_failsafe = (new_leader_version, encoded_failsafe)
        return True

    def update_leader(
        self,
        cluster: Cluster,
        last_lsn: Optional[Union[int, str]],
        slots: Optional[Dict[str, int]] = None,
        failsafe: Optional[Dict[str, str]] = None,
    ) -> bool:
        if HAS_PATRONI:
            parsed_lsn = _parse_lsn(last_lsn) if last_lsn is not None else None
            return super().update_leader(cluster, parsed_lsn, slots=slots, failsafe=failsafe)
        return self._update_leader(cluster, last_lsn, slots=slots, failsafe=failsafe)

    def _delete_leader(self, leader: Optional[Leader]) -> bool:
        self._last_published_failsafe = None
        body: Dict[str, Any] = {"owner": self.name}
        expected_version = self._extract_leader_version(leader)
        if expected_version is not None:
            body["expected_version"] = expected_version
        status, data = self._request("POST", self._cluster_path("/leader/release"), body)
        return status == 200 and bool(data.get("released", False))

    def delete_leader(
        self, leader: Optional[Leader] = None, last_lsn: Optional[Union[int, str]] = None
    ) -> bool:
        if last_lsn is not None:
            self.write_leader_optime(last_lsn)
        return self._delete_leader(leader)

    def touch_member(self, data: Dict[str, Any]) -> bool:
        status, _ = self._request(
            "PUT",
            self._kv_path(f"members/{self.name}"),
            {
                "value": json.dumps(data, sort_keys=True),
                "owner": self.name,
                "ttl_ms": self._ttl_ms(),
            },
        )
        return status == 200

    def delete_member(self) -> bool:
        status, _ = self._request(
            "DELETE",
            self._kv_path(f"members/{self.name}"),
            {"expected_owner": self.name},
        )
        return status in (200, 404)

    def set_config_value(
        self,
        value: str,
        index: Optional[Any] = None,
        *,
        version: Optional[Any] = None,
    ) -> bool:
        expected = version if version is not None else index
        body: Dict[str, Any] = {"value": value}
        if expected is not None:
            body["expected_version"] = int(expected)
        status, _ = self._request("PUT", self._kv_path("config"), body)
        return status == 200

    def set_failover_value(
        self,
        value: str,
        index: Optional[Any] = None,
        *,
        version: Optional[Any] = None,
    ) -> bool:
        expected = version if version is not None else index
        body: Dict[str, Any] = {"value": value}
        if expected is not None:
            body["expected_version"] = int(expected)
        status, _ = self._request("PUT", self._kv_path("failover"), body)
        return status == 200

    def set_sync_state_value(
        self,
        value: str,
        index: Optional[Any] = None,
        *,
        version: Optional[Any] = None,
    ) -> Union[int, bool]:
        expected = version if version is not None else index
        body: Dict[str, Any] = {"value": value}
        if expected is not None:
            expected_int = int(expected)
            if expected_int == 0:
                body["create_only"] = True
            else:
                body["expected_version"] = expected_int
        status, data = self._request("PUT", self._kv_path("sync"), body)
        if status != 200:
            return False
        rec = data.get("record") if isinstance(data, dict) else None
        if isinstance(rec, dict) and rec.get("version") is not None:
            return int(rec["version"])
        if isinstance(data, dict) and data.get("version") is not None:
            return int(data["version"])
        return 1

    def delete_sync_state(
        self,
        index: Optional[Any] = None,
        *,
        version: Optional[Any] = None,
    ) -> bool:
        expected = version if version is not None else index
        body: Optional[Dict[str, Any]] = (
            {"expected_version": int(expected)} if expected is not None else None
        )
        status, _ = self._request("DELETE", self._kv_path("sync"), body)
        return status in (200, 404)

    def set_history_value(self, value: str) -> bool:
        status, _ = self._request("PUT", self._kv_path("history"), {"value": value})
        return status == 200

    def delete_cluster(self) -> bool:
        self._last_published_failsafe = None
        status, _ = self._request("DELETE", self._cluster_path())
        return status == 200

    def watch(self, leader_version: Optional[Any], timeout: float) -> bool:
        try:
            if hasattr(self, "event") and self.event.is_set():
                return True
            if HAS_PATRONI and leader_version is None:
                return super().watch(None, timeout)
            wait_ms = max(0, int(float(timeout) * 1000))
            wait_index = self._last_cluster_index
            if wait_index == 0 and leader_version is not None:
                wait_index = int(leader_version)
            query = urllib.parse.urlencode({"wait_index": wait_index, "wait_ms": wait_ms})
            try:
                status, data = self._request(
                    "GET",
                    self._cluster_path(f"/watch?{query}"),
                    timeout=max(self._request_timeout, float(timeout) + 2.0),
                )
            except MaboxDCSError:
                if HAS_PATRONI:
                    return super().watch(None, timeout)
                return False
            if status != 200:
                if HAS_PATRONI:
                    return super().watch(None, timeout)
                return False
            if "cluster_index" in data:
                self._last_cluster_index = int(data["cluster_index"])
            return bool(data.get("changed", False))
        finally:
            if hasattr(self, "event"):
                self.event.clear()


# Patroni's dynamic_loader.find_class_in_module matches `cls.__name__.lower() == module_name`.
# Exporting `Mabox_DCS` alongside `MaboxDCS` enables auto-discovery whether installed as
# `patroni/dcs/mabox_dcs.py` (`mabox_dcs:`) or `patroni/dcs/maboxdcs.py` (`maboxdcs:`).
Mabox_DCS = MaboxDCS
