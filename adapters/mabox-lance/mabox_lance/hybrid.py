"""MotherDuck-style Workload-Gated Hybrid / Dual Execution client (`mabox://`, RFC-0005 Phase 3, #174).

Attaches a remote `mabox://<tenant>/<lake_id>[@<branch>]` lake hosted by stateless HA
`mabox-duck-server`, delegates heavy OSS Parquet scans & aggregations to cloud `mabox`
sandboxes when `estimated_remote_scan_bytes` exceeds the pushdown threshold, verifies
host-signed `#125` execution attestation receipts in constant time, and reconstructs
dense columnar batches into PyArrow / local DuckDB for zero-copy local joins with small
CSV files or DataFrames.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import urllib.request
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from .layout import DEFAULT_BRANCH, validate_lake_identifier

try:
    import pyarrow as _PA  # type: ignore[import-not-found]
except ImportError:
    _PA = None

try:
    import duckdb as _DUCKDB  # type: ignore[import-not-found]
except ImportError:
    _DUCKDB = None


@dataclass(frozen=True)
class MaboxLakeUri:
    tenant: str
    lake_id: str
    branch: str = DEFAULT_BRANCH

    def to_canonical_uri(self) -> str:
        if self.branch == DEFAULT_BRANCH:
            return f"mabox://{self.tenant}/{self.lake_id}"
        return f"mabox://{self.tenant}/{self.lake_id}@{self.branch}"


def parse_mabox_lake_uri(raw: str) -> MaboxLakeUri:
    """Parse and validate `mabox://<tenant>/<lake_id>[@<branch>]` fail-closed (`INV-SEC15`)."""
    trimmed = raw.strip()
    if not trimmed.startswith("mabox://"):
        raise ValueError("URI must start with 'mabox://'")
    rest = trimmed[len("mabox://") :]
    if any(ch in rest for ch in ("?", "#", " ", "\t", "\n", "\r")):
        raise ValueError("mabox:// URI must not contain whitespace, query, or fragment")
    parts = rest.split("/")
    if len(parts) != 2:
        raise ValueError("mabox:// URI must have exact form 'mabox://<tenant>/<lake>[@<branch>]'")
    tenant, lake_part = parts
    if "@" in tenant or ":" in tenant:
        raise ValueError("mabox:// URI must never embed credentials in tenant authority")
    validate_lake_identifier("tenant", tenant)
    if "@" in lake_part:
        lake_id, branch = lake_part.split("@", 1)
        validate_lake_identifier("lake_id", lake_id)
        validate_lake_identifier("branch", branch)
    else:
        lake_id = lake_part
        branch = DEFAULT_BRANCH
        validate_lake_identifier("lake_id", lake_id)
    return MaboxLakeUri(tenant=tenant, lake_id=lake_id, branch=branch)


def verify_query_attestation(receipt: Dict[str, Any], *, secret: bytes, expected_key_id: str = "mabox-duck-host-k1") -> bool:
    """Verify a host-signed `#125` query execution attestation receipt in constant time."""
    if receipt.get("key_id") != expected_key_id:
        return False
    if receipt.get("algorithm") != "hmac-sha256":
        return False
    payload = receipt.get("payload")
    if not isinstance(payload, dict):
        return False
    # Rust `serde_json::to_value(&struct)` serializes keys in BTreeMap (sorted) order with compact separators.
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    expected_sha = hashlib.sha256(canonical).hexdigest()
    if not hmac.compare_digest(expected_sha, str(receipt.get("payload_sha256", ""))):
        return False
    expected_sig = hmac.new(secret, canonical, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected_sig, str(receipt.get("signature_hex", "")))


def columnar_response_to_dict_columns(columnar: Dict[str, Any]) -> Dict[str, List[Any]]:
    """Convert `ColumnarFlightResponse` JSON into dense column-name -> values mapping."""
    schema = columnar.get("schema", [])
    columns = columnar.get("columns", [])
    row_count = int(columnar.get("row_count", 0))
    out: Dict[str, List[Any]] = {}
    for field, col in zip(schema, columns):
        name = str(field["name"])
        col_type = col.get("type")
        if col_type == "null":
            out[name] = [None] * row_count
        else:
            out[name] = list(col.get("values", []))
    return out


def columnar_response_to_arrow_table(columnar: Dict[str, Any]) -> Any:
    """Reconstruct a zero-copy `pyarrow.Table` from `ColumnarFlightResponse`."""
    if _PA is None:
        raise RuntimeError("pyarrow is required to reconstruct Arrow tables")
    cols = columnar_response_to_dict_columns(columnar)
    return _PA.table(cols)


class MaboxHybridClient:
    """Client for MotherDuck-style workload-gated Hybrid / Dual Execution over `mabox://` lakes."""

    def __init__(
        self,
        *,
        server_url: str,
        lake_uri: str,
        role: str = "readonly",
        auth_token: Optional[str] = None,
        attestation_secret: Optional[bytes] = None,
        timeout_secs: float = 30.0,
    ) -> None:
        self.server_url = server_url.rstrip("/")
        self.uri = parse_mabox_lake_uri(lake_uri)
        self.role = role
        self.auth_token = auth_token
        self.attestation_secret = attestation_secret
        self.timeout_secs = timeout_secs

    def _post_json(self, path: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        headers = {
            "Content-Type": "application/json",
            "X-Mabox-Tenant": self.uri.tenant,
            "X-Mabox-Role": self.role,
        }
        if self.auth_token:
            headers["Authorization"] = f"Bearer {self.auth_token}"
        req = urllib.request.Request(
            f"{self.server_url}{path}",
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout_secs) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def plan(
        self,
        *,
        sql: str,
        estimated_remote_scan_bytes: int,
        estimated_local_input_bytes: int = 0,
        pushdown_supported: bool = True,
        read_only: bool = True,
    ) -> Dict[str, Any]:
        return self._post_json(
            f"/v1/lakes/{self.uri.lake_id}/hybrid/plan",
            {
                "sql": sql,
                "remote_uri": self.uri.to_canonical_uri(),
                "branch": self.uri.branch,
                "estimated_remote_scan_bytes": estimated_remote_scan_bytes,
                "estimated_local_input_bytes": estimated_local_input_bytes,
                "pushdown_supported": pushdown_supported,
                "read_only": read_only,
            },
        )

    def execute_pushdown(
        self,
        *,
        sql: str,
        estimated_remote_scan_bytes: int,
        estimated_local_input_bytes: int = 0,
        requested_memory_mib: int = 256,
        pushdown_supported: bool = True,
        read_only: bool = True,
    ) -> Tuple[Dict[str, Any], Optional[Dict[str, Any]]]:
        """Run workload-gated hybrid query, verifying `#125` attestation when secret is supplied."""
        resp = self._post_json(
            f"/v1/lakes/{self.uri.lake_id}/hybrid/query",
            {
                "sql": sql,
                "remote_uri": self.uri.to_canonical_uri(),
                "branch": self.uri.branch,
                "estimated_remote_scan_bytes": estimated_remote_scan_bytes,
                "estimated_local_input_bytes": estimated_local_input_bytes,
                "requested_memory_mib": requested_memory_mib,
                "pushdown_supported": pushdown_supported,
                "read_only": read_only,
            },
        )
        attestation = resp.get("attestation")
        if self.attestation_secret is not None and attestation is not None:
            if not verify_query_attestation(attestation, secret=self.attestation_secret):
                raise PermissionError("INV-SEC15: cloud execution attestation signature verification failed")
        return resp["plan"], resp.get("columnar_result")

    def join_cloud_pushdown_with_local_arrow(
        self,
        *,
        remote_sql: str,
        local_arrow_table: Any,
        join_sql: str,
        estimated_remote_scan_bytes: int,
        remote_view_name: str = "cloud_agg",
        local_view_name: str = "local_df",
    ) -> Any:
        """Push heavy scan/agg to cloud `mabox` sandbox and join compact Arrow result locally in DuckDB."""
        if _PA is None or _DUCKDB is None:
            raise RuntimeError("join_cloud_pushdown_with_local_arrow requires pyarrow and duckdb")
        local_bytes = int(getattr(local_arrow_table, "nbytes", 0))
        plan, columnar = self.execute_pushdown(
            sql=remote_sql,
            estimated_remote_scan_bytes=estimated_remote_scan_bytes,
            estimated_local_input_bytes=local_bytes,
            pushdown_supported=True,
            read_only=True,
        )
        if plan["route"] != "cloud_pushdown_arrow_stream" or columnar is None:
            raise RuntimeError(f"expected cloud_pushdown_arrow_stream route, got {plan['route']!r}")
        remote_arrow = columnar_response_to_arrow_table(columnar)
        con = _DUCKDB.connect(database=":memory:")
        try:
            con.register(remote_view_name, remote_arrow)
            con.register(local_view_name, local_arrow_table)
            rel = con.sql(join_sql)
            if hasattr(rel, "to_arrow_table"):
                return rel.to_arrow_table()
            if hasattr(rel, "fetch_arrow_table"):
                return rel.fetch_arrow_table()
            res = rel.arrow()
            return res.read_all() if hasattr(res, "read_all") else res
        finally:
            con.close()
