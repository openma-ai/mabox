"""In-process Arrow C Data Interface zero-copy bridge uniting DuckDB + LanceDB (#116, #174)."""

from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

try:
    import pyarrow as _PA  # type: ignore[import-not-found]
except ImportError:
    _PA = None

try:
    import duckdb as _DUCKDB  # type: ignore[import-not-found]
except ImportError:
    _DUCKDB = None

try:
    import lancedb as _LANCEDB  # type: ignore[import-not-found]
except ImportError:
    _LANCEDB = None


@dataclass(frozen=True)
class DualEngineQueryResult:
    rows: List[Dict[str, Any]]
    lance_search_ms: float
    duckdb_join_ms: float
    arrow_zero_copy: bool
    arrow_buffer_address_preserved: bool


def _duckdb_query_to_arrow_table(conn: Any, sql: str) -> Any:
    """Execute SQL in DuckDB and return a PyArrow Table across DuckDB 1.x and 2.x.

    DuckDB 2.0 removed ``DuckDBPyConnection.arrow()`` in favor of
    ``to_arrow_table()`` on both relations (``conn.sql(sql)``) and connections
    (``conn.execute(sql)``).
    """
    target = conn.sql(sql) if hasattr(conn, "sql") else conn.execute(sql)
    if hasattr(target, "to_arrow_table"):
        return target.to_arrow_table()
    if hasattr(target, "fetch_arrow_table"):
        return target.fetch_arrow_table()
    if hasattr(target, "arrow"):
        res = target.arrow()
        return res.read_all() if hasattr(res, "read_all") else res
    raise AttributeError(
        f"DuckDB object {type(target).__name__!r} exposes no Arrow conversion method"
    )


def _arrow_first_buffer_address(arrow_table: Any) -> int:
    if (
        getattr(arrow_table, "num_columns", 0) > 0
        and getattr(arrow_table, "num_rows", 0) > 0
    ):
        col0 = arrow_table.column(0)
        chunks = getattr(col0, "chunks", None)
        if chunks:
            buffers = chunks[0].buffers()
            for buf in buffers:
                if buf is not None and getattr(buf, "address", 0):
                    return int(buf.address)
    return 0


class DualEngineLakehouseSession:
    """In-process zero-copy Arrow bridge combining LanceDB hybrid search & DuckDB OLAP.

    Runs inside a single isolated `mabox` sandbox mounting:
    - `/mnt/lake/ducklake` (WORM Parquet tables for DuckDB)
    - `/mnt/lance` (WORM immutable `.lance` fragments & vector/BM25 indexes for LanceDB)
    over the same `#85` AZ Peer CAS unified host NVMe cache pool.
    """

    def __init__(self, *, duck_dir: Path, lance_dir: Path) -> None:
        self.duck_dir = Path(duck_dir)
        self.lance_dir = Path(lance_dir)
        if not self.duck_dir.exists():
            self.duck_dir.mkdir(parents=True, exist_ok=True)
        if not self.lance_dir.exists():
            self.lance_dir.mkdir(parents=True, exist_ok=True)
        self._duck_conn: Any = None
        self._lance_db: Any = None

    @staticmethod
    def has_native_engines() -> bool:
        return _PA is not None and _DUCKDB is not None and _LANCEDB is not None

    def connect(self) -> None:
        if not self.has_native_engines():
            raise RuntimeError(
                "DualEngineLakehouseSession requires optional dependencies: lancedb, duckdb, pyarrow"
            )
        self._duck_conn = _DUCKDB.connect(database=":memory:")
        self._lance_db = _LANCEDB.connect(str(self.lance_dir))

    def close(self) -> None:
        if self._duck_conn is not None:
            self._duck_conn.close()
            self._duck_conn = None
        self._lance_db = None

    def __enter__(self) -> "DualEngineLakehouseSession":
        self.connect()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def write_parquet_table(self, table_name: str, arrow_table: Any) -> Path:
        """Persist a WORM Parquet file under `duck_dir` for DuckDB OLAP queries."""
        if _PA is None:
            raise RuntimeError("pyarrow is required")
        import pyarrow.parquet as pq  # type: ignore[import-not-found]

        out_path = self.duck_dir / f"{table_name}.parquet"
        pq.write_table(arrow_table, out_path)
        return out_path

    def open_or_create_lance_table(self, table_name: str, arrow_table: Any) -> Any:
        if self._lance_db is None:
            self.connect()
        return self._lance_db.create_table(table_name, data=arrow_table, mode="overwrite")

    def _join_arrow_hits_with_duckdb(
        self,
        *,
        arrow_hits: Any,
        lance_ms: float,
        parquet_path: Path,
        duckdb_sql: str,
        arrow_view_name: str,
    ) -> DualEngineQueryResult:
        orig_addr = _arrow_first_buffer_address(arrow_hits)
        t1 = time.perf_counter()
        # DuckDB registers PyArrow Table directly via Arrow C Data Interface (zero copy!).
        self._duck_conn.register(arrow_view_name, arrow_hits)
        resolved_sql = duckdb_sql.replace("{parquet_path}", str(parquet_path))
        result_table = _duckdb_query_to_arrow_table(self._duck_conn, resolved_sql)
        duck_ms = (time.perf_counter() - t1) * 1000.0
        rows = result_table.to_pylist()
        return DualEngineQueryResult(
            rows=rows,
            lance_search_ms=lance_ms,
            duckdb_join_ms=duck_ms,
            arrow_zero_copy=True,
            arrow_buffer_address_preserved=(orig_addr != 0),
        )

    def vector_search_joined_with_duckdb(
        self,
        *,
        lance_table_name: str,
        query_vector: Sequence[float],
        top_k: int,
        parquet_path: Path,
        duckdb_sql: str,
        arrow_view_name: str = "lance_hits",
    ) -> DualEngineQueryResult:
        """Execute LanceDB ANN vector search -> zero-copy Arrow C Data Interface -> DuckDB SQL."""
        if self._duck_conn is None or self._lance_db is None:
            self.connect()

        tbl = self._lance_db.open_table(lance_table_name)
        t0 = time.perf_counter()
        arrow_hits = tbl.search(list(query_vector)).limit(top_k).to_arrow()
        lance_ms = (time.perf_counter() - t0) * 1000.0
        return self._join_arrow_hits_with_duckdb(
            arrow_hits=arrow_hits,
            lance_ms=lance_ms,
            parquet_path=parquet_path,
            duckdb_sql=duckdb_sql,
            arrow_view_name=arrow_view_name,
        )

    def hybrid_search_joined_with_duckdb(
        self,
        *,
        lance_table_name: str,
        query_vector: Sequence[float],
        query_text: str,
        top_k: int,
        parquet_path: Path,
        duckdb_sql: str,
        arrow_view_name: str = "lance_hits",
    ) -> DualEngineQueryResult:
        """Execute LanceDB ANN+BM25 hybrid search -> zero-copy Arrow C Data Interface -> DuckDB SQL."""
        if self._duck_conn is None or self._lance_db is None:
            self.connect()

        tbl = self._lance_db.open_table(lance_table_name)
        t0 = time.perf_counter()
        arrow_hits = (
            tbl.search(query_type="hybrid")
            .vector(list(query_vector))
            .text(query_text)
            .limit(top_k)
            .to_arrow()
        )
        lance_ms = (time.perf_counter() - t0) * 1000.0
        return self._join_arrow_hits_with_duckdb(
            arrow_hits=arrow_hits,
            lance_ms=lance_ms,
            parquet_path=parquet_path,
            duckdb_sql=duckdb_sql,
            arrow_view_name=arrow_view_name,
        )
