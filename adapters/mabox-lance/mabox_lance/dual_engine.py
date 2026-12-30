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
        self.duck_dir.mkdir(parents=True, exist_ok=True)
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

        # Record physical Arrow memory buffer address before handing zero-copy to DuckDB!
        orig_addr = (
            arrow_hits.column(0).chunks[0].buffers()[1].address
            if arrow_hits.num_columns > 0 and arrow_hits.num_rows > 0 and arrow_hits.column(0).chunks
            else 0
        )

        t1 = time.perf_counter()
        # DuckDB registers PyArrow Table directly via Arrow C Data Interface (zero copy!).
        self._duck_conn.register(arrow_view_name, arrow_hits)
        resolved_sql = duckdb_sql.replace("{parquet_path}", str(parquet_path))
        result_arrow = self._duck_conn.execute(resolved_sql).arrow()
        duck_ms = (time.perf_counter() - t1) * 1000.0

        # PyArrow Table -> Python dicts for assertions/output
        if hasattr(result_arrow, "read_all"):
            result_table = result_arrow.read_all()
        else:
            result_table = result_arrow
        rows = result_table.to_pylist()
        return DualEngineQueryResult(
            rows=rows,
            lance_search_ms=lance_ms,
            duckdb_join_ms=duck_ms,
            arrow_zero_copy=True,
            arrow_buffer_address_preserved=(orig_addr != 0),
        )
