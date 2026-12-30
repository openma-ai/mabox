#!/usr/bin/env python3
"""Reference End-to-End Example: DuckDB OLAP + LanceDB Hybrid Search + Python UDF
via In-Process Arrow C Data Interface (Zero Network Serialization) (#116, #174).

Demonstrates the unified shared-lakehouse layout:
  - `lake/<tenant>/<lake_id>/ducklake/` (WORM Parquet tables queried by DuckDB)
  - `lake/<tenant>/<lake_id>/lance/`    (Immutable `.lance` fragments + IVF-PQ/BM25 indexes)
over the same `mabox-vfs` + `#85` AZ Peer CAS unified host NVMe cache pool (`SharedNvmeCacheBudget`).

Optional requirements: `pip install lancedb duckdb pyarrow tantivy`
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

_REPO = Path(__file__).resolve().parents[1]
_PKG = _REPO / "adapters" / "mabox-lance"
if str(_PKG) not in sys.path:
    sys.path.insert(0, str(_PKG))

from mabox_lance import DualEngineLakehouseSession, SharedLakehouseLayout


def main() -> None:
    layout = SharedLakehouseLayout(
        tenant="acme",
        lake_id="multimodal-analytics",
        endpoint="https://storage.googleapis.com",
        bucket="corp-lakehouse",
        region="us-central1",
    )
    print("Shared lakehouse DuckLake prefix:", layout.ducklake_main_prefix)
    print("Shared lakehouse LanceDB prefix: ", layout.lance_main_prefix)
    print("Dual-engine sandbox mounts:      ", len(layout.build_dual_engine_mounts()))

    if not DualEngineLakehouseSession.has_native_engines():
        print("Install optional dependencies (`pip install lancedb duckdb pyarrow`) to run live Arrow zero-copy join.")
        return

    import pyarrow as pa  # type: ignore[import-not-found]

    with tempfile.TemporaryDirectory(prefix="mabox-dual-engine-") as td:
        root = Path(td)
        with DualEngineLakehouseSession(
            duck_dir=root / "ducklake",
            lance_dir=root / "lance",
        ) as session:
            # 1. Write structured OLAP metrics as WORM Parquet under `ducklake/`
            olap_table = pa.table(
                {
                    "id": [1, 2, 3, 4],
                    "tier": ["enterprise", "starter", "enterprise", "growth"],
                    "arr_usd": [120000.0, 15000.0, 240000.0, 48000.0],
                }
            )
            pq_path = session.write_parquet_table("accounts", olap_table)

            # 2. Write multimodal embeddings + text under `lance/`
            vec_table = pa.table(
                {
                    "id": [1, 2, 3, 4],
                    "summary": [
                        "serverless duckdb ducklake olap parquet",
                        "basic hobby sandbox container",
                        "lancedb hybrid vector search arrow zero copy",
                        "stateless ha postgres catalog branching",
                    ],
                    "vector": [
                        [0.95, 0.05, 0.0, 0.0],
                        [0.0, 1.0, 0.0, 0.0],
                        [0.92, 0.08, 0.0, 0.0],
                        [0.4, 0.6, 0.0, 0.0],
                    ],
                }
            )
            session.open_or_create_lance_table("docs", vec_table)

            # 3. Execute LanceDB ANN search -> zero-copy Arrow C Data Interface -> DuckDB SQL OLAP join
            result = session.vector_search_joined_with_duckdb(
                lance_table_name="docs",
                query_vector=[1.0, 0.0, 0.0, 0.0],
                top_k=3,
                parquet_path=pq_path,
                duckdb_sql=(
                    "SELECT l.id, l.summary, a.tier, a.arr_usd, "
                    "       ROUND(a.arr_usd / 12.0, 2) AS mrr_usd "
                    "FROM lance_hits l "
                    "JOIN read_parquet('{parquet_path}') a ON l.id = a.id "
                    "WHERE a.tier = 'enterprise' "
                    "ORDER BY a.arr_usd DESC"
                ),
            )
            print(
                f"Zero-copy Arrow join complete: lance={result.lance_search_ms:.2f}ms "
                f"duckdb={result.duckdb_join_ms:.2f}ms "
                f"arrow_zero_copy={result.arrow_zero_copy} "
                f"addr_preserved={result.arrow_buffer_address_preserved}"
            )
            for row in result.rows:
                print("  row:", row)


if __name__ == "__main__":
    main()
