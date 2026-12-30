# `mabox-lance` — Serverless LanceDB + DuckDB Zero-Copy Dual-Engine Adapter

Zero-invasion Python reference package for **Issue #116** (`ADR-028`), pairing embedded **LanceDB** (multimodal vector IVF-PQ/HNSW + BM25 full-text hybrid search) with **DuckDB + DuckLake** (OLAP) inside isolated Scale-to-Zero `mabox` sandboxes over `mabox-vfs` (`MountKind::ObjectStore` + Linux 6.9+ `FUSE_PASSTHROUGH` + `#85` AZ Peer CAS unified NVMe cache pool).

## Capabilities
- **Shared OSS/R2 Lakehouse Layout (`layout.py`)**: Canonical `lake/<tenant>/<lake_id>/{ducklake,lance,lance_branches/<branch>}/` prefix generator and fail-closed WORM `mabox-vfs` `MountSpec` builder matching `crates/mabox-duck/src/lance.rs` (`INV-SEC14`).
- **Optimistic Versioned Commits & O(1) Branching (`commit.py`)**: Append-only immutable fragment staging with SHA-256 verification strictly before conditional atomic `_versions/{v}.manifest.json` creation (`O_CREAT | O_EXCL` / `If-None-Match: *`), deterministic `OptimisticVersionConflictError` retry on concurrent `main` writers, and isolated PR/Agent branches that read parent fragments zero-copy without mutating `main` (`INV-S48`).
- **In-Process Arrow Zero-Copy Dual-Engine Session (`dual_engine.py`)**: Bridges LanceDB vector/hybrid search results directly into DuckDB SQL OLAP and Python/Polars UDFs via the in-process Arrow C Data Interface (`pyarrow.Table` / `__arrow_c_stream__`) with zero network serialization.

See [ADR-028](../../docs/adr/ADR-028-serverless-duckdb-lancedb-dual-engine-lakehouse.md) for architecture details and Pareto-frontier trade-offs.
