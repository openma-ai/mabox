# ADR-028: Serverless Dual-Engine Lakehouse — DuckDB (OLAP) + LanceDB (Multimodal Vector & Hybrid Search) over `mabox-vfs` & AZ Peer CAS

- **Status**: Accepted (Issue #116, paired with RFC-0005 `#174`)
- **Invariants**: `INV-S19`, `INV-S48`, `INV-L36`, `INV-SEC8`, `INV-SEC14`
- **Formal Model**: [`formal/ilvm/lance_branch_commit.ilvm`](../../formal/ilvm/lance_branch_commit.ilvm)

## 1. Decision & Pareto Frontier Positioning

`mabox` pairs **DuckDB + DuckLake** (structured SQL OLAP) with **LanceDB** (multimodal vector IVF-PQ/HNSW + BM25 full-text hybrid search + versioned AI datasets) as embedded-in-sandbox, scale-to-zero lakehouse engines over a **single shared OSS/R2 lakehouse** and a **single unified `#85` AZ Peer CAS host NVMe cache pool** (`SharedNvmeCacheBudget`).

| Workload Pattern | Recommended `mabox` Engine & Storage Primitive | Why It Occupies the Pareto Frontier |
| :--- | :--- | :--- |
| Structured OLAP / SQL analytics over TB-scale Parquet | **Serverless DuckDB + DuckLake** (`crates/mabox-duck`, `mabox-vfs` WORM `ObjectStore` + `#90` HA PG catalog) | Zero always-on compute; `$0` idle RAM; shared `#85` Peer CAS NVMe reads |
| Multimodal RAG / hybrid search (vector + BM25 + scalar) / AI dataset versioning | **Serverless LanceDB** (`crates/mabox-duck/src/lance.rs` + `adapters/mabox-lance`, `mabox-vfs` WORM `ObjectStore` + `FUSE_PASSTHROUGH` + `#85` Peer CAS) | Immutable append-only `.lance` fragments & versioned manifests; 10× lower idle cost than dedicated vector clusters; zero-copy Arrow C Data Interface with DuckDB & Python/Polars UDFs in-process |
| Continuous `< 5 ms` P99 high-concurrency online mutable vector index updates | **CoW-forkable Qdrant / PG+pgvector on `mabox-ublk`** (`#88` block-level CoW ext4 + `#121` Quorum WAL) | Random-write POSIX belongs strictly on local block rootfs, never emulated via read-modify-write loops over `MountKind::ObjectStore` (`AGENTS.md` §1) |

## 2. Standardized Shared Lakehouse OSS/R2 Prefix Layout

Both engines share one tenant-confined bucket prefix (`lake/<tenant>/<lake_id>/`), eliminating cross-system ETL and S3 egress multiplication:

```text
s3://<bucket>/lake/<tenant>/<lake_id>/
  ├── ducklake/                     # DuckDB + DuckLake WORM Parquet files (main)
  ├── branches/<branch>/            # DuckLake O(1) isolated write branches
  ├── lance/                        # LanceDB main immutable .lance fragments & _versions/{v}.manifest
  └── lance_branches/<branch>/      # LanceDB O(1) isolated PR/Agent evaluation branches
```

## 3. WORM Commit Safety, Optimistic Concurrency & O(1) Branching (`INV-S48`, `INV-SEC14`)

1. **Zero random-write POSIX emulation**: `mabox-vfs` mounts both `ducklake/` and `lance/` strictly in `VfsSyncMode::WriteThrough` with `allow_overwrite = false`, `allow_delete = false`, `max_append_bytes = 0`, and `use_if_match = true` (conditional `If-None-Match: *`).
2. **Immutable-fragment-before-manifest barrier**: Every Lance commit persists and SHA-256-verifies its immutable `.lance` data/index fragments strictly BEFORE publishing `_versions/{v+1}.manifest` via conditional atomic create (`O_CREAT | O_EXCL` / `If-None-Match: *`). Concurrent writers targeting `main` at a stale `base_version` deterministically hit `VersionConflict` and retry without ever overwriting or losing committed updates.
3. **O(1) isolated evaluation branches**: Branching a Lance dataset for an Agent/PR evaluation mounts `main` (`lake/<tenant>/<lake_id>/lance/`) strictly **read-only** at `/mnt/lance` and confines new fragments and manifests to `lake/<tenant>/<lake_id>/lance_branches/<branch>/` at `/mnt/lance-branch`. Parent fragments stay zero-copy readable through the shared `#85` AZ Peer CAS / `FUSE_PASSTHROUGH` NVMe cache pool while `main` remains mathematically immutable.
4. **Zero-credential guest posture**: Cloud S3/GCS/R2 credentials live exclusively in the host-managed `mabox-vfs` daemon; sandboxes run with `network.allow_hosts = []`, `#92` working-set prefetch, and `#94` `zram` isolation.

## 4. In-Process Arrow Zero-Copy Dual-Engine Execution

Inside a single isolated sandbox mounting `/mnt/lake` (DuckDB) and `/mnt/lance` (LanceDB) over the same host `#85` AZ Peer CAS NVMe cache pool, `adapters/mabox-lance` (`DualEngineLakehouseSession`) passes `pyarrow.Table` / Arrow C Data Interface streams directly between LanceDB vector/BM25 search and DuckDB SQL aggregations/joins with **zero network serialization and zero intermediate disk copies**.
