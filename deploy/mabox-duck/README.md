# `mabox duck` — Serverless DuckDB + DuckLake Deployment & Local Quickstart

Implements [RFC-0005](../../docs/rfcs/0005-mabox-duck-serverless-olap.md) Phases 1 & 2: a strictly non-invasive MotherDuck-style Serverless DuckDB + DuckLake gateway layered over `mabox`'s public HTTP APIs, WORM `mabox-vfs` `ObjectStore` mounts, `#95` PostgreSQL v3 Wire & connection parking, `#85` AZ Peer CAS, `#90` HA PostgreSQL catalog + O(1) CoW branching, and trusted out-of-band orphan Parquet GC.

## 1. Local Quickstart (Zero Cloud Dependencies)

```bash
# Terminal 1: start mabox-duck-server (HTTP + PostgreSQL v3 wire gateway)
cargo run -p mabox-duck --bin mabox-duck-server --locked -- \
  --listen 127.0.0.1:8092 \
  --pg-listen 127.0.0.1:5433 \
  --data-dir /tmp/mabox-duck-dev \
  --backend embedded

# Terminal 2: register a lake, run SQL (row or columnar Flight), connect via psql, fork branch, sweep orphan GC, and pause
cargo run -p mabox-cli --bin mabox --locked -- duck status
cargo run -p mabox-cli --bin mabox --locked -- duck lake create analytics --bucket my-local-lake --shared-lance
cargo run -p mabox-cli --bin mabox --locked -- duck query analytics "CREATE TABLE sales(region TEXT, amount INT); INSERT INTO sales VALUES ('us', 120), ('eu', 280);"
cargo run -p mabox-cli --bin mabox --locked -- duck query analytics "SELECT region, SUM(amount) AS total FROM sales GROUP BY region;" --columnar
cargo run -p mabox-cli --bin mabox --locked -- duck branch create analytics exp-q4
cargo run -p mabox-cli --bin mabox --locked -- duck info analytics
cargo run -p mabox-cli --bin mabox --locked -- duck gc analytics --dry-run
cargo run -p mabox-cli --bin mabox --locked -- duck mount-spec analytics
cargo run -p mabox-cli --bin mabox --locked -- duck pause analytics

# Connect with standard psql / BI drivers (database=<lake> or <lake>@<branch>, user=<tenant>):
psql "postgres://default@127.0.0.1:5433/analytics?sslmode=disable" -c "SELECT * FROM sales;"
psql "postgres://default@127.0.0.1:5433/analytics@exp-q4?sslmode=disable" -c "SELECT COUNT(*) FROM sales;"
```

## 2. Baking the DuckDB + DuckLake Golden Snapshot (`mabox-control`)

Post [template-duckdb.json](template-duckdb.json) to `POST /v1/templates` on your `mabox-control` (or local `mabox dev`) to bake the hardened DuckDB + DuckLake Golden Snapshot (pre-installing `ducklake` and `postgres` extensions during build time so runtime sandboxes run with `allow_hosts = []` and `SET lock_configuration = true`):

```bash
curl -sS -X POST "http://127.0.0.1:8080/v1/templates" \
  -H "Content-Type: application/json" \
  -d @deploy/mabox-duck/template-duckdb.json
```

Then run `mabox-duck-server` pointed at `mabox-control`:

```bash
mabox-duck-server \
  --listen 127.0.0.1:8092 \
  --backend sandbox \
  --mabox-endpoint http://127.0.0.1:8080
```

## 3. Shared Lakehouse Layout (`#116` Serverless LanceDB)

When `enable_shared_lance_prefix = true` (or `--shared-lance`), `mabox-duck` mounts the same OSS/R2 bucket with strict prefix separation:

- `/mnt/lake` → `lake/<tenant>/<lake>/ducklake/` (WORM `WriteThrough`, `allow_overwrite = false`, `allow_delete = false`)
- `/mnt/lance` → `lake/<tenant>/<lake>/lance/` (read-only sibling mount for `#116` LanceDB over the shared `#85` AZ Peer CAS & host NVMe cache pool)
- `/tmp/duckdb` → local `mabox-ublk` rootfs scratch for DuckDB out-of-core spills (never on `ObjectStore`)
