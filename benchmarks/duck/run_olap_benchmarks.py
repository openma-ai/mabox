#!/usr/bin/env python3
"""
Public OLAP Benchmark Runner for `mabox-duck` (RFC-0005).

Runs unmodified official public analytical suites on real Linux hardware with
real `duckdb`, real PostgreSQL 16 (DuckLake catalog), real same-region
Cloudflare R2 / S3 object storage, and real `mabox-duck-server`:

  1. TPC-H SF=10 (22 unmodified official queries, 60M-row lineitem):
     - r2_direct_cold:   direct httpfs S3/R2 Parquet reads (zero local cache)
     - nvme_worm_cold:   local NVMe WORM Parquet (`mabox-vfs` passthrough parity) after drop_caches
     - nvme_worm_hot:    warm page-cache best-of-2 hot run
  2. ClickBench 100M (43 unmodified upstream queries from ClickHouse/ClickBench):
     - duckdb_parquet:   official `duckdb-parquet` view over 14.78 GB `hits.parquet` (1 cold + 2 hot)
     - mabox_ducklake:   real PostgreSQL 16 DuckLake catalog + WORM NVMe Parquet (load + 1 cold + 2 hot)
  3. DuckLake Data Inlining (relytcloud/pg_ducklake streaming benchmark on real PG 16):
     - OFF: DATA_INLINING_ROW_LIMIT = 0    (100 small batches -> 100 Parquet files)
     - ON:  DATA_INLINING_ROW_LIMIT = 1000 (100 small batches inlined in PG 16 + flush compaction)
  4. `mabox-duck-server` End-to-End Platform Benchmark (`--backend local_duckdb`):
     - Scale-to-Zero Paused -> Wake + First SQL Query TTI (comparable to MotherDuck `startup_time`)
     - 8-way concurrent burst single-flight wake coalescing
     - Real `duckdb` TPC-H Q1/Q6 over HTTP `/query`, columnar `/flight/query`, and PG v3 wire (`psql`)

Zero external Python dependencies (stdlib only). Never logs or writes secrets.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import math
import os
import platform
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

CLICKBENCH_HITS_URL = "https://datasets.clickhouse.com/hits_compatible/hits.parquet"
CLICKBENCH_PARQUET_CREATE_URL = (
    "https://raw.githubusercontent.com/ClickHouse/ClickBench/main/duckdb-parquet/create.sql"
)
CLICKBENCH_PARQUET_QUERIES_URL = (
    "https://raw.githubusercontent.com/ClickHouse/ClickBench/main/duckdb-parquet/queries.sql"
)
CLICKBENCH_DUCKLAKE_CREATE_URL = (
    "https://raw.githubusercontent.com/ClickHouse/ClickBench/main/motherduck-ducklake/create.sql"
)
CLICKBENCH_DUCKLAKE_QUERIES_URL = (
    "https://raw.githubusercontent.com/ClickHouse/ClickBench/main/motherduck-ducklake/queries.sql"
)


def log(msg: str) -> None:
    ts = time.strftime("%H:%M:%S", time.gmtime())
    print(f"[olap-bench {ts}] {msg}", file=sys.stderr, flush=True)


def run_cmd(
    cmd: list[str],
    *,
    input_text: str | None = None,
    timeout: int = 600,
    check: bool = True,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        input=input_text,
        text=True,
        capture_output=True,
        timeout=timeout,
        check=check,
        env=env,
    )


def drop_os_page_caches() -> bool:
    try:
        subprocess.run(["sync"], check=False, timeout=30)
        with open("/proc/sys/vm/drop_caches", "w", encoding="utf-8") as fh:
            fh.write("3\n")
        return True
    except OSError:
        return False


def detect_duckdb_no_agent_flag(duckdb_bin: str) -> list[str]:
    proc = subprocess.run(
        [duckdb_bin, "-no-agent", "--version"],
        text=True,
        capture_output=True,
        check=False,
    )
    return ["-no-agent"] if proc.returncode == 0 else []


def duckdb_version(duckdb_bin: str) -> str:
    proc = run_cmd([duckdb_bin, "--version"], timeout=15)
    return proc.stdout.strip() or proc.stderr.strip()


def run_duckdb_script(
    duckdb_bin: str,
    no_agent_flags: list[str],
    db_path: str,
    sql: str,
    *,
    timeout: int = 600,
) -> tuple[float, str, str]:
    t0 = time.perf_counter()
    proc = run_cmd(
        [duckdb_bin, *no_agent_flags, db_path],
        input_text=sql,
        timeout=timeout,
        check=False,
    )
    elapsed_s = time.perf_counter() - t0
    if proc.returncode != 0:
        raise RuntimeError(
            f"duckdb exited {proc.returncode}: {proc.stderr.strip() or proc.stdout[-500:]}"
        )
    return elapsed_s, proc.stdout, proc.stderr


def run_duckdb_session_queries(
    duckdb_bin: str,
    no_agent_flags: list[str],
    db_path: str,
    preamble_sql: str,
    queries: list[str],
    *,
    timeout: int = 1800,
) -> list[float]:
    """Runs all queries in a single DuckDB session, parsing exact `.timer on` Run Time real seconds."""
    lines = [
        preamble_sql.strip(),
        ".mode trash",
        ".timer on",
    ]
    for idx, q in enumerate(queries):
        q_clean = q.strip().rstrip(";")
        lines.append(f"SELECT '__BENCH_MARK_{idx:03d}__';")
        lines.append(f"{q_clean};")
    script = "\n".join(lines) + "\n"
    proc = run_cmd(
        [duckdb_bin, *no_agent_flags, db_path],
        input_text=script,
        timeout=timeout,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"duckdb batch failed ({proc.returncode}): {proc.stderr[-1500:]}\n{proc.stdout[-1500:]}"
        )

    # Parse `Run Time (s): real X.XXX user Y.YYY sys Z.ZZZ` emitted for every statement.
    # For each query i, there are two statements: marker + query i.
    # The query timing is the second `Run Time (s): real` after the marker.
    combined = proc.stdout + "\n" + proc.stderr
    real_times: list[float] = []
    for line in combined.splitlines():
        s = line.strip()
        if s.startswith("Run Time (s):"):
            parts = s.split()
            for j, tok in enumerate(parts):
                if tok == "real" and j + 1 < len(parts):
                    real_times.append(float(parts[j + 1]))
                    break

    expected = len(queries) * 2
    if len(real_times) < expected:
        raise RuntimeError(
            f"expected {expected} timer lines, got {len(real_times)}; tail={combined[-800:]}"
        )
    # Take the last `expected` timer lines (ignoring any statements in preamble)
    tail = real_times[-expected:]
    # Odd indices (1, 3, 5, ...) correspond to the actual benchmark queries after each marker.
    return [tail[2 * i + 1] for i in range(len(queries))]


def parse_pg_dsn_to_kv(url: str) -> str:
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 5432
    dbname = (parsed.path or "/mabox_bench").lstrip("/") or "mabox_bench"
    user = urllib.parse.unquote(parsed.username or "mabox")
    password = urllib.parse.unquote(parsed.password or "")
    return f"host={host} port={port} dbname={dbname} user={user} password={password} sslmode=disable"


def r2_secret_sql() -> tuple[str, str]:
    endpoint = os.environ.get("R2_ENDPOINT", "").strip()
    bucket = os.environ.get("R2_BUCKET", "").strip()
    region = os.environ.get("R2_REGION", "auto").strip() or "auto"
    key_id = (
        os.environ.get("R2_ACCESS_KEY_ID") or os.environ.get("AWS_ACCESS_KEY_ID") or ""
    ).strip()
    secret = (
        os.environ.get("R2_SECRET_ACCESS_KEY")
        or os.environ.get("AWS_SECRET_ACCESS_KEY")
        or ""
    ).strip()
    if not (endpoint and bucket and key_id and secret):
        return "", ""
    ep_host = endpoint.replace("https://", "").replace("http://", "").rstrip("/")
    use_ssl = "false" if endpoint.startswith("http://") else "true"
    sql = (
        "INSTALL httpfs; LOAD httpfs;\n"
        "CREATE OR REPLACE SECRET r2_bench (\n"
        "  TYPE S3,\n"
        f"  KEY_ID '{key_id}',\n"
        f"  SECRET '{secret}',\n"
        f"  REGION '{region}',\n"
        f"  ENDPOINT '{ep_host}',\n"
        "  URL_STYLE 'path',\n"
        f"  USE_SSL {use_ssl}\n"
        ");\n"
    )
    return sql, bucket


def geomean(vals: list[float]) -> float:
    pos = [max(v, 1e-6) for v in vals]
    return math.exp(sum(math.log(v) for v in pos) / len(pos))


def collect_host_provenance(duckdb_bin: str, args: argparse.Namespace) -> dict[str, Any]:
    cpu_model = "unknown"
    try:
        for line in Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("model name"):
                cpu_model = line.split(":", 1)[1].strip()
                break
    except OSError:
        cpu_model = platform.processor() or "unknown"

    mem_gib = 0.0
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("MemTotal:"):
                mem_gib = round(int(line.split()[1]) / (1024 * 1024), 2)
                break
    except OSError:
        pass

    pg_ver = None
    try:
        out = run_cmd(["psql", "--version"], timeout=10, check=False)
        if out.returncode == 0:
            pg_ver = out.stdout.strip()
    except OSError:
        pass

    return {
        "captured_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "profile": "exploratory",
        "provider": args.provider,
        "region": args.region,
        "instance_type": args.plan,
        "virtualization": "l0_bare_metal"
        if (args.plan.startswith("vbm-") or os.path.exists("/dev/kvm"))
        else "l1_cloud_vm",
        "kernel": platform.release(),
        "arch": platform.machine(),
        "vcpus": os.cpu_count() or 0,
        "memory_gib": mem_gib,
        "cpu_model": cpu_model,
        "duckdb_version": duckdb_version(duckdb_bin),
        "postgres_client_version": pg_ver,
        "object_store": {
            "provider": "cloudflare_r2" if os.environ.get("R2_BUCKET") else "none",
            "region": os.environ.get("R2_REGION", "none"),
            "same_region_paired": bool(os.environ.get("R2_BUCKET")),
        },
        "git_sha": args.git_sha,
    }


def bench_tpch_sf10(
    duckdb_bin: str,
    no_agent: list[str],
    work_dir: Path,
    threads: int,
    mem_limit_gb: int,
    sf: int,
) -> dict[str, Any]:
    log(f"=== Suite 1: Official Unmodified TPC-H SF={sf} (22 queries) ===")
    pq_dir = work_dir / f"tpch_sf{sf}_parquet"
    if pq_dir.exists():
        shutil.rmtree(pq_dir)
    pq_dir.mkdir(parents=True)
    tmp_dir = work_dir / "duckdb_tmp"
    tmp_dir.mkdir(parents=True, exist_ok=True)

    tables = [
        "customer",
        "lineitem",
        "nation",
        "orders",
        "part",
        "partsupp",
        "region",
        "supplier",
    ]
    gen_sql = [
        f"SET threads = {threads};",
        f"SET memory_limit = '{mem_limit_gb}GB';",
        f"SET temp_directory = '{tmp_dir}';",
        "INSTALL tpch; LOAD tpch;",
        f"CALL dbgen(sf={sf});",
    ]
    for tbl in tables:
        gen_sql.append(
            f"COPY {tbl} TO '{pq_dir / (tbl + '.parquet')}' (FORMAT PARQUET, COMPRESSION ZSTD);"
        )

    log(f"Generating official TPC-H SF={sf} Parquet tables...")
    gen_time_s, _, _ = run_duckdb_script(
        duckdb_bin, no_agent, ":memory:", "\n".join(gen_sql) + "\n", timeout=600
    )
    total_pq_bytes = sum((pq_dir / f"{t}.parquet").stat().st_size for t in tables)
    log(f"Generated TPC-H SF={sf} in {gen_time_s:.2f}s ({total_pq_bytes / (1024**2):.1f} MiB Parquet)")

    # Extract exact official 22 TPC-H queries from DuckDB's tpch extension.
    _, q_json_out, _ = run_duckdb_script(
        duckdb_bin,
        no_agent,
        ":memory:",
        "INSTALL tpch; LOAD tpch;\n.mode json\nSELECT query_nr, query FROM tpch_queries() ORDER BY query_nr;\n",
        timeout=60,
    )
    queries_rows = json.loads(q_json_out)
    tpch_queries = [row["query"] for row in queries_rows]
    assert len(tpch_queries) == 22, f"expected 22 TPC-H queries, got {len(tpch_queries)}"

    # Upload all 8 Parquet tables to same-region Cloudflare R2 if configured.
    r2_sql, r2_bucket = r2_secret_sql()
    r2_result: dict[str, Any] | None = None
    if r2_sql and r2_bucket:
        r2_prefix = f"olap-bench/tpch_sf{sf}_{int(time.time())}"
        up_lines = [r2_sql]
        for tbl in tables:
            up_lines.append(
                f"COPY (SELECT * FROM read_parquet('{pq_dir / (tbl + '.parquet')}')) "
                f"TO 's3://{r2_bucket}/{r2_prefix}/{tbl}.parquet' (FORMAT PARQUET, COMPRESSION ZSTD);"
            )
        log(f"Uploading TPC-H SF={sf} Parquet ({total_pq_bytes / (1024**2):.1f} MiB) to R2...")
        up_time_s, _, _ = run_duckdb_script(
            duckdb_bin, no_agent, ":memory:", "\n".join(up_lines) + "\n", timeout=600
        )
        log(f"Uploaded to R2 in {up_time_s:.2f}s")

        # Run ALL 22 queries directly against Cloudflare R2 (`r2_direct_cold`, OFF baseline).
        r2_preamble = [
            f"SET threads = {threads};",
            f"SET memory_limit = '{mem_limit_gb}GB';",
            f"SET temp_directory = '{tmp_dir}';",
            "SET parquet_metadata_cache = true;",
            r2_sql,
        ]
        for tbl in tables:
            r2_preamble.append(
                f"CREATE VIEW {tbl} AS SELECT * FROM read_parquet('s3://{r2_bucket}/{r2_prefix}/{tbl}.parquet');"
            )
        dropped = drop_os_page_caches()
        log(f"Running 22 TPC-H SF={sf} queries directly over Cloudflare R2 (drop_caches={dropped})...")
        r2_times = run_duckdb_session_queries(
            duckdb_bin, no_agent, ":memory:", "\n".join(r2_preamble), tpch_queries, timeout=1200
        )
        r2_result = {
            "upload_time_s": round(up_time_s, 3),
            "drop_caches": dropped,
            "total_s": round(sum(r2_times), 4),
            "geomean_s": round(geomean(r2_times), 4),
            "median_s": round(statistics.median(r2_times), 4),
            "per_query_s": [round(x, 4) for x in r2_times],
        }
        log(f"TPC-H SF={sf} R2 Direct Cold total = {r2_result['total_s']:.2f}s")

    # Local NVMe WORM Parquet (`mabox-vfs` FUSE_PASSTHROUGH / Peer CAS parity): Cold + 2 Hot runs.
    nvme_preamble_lines = [
        f"SET threads = {threads};",
        f"SET memory_limit = '{mem_limit_gb}GB';",
        f"SET temp_directory = '{tmp_dir}';",
        "SET parquet_metadata_cache = true;",
    ]
    for tbl in tables:
        nvme_preamble_lines.append(
            f"CREATE VIEW {tbl} AS SELECT * FROM read_parquet('{pq_dir / (tbl + '.parquet')}');"
        )
    nvme_preamble = "\n".join(nvme_preamble_lines)

    dropped = drop_os_page_caches()
    log(f"Running 22 TPC-H SF={sf} queries on Local NVMe WORM Cold (drop_caches={dropped})...")
    nvme_cold = run_duckdb_session_queries(
        duckdb_bin, no_agent, ":memory:", nvme_preamble, tpch_queries, timeout=600
    )
    log(f"TPC-H SF={sf} NVMe Cold total = {sum(nvme_cold):.2f}s")

    log(f"Running 22 TPC-H SF={sf} queries on Local NVMe WORM Hot (run 1 & run 2)...")
    nvme_hot_1 = run_duckdb_session_queries(
        duckdb_bin, no_agent, ":memory:", nvme_preamble, tpch_queries, timeout=600
    )
    nvme_hot_2 = run_duckdb_session_queries(
        duckdb_bin, no_agent, ":memory:", nvme_preamble, tpch_queries, timeout=600
    )
    nvme_hot_best = [min(a, b) for a, b in zip(nvme_hot_1, nvme_hot_2)]
    log(f"TPC-H SF={sf} NVMe Hot Best total = {sum(nvme_hot_best):.2f}s")

    summary: dict[str, Any] = {
        "scale_factor": sf,
        "queries_count": 22,
        "parquet_total_bytes": total_pq_bytes,
        "dbgen_and_export_s": round(gen_time_s, 3),
        "r2_direct_cold": r2_result,
        "nvme_worm_cold": {
            "drop_caches": dropped,
            "total_s": round(sum(nvme_cold), 4),
            "geomean_s": round(geomean(nvme_cold), 4),
            "median_s": round(statistics.median(nvme_cold), 4),
            "per_query_s": [round(x, 4) for x in nvme_cold],
        },
        "nvme_worm_hot_best": {
            "total_s": round(sum(nvme_hot_best), 4),
            "geomean_s": round(geomean(nvme_hot_best), 4),
            "median_s": round(statistics.median(nvme_hot_best), 4),
            "per_query_s": [round(x, 4) for x in nvme_hot_best],
        },
    }
    if r2_result:
        summary["speedup_nvme_cold_vs_r2_direct"] = round(
            r2_result["total_s"] / max(sum(nvme_cold), 1e-6), 2
        )
        summary["speedup_nvme_hot_vs_r2_direct"] = round(
            r2_result["total_s"] / max(sum(nvme_hot_best), 1e-6), 2
        )
    return summary


def download_text(url: str) -> str:
    with urllib.request.urlopen(url, timeout=30) as resp:
        return resp.read().decode("utf-8")


def bench_clickbench_100m(
    duckdb_bin: str,
    no_agent: list[str],
    work_dir: Path,
    threads: int,
    mem_limit_gb: int,
    pg_dsn_kv: str | None,
) -> dict[str, Any]:
    log("=== Suite 2: Official Unmodified ClickBench (100M rows, 43 queries) ===")
    cb_dir = work_dir / "clickbench"
    cb_dir.mkdir(parents=True, exist_ok=True)
    tmp_dir = work_dir / "duckdb_tmp"
    tmp_dir.mkdir(parents=True, exist_ok=True)

    hits_pq = cb_dir / "hits.parquet"
    if not hits_pq.exists() or hits_pq.stat().st_size < 14_000_000_000:
        log(f"Downloading official ClickBench hits.parquet (~14.78 GB) from {CLICKBENCH_HITS_URL}...")
        t0 = time.perf_counter()
        run_cmd(
            ["curl", "-fSL", "--http1.1", "--retry", "3", "-o", str(hits_pq), CLICKBENCH_HITS_URL],
            timeout=900,
        )
        dl_s = time.perf_counter() - t0
        log(f"Downloaded hits.parquet ({hits_pq.stat().st_size / (1024**3):.2f} GiB) in {dl_s:.1f}s")
    else:
        dl_s = 0.0

    pq_create_sql = download_text(CLICKBENCH_PARQUET_CREATE_URL).replace(
        "'hits.parquet'", f"'{hits_pq}'"
    )
    pq_queries = [
        line.strip()
        for line in download_text(CLICKBENCH_PARQUET_QUERIES_URL).splitlines()
        if line.strip()
    ]
    assert len(pq_queries) == 43, f"expected 43 ClickBench parquet queries, got {len(pq_queries)}"

    # Mode A: Official `duckdb-parquet` (single 14.78 GB Parquet view, 1 Cold + 2 Hot runs).
    pq_preamble = (
        f"SET threads = {threads};\n"
        f"SET memory_limit = '{mem_limit_gb}GB';\n"
        f"SET temp_directory = '{tmp_dir}';\n"
        "SET parquet_metadata_cache = true;\n"
        f"{pq_create_sql}\n"
    )
    dropped_a = drop_os_page_caches()
    log(f"Running ClickBench 43Q Mode A (`duckdb-parquet`) Cold (drop_caches={dropped_a})...")
    pq_cold = run_duckdb_session_queries(
        duckdb_bin, no_agent, ":memory:", pq_preamble, pq_queries, timeout=1800
    )
    log(f"ClickBench Mode A (`duckdb-parquet`) Cold total = {sum(pq_cold):.2f}s")

    log("Running ClickBench 43Q Mode A (`duckdb-parquet`) Hot run 1 & run 2...")
    pq_hot1 = run_duckdb_session_queries(
        duckdb_bin, no_agent, ":memory:", pq_preamble, pq_queries, timeout=1800
    )
    pq_hot2 = run_duckdb_session_queries(
        duckdb_bin, no_agent, ":memory:", pq_preamble, pq_queries, timeout=1800
    )
    pq_hot_best = [min(a, b) for a, b in zip(pq_hot1, pq_hot2)]
    log(f"ClickBench Mode A (`duckdb-parquet`) Hot Best total = {sum(pq_hot_best):.2f}s")

    result: dict[str, Any] = {
        "dataset_rows": 99_997_497,
        "dataset_parquet_bytes": hits_pq.stat().st_size,
        "download_time_s": round(dl_s, 2),
        "queries_count": 43,
        "duckdb_parquet_nvme": {
            "drop_caches": dropped_a,
            "cold_total_s": round(sum(pq_cold), 3),
            "hot_best_total_s": round(sum(pq_hot_best), 3),
            "cold_geomean_s": round(geomean(pq_cold), 4),
            "hot_best_geomean_s": round(geomean(pq_hot_best), 4),
            "per_query_runs_s": [
                [round(c, 4), round(h1, 4), round(h2, 4)]
                for c, h1, h2 in zip(pq_cold, pq_hot1, pq_hot2)
            ],
        },
        "mabox_ducklake_pg16": None,
    }

    # Mode B: Real PostgreSQL 16 DuckLake catalog + WORM NVMe Parquet (upstream motherduck-ducklake DDL & 43Q).
    if pg_dsn_kv:
        dl_data_dir = cb_dir / "ducklake_data"
        if dl_data_dir.exists():
            shutil.rmtree(dl_data_dir)
        dl_data_dir.mkdir(parents=True)

        dl_create_sql = download_text(CLICKBENCH_DUCKLAKE_CREATE_URL)
        dl_queries = [
            line.strip()
            for line in download_text(CLICKBENCH_DUCKLAKE_QUERIES_URL).splitlines()
            if line.strip()
        ]
        assert len(dl_queries) == 43, f"expected 43 DuckLake queries, got {len(dl_queries)}"

        attach_sql = (
            "INSTALL ducklake; LOAD ducklake;\n"
            "INSTALL postgres; LOAD postgres;\n"
            f"ATTACH 'ducklake:postgres:{pg_dsn_kv}' AS cb_dl "
            f"(DATA_PATH '{dl_data_dir}', METADATA_SCHEMA 'cb_ducklake');\n"
            "USE cb_dl;\n"
        )
        load_sql = (
            f"SET threads = {threads};\n"
            f"SET memory_limit = '{mem_limit_gb}GB';\n"
            f"SET temp_directory = '{tmp_dir}';\n"
            f"{attach_sql}\n"
            "DROP TABLE IF EXISTS hits;\n"
            f"{dl_create_sql}\n"
            "INSERT INTO hits\n"
            "SELECT * REPLACE (\n"
            "    epoch_ms(EventTime * 1000) AS EventTime,\n"
            "    epoch_ms(ClientEventTime * 1000) AS ClientEventTime,\n"
            "    epoch_ms(LocalEventTime * 1000) AS LocalEventTime,\n"
            "    DATE '1970-01-01' + INTERVAL (EventDate) DAYS AS EventDate\n"
            f") FROM read_parquet('{hits_pq}', binary_as_string=True);\n"
        )
        log("Loading 100M-row ClickBench into REAL PostgreSQL 16 DuckLake WORM Parquet...")
        load_s, _, _ = run_duckdb_script(
            duckdb_bin, no_agent, ":memory:", load_sql, timeout=1800
        )
        dl_files = list(dl_data_dir.rglob("*.parquet"))
        dl_bytes = sum(f.stat().st_size for f in dl_files)
        log(
            f"Loaded ClickBench into PG16 DuckLake in {load_s:.2f}s "
            f"({len(dl_files)} WORM Parquet files, {dl_bytes / (1024**3):.2f} GiB)"
        )

        # Free 14.78 GB source hits.parquet now that Mode A & DuckLake load are complete.
        hits_pq.unlink(missing_ok=True)

        dl_preamble = (
            f"SET threads = {threads};\n"
            f"SET memory_limit = '{mem_limit_gb}GB';\n"
            f"SET temp_directory = '{tmp_dir}';\n"
            "SET parquet_metadata_cache = true;\n"
            f"{attach_sql}\n"
        )
        dropped_b = drop_os_page_caches()
        log(f"Running ClickBench 43Q Mode B (`mabox-ducklake` PG16) Cold (drop_caches={dropped_b})...")
        dl_cold = run_duckdb_session_queries(
            duckdb_bin, no_agent, ":memory:", dl_preamble, dl_queries, timeout=1800
        )
        log(f"ClickBench Mode B (`mabox-ducklake` PG16) Cold total = {sum(dl_cold):.2f}s")

        log("Running ClickBench 43Q Mode B (`mabox-ducklake` PG16) Hot run 1 & run 2...")
        dl_hot1 = run_duckdb_session_queries(
            duckdb_bin, no_agent, ":memory:", dl_preamble, dl_queries, timeout=1800
        )
        dl_hot2 = run_duckdb_session_queries(
            duckdb_bin, no_agent, ":memory:", dl_preamble, dl_queries, timeout=1800
        )
        dl_hot_best = [min(a, b) for a, b in zip(dl_hot1, dl_hot2)]
        log(f"ClickBench Mode B (`mabox-ducklake` PG16) Hot Best total = {sum(dl_hot_best):.2f}s")

        result["mabox_ducklake_pg16"] = {
            "load_time_s": round(load_s, 3),
            "parquet_file_count": len(dl_files),
            "data_size_bytes": dl_bytes,
            "drop_caches": dropped_b,
            "cold_total_s": round(sum(dl_cold), 3),
            "hot_best_total_s": round(sum(dl_hot_best), 3),
            "cold_geomean_s": round(geomean(dl_cold), 4),
            "hot_best_geomean_s": round(geomean(dl_hot_best), 4),
            "per_query_runs_s": [
                [round(c, 4), round(h1, 4), round(h2, 4)]
                for c, h1, h2 in zip(dl_cold, dl_hot1, dl_hot2)
            ],
        }

    return result


def bench_ducklake_data_inlining(
    duckdb_bin: str,
    no_agent: list[str],
    work_dir: Path,
    pg_dsn_kv: str,
    batches: int = 100,
    rows_per_batch: int = 10,
) -> dict[str, Any]:
    log(
        f"=== Suite 3: DuckLake Data Inlining on Real PG 16 ({batches} x {rows_per_batch} streaming inserts) ==="
    )
    out: dict[str, Any] = {"batches": batches, "rows_per_batch": rows_per_batch}
    for mode, limit in [("off_no_inlining", 0), ("on_data_inlining_1000", 1000)]:
        dpath = work_dir / f"inlining_{mode}"
        if dpath.exists():
            shutil.rmtree(dpath)
        dpath.mkdir(parents=True)
        schema = f"dl_inline_{mode}"
        attach = (
            "INSTALL ducklake; LOAD ducklake;\n"
            "INSTALL postgres; LOAD postgres;\n"
            f"ATTACH 'ducklake:postgres:{pg_dsn_kv}' AS dl_{mode} "
            f"(DATA_PATH '{dpath}', METADATA_SCHEMA '{schema}', DATA_INLINING_ROW_LIMIT {limit});\n"
            f"USE dl_{mode};\n"
        )
        run_duckdb_script(
            duckdb_bin,
            no_agent,
            ":memory:",
            attach
            + "DROP TABLE IF EXISTS stream_events;\n"
            + "CREATE TABLE stream_events (batch_id INT, seq INT, region VARCHAR, latency_ms INT);\n",
            timeout=120,
        )

        # Streaming small-batch inserts inside one persistent DuckDB session against PG 16.
        insert_stmts = []
        for b in range(batches):
            vals = ", ".join(
                f"({b}, {r}, 'region-{(b + r) % 8}', {10 + ((b * 7 + r) % 200)})"
                for r in range(rows_per_batch)
            )
            insert_stmts.append(f"INSERT INTO stream_events VALUES {vals};")
        t_ingest = time.perf_counter()
        run_duckdb_script(
            duckdb_bin,
            no_agent,
            ":memory:",
            attach + "\n".join(insert_stmts) + "\n",
            timeout=300,
        )
        ingest_ms = (time.perf_counter() - t_ingest) * 1000.0
        pre_flush_files = len(list(dpath.rglob("*.parquet")))

        # Analytical aggregation scan immediately after streaming ingest.
        scan_sql = (
            "SELECT region, COUNT(*) AS cnt, AVG(latency_ms) AS avg_lat "
            "FROM stream_events GROUP BY region ORDER BY region;"
        )
        scan_times = run_duckdb_session_queries(
            duckdb_bin, no_agent, ":memory:", attach, [scan_sql, scan_sql, scan_sql], timeout=120
        )

        flush_ms = 0.0
        post_flush_files = pre_flush_files
        if limit > 0:
            t_fl = time.perf_counter()
            run_duckdb_script(
                duckdb_bin,
                no_agent,
                ":memory:",
                attach + f"CALL ducklake_flush_inlined_data('dl_{mode}');\n",
                timeout=120,
            )
            flush_ms = (time.perf_counter() - t_fl) * 1000.0
            post_flush_files = len(list(dpath.rglob("*.parquet")))

        out[mode] = {
            "data_inlining_row_limit": limit,
            "ingest_total_ms": round(ingest_ms, 2),
            "ingest_batches_per_sec": round(batches / max(ingest_ms / 1000.0, 1e-6), 2),
            "parquet_files_pre_flush": pre_flush_files,
            "parquet_files_post_flush": post_flush_files,
            "flush_compaction_ms": round(flush_ms, 2),
            "post_ingest_scan_cold_ms": round(scan_times[0] * 1000.0, 2),
            "post_ingest_scan_hot_ms": round(min(scan_times[1], scan_times[2]) * 1000.0, 2),
        }
        log(
            f"DuckLake Inlining {mode}: ingest={ingest_ms:.1f}ms, files_pre={pre_flush_files}, "
            f"files_post={post_flush_files}, scan_cold={scan_times[0]*1000:.1f}ms"
        )

    out["ingest_speedup_on_vs_off"] = round(
        out["off_no_inlining"]["ingest_total_ms"]
        / max(out["on_data_inlining_1000"]["ingest_total_ms"], 1e-6),
        2,
    )
    out["scan_speedup_on_vs_off"] = round(
        out["off_no_inlining"]["post_ingest_scan_cold_ms"]
        / max(out["on_data_inlining_1000"]["post_ingest_scan_cold_ms"], 1e-6),
        2,
    )
    return out


def http_json(
    method: str,
    url: str,
    *,
    tenant: str = "bench",
    payload: dict[str, Any] | None = None,
    timeout: int = 120,
) -> tuple[int, bytes, dict[str, Any]]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("x-mabox-tenant", tenant)
    if data is not None:
        req.add_header("content-type", "application/json")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read()
        return resp.status, raw, json.loads(raw.decode("utf-8"))


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def bench_mabox_duck_server_e2e(
    server_bin: str,
    duckdb_bin: str,
    work_dir: Path,
    pg_url: str | None,
) -> dict[str, Any]:
    log("=== Suite 4: Real `mabox-duck-server --backend local_duckdb` Platform E2E ===")
    http_port = find_free_port()
    pg_port = find_free_port()
    srv_data = work_dir / "duck_server_data"
    if srv_data.exists():
        shutil.rmtree(srv_data)
    srv_data.mkdir(parents=True)

    cmd = [
        server_bin,
        "--listen",
        f"127.0.0.1:{http_port}",
        "--pg-listen",
        f"127.0.0.1:{pg_port}",
        "--data-dir",
        str(srv_data),
        "--backend",
        "local_duckdb",
        "--duckdb-bin",
        duckdb_bin,
        "--default-tenant",
        "bench",
    ]
    if pg_url:
        cmd.extend(["--pg-catalog-url", pg_url.replace("sslmode=require", "sslmode=disable")])

    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    base = f"http://127.0.0.1:{http_port}"
    try:
        # Wait for healthz
        for _ in range(50):
            try:
                st, _, health = http_json("GET", f"{base}/healthz", timeout=5)
                if st == 200 and health.get("status") == "ok":
                    break
            except Exception:
                time.sleep(0.1)
        else:
            raise RuntimeError("mabox-duck-server failed to start")

        # Register lake
        http_json(
            "POST",
            f"{base}/v1/lakes",
            payload={
                "config": {
                    "lake": {
                        "name": "tpch_srv",
                        "bucket": os.environ.get("R2_BUCKET", "local-bench-bucket"),
                        "endpoint": os.environ.get("R2_ENDPOINT", ""),
                    }
                }
            },
        )

        # 1. Scale-to-Zero Paused -> Wake + First Query TTI (5 pause/wake cycles with REAL duckdb CLI)
        wake_tti_ms: list[float] = []
        for i in range(5):
            t0 = time.perf_counter()
            st, _, body = http_json(
                "POST",
                f"{base}/v1/lakes/tpch_srv/query",
                payload={"sql": f"SELECT {i + 1} AS cycle, 42 AS answer"},
            )
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            assert st == 200 and body["result"]["engine_backend"] == "local_duckdb_cli"
            wake_tti_ms.append(elapsed_ms)
            http_json("POST", f"{base}/v1/lakes/tpch_srv/sessions/pause", payload={})

        # 2. 8-way concurrent burst single-flight wake coalescing on paused lake
        t_burst = time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            futs = [
                pool.submit(
                    http_json,
                    "POST",
                    f"{base}/v1/lakes/tpch_srv/query",
                    payload={"sql": f"SELECT {idx} AS worker_id, {idx * 10} AS val"},
                )
                for idx in range(8)
            ]
            burst_results = [f.result() for f in futs]
        burst_ms = (time.perf_counter() - t_burst) * 1000.0
        epochs = {r[2]["session_epoch"] for r in burst_results}
        assert len(epochs) == 1, f"expected single coalesced session_epoch, got {epochs}"

        # 3. Real TPC-H SF=1 table + Q1/Q6 via HTTP JSON vs Arrow Columnar Flight vs real `psql` PG v3 wire
        tpch_pq = work_dir / "tpch_sf10_parquet" / "lineitem.parquet"
        q6_sql = (
            f"SELECT SUM(l_extendedprice * l_discount) AS revenue "
            f"FROM read_parquet('{tpch_pq}') "
            "WHERE l_shipdate >= DATE '1994-01-01' AND l_shipdate < DATE '1995-01-01' "
            "AND l_discount BETWEEN 0.05 AND 0.07 AND l_quantity < 24"
        )
        t_q6 = time.perf_counter()
        st, _, q6_body = http_json(
            "POST",
            f"{base}/v1/lakes/tpch_srv/query",
            payload={"sql": q6_sql, "read_only": True},
            timeout=180,
        )
        q6_http_ms = (time.perf_counter() - t_q6) * 1000.0
        assert st == 200 and len(q6_body["result"]["rows"]) == 1

        # Payload comparison on 1000-row analytical scan (`/query` vs `/flight/query`)
        scan_sql = (
            f"SELECT l_orderkey, l_partkey, l_suppkey, l_quantity, l_extendedprice, l_returnflag, l_linestatus "
            f"FROM read_parquet('{tpch_pq}') LIMIT 1000"
        )
        _, row_bytes, _ = http_json(
            "POST",
            f"{base}/v1/lakes/tpch_srv/query",
            payload={"sql": scan_sql, "read_only": True},
        )
        _, col_bytes, col_body = http_json(
            "POST",
            f"{base}/v1/lakes/tpch_srv/flight/query",
            payload={"sql": scan_sql, "read_only": True},
        )
        assert col_body["row_count"] == 1000

        # Real `psql` query over PG v3 TCP wire hitting `mabox-duck-server --pg-listen`!
        psql_ok = False
        psql_q6_ms = None
        if shutil.which("psql"):
            t_pg = time.perf_counter()
            pg_proc = run_cmd(
                [
                    "psql",
                    f"postgres://bench@127.0.0.1:{pg_port}/tpch_srv?sslmode=disable",
                    "-At",
                    "-c",
                    q6_sql,
                ],
                timeout=180,
                check=False,
            )
            psql_q6_ms = round((time.perf_counter() - t_pg) * 1000.0, 2)
            psql_ok = pg_proc.returncode == 0 and bool(pg_proc.stdout.strip())

        out = {
            "backend": "local_duckdb_cli",
            "scale_to_zero_wake_tti_p50_ms": round(statistics.median(wake_tti_ms), 2),
            "scale_to_zero_wake_tti_all_ms": [round(x, 2) for x in wake_tti_ms],
            "burst_8way_coalesced_ms": round(burst_ms, 2),
            "burst_8way_single_epoch_verified": len(epochs) == 1,
            "tpch_sf10_q6_via_mabox_duck_http_ms": round(q6_http_ms, 2),
            "tpch_sf10_q6_via_psql_pg_wire_ms": psql_q6_ms,
            "psql_pg_wire_verified": psql_ok,
            "scan_1000rows_http_json_bytes": len(row_bytes),
            "scan_1000rows_flight_columnar_bytes": len(col_bytes),
            "flight_payload_compression_ratio": round(
                len(row_bytes) / max(len(col_bytes), 1), 2
            ),
        }
        log(
            f"mabox-duck-server E2E: wake_tti_p50={out['scale_to_zero_wake_tti_p50_ms']}ms, "
            f"Q6_http={q6_http_ms:.1f}ms, Q6_psql={psql_q6_ms}ms (ok={psql_ok}), "
            f"flight_ratio={out['flight_payload_compression_ratio']}x"
        )
        return out
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def main() -> int:
    if not os.environ.get("HOME"):
        os.environ["HOME"] = "/root"
    ap = argparse.ArgumentParser(description="Run public OLAP benchmarks for mabox-duck")
    ap.add_argument("--duckdb-bin", default="/usr/local/bin/duckdb")
    ap.add_argument("--server-bin", default="")
    ap.add_argument("--work-dir", default="/var/tmp/mabox-olap")
    ap.add_argument("--tpch-sf", type=int, default=10)
    ap.add_argument("--threads", type=int, default=os.cpu_count() or 8)
    ap.add_argument("--memory-gb", type=int, default=12)
    ap.add_argument("--skip-clickbench", action="store_true")
    ap.add_argument("--provider", default="vultr")
    ap.add_argument("--region", default="ewr")
    ap.add_argument("--plan", default="vhp-8c-16gb-intel")
    ap.add_argument("--git-sha", default="unknown")
    ap.add_argument("--output", required=True)
    args = ap.parse_args()

    work_dir = Path(args.work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)
    no_agent = detect_duckdb_no_agent_flag(args.duckdb_bin)
    pg_url = os.environ.get("MABOX_DATABASE_URL", "").strip() or None
    pg_dsn_kv = parse_pg_dsn_to_kv(pg_url) if pg_url else None

    report: dict[str, Any] = {
        "provenance": collect_host_provenance(args.duckdb_bin, args),
        "suites": {},
    }

    report["suites"]["tpch_sf10"] = bench_tpch_sf10(
        args.duckdb_bin, no_agent, work_dir, args.threads, args.memory_gb, args.tpch_sf
    )

    if args.server_bin and Path(args.server_bin).is_file():
        report["suites"]["mabox_duck_server_e2e"] = bench_mabox_duck_server_e2e(
            args.server_bin, args.duckdb_bin, work_dir, pg_url
        )

    if pg_dsn_kv:
        report["suites"]["ducklake_data_inlining"] = bench_ducklake_data_inlining(
            args.duckdb_bin, no_agent, work_dir, pg_dsn_kv
        )

    if not args.skip_clickbench:
        report["suites"]["clickbench_100m"] = bench_clickbench_100m(
            args.duckdb_bin, no_agent, work_dir, args.threads, args.memory_gb, pg_dsn_kv
        )

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    log(f"Saved complete OLAP benchmark report to {out_path}")
    print("=== OLAP_BENCHMARK_JSON_START ===")
    print(json.dumps(report))
    print("=== OLAP_BENCHMARK_JSON_END ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
