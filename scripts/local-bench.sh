#!/usr/bin/env bash

# Runs the inexpensive, repeatable local benchmark lane. This lane measures
# storage and in-memory control-plane behavior without KVM or cloud resources.

set -euo pipefail

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root_dir"

evidence_dir="${MABOX_LOCAL_EVIDENCE_DIR:-target/evidence/local-baseline}"
storage_iterations="${MABOX_LOCAL_BENCH_ITERATIONS:-16}"
control_iterations="${MABOX_LOCAL_CONTROL_ITERATIONS:-2000}"
payloads="${MABOX_LOCAL_BENCH_PAYLOADS:-65536 1048576 8388608}"
checkpoint_memory_bytes="${MABOX_LOCAL_CHECKPOINT_MEMORY_BYTES:-268435456}"
checkpoint_iterations="${MABOX_LOCAL_CHECKPOINT_ITERATIONS:-3}"
checkpoint_dirty_bytes="${MABOX_LOCAL_CHECKPOINT_DIRTY_BYTES:-65536 2097152}"
checkpoint_chunk_bytes="${MABOX_LOCAL_CHECKPOINT_CHUNK_BYTES:-65536 1048576 2097152 4194304}"
compression_bytes="${MABOX_LOCAL_COMPRESSION_BYTES:-16777216}"

mkdir -p "$evidence_dir"
results_path="$evidence_dir/results.jsonl"
: >"$results_path"

collect_result() {
    local workload=$1
    local raw_path=$2
    local result
    result="$(python3 - "$workload" "$raw_path" <<'PY'
import json
import pathlib
import sys

workload, raw_path = sys.argv[1:]
records = []
for line in pathlib.Path(raw_path).read_text(encoding="utf-8").splitlines():
    line = line.strip()
    if line.startswith("{") and line.endswith("}"):
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            pass
if not records:
    raise SystemExit(f"no JSON benchmark result found in {raw_path}")
record = records[-1]
record["experiment"] = workload
print(json.dumps(record, sort_keys=True))
PY
)"
printf '%s\n' "$result" | tee -a "$results_path"
}

for payload in $payloads; do
    label="storage-${payload}b"
    raw_path="$evidence_dir/${label}.log"
    env \
        MABOX_BENCH_PAYLOAD_BYTES="$payload" \
        MABOX_BENCH_ITERATIONS="$storage_iterations" \
        cargo bench --quiet -p mabox-storage --bench throughput --locked \
        >"$raw_path" 2>&1
    collect_result "$label" "$raw_path"
done

control_raw_path="$evidence_dir/control-memory.log"
env MABOX_BENCH_ITERATIONS="$control_iterations" \
    cargo bench --quiet -p mabox-control --bench throughput --locked \
    >"$control_raw_path" 2>&1
collect_result "control-memory" "$control_raw_path"

for dirty_bytes in $checkpoint_dirty_bytes; do
    for chunk_bytes in $checkpoint_chunk_bytes; do
        label="checkpoint-${checkpoint_memory_bytes}b-${dirty_bytes}dirty-${chunk_bytes}chunk"
        raw_path="$evidence_dir/${label}.log"
        env \
            MABOX_BENCH_MEMORY_BYTES="$checkpoint_memory_bytes" \
            MABOX_BENCH_DIRTY_BYTES="$dirty_bytes" \
            MABOX_BENCH_CHUNK_BYTES="$chunk_bytes" \
            MABOX_BENCH_CHECKPOINT_ITERATIONS="$checkpoint_iterations" \
            cargo bench --quiet -p mabox-storage --bench checkpoint --locked \
            >"$raw_path" 2>&1
        collect_result "$label" "$raw_path"
    done
done

compression_raw_path="$evidence_dir/compression.log"
env MABOX_BENCH_COMPRESSION_BYTES="$compression_bytes" \
    cargo bench --quiet -p mabox-storage --bench compression --locked \
    >"$compression_raw_path" 2>&1
collect_result "compression" "$compression_raw_path"

# The PostgreSQL schema A/B is opt-in through MABOX_DATABASE_URL. The
# benchmark emits a skipped JSON record when no endpoint is configured, so
# this local lane remains deterministic on developer machines and in CI.
postgres_raw_path="$evidence_dir/control-postgres.log"
cargo bench --quiet -p mabox-control --bench postgres --locked \
    >"$postgres_raw_path" 2>&1
collect_result "control-postgres" "$postgres_raw_path"

printf 'local benchmark evidence: %s\n' "$results_path"
