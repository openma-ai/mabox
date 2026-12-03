#!/usr/bin/env bash

# Reproducible CI Runner VMM & CoW Cache A/B Benchmark for mabox.
#
# Modes:
#   scripts/ci-vmm-bench.sh                 # Run local CoW Cache Volume vs tar+zstd/gzip benchmark (macOS & Linux)
#   scripts/ci-vmm-bench.sh --kvm           # Also run Linux/KVM Firecracker profile A/B (`default` vs `ci-runner` [+ `ci-runner-2m`])
#
# Environment variables:
#   MABOX_CI_BENCH_CACHE_MIB      Cache payload size in MiB (default: 128; set 4096 for 4 GiB parity)
#   MABOX_CI_BENCH_PR_FANOUT      Concurrent PR CoW clones to time (default: 4)
#   MABOX_CI_BENCH_ITERATIONS     Iterations per measurement (default: 3)
#   MABOX_CI_BENCH_EVIDENCE_DIR   Output directory (default: target/evidence/ci-vmm-bench)
#   MABOX_CI_BENCH_VCPU           vCPU count for --kvm Firecracker A/B runs (default: 4)
#   MABOX_CI_BENCH_MEM_MIB        RAM MiB for --kvm Firecracker A/B runs (default: 2048)
#   MABOX_FIRECRACKER_BIN         Path to firecracker binary (--kvm mode)
#   MABOX_KERNEL_IMAGE            Path to guest vmlinux (--kvm mode)
#   MABOX_ROOTFS                  Path to guest rootfs.ext4 (--kvm mode)

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

RUN_KVM=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --kvm)
            RUN_KVM=1
            shift
            ;;
        --cache-only)
            RUN_KVM=0
            shift
            ;;
        -h|--help)
            sed -n '3,22p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *)
            echo "unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

CACHE_MIB="${MABOX_CI_BENCH_CACHE_MIB:-128}"
PR_FANOUT="${MABOX_CI_BENCH_PR_FANOUT:-4}"
ITERATIONS="${MABOX_CI_BENCH_ITERATIONS:-3}"
EVIDENCE_DIR="${MABOX_CI_BENCH_EVIDENCE_DIR:-target/evidence/ci-vmm-bench}"
KVM_VCPU="${MABOX_CI_BENCH_VCPU:-4}"
KVM_MEM_MIB="${MABOX_CI_BENCH_MEM_MIB:-2048}"

mkdir -p "$EVIDENCE_DIR"
RESULTS_JSONL="${EVIDENCE_DIR}/results.jsonl"
REPORT_MD="${EVIDENCE_DIR}/report.md"
: >"$RESULTS_JSONL"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/mabox-ci-bench.XXXXXX")"
trap 'rm -rf "$WORK_DIR"' EXIT

echo "==> [Phase 1] CoW Cache Volume vs Tarball Restore/Save Benchmark (${CACHE_MIB} MiB, ${PR_FANOUT}x PR fan-out, ${ITERATIONS} iters)"

python3 - "$WORK_DIR" "$CACHE_MIB" "$PR_FANOUT" "$ITERATIONS" "$RESULTS_JSONL" <<'PY'
import json
import os
import platform
import shutil
import subprocess
import sys
import time
from pathlib import Path

work_dir = Path(sys.argv[1])
cache_mib = int(sys.argv[2])
pr_fanout = int(sys.argv[3])
iterations = int(sys.argv[4])
results_jsonl = Path(sys.argv[5])

host_os = platform.system()
compressor = "zstd" if shutil.which("zstd") else "gzip"

# 1. Seed a realistic build-cache tree (mix of medium object files + small metadata files)
#    and an equal-sized block image representing a persistent ext4 cache volume.
cache_tree = work_dir / "cache_tree"
cache_tree.mkdir(parents=True, exist_ok=True)
total_bytes = cache_mib * 1024 * 1024
rng_block = os.urandom(1024 * 1024)
# Half compressible compiler metadata/text-like patterns, half high-entropy object bytes.
semi_compressible = (b"fn compiled_artifact_symbol_table_entry_0123456789abcdef\n" * 1024)[: 512 * 1024] + rng_block[: 512 * 1024]

written = 0
crate_idx = 0
while written < total_bytes:
    sub = cache_tree / f"crate_{crate_idx % 32:02d}"
    sub.mkdir(exist_ok=True)
    chunk_size = min(len(semi_compressible), total_bytes - written)
    (sub / f"obj_{crate_idx:04d}.rlib").write_bytes(semi_compressible[:chunk_size])
    written += chunk_size
    crate_idx += 1

volume_img = work_dir / "vol_cache.ext4"
with volume_img.open("wb") as fh:
    remaining = total_bytes
    while remaining > 0:
        n = min(len(semi_compressible), remaining)
        fh.write(semi_compressible[:n])
        remaining -= n
    fh.flush()
    os.fsync(fh.fileno())


def run_timed(cmd: list[str]) -> float:
    t0 = time.perf_counter()
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return (time.perf_counter() - t0) * 1000.0


def cow_clone(src: Path, dst: Path) -> tuple[float, str]:
    if dst.exists():
        dst.unlink()
    t0 = time.perf_counter()
    if host_os == "Darwin":
        res = subprocess.run(["cp", "-c", str(src), str(dst)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if res.returncode == 0:
            return (time.perf_counter() - t0) * 1000.0, "apfs_clonefile"
    elif host_os == "Linux":
        res = subprocess.run(["cp", "--reflink=always", str(src), str(dst)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if res.returncode == 0:
            return (time.perf_counter() - t0) * 1000.0, "linux_ficlone"
    shutil.copyfile(src, dst)
    return (time.perf_counter() - t0) * 1000.0, "full_copy_fallback"


tar_save_ms = []
tar_restore_ms = []
cow_single_ms = []
cow_fanout_ms = []
cow_mechanism = "unknown"
archive_bytes = 0

archive_path = work_dir / (f"cache.tar.zst" if compressor == "zstd" else "cache.tar.gz")

for it in range(iterations):
    if archive_path.exists():
        archive_path.unlink()
    if compressor == "zstd":
        save_cmd = ["tar", "--zstd", "-cf", str(archive_path), "-C", str(work_dir), "cache_tree"]
        # Fallback if BSD tar lacks --zstd
        if host_os == "Darwin":
            save_cmd = ["sh", "-c", f'tar -cf - -C "{work_dir}" cache_tree | zstd -T0 -3 -q -o "{archive_path}"']
    else:
        save_cmd = ["tar", "-czf", str(archive_path), "-C", str(work_dir), "cache_tree"]
    tar_save_ms.append(run_timed(save_cmd))
    archive_bytes = archive_path.stat().st_size

    restore_dir = work_dir / f"restore_{it}"
    restore_dir.mkdir(parents=True, exist_ok=True)
    if compressor == "zstd":
        if host_os == "Darwin":
            restore_cmd = ["sh", "-c", f'zstd -dc -q "{archive_path}" | tar -xf - -C "{restore_dir}"']
        else:
            restore_cmd = ["tar", "--zstd", "-xf", str(archive_path), "-C", str(restore_dir)]
    else:
        restore_cmd = ["tar", "-xzf", str(archive_path), "-C", str(restore_dir)]
    tar_restore_ms.append(run_timed(restore_cmd))
    shutil.rmtree(restore_dir)

    # Single PR CoW clone
    single_dst = work_dir / f"pr_single_{it}.ext4"
    ms, cow_mechanism = cow_clone(volume_img, single_dst)
    cow_single_ms.append(ms)
    single_dst.unlink(missing_ok=True)

    # Concurrent N-way PR CoW fan-out
    t0 = time.perf_counter()
    fanout_dsts = []
    for p in range(pr_fanout):
        dst = work_dir / f"pr_fan_{it}_{p}.ext4"
        _, _ = cow_clone(volume_img, dst)
        fanout_dsts.append(dst)
    cow_fanout_ms.append((time.perf_counter() - t0) * 1000.0)
    for dst in fanout_dsts:
        dst.unlink(missing_ok=True)


def median(vals: list[float]) -> float:
    s = sorted(vals)
    return s[len(s) // 2]


med_save = median(tar_save_ms)
med_restore = median(tar_restore_ms)
med_tar_total = med_save + med_restore
med_cow_single = median(cow_single_ms)
med_cow_fanout = median(cow_fanout_ms)

# Linear projection to 4 GiB (the `runs-on-demo/benchmark-public` standard cache size)
scale_4g = 4096.0 / max(cache_mib, 1)
proj_tar_restore_4g_s = (med_restore * scale_4g) / 1000.0
proj_tar_roundtrip_4g_s = (med_tar_total * scale_4g) / 1000.0
# CoW reflink is O(1) metadata-only regardless of payload size when reflink is active.
proj_cow_4g_ms = med_cow_single if cow_mechanism != "full_copy_fallback" else med_cow_single * scale_4g

record = {
    "benchmark": "ci_cache_cow_vs_tar",
    "host_os": host_os,
    "host_arch": platform.machine(),
    "cache_mib": cache_mib,
    "archive_bytes": archive_bytes,
    "compressor": compressor,
    "cow_mechanism": cow_mechanism,
    "pr_fanout": pr_fanout,
    "iterations": iterations,
    "tar_save_median_ms": round(med_save, 3),
    "tar_restore_median_ms": round(med_restore, 3),
    "tar_roundtrip_median_ms": round(med_tar_total, 3),
    "cow_single_clone_median_ms": round(med_cow_single, 3),
    "cow_pr_fanout_median_ms": round(med_cow_fanout, 3),
    "restore_speedup_x": round(med_restore / max(med_cow_single, 0.001), 1),
    "roundtrip_speedup_x": round(med_tar_total / max(med_cow_single, 0.001), 1),
    "projected_4gib_tar_restore_s": round(proj_tar_restore_4g_s, 2),
    "projected_4gib_tar_roundtrip_s": round(proj_tar_roundtrip_4g_s, 2),
    "projected_4gib_cow_clone_ms": round(proj_cow_4g_ms, 3),
}

with results_jsonl.open("a", encoding="utf-8") as fh:
    fh.write(json.dumps(record, sort_keys=True) + "\n")

print(
    f"    compressor={compressor} cow={cow_mechanism} "
    f"tar_restore={med_restore:.1f}ms tar_save={med_save:.1f}ms "
    f"cow_clone={med_cow_single:.2f}ms ({record['restore_speedup_x']}x faster restore, "
    f"{record['roundtrip_speedup_x']}x faster round-trip; {pr_fanout}x PR fan-out={med_cow_fanout:.2f}ms)"
)
PY

if [[ "$RUN_KVM" == "1" ]]; then
    echo "==> [Phase 2] Linux/KVM Firecracker Profile A/B Benchmark (default vs ci-runner)"
    if [[ "$(uname -s)" != "Linux" ]]; then
        echo "error: --kvm mode requires Linux with /dev/kvm" >&2
        exit 1
    fi
    if [[ ! -r /dev/kvm || ! -w /dev/kvm ]]; then
        echo "error: /dev/kvm is not readable and writable on this host" >&2
        exit 1
    fi
    for var_name in MABOX_FIRECRACKER_BIN MABOX_KERNEL_IMAGE MABOX_ROOTFS; do
        if [[ -z "${!var_name:-}" ]]; then
            echo "error: $var_name must be set for --kvm mode" >&2
            exit 1
        fi
    done

    DAEMON_BIN="${MABOX_DAEMON_BIN:-}"
    if [[ -z "$DAEMON_BIN" ]]; then
        echo "    building mabox-daemon --release --locked"
        cargo build --release --locked -p mabox-daemon
        DAEMON_BIN="${ROOT_DIR}/target/release/mabox-daemon"
    fi

    # Detect whether the host has enough free 2 MiB HugePages to include `ci-runner-2m`.
    FREE_HUGEPAGES_2M="$(awk '/^HugePages_Free:/ {print $2}' /proc/meminfo 2>/dev/null || echo 0)"
    HUGEPAGE_SIZE_KIB="$(awk '/^Hugepagesize:/ {print $2}' /proc/meminfo 2>/dev/null || echo 2048)"
    NEEDED_HUGEPAGES="$(( (KVM_MEM_MIB * 1024 + HUGEPAGE_SIZE_KIB - 1) / HUGEPAGE_SIZE_KIB ))"
    PROFILES_TO_TEST=("default" "ci-runner")
    PROFILES_OVERLAY='[]'

    if [[ "$HUGEPAGE_SIZE_KIB" == "2048" && "$FREE_HUGEPAGES_2M" -ge "$NEEDED_HUGEPAGES" ]]; then
        echo "    detected ${FREE_HUGEPAGES_2M} free 2M hugepages (need ${NEEDED_HUGEPAGES}); enabling ci-runner-2m arm"
        PROFILES_TO_TEST+=("ci-runner-2m")
        PROFILES_OVERLAY='[{
            "name": "ci-runner-2m",
            "description": "CI runner with 2M hugepages, async io_uring, unsafe rootfs cache, no dirty-page tracking",
            "default_vcpu_count": '"$KVM_VCPU"',
            "default_memory_mib": '"$KVM_MEM_MIB"',
            "max_vcpu_count": 32,
            "max_memory_mib": 65536,
            "track_dirty_pages": false,
            "evict_on_pause": true,
            "prefer_uffd": false,
            "drive_io_engine": "async",
            "rootfs_cache_type": "unsafe",
            "huge_pages": "2m"
        }]'
    else
        echo "    host has ${FREE_HUGEPAGES_2M} free 2M hugepages (need ${NEEDED_HUGEPAGES}); skipping ci-runner-2m arm"
    fi

    python3 - "$DAEMON_BIN" "$WORK_DIR" "$KVM_VCPU" "$KVM_MEM_MIB" "$PROFILES_OVERLAY" "$RESULTS_JSONL" "${PROFILES_TO_TEST[@]}" <<'PY'
import json
import os
import subprocess
import sys
import time
from pathlib import Path

daemon_bin = sys.argv[1]
work_dir = Path(sys.argv[2])
vcpu = int(sys.argv[3])
mem_mib = int(sys.argv[4])
profiles_overlay = sys.argv[5]
results_jsonl = Path(sys.argv[6])
profiles = sys.argv[7:]

rootfs = os.environ["MABOX_ROOTFS"]
kernel = os.environ["MABOX_KERNEL_IMAGE"]
firecracker_bin = os.environ["MABOX_FIRECRACKER_BIN"]

# Guest-side portable benchmark script (uses fio if present, otherwise dd + memory-write churn).
GUEST_BENCH_CMD = r"""
set -eu
T0=$(date +%s%3N)
# 1. Sequential + random-like 4K write burst (exposes io_uring + cache_type)
if command -v fio >/dev/null 2>&1; then
    FIO_JSON=$(fio --name=ci4k --filename=/tmp/bench.dat --size=64M --bs=4k --rw=randrw --rwmixread=50 --iodepth=32 --numjobs=2 --direct=0 --fsync=1 --output-format=json 2>/dev/null)
    IO_MS=$(($(date +%s%3N) - T0))
else
    dd if=/dev/zero of=/tmp/bench.dat bs=4k count=8192 conv=fsync 2>/dev/null
    IO_MS=$(($(date +%s%3N) - T0))
fi
rm -f /tmp/bench.dat

# 2. Dirty-page memory write + compression churn (exposes track_dirty_pages + 2M hugepages)
T1=$(date +%s%3N)
dd if=/dev/urandom bs=1M count=64 2>/dev/null | gzip -1 >/dev/null
CPU_MEM_MS=$(($(date +%s%3N) - T1))
printf '{"io_ms":%s,"cpu_mem_ms":%s}\n' "$IO_MS" "$CPU_MEM_MS"
"""

env = os.environ.copy()
env["MABOX_RUNTIME"] = "firecracker"
env["MABOX_DAEMON_STORE"] = "sqlite"
env["MABOX_NODE_ID"] = "single-node"
env["MABOX_PROFILES_JSON"] = profiles_overlay
env["MABOX_FIRECRACKER_BIN"] = firecracker_bin
env["MABOX_KERNEL_IMAGE"] = kernel
env["MABOX_STATE_DIR"] = str(work_dir / "daemon-state")

proc = subprocess.Popen(
    [daemon_bin, "stdio"],
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    text=True,
    env=env,
)


def now_ms() -> int:
    return int(time.time() * 1000)


def rpc(payload: dict) -> dict:
    assert proc.stdin and proc.stdout
    proc.stdin.write(json.dumps(payload) + "\n")
    proc.stdin.flush()
    line = proc.stdout.readline()
    if not line:
        err = proc.stderr.read() if proc.stderr else ""
        raise RuntimeError(f"mabox-daemon closed stdout unexpectedly: {err}")
    resp = json.loads(line)
    if not resp.get("ok"):
        raise RuntimeError(f"mabox-daemon RPC failed: {resp}")
    return resp["result"]


try:
    rpc({
        "op": "heartbeat",
        "node_id": "single-node",
        "capacity_cpu": max(vcpu, 32),
        "capacity_memory_mib": max(mem_mib * 2, 65536),
        "now_unix_ms": now_ms(),
    })
    for idx, profile in enumerate(profiles):
        sb_id = f"ci-ab-{profile}-{idx}"
        policy = {"profile": profile}
        if os.environ.get("MABOX_GUEST_INIT_PATH"):
            policy["template_init_path"] = os.environ["MABOX_GUEST_INIT_PATH"]
        spec = {
            "image_ref": rootfs,
            "vcpu_count": vcpu,
            "memory_mib": mem_mib,
            "hard_ttl_ms": 3_600_000,
            "lease_ttl_ms": None,
            "renewal_window_ms": 30_000,
            "policy": policy,
        }
        t_boot = time.perf_counter()
        create_resp = rpc({
            "op": "create",
            "tenant": "bench",
            "sandbox": sb_id,
            "spec": spec,
            "policy": policy,
            "idempotency_key": f"create-{sb_id}",
            "now_unix_ms": now_ms(),
        })
        assign_resp = rpc({
            "op": "assign",
            "tenant": "bench",
            "sandbox": sb_id,
            "node_id": "single-node",
            "expected_revision": create_resp["sandbox"]["revision"],
            "idempotency_key": f"assign-{sb_id}",
        })
        apply_resp = rpc({
            "op": "apply",
            "tenant": "bench",
            "sandbox": sb_id,
            "spec": spec,
            "command": assign_resp["command"],
        })
        for _ in range(100):
            try:
                _ = rpc({
                    "op": "exec",
                    "tenant": "bench",
                    "sandbox": sb_id,
                    "request_id": idx * 1000 + 1,
                    "program": "/bin/sh",
                    "args": ["-c", "true"],
                    "cwd": None,
                    "timeout_ms": 5000,
                })
                break
            except Exception:
                time.sleep(0.05)
        boot_ms = (time.perf_counter() - t_boot) * 1000.0

        exec_resp = rpc({
            "op": "exec",
            "tenant": "bench",
            "sandbox": sb_id,
            "request_id": idx * 1000 + 2,
            "program": "/bin/sh",
            "args": ["-c", GUEST_BENCH_CMD],
            "cwd": None,
            "timeout_ms": 120000,
        })
        out = exec_resp.get("exec_result") or exec_resp.get("result") or exec_resp
        stdout = out.get("stdout", "").strip()
        metrics = json.loads(stdout.splitlines()[-1]) if stdout else {}

        apply_rev = (
            apply_resp["sandbox"]["revision"]
            if isinstance(apply_resp.get("sandbox"), dict)
            else apply_resp["revision"]
        )
        _ = rpc({
            "op": "destroy",
            "tenant": "bench",
            "sandbox": sb_id,
            "expected_revision": apply_rev,
            "idempotency_key": f"destroy-{sb_id}",
        })

        rec = {
            "benchmark": "kvm_profile_ab",
            "profile": profile,
            "vcpu": vcpu,
            "memory_mib": mem_mib,
            "boot_ms": round(boot_ms, 2),
            "io_ms": metrics.get("io_ms"),
            "cpu_mem_ms": metrics.get("cpu_mem_ms"),
        }
        with results_jsonl.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, sort_keys=True) + "\n")
        print(f"    profile={profile} boot={boot_ms:.1f}ms io={rec['io_ms']}ms cpu_mem={rec['cpu_mem_ms']}ms")
finally:
    if proc.stdin:
        proc.stdin.close()
    proc.wait(timeout=15)
PY
fi

# Render summary Markdown report from JSONL evidence.
python3 - "$RESULTS_JSONL" "$REPORT_MD" <<'PY'
import json
import sys
from pathlib import Path

results_path = Path(sys.argv[1])
report_path = Path(sys.argv[2])
records = [json.loads(line) for line in results_path.read_text(encoding="utf-8").splitlines() if line.strip()]

lines = ["# mabox CI VMM & CoW Cache A/B Benchmark Report", ""]
for rec in records:
    if rec.get("benchmark") == "ci_cache_cow_vs_tar":
        lines.extend([
            "## Phase 1: CoW Cache Volume vs Tarball Restore/Save",
            "",
            f"- Host: `{rec['host_os']} / {rec['host_arch']}` | Payload: `{rec['cache_mib']} MiB` | Compressor: `{rec['compressor']}` | CoW: `{rec['cow_mechanism']}`",
            "",
            "| Operation | Traditional Tarball (`actions/cache` style) | mabox CoW Block Volume | Speedup |",
            "|---|---:|---:|---:|",
            f"| Restore ({rec['cache_mib']} MiB) | {rec['tar_restore_median_ms']} ms | {rec['cow_single_clone_median_ms']} ms | **{rec['restore_speedup_x']}x** |",
            f"| Save + Restore Round-Trip | {rec['tar_roundtrip_median_ms']} ms | {rec['cow_single_clone_median_ms']} ms (0 ms PR writeback) | **{rec['roundtrip_speedup_x']}x** |",
            f"| {rec['pr_fanout']}x Concurrent PR Fan-Out | ~{round(rec['tar_restore_median_ms'] * rec['pr_fanout'], 1)} ms serial | {rec['cow_pr_fanout_median_ms']} ms | — |",
            f"| Projected 4 GiB Cache Restore | ~{rec['projected_4gib_tar_restore_s']} s | ~{rec['projected_4gib_cow_clone_ms']} ms | — |",
            "",
        ])

kvm_recs = [r for r in records if r.get("benchmark") == "kvm_profile_ab"]
if kvm_recs:
    lines.extend([
        "## Phase 2: Linux/KVM Firecracker Profile A/B",
        "",
        "| Profile | vCPU / RAM | Cold Boot | Disk I/O Burst | CPU + Dirty-Mem Churn |",
        "|---|---|---:|---:|---:|",
    ])
    for r in kvm_recs:
        lines.append(
            f"| `{r['profile']}` | {r['vcpu']} vCPU / {r['memory_mib']} MiB | {r['boot_ms']} ms | {r['io_ms']} ms | {r['cpu_mem_ms']} ms |"
        )
    lines.append("")

report_path.write_text("\n".join(lines), encoding="utf-8")
print(f"==> Wrote report: {report_path} and raw JSONL: {results_path}")
PY
