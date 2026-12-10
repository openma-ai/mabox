#!/usr/bin/env python3
"""
L0 Bare-Metal 4-Tier OLAP Isolation & Trimmed Kernel Showdown for `mabox-duck`.

Runs on a single Linux x86_64 bare-metal host with real `/dev/kvm`, comparing
all 4 isolation tiers apples-to-apples (same CPU, same `duckdb` binary, same
4-thread / 6 GiB limit, same unmodified official TPC-H 22-query Parquet dataset):

  1. L1 Native Linux           (0 isolation baseline + THP always vs never check)
  2. L2 gVisor (`runsc`)       (user-space Go Sentry, `--platform=systrap --network=none`)
  3. L3 Firecracker Stock      (official Firecracker CI vmlinux-6.1 kernel)
  4. L3 Firecracker Trimmed    (whitelist-compiled `vmlinux-olap` Linux 6.12 kernel)

Measures:
  - Kernel binary size, live guest security probes (modules/bpf/io_uring/user_ns/THP)
  - Cold boot -> first `duckdb` exec TTI (5 runs p50)
  - Guest kernel RAM consumption & Firecracker host VmRSS (MiB)
  - Firecracker Snapshot non-zero dirty memory footprint (MiB) & LoadSnapshot restore time
  - Official unmodified TPC-H 22 queries (SF=1 & SF=10) across all 4 tiers

Stdlib-only Python 3. Never logs secrets.
"""

from __future__ import annotations

import argparse
import ctypes
import http.client
import json
import math
import os
import platform
import select
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any


def log(msg: str) -> None:
    ts = time.strftime("%H:%M:%S", time.gmtime())
    print(f"[kernel-bench {ts}] {msg}", file=sys.stderr, flush=True)


def run_cmd(
    cmd: list[str],
    *,
    input_text: str | None = None,
    timeout: int = 600,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        input=input_text,
        text=True,
        capture_output=True,
        timeout=timeout,
        check=check,
    )


def drop_caches() -> bool:
    try:
        subprocess.run(["sync"], check=False, timeout=30)
        Path("/proc/sys/vm/drop_caches").write_text("3\n", encoding="utf-8")
        return True
    except OSError:
        return False


def geomean(vals: list[float]) -> float:
    return math.exp(sum(math.log(max(v, 1e-6)) for v in vals) / len(vals))


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, unix_socket_path: str, timeout: float = 30.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self.unix_socket_path = unix_socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self.unix_socket_path)
        self.sock = sock


def fc_api(sock_path: str, method: str, path: str, body: dict[str, Any]) -> None:
    conn = UnixHTTPConnection(sock_path, timeout=30.0)
    payload = json.dumps(body).encode("utf-8")
    conn.request(
        method,
        path,
        body=payload,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
    )
    resp = conn.getresponse()
    raw = resp.read().decode("utf-8", errors="replace")
    conn.close()
    if resp.status >= 300:
        raise RuntimeError(f"Firecracker API {method} {path} -> {resp.status}: {raw}")


def wait_unix_socket(sock_path: str, timeout_s: float = 5.0) -> None:
    deadline = time.perf_counter() + timeout_s
    while time.perf_counter() < deadline:
        if os.path.exists(sock_path):
            try:
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.connect(sock_path)
                s.close()
                return
            except OSError:
                pass
        time.sleep(0.005)
    raise RuntimeError(f"timed out waiting for Firecracker socket {sock_path}")


def read_proc_rss_mib(pid: int) -> float:
    try:
        for line in Path(f"/proc/{pid}/status").read_text(encoding="utf-8").splitlines():
            if line.startswith("VmRSS:"):
                kb = int(line.split()[1])
                return round(kb / 1024.0, 2)
    except OSError:
        pass
    return 0.0


def count_nonzero_pages_mib(file_path: Path) -> float:
    """Counts non-zero 4 KiB pages in a Firecracker memory snapshot file."""
    zero_block = b"\x00" * 4096
    nonzero = 0
    with file_path.open("rb") as fh:
        while True:
            chunk = fh.read(4096 * 256)  # 1 MiB chunk
            if not chunk:
                break
            if any(chunk):
                for off in range(0, len(chunk), 4096):
                    if chunk[off : off + 4096] != zero_block:
                        nonzero += 1
    return round((nonzero * 4096) / (1024 * 1024), 2)


def detect_no_agent_flag(duckdb_bin: str) -> str:
    p = subprocess.run([duckdb_bin, "-no-agent", "--version"], capture_output=True, check=False)
    return "-no-agent" if p.returncode == 0 else ""


def extract_tpch_queries(duckdb_bin: str, no_agent: str) -> list[str]:
    cmd = [duckdb_bin] + ([no_agent] if no_agent else []) + [":memory:"]
    sql = "INSTALL tpch; LOAD tpch;\n.mode json\nSELECT query_nr, query FROM tpch_queries() ORDER BY query_nr;\n"
    proc = run_cmd(cmd, input_text=sql, timeout=60)
    rows = json.loads(proc.stdout)
    qs = [r["query"] for r in rows]
    assert len(qs) == 22, f"expected 22 TPC-H queries, got {len(qs)}"
    return qs


def generate_tpch_parquet(
    duckdb_bin: str, no_agent: str, sf: int, out_dir: Path, threads: int
) -> int:
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True)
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
    lines = [
        f"SET threads = {threads};",
        "SET memory_limit = '16GB';",
        f"SET temp_directory = '{out_dir.parent / 'dbgen_tmp'}';",
        "INSTALL tpch; LOAD tpch;",
        f"CALL dbgen(sf={sf});",
    ]
    (out_dir.parent / "dbgen_tmp").mkdir(parents=True, exist_ok=True)
    for tbl in tables:
        lines.append(
            f"COPY {tbl} TO '{out_dir / (tbl + '.parquet')}' (FORMAT PARQUET, COMPRESSION ZSTD);"
        )
    cmd = [duckdb_bin] + ([no_agent] if no_agent else []) + [":memory:"]
    log(f"Generating TPC-H SF={sf} Parquet into {out_dir}...")
    run_cmd(cmd, input_text="\n".join(lines) + "\n", timeout=600)
    return sum((out_dir / f"{t}.parquet").stat().st_size for t in tables)


def build_tpch_batch_sql(
    parquet_dir: str,
    queries: list[str],
    threads: int,
    mem_gb: int,
    temp_dir: str,
) -> str:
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
    lines = [
        f"SET threads = {threads};",
        f"SET memory_limit = '{mem_gb}GB';",
        f"SET temp_directory = '{temp_dir}';",
        "SET parquet_metadata_cache = true;",
    ]
    for tbl in tables:
        lines.append(
            f"CREATE VIEW {tbl} AS SELECT * FROM read_parquet('{parquet_dir}/{tbl}.parquet');"
        )
    lines.extend([".mode trash", ".timer on"])
    for idx, q in enumerate(queries):
        lines.append(f"SELECT '__TPCH_MARK_{idx:02d}__';")
        lines.append(q.strip().rstrip(";") + ";")
    return "\n".join(lines) + "\n"


def parse_duckdb_batch_times(output: str, expected_queries: int) -> list[float]:
    reals: list[float] = []
    for line in output.splitlines():
        s = line.strip()
        if s.startswith("Run Time (s):"):
            parts = s.split()
            for i, tok in enumerate(parts):
                if tok == "real" and i + 1 < len(parts):
                    reals.append(float(parts[i + 1]))
                    break
    needed = expected_queries * 2
    if len(reals) < needed:
        raise RuntimeError(
            f"expected {needed} timer lines, got {len(reals)}; output tail:\n{output[-1200:]}"
        )
    tail = reals[-needed:]
    return [tail[2 * i + 1] for i in range(expected_queries)]


def build_guest_probe_binary(out_path: Path) -> None:
    """Compiles a tiny static C probe checking bpf/io_uring/user_ns/THP inside the live guest."""
    c_src = r"""
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static void read_one_line(const char *path, char *buf, size_t n) {
    buf[0] = '\0';
    int fd = open(path, O_RDONLY);
    if (fd < 0) { snprintf(buf, n, "missing"); return; }
    ssize_t r = read(fd, buf, n - 1);
    close(fd);
    if (r <= 0) { snprintf(buf, n, "empty"); return; }
    buf[r] = '\0';
    for (ssize_t i = 0; i < r; i++) {
        if (buf[i] == '\n' || buf[i] == '\r') { buf[i] = '\0'; break; }
    }
}

int main(void) {
    char thp[128], mod[64];
    read_one_line("/sys/kernel/mm/transparent_hugepage/enabled", thp, sizeof(thp));
    read_one_line("/proc/modules", mod, sizeof(mod));
    int modules_disabled = (strcmp(mod, "missing") == 0) ? 1 : 0;

    errno = 0;
    long bpf_rc = syscall(SYS_bpf, 0, NULL, 0);
    int bpf_enosys = (bpf_rc < 0 && errno == ENOSYS) ? 1 : 0;

    errno = 0;
    long iou_rc = syscall(SYS_io_uring_setup, 1, NULL);
    int iou_enosys = (iou_rc < 0 && errno == ENOSYS) ? 1 : 0;

    errno = 0;
    int uns_rc = unshare(CLONE_NEWUSER);
    int user_ns_disabled = (uns_rc < 0 && (errno == EINVAL || errno == EPERM || errno == ENOSYS)) ? 1 : 0;

    printf("SEC_PROBE modules_disabled=%d bpf_enosys=%d io_uring_enosys=%d user_ns_disabled=%d thp=%s\n",
           modules_disabled, bpf_enosys, iou_enosys, user_ns_disabled, thp);
    fflush(stdout);
    return 0;
}
"""
    src_file = out_path.with_suffix(".c")
    src_file.write_text(c_src, encoding="utf-8")
    run_cmd(["gcc", "-O2", "-static", "-o", str(out_path), str(src_file)], timeout=60)
    src_file.unlink(missing_ok=True)


def build_guest_rootfs_ext4(
    work_dir: Path,
    duckdb_bin: str,
    no_agent: str,
    tpch_sql_sf1: str,
    tpch_sql_sf10: str,
) -> Path:
    """Builds a minimal self-contained ext4 rootfs with glibc, busybox, duckdb, and /sbin/init."""
    root_dir = work_dir / "guest_rootfs_tree"
    if root_dir.exists():
        shutil.rmtree(root_dir)
    for d in [
        "bin",
        "sbin",
        "usr/bin",
        "usr/local/bin",
        "lib",
        "lib64",
        "usr/lib",
        "proc",
        "sys",
        "dev",
        "tmp/duckdb",
        "mnt/lake_sf1",
        "mnt/lake_sf10",
        "etc",
        "bench",
    ]:
        (root_dir / d).mkdir(parents=True, exist_ok=True)

    # Copy static busybox + create essential symlinks
    busybox = shutil.which("busybox")
    if not busybox:
        raise RuntimeError("busybox not installed on host (install busybox-static)")
    shutil.copy2(busybox, root_dir / "bin/busybox")
    os.chmod(root_dir / "bin/busybox", 0o755)
    for applets in [
        "sh",
        "ash",
        "mount",
        "umount",
        "mkdir",
        "cat",
        "awk",
        "grep",
        "sleep",
        "echo",
        "sync",
        "reboot",
        "poweroff",
        "uname",
        "ls",
        "rm",
        "head",
    ]:
        link = root_dir / "bin" / applets
        if not link.exists():
            link.symlink_to("busybox")

    # Copy real duckdb binary and every shared library reported by `ldd`
    shutil.copy2(duckdb_bin, root_dir / "usr/local/bin/duckdb")
    os.chmod(root_dir / "usr/local/bin/duckdb", 0o755)
    ldd_out = run_cmd(["ldd", duckdb_bin], timeout=15).stdout
    for line in ldd_out.splitlines():
        parts = line.strip().split()
        lib_path = None
        if "=>" in parts:
            idx = parts.index("=>")
            if idx + 1 < len(parts) and parts[idx + 1].startswith("/"):
                lib_path = parts[idx + 1]
        elif parts and parts[0].startswith("/"):
            lib_path = parts[0]
        if lib_path and os.path.exists(lib_path):
            rel = lib_path.lstrip("/")
            dst = root_dir / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(lib_path, dst)

    # Also copy libgcc_s & libstdc++ (needed for C++ exception unwinding in duckdb)
    for extra_glob in ["/lib/x86_64-linux-gnu/libgcc_s.so*", "/lib/x86_64-linux-gnu/libstdc++.so*"]:
        for p in Path("/").glob(extra_glob.lstrip("/")):
            if p.is_file():
                dst = root_dir / str(p).lstrip("/")
                dst.parent.mkdir(parents=True, exist_ok=True)
                if not dst.exists():
                    shutil.copy2(p, dst)

    # Compile static guest security & THP probe binary
    build_guest_probe_binary(root_dir / "usr/local/bin/sec_probe")

    # Place pre-rendered unmodified TPC-H batch SQL scripts inside guest
    (root_dir / "bench/tpch_sf1.sql").write_text(tpch_sql_sf1, encoding="utf-8")
    (root_dir / "bench/tpch_sf10.sql").write_text(tpch_sql_sf10, encoding="utf-8")

    # Write minimal /sbin/init driving boot, security probe, snapshot wait, or TPC-H execution
    init_script = f"""#!/bin/sh
export HOME=/tmp
export PATH=/usr/local/bin:/usr/bin:/bin:/sbin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mount -t tmpfs tmpfs /tmp
mkdir -p /tmp/duckdb

MEM_TOTAL=$(awk '/^MemTotal:/ {{print $2}}' /proc/meminfo)
MEM_AVAIL=$(awk '/^MemAvailable:/ {{print $2}}' /proc/meminfo)
UPTIME=$(awk '{{print $1}}' /proc/uptime)
KVER=$(uname -r)

echo "BOOT_READY kernel=${{KVER}} uptime=${{UPTIME}} mem_total_kb=${{MEM_TOTAL}} mem_avail_kb=${{MEM_AVAIL}}"
/usr/local/bin/sec_probe

MODE="boot"
for arg in $(cat /proc/cmdline); do
    case "$arg" in
        mabox_mode=*) MODE="${{arg#mabox_mode=}}" ;;
    esac
done

if [ "$MODE" = "boot" ]; then
    /usr/local/bin/duckdb {no_agent} :memory: -c "SELECT 1 AS ok;" >/dev/null
    echo "DUCK_FIRST_EXEC_DONE"
    sync
    reboot -f
elif [ "$MODE" = "snapshot_wait" ]; then
    /usr/local/bin/duckdb {no_agent} :memory: -c "SELECT 1 AS warmup;" >/dev/null
    echo "SNAPSHOT_READY"
    # Wait for host trigger line over serial ttyS0 after LoadSnapshot
    while read -r line; do
        if [ "$line" = "RUN_POST_RESTORE" ]; then
            /usr/local/bin/duckdb {no_agent} :memory: -c "SELECT 42 AS restored;" >/dev/null
            echo "SNAPSHOT_RESTORE_EXEC_DONE"
            break
        fi
    done
    reboot -f
elif [ "$MODE" = "tpch_sf1" ]; then
    mount -o remount,rw / 2>/dev/null || true
    mount -t ext4 -o ro /dev/vdb /mnt/lake_sf1
    rm -f /bench/tpch_cold.log /bench/tpch_hot.log
    echo "TPCH_COLD_START"
    /usr/local/bin/duckdb {no_agent} :memory: < /bench/tpch_sf1.sql > /bench/tpch_cold.log 2>&1
    echo "TPCH_HOT_START"
    /usr/local/bin/duckdb {no_agent} :memory: < /bench/tpch_sf1.sql > /bench/tpch_hot.log 2>&1
    sync
    umount /mnt/lake_sf1 2>/dev/null || true
    mount -o remount,ro / 2>/dev/null || true
    sync
    echo "TPCH_DONE"
    reboot -f
elif [ "$MODE" = "tpch_sf10" ]; then
    mount -o remount,rw / 2>/dev/null || true
    mount -t ext4 -o ro /dev/vdb /mnt/lake_sf10
    rm -f /bench/tpch_cold.log /bench/tpch_hot.log
    echo "TPCH_COLD_START"
    /usr/local/bin/duckdb {no_agent} :memory: < /bench/tpch_sf10.sql > /bench/tpch_cold.log 2>&1
    echo "TPCH_HOT_START"
    /usr/local/bin/duckdb {no_agent} :memory: < /bench/tpch_sf10.sql > /bench/tpch_hot.log 2>&1
    sync
    umount /mnt/lake_sf10 2>/dev/null || true
    mount -o remount,ro / 2>/dev/null || true
    sync
    echo "TPCH_DONE"
    reboot -f
fi
reboot -f
"""
    init_path = root_dir / "sbin/init"
    init_path.write_text(init_script, encoding="utf-8")
    os.chmod(init_path, 0o755)

    img_path = work_dir / "rootfs-olap.ext4"
    img_path.unlink(missing_ok=True)
    log("Building minimal ext4 guest rootfs (512 MiB)...")
    run_cmd(["truncate", "-s", "512M", str(img_path)], timeout=30)
    run_cmd(["mkfs.ext4", "-q", "-F", "-d", str(root_dir), str(img_path)], timeout=120)
    return img_path


def build_ext4_from_dir(src_dir: Path, img_path: Path, extra_mib: int = 256) -> Path:
    total_bytes = sum(f.stat().st_size for f in src_dir.rglob("*") if f.is_file())
    size_mib = max(256, int(total_bytes / (1024 * 1024) * 1.25) + extra_mib)
    img_path.unlink(missing_ok=True)
    log(f"Building read-only ext4 data volume {img_path.name} ({size_mib} MiB)...")
    run_cmd(["truncate", "-s", f"{size_mib}M", str(img_path)], timeout=30)
    run_cmd(["mkfs.ext4", "-q", "-F", "-d", str(src_dir), str(img_path)], timeout=300)
    return img_path


class BufferedLineReader:
    """Non-blocking buffered line reader using select.select + 4KiB reads."""

    def __init__(self, stream: Any) -> None:
        self.fd = stream.fileno()
        self.buf = bytearray()
        self.eof = False

    def read_line(self, deadline: float) -> str | None:
        while True:
            nl = self.buf.find(b"\n")
            if nl >= 0:
                line = bytes(self.buf[: nl + 1])
                del self.buf[: nl + 1]
                return line.decode("utf-8", errors="replace")
            if self.eof:
                if self.buf:
                    line = bytes(self.buf)
                    self.buf.clear()
                    return line.decode("utf-8", errors="replace")
                return None
            remaining = deadline - time.perf_counter()
            if remaining <= 0:
                return None
            r, _, _ = select.select([self.fd], [], [], min(0.2, remaining))
            if not r:
                continue
            chunk = os.read(self.fd, 4096)
            if not chunk:
                self.eof = True
                continue
            self.buf.extend(chunk)


def read_ext4_file(rootfs_path: Path, guest_path: str) -> str:
    """Losslessly reads a file written inside guest ext4 rootfs after clean remount-ro + reboot."""
    cp = run_cmd(["debugfs", "-R", f"cat {guest_path}", str(rootfs_path)], timeout=30)
    return cp.stdout


def run_firecracker_once(
    fc_bin: str,
    kernel_path: Path,
    rootfs_path: Path,
    *,
    data_drive: Path | None,
    vcpu: int,
    mem_mib: int,
    mode: str,
    timeout_s: int = 600,
) -> dict[str, Any]:
    sock_path = f"/tmp/fc-bench-{os.getpid()}-{time.time_ns()}.sock"
    if os.path.exists(sock_path):
        os.unlink(sock_path)

    t0 = time.perf_counter()
    proc = subprocess.Popen(
        [fc_bin, "--api-sock", sock_path],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        bufsize=0,
    )
    boot_ready_ms = None
    first_exec_ms = None
    sec_probe_line = ""
    boot_ready_line = ""
    host_rss_mib = 0.0
    lines: list[str] = []

    try:
        wait_unix_socket(sock_path)
        boot_args = (
            "console=ttyS0 reboot=k panic=1 pci=off "
            f"init=/sbin/init quiet mabox_mode={mode}"
        )
        fc_api(
            sock_path,
            "PUT",
            "/machine-config",
            {"vcpu_count": vcpu, "mem_size_mib": mem_mib, "smt": False},
        )
        fc_api(
            sock_path,
            "PUT",
            "/boot-source",
            {"kernel_image_path": str(kernel_path), "boot_args": boot_args},
        )
        fc_api(
            sock_path,
            "PUT",
            "/drives/rootfs",
            {
                "drive_id": "rootfs",
                "path_on_host": str(rootfs_path),
                "is_root_device": True,
                "is_read_only": False,
            },
        )
        if data_drive is not None:
            fc_api(
                sock_path,
                "PUT",
                "/drives/data",
                {
                    "drive_id": "data",
                    "path_on_host": str(data_drive),
                    "is_root_device": False,
                    "is_read_only": True,
                },
            )
        t_start = time.perf_counter()
        fc_api(sock_path, "PUT", "/actions", {"action_type": "InstanceStart"})

        assert proc.stdout is not None
        reader = BufferedLineReader(proc.stdout)
        deadline = time.perf_counter() + timeout_s
        while time.perf_counter() < deadline:
            line = reader.read_line(deadline)
            if line is None:
                if proc.poll() is not None:
                    break
                break
            s = line.rstrip("\r\n")
            lines.append(s)
            if s.startswith("BOOT_READY "):
                boot_ready_ms = (time.perf_counter() - t_start) * 1000.0
                boot_ready_line = s
                host_rss_mib = read_proc_rss_mib(proc.pid)
            elif s.startswith("SEC_PROBE "):
                sec_probe_line = s
            elif s == "DUCK_FIRST_EXEC_DONE":
                first_exec_ms = (time.perf_counter() - t_start) * 1000.0
                host_rss_mib = max(host_rss_mib, read_proc_rss_mib(proc.pid))
                break
            elif s == "TPCH_DONE":
                break
        if proc.poll() is None:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        if os.path.exists(sock_path):
            os.unlink(sock_path)

    total_ms = (time.perf_counter() - t0) * 1000.0
    stderr_txt = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
    return {
        "boot_ready_ms": round(boot_ready_ms, 2) if boot_ready_ms is not None else None,
        "first_exec_ms": round(first_exec_ms, 2) if first_exec_ms is not None else None,
        "total_ms": round(total_ms, 2),
        "host_rss_mib": host_rss_mib,
        "boot_ready_line": boot_ready_line,
        "sec_probe_line": sec_probe_line,
        "stdout": "\n".join(lines),
        "stderr": stderr_txt,
    }


def bench_firecracker_snapshot_cycle(
    fc_bin: str,
    kernel_path: Path,
    rootfs_path: Path,
    work_dir: Path,
    tag: str,
    vcpu: int,
    mem_mib: int,
) -> dict[str, Any]:
    """Boots VM -> warms duckdb -> creates Firecracker snapshot -> measures dirty pages & restore TTI."""
    snap_dir = work_dir / f"snap_{tag}"
    if snap_dir.exists():
        shutil.rmtree(snap_dir)
    snap_dir.mkdir(parents=True)
    snap_file = snap_dir / "vmstate.snap"
    mem_file = snap_dir / "mem.snap"

    snap_rootfs = snap_dir / "rootfs.ext4"
    shutil.copy2(rootfs_path, snap_rootfs)

    sock_a = f"/tmp/fc-snap-a-{tag}-{os.getpid()}.sock"
    if os.path.exists(sock_a):
        os.unlink(sock_a)

    proc_a = subprocess.Popen(
        [fc_bin, "--api-sock", sock_a],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        bufsize=0,
    )
    try:
        wait_unix_socket(sock_a)
        fc_api(sock_a, "PUT", "/machine-config", {"vcpu_count": vcpu, "mem_size_mib": mem_mib, "smt": False})
        fc_api(
            sock_a,
            "PUT",
            "/boot-source",
            {
                "kernel_image_path": str(kernel_path),
                "boot_args": "console=ttyS0 reboot=k panic=1 pci=off init=/sbin/init quiet mabox_mode=snapshot_wait",
            },
        )
        fc_api(
            sock_a,
            "PUT",
            "/drives/rootfs",
            {"drive_id": "rootfs", "path_on_host": str(snap_rootfs), "is_root_device": True, "is_read_only": False},
        )
        fc_api(sock_a, "PUT", "/actions", {"action_type": "InstanceStart"})
        assert proc_a.stdout is not None
        reader_a = BufferedLineReader(proc_a.stdout)
        ready = False
        deadline = time.perf_counter() + 30.0
        seen_a: list[str] = []
        while time.perf_counter() < deadline:
            line = reader_a.read_line(deadline)
            if line is None:
                break
            seen_a.append(line.strip())
            if line.strip() == "SNAPSHOT_READY":
                ready = True
                break
        if not ready:
            raise RuntimeError(f"VM ({tag}) never printed SNAPSHOT_READY (seen={seen_a[-10:]})")

        # Give guest init 30ms to enter blocking read loop cleanly before Pause
        time.sleep(0.03)
        host_rss_before_snap = read_proc_rss_mib(proc_a.pid)
        t_snap = time.perf_counter()
        fc_api(sock_a, "PATCH", "/vm", {"state": "Paused"})
        fc_api(
            sock_a,
            "PUT",
            "/snapshot/create",
            {"snapshot_type": "Full", "snapshot_path": str(snap_file), "mem_file_path": str(mem_file)},
        )
        snap_create_ms = (time.perf_counter() - t_snap) * 1000.0
    finally:
        proc_a.kill()
        proc_a.wait(timeout=5)
        if os.path.exists(sock_a):
            os.unlink(sock_a)

    nonzero_mem_mib = count_nonzero_pages_mib(mem_file)
    vmstate_kib = round(snap_file.stat().st_size / 1024.0, 2)

    # Restore from snapshot and time until post-restore `duckdb` exec completes!
    sock_b = f"/tmp/fc-snap-b-{tag}-{os.getpid()}.sock"
    if os.path.exists(sock_b):
        os.unlink(sock_b)
    proc_b = subprocess.Popen(
        [fc_bin, "--api-sock", sock_b],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        bufsize=0,
    )
    restore_api_ms = 0.0
    restore_first_exec_ms = None
    try:
        wait_unix_socket(sock_b)
        t_res = time.perf_counter()
        fc_api(
            sock_b,
            "PUT",
            "/snapshot/load",
            {
                "snapshot_path": str(snap_file),
                "mem_backend": {"backend_type": "File", "backend_path": str(mem_file)},
                "resume_vm": True,
            },
        )
        restore_api_ms = (time.perf_counter() - t_res) * 1000.0
        assert proc_b.stdin is not None and proc_b.stdout is not None
        reader_b = BufferedLineReader(proc_b.stdout)
        deadline = time.perf_counter() + 15.0
        # Send trigger and retry gently if UART IRQ wasn't armed immediately after resume
        proc_b.stdin.write(b"RUN_POST_RESTORE\n")
        proc_b.stdin.flush()
        last_send = time.perf_counter()
        while time.perf_counter() < deadline:
            line = reader_b.read_line(min(deadline, time.perf_counter() + 0.5))
            if line is not None:
                if line.strip() == "SNAPSHOT_RESTORE_EXEC_DONE":
                    restore_first_exec_ms = round((time.perf_counter() - t_res) * 1000.0, 2)
                    break
            elif time.perf_counter() - last_send >= 0.5 and proc_b.poll() is None:
                try:
                    proc_b.stdin.write(b"RUN_POST_RESTORE\n")
                    proc_b.stdin.flush()
                    last_send = time.perf_counter()
                except OSError:
                    break
    finally:
        proc_b.kill()
        proc_b.wait(timeout=5)
        if os.path.exists(sock_b):
            os.unlink(sock_b)
        shutil.rmtree(snap_dir, ignore_errors=True)

    return {
        "host_rss_before_snap_mib": host_rss_before_snap,
        "snapshot_create_ms": round(snap_create_ms, 2),
        "vmstate_kib": vmstate_kib,
        "snapshot_nonzero_pages_mib": nonzero_mem_mib,
        "restore_api_ms": round(restore_api_ms, 2),
        "restore_to_duckdb_exec_ms": restore_first_exec_ms,
    }


def parse_kv_line(line: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for tok in line.split()[1:]:
        if "=" in tok:
            k, v = tok.split("=", 1)
            out[k] = v
    return out


def bench_gvisor_oci(
    runsc_bin: str,
    work_dir: Path,
    duckdb_bin: str,
    no_agent: str,
    tpch_dir_sf1: Path,
    tpch_dir_sf10: Path,
    tpch_sql_sf1: str,
    tpch_sql_sf10: str,
) -> dict[str, Any]:
    """Runs real `duckdb` inside Google gVisor (`runsc --platform=systrap --network=none`)."""
    log("=== Tier L2: gVisor (`runsc --platform=systrap --network=none`) ===")
    bundle = work_dir / "gvisor_bundle"
    if bundle.exists():
        shutil.rmtree(bundle)
    rootfs = bundle / "rootfs"
    for d in ["proc", "sys", "dev", "tmp", "mnt/lake_sf1", "mnt/lake_sf10", "bench", "usr", "lib", "lib64", "bin", "etc"]:
        (rootfs / d).mkdir(parents=True, exist_ok=True)
    (rootfs / "bench/tpch_sf1.sql").write_text(tpch_sql_sf1, encoding="utf-8")
    (rootfs / "bench/tpch_sf10.sql").write_text(tpch_sql_sf10, encoding="utf-8")

    # Symlink or bind-mount host system dirs read-only into OCI rootfs
    mounts = [
        {"destination": "/proc", "type": "proc", "source": "proc"},
        {"destination": "/tmp", "type": "tmpfs", "source": "tmpfs", "options": ["rw", "nosuid", "nodev"]},
        {"destination": "/usr", "type": "bind", "source": "/usr", "options": ["rbind", "ro"]},
        {"destination": "/lib", "type": "bind", "source": "/lib", "options": ["rbind", "ro"]},
        {"destination": "/bin", "type": "bind", "source": "/bin", "options": ["rbind", "ro"]},
        {"destination": "/etc", "type": "bind", "source": "/etc", "options": ["rbind", "ro"]},
        {"destination": "/mnt/lake_sf1", "type": "bind", "source": str(tpch_dir_sf1), "options": ["rbind", "ro"]},
        {"destination": "/mnt/lake_sf10", "type": "bind", "source": str(tpch_dir_sf10), "options": ["rbind", "ro"]},
    ]
    if Path("/lib64").exists():
        mounts.append({"destination": "/lib64", "type": "bind", "source": "/lib64", "options": ["rbind", "ro"]})

    def run_in_gvisor(args_cmd: list[str], cid: str, timeout: int = 600) -> tuple[float, str]:
        spec = {
            "ociVersion": "1.0.2",
            "process": {
                "terminal": False,
                "user": {"uid": 0, "gid": 0},
                "args": args_cmd,
                "env": ["PATH=/usr/local/bin:/usr/bin:/bin", "HOME=/tmp"],
                "cwd": "/",
            },
            "root": {"path": "rootfs", "readonly": False},
            "hostname": "mabox-duck-gvisor",
            "mounts": mounts,
            "linux": {
                "namespaces": [
                    {"type": "pid"},
                    {"type": "ipc"},
                    {"type": "uts"},
                    {"type": "mount"},
                ]
            },
        }
        (bundle / "config.json").write_text(json.dumps(spec), encoding="utf-8")
        t0 = time.perf_counter()
        proc = run_cmd(
            [
                runsc_bin,
                "--platform=systrap",
                "--network=none",
                "--root=/tmp/runsc-olap-root",
                "run",
                "--bundle",
                str(bundle),
                cid,
            ],
            timeout=timeout,
            check=False,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        if proc.returncode != 0:
            raise RuntimeError(
                f"gVisor runsc failed ({proc.returncode}): {proc.stderr[-1000:]}\n{proc.stdout[-1000:]}"
            )
        return elapsed_ms, proc.stdout + "\n" + proc.stderr

    # 1. Cold start -> first duckdb exec (5 runs)
    duck_cmd = [duckdb_bin] + ([no_agent] if no_agent else []) + [":memory:", "-c", "SELECT 1 AS ok;"]
    boot_times: list[float] = []
    for i in range(5):
        ms, _ = run_in_gvisor(duck_cmd, f"duck-gv-boot-{i}-{os.getpid()}", timeout=60)
        boot_times.append(round(ms, 2))
    log(f"gVisor cold->first-duckdb-exec p50 = {statistics.median(boot_times):.2f} ms (all={boot_times})")

    # 2. TPC-H SF=1 (22Q) inside gVisor
    drop_caches()
    _, out_sf1_cold = run_in_gvisor(
        ["/bin/sh", "-c", f"mkdir -p /tmp/duckdb && {duckdb_bin} {no_agent} :memory: < /bench/tpch_sf1.sql"],
        f"duck-gv-sf1-cold-{os.getpid()}",
        timeout=600,
    )
    sf1_cold = parse_duckdb_batch_times(out_sf1_cold, 22)
    _, out_sf1_hot = run_in_gvisor(
        ["/bin/sh", "-c", f"mkdir -p /tmp/duckdb && {duckdb_bin} {no_agent} :memory: < /bench/tpch_sf1.sql"],
        f"duck-gv-sf1-hot-{os.getpid()}",
        timeout=600,
    )
    sf1_hot = parse_duckdb_batch_times(out_sf1_hot, 22)
    log(f"gVisor TPC-H SF=1: cold={sum(sf1_cold):.2f}s, hot={sum(sf1_hot):.2f}s")

    # 3. TPC-H SF=10 (22Q) inside gVisor
    drop_caches()
    _, out_sf10_cold = run_in_gvisor(
        ["/bin/sh", "-c", f"mkdir -p /tmp/duckdb && {duckdb_bin} {no_agent} :memory: < /bench/tpch_sf10.sql"],
        f"duck-gv-sf10-cold-{os.getpid()}",
        timeout=900,
    )
    sf10_cold = parse_duckdb_batch_times(out_sf10_cold, 22)
    _, out_sf10_hot = run_in_gvisor(
        ["/bin/sh", "-c", f"mkdir -p /tmp/duckdb && {duckdb_bin} {no_agent} :memory: < /bench/tpch_sf10.sql"],
        f"duck-gv-sf10-hot-{os.getpid()}",
        timeout=900,
    )
    sf10_hot = parse_duckdb_batch_times(out_sf10_hot, 22)
    log(f"gVisor TPC-H SF=10: cold={sum(sf10_cold):.2f}s, hot={sum(sf10_hot):.2f}s")

    return {
        "cold_first_duckdb_exec_p50_ms": round(statistics.median(boot_times), 2),
        "cold_first_duckdb_exec_all_ms": boot_times,
        "tpch_sf1": {
            "cold_total_s": round(sum(sf1_cold), 4),
            "hot_total_s": round(sum(sf1_hot), 4),
            "cold_per_query_s": [round(x, 4) for x in sf1_cold],
            "hot_per_query_s": [round(x, 4) for x in sf1_hot],
        },
        "tpch_sf10": {
            "cold_total_s": round(sum(sf10_cold), 4),
            "hot_total_s": round(sum(sf10_hot), 4),
            "cold_per_query_s": [round(x, 4) for x in sf10_cold],
            "hot_per_query_s": [round(x, 4) for x in sf10_hot],
        },
    }


def bench_native_l1(
    duckdb_bin: str,
    no_agent: str,
    tpch_dir_sf1: Path,
    tpch_dir_sf10: Path,
    queries: list[str],
    threads: int,
    mem_gb: int,
    work_dir: Path,
) -> dict[str, Any]:
    log("=== Tier L1: Native Linux (0 isolation upper bound) ===")
    tmp_dir = work_dir / "native_tmp"
    tmp_dir.mkdir(parents=True, exist_ok=True)
    cmd = [duckdb_bin] + ([no_agent] if no_agent else []) + [":memory:"]

    # Cold process launch -> first duckdb exec
    boot_times: list[float] = []
    for _ in range(5):
        t0 = time.perf_counter()
        run_cmd(cmd + ["-c", "SELECT 1 AS ok;"], timeout=30)
        boot_times.append(round((time.perf_counter() - t0) * 1000.0, 2))

    sql_sf1 = build_tpch_batch_sql(str(tpch_dir_sf1), queries, threads, mem_gb, str(tmp_dir))
    sql_sf10 = build_tpch_batch_sql(str(tpch_dir_sf10), queries, threads, mem_gb, str(tmp_dir))

    drop_caches()
    p1c = run_cmd(cmd, input_text=sql_sf1, timeout=600)
    sf1_cold = parse_duckdb_batch_times(p1c.stdout + "\n" + p1c.stderr, 22)
    p1h = run_cmd(cmd, input_text=sql_sf1, timeout=600)
    sf1_hot = parse_duckdb_batch_times(p1h.stdout + "\n" + p1h.stderr, 22)

    drop_caches()
    p10c = run_cmd(cmd, input_text=sql_sf10, timeout=600)
    sf10_cold = parse_duckdb_batch_times(p10c.stdout + "\n" + p10c.stderr, 22)
    p10h = run_cmd(cmd, input_text=sql_sf10, timeout=600)
    sf10_hot = parse_duckdb_batch_times(p10h.stdout + "\n" + p10h.stderr, 22)

    log(
        f"Native L1: exec={statistics.median(boot_times):.1f}ms, "
        f"SF1 cold={sum(sf1_cold):.2f}s hot={sum(sf1_hot):.2f}s, "
        f"SF10 cold={sum(sf10_cold):.2f}s hot={sum(sf10_hot):.2f}s"
    )
    return {
        "cold_first_duckdb_exec_p50_ms": round(statistics.median(boot_times), 2),
        "cold_first_duckdb_exec_all_ms": boot_times,
        "tpch_sf1": {
            "cold_total_s": round(sum(sf1_cold), 4),
            "hot_total_s": round(sum(sf1_hot), 4),
            "cold_per_query_s": [round(x, 4) for x in sf1_cold],
            "hot_per_query_s": [round(x, 4) for x in sf1_hot],
        },
        "tpch_sf10": {
            "cold_total_s": round(sum(sf10_cold), 4),
            "hot_total_s": round(sum(sf10_hot), 4),
            "cold_per_query_s": [round(x, 4) for x in sf10_cold],
            "hot_per_query_s": [round(x, 4) for x in sf10_hot],
        },
    }


def bench_firecracker_kernel_profile(
    fc_bin: str,
    kernel_path: Path,
    label: str,
    rootfs_path: Path,
    sf1_img: Path,
    sf10_img: Path,
    work_dir: Path,
    vcpu: int,
    mem_mib: int,
) -> dict[str, Any]:
    log(f"=== Tier L3 Firecracker ({label}): {kernel_path.name} ({kernel_path.stat().st_size / (1024**2):.2f} MiB) ===")

    # 1. 5x Cold Boot -> BOOT_READY & First DuckDB Exec TTI + live security probe
    boot_ready_list: list[float] = []
    first_exec_list: list[float] = []
    host_rss_list: list[float] = []
    guest_mem_used_mib = 0.0
    boot_kv: dict[str, str] = {}
    sec_kv: dict[str, str] = {}
    for i in range(5):
        res = run_firecracker_once(
            fc_bin, kernel_path, rootfs_path, data_drive=None, vcpu=vcpu, mem_mib=mem_mib, mode="boot", timeout_s=60
        )
        if res["boot_ready_ms"] is None or res["first_exec_ms"] is None:
            raise RuntimeError(f"Firecracker ({label}) boot failed:\n{res['stdout']}\n{res['stderr']}")
        boot_ready_list.append(res["boot_ready_ms"])
        first_exec_list.append(res["first_exec_ms"])
        host_rss_list.append(res["host_rss_mib"])
        boot_kv = parse_kv_line(res["boot_ready_line"])
        sec_kv = parse_kv_line(res["sec_probe_line"])
        if "mem_total_kb" in boot_kv and "mem_avail_kb" in boot_kv:
            guest_mem_used_mib = round(
                (int(boot_kv["mem_total_kb"]) - int(boot_kv["mem_avail_kb"])) / 1024.0, 2
            )

    log(
        f"Firecracker ({label}) boot_ready p50={statistics.median(boot_ready_list):.1f}ms, "
        f"first_duckdb_exec p50={statistics.median(first_exec_list):.1f}ms, "
        f"guest_kernel_used={guest_mem_used_mib}MiB, host_rss={statistics.median(host_rss_list):.1f}MiB"
    )
    log(f"Firecracker ({label}) live guest security probe: {sec_kv}")

    # 2. Firecracker Snapshot dirty pages & Restore->First DuckDB Exec (using 512 MiB snapshot VM)
    snap_stats = bench_firecracker_snapshot_cycle(
        fc_bin, kernel_path, rootfs_path, work_dir, label, vcpu=vcpu, mem_mib=512
    )
    log(
        f"Firecracker ({label}) snapshot: nonzero_pages={snap_stats['snapshot_nonzero_pages_mib']}MiB, "
        f"restore_to_duckdb_exec={snap_stats['restore_to_duckdb_exec_ms']}ms"
    )

    # 3. TPC-H SF=1 (22Q Cold + Hot inside same Firecracker VM after host drop_caches)
    drop_caches()
    r1 = run_firecracker_once(
        fc_bin, kernel_path, rootfs_path, data_drive=sf1_img, vcpu=vcpu, mem_mib=mem_mib, mode="tpch_sf1", timeout_s=600
    )
    if "TPCH_DONE" not in r1["stdout"]:
        raise RuntimeError(f"Firecracker ({label}) SF=1 missing TPCH_DONE:\n{r1['stdout'][-1500:]}")
    cold_part = read_ext4_file(rootfs_path, "/bench/tpch_cold.log")
    hot_part = read_ext4_file(rootfs_path, "/bench/tpch_hot.log")
    sf1_cold = parse_duckdb_batch_times(cold_part, 22)
    sf1_hot = parse_duckdb_batch_times(hot_part, 22)
    log(f"Firecracker ({label}) TPC-H SF=1: cold={sum(sf1_cold):.2f}s, hot={sum(sf1_hot):.2f}s")

    # 4. TPC-H SF=10 (22Q Cold + Hot inside same Firecracker VM after host drop_caches)
    drop_caches()
    r10 = run_firecracker_once(
        fc_bin, kernel_path, rootfs_path, data_drive=sf10_img, vcpu=vcpu, mem_mib=mem_mib, mode="tpch_sf10", timeout_s=1200
    )
    if "TPCH_DONE" not in r10["stdout"]:
        raise RuntimeError(f"Firecracker ({label}) SF=10 missing TPCH_DONE:\n{r10['stdout'][-1500:]}")
    cold10_part = read_ext4_file(rootfs_path, "/bench/tpch_cold.log")
    hot10_part = read_ext4_file(rootfs_path, "/bench/tpch_hot.log")
    sf10_cold = parse_duckdb_batch_times(cold10_part, 22)
    sf10_hot = parse_duckdb_batch_times(hot10_part, 22)
    log(f"Firecracker ({label}) TPC-H SF=10: cold={sum(sf10_cold):.2f}s, hot={sum(sf10_hot):.2f}s")

    return {
        "kernel_path": kernel_path.name,
        "kernel_version": boot_kv.get("kernel", "unknown"),
        "kernel_size_bytes": kernel_path.stat().st_size,
        "kernel_size_mib": round(kernel_path.stat().st_size / (1024 * 1024), 2),
        "cold_boot_ready_p50_ms": round(statistics.median(boot_ready_list), 2),
        "cold_first_duckdb_exec_p50_ms": round(statistics.median(first_exec_list), 2),
        "cold_first_duckdb_exec_all_ms": first_exec_list,
        "guest_kernel_ram_used_mib": guest_mem_used_mib,
        "host_vm_rss_p50_mib": round(statistics.median(host_rss_list), 2),
        "live_security_probe": sec_kv,
        "snapshot": snap_stats,
        "tpch_sf1": {
            "cold_total_s": round(sum(sf1_cold), 4),
            "hot_total_s": round(sum(sf1_hot), 4),
            "cold_per_query_s": [round(x, 4) for x in sf1_cold],
            "hot_per_query_s": [round(x, 4) for x in sf1_hot],
        },
        "tpch_sf10": {
            "cold_total_s": round(sum(sf10_cold), 4),
            "hot_total_s": round(sum(sf10_hot), 4),
            "cold_per_query_s": [round(x, 4) for x in sf10_cold],
            "hot_per_query_s": [round(x, 4) for x in sf10_hot],
        },
    }


def main() -> int:
    if not os.environ.get("HOME"):
        os.environ["HOME"] = "/root"
    ap = argparse.ArgumentParser(description="L0 Bare-Metal 4-tier OLAP & trimmed kernel showdown")
    ap.add_argument("--firecracker-bin", required=True)
    ap.add_argument("--stock-kernel", required=True)
    ap.add_argument("--trimmed-kernel", required=True)
    ap.add_argument("--runsc-bin", default="/usr/local/bin/runsc")
    ap.add_argument("--duckdb-bin", default="/usr/local/bin/duckdb")
    ap.add_argument("--work-dir", default="/var/tmp/mabox-kernel-showdown")
    ap.add_argument("--vcpu", type=int, default=4)
    ap.add_argument("--mem-mib", type=int, default=8192)
    ap.add_argument("--provider", default="vultr")
    ap.add_argument("--region", default="ewr")
    ap.add_argument("--plan", default="vbm-4c-32gb")
    ap.add_argument("--git-sha", default="unknown")
    ap.add_argument("--output", required=True)
    args = ap.parse_args()

    work_dir = Path(args.work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)
    no_agent = detect_no_agent_flag(args.duckdb_bin)
    mem_gb = max(1, (args.mem_mib * 75) // (100 * 1024))

    queries = extract_tpch_queries(args.duckdb_bin, no_agent)
    sf1_dir = work_dir / "tpch_sf1_parquet"
    sf10_dir = work_dir / "tpch_sf10_parquet"
    sf1_bytes = generate_tpch_parquet(args.duckdb_bin, no_agent, 1, sf1_dir, args.vcpu)
    sf10_bytes = generate_tpch_parquet(args.duckdb_bin, no_agent, 10, sf10_dir, args.vcpu)

    guest_sql_sf1 = build_tpch_batch_sql("/mnt/lake_sf1", queries, args.vcpu, mem_gb, "/tmp/duckdb")
    guest_sql_sf10 = build_tpch_batch_sql("/mnt/lake_sf10", queries, args.vcpu, mem_gb, "/tmp/duckdb")

    rootfs_img = build_guest_rootfs_ext4(
        work_dir, args.duckdb_bin, no_agent, guest_sql_sf1, guest_sql_sf10
    )
    sf1_img = build_ext4_from_dir(sf1_dir, work_dir / "tpch_sf1_data.ext4", extra_mib=128)
    sf10_img = build_ext4_from_dir(sf10_dir, work_dir / "tpch_sf10_data.ext4", extra_mib=512)

    cpu_model = "unknown"
    for line in Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines():
        if line.startswith("model name"):
            cpu_model = line.split(":", 1)[1].strip()
            break

    report: dict[str, Any] = {
        "provenance": {
            "captured_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "profile": "exploratory",
            "provider": args.provider,
            "region": args.region,
            "instance_type": args.plan,
            "virtualization": "l0_bare_metal",
            "kernel_host": platform.release(),
            "cpu_model": cpu_model,
            "host_vcpus": os.cpu_count() or 0,
            "guest_vcpus": args.vcpu,
            "guest_mem_mib": args.mem_mib,
            "duckdb_memory_limit_gb": mem_gb,
            "duckdb_version": run_cmd([args.duckdb_bin, "--version"]).stdout.strip(),
            "firecracker_version": run_cmd([args.firecracker_bin, "--version"]).stdout.splitlines()[0].strip(),
            "runsc_version": run_cmd([args.runsc_bin, "--version"]).stdout.splitlines()[0].strip(),
            "tpch_sf1_parquet_bytes": sf1_bytes,
            "tpch_sf10_parquet_bytes": sf10_bytes,
            "git_sha": args.git_sha,
        },
        "tiers": {},
    }

    report["tiers"]["l1_native"] = bench_native_l1(
        args.duckdb_bin, no_agent, sf1_dir, sf10_dir, queries, args.vcpu, mem_gb, work_dir
    )
    report["tiers"]["l2_gvisor_systrap"] = bench_gvisor_oci(
        args.runsc_bin, work_dir, args.duckdb_bin, no_agent, sf1_dir, sf10_dir, guest_sql_sf1, guest_sql_sf10
    )
    report["tiers"]["l3_firecracker_stock"] = bench_firecracker_kernel_profile(
        args.firecracker_bin,
        Path(args.stock_kernel),
        "stock",
        rootfs_img,
        sf1_img,
        sf10_img,
        work_dir,
        args.vcpu,
        args.mem_mib,
    )
    report["tiers"]["l3_firecracker_trimmed_olap"] = bench_firecracker_kernel_profile(
        args.firecracker_bin,
        Path(args.trimmed_kernel),
        "trimmed_olap",
        rootfs_img,
        sf1_img,
        sf10_img,
        work_dir,
        args.vcpu,
        args.mem_mib,
    )

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("=== KERNEL_GVISOR_SHOWDOWN_JSON_START ===")
    print(json.dumps(report))
    print("=== KERNEL_GVISOR_SHOWDOWN_JSON_END ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
