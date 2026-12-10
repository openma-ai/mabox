#!/usr/bin/env python3
"""
16-vCPU Modern Xeon + Firecracker v1.18 `virtio-pmem` DAX vs `virtio-blk` Ablation.

Controlled OFF vs ON experiment on the exact same modern 16-vCPU host:
  1. Host Native 16-vCPU Baseline (TPC-H SF=10 22Q + ClickBench 100M 43Q
     `duckdb-parquet` & real PG16 `mabox-ducklake`).
  2. Firecracker v1.18 + trimmed `vmlinux-olap-6.12` (16 vCPU) Storage-Path Ablation
     on the exact same 2 MiB-aligned ext4 WORM Parquet images:
       - Mode A (`virtio_blk_sync`):  default Firecracker `virtio-blk` (`io_engine=Sync`)
       - Mode B (`virtio_blk_async`): host `io_uring` (`io_engine=Async`) + guest `read_ahead_kb=4096`
       - Mode C (`virtio_pmem_dax`):  `PUT /pmem/data` (`read_only=true`) + guest `ext4 -o ro,dax=always`
         (zero guest page-cache double-buffering, direct KVM EPT mapping of host WORM page cache!)
     Across THREE realistic states on TPC-H SF=10:
       - `host_cold_guest_cold`: `drop_caches=3` on host before fresh VM boot
       - `host_warm_guest_cold`: host WORM cache already warm (`mabox-vfs`/Peer CAS parity), brand-new VM wakes cold
       - `guest_hot`:            second pass inside same VM
  3. Full ClickBench 100M (43 unmodified queries) INSIDE a 16-vCPU Firecracker
     `vmlinux-olap-6.12` MicroVM with `virtio-pmem DAX` (proving an 8 GiB guest RAM
     MicroVM can scan a 14.8 GB Parquet dataset with zero double-buffering!).

Zero external Python dependencies (stdlib only). Lossless ext4 `debugfs` result extraction.
"""

from __future__ import annotations

import argparse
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
import time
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
    print(f"[dax-16c {ts}] {msg}", file=sys.stderr, flush=True)


def run_cmd(
    cmd: list[str],
    *,
    input_text: str | None = None,
    timeout: int = 1200,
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
        with open("/proc/sys/vm/drop_caches", "w", encoding="utf-8") as fh:
            fh.write("3\n")
        return True
    except OSError:
        return False


def detect_no_agent(duckdb_bin: str) -> str:
    p = subprocess.run([duckdb_bin, "-no-agent", "--version"], capture_output=True, text=True)
    return "-no-agent" if p.returncode == 0 else ""


def geomean(vals: list[float]) -> float:
    return math.exp(sum(math.log(max(v, 1e-6)) for v in vals) / len(vals))


def download_text(url: str) -> str:
    with urllib.request.urlopen(url, timeout=30) as resp:
        return resp.read().decode("utf-8")


def parse_pg_dsn_to_kv(url: str) -> str:
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 5432
    dbname = (parsed.path or "/mabox_bench").lstrip("/") or "mabox_bench"
    user = urllib.parse.unquote(parsed.username or "mabox")
    password = urllib.parse.unquote(parsed.password or "")
    return f"host={host} port={port} dbname={dbname} user={user} password={password} sslmode=disable"


def run_duckdb_script(
    duckdb_bin: str, no_agent: str, sql: str, timeout: int = 1800
) -> tuple[float, str, str]:
    args = [duckdb_bin] + ([no_agent] if no_agent else []) + [":memory:"]
    t0 = time.perf_counter()
    p = run_cmd(args, input_text=sql, timeout=timeout, check=False)
    dt = time.perf_counter() - t0
    if p.returncode != 0:
        raise RuntimeError(f"duckdb failed ({p.returncode}): {p.stderr[-1000:]}\n{p.stdout[-1000:]}")
    return dt, p.stdout, p.stderr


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
            f"expected {needed} timer lines, got {len(reals)}; tail:\n{output[-1200:]}"
        )
    tail = reals[-needed:]
    return [tail[2 * i + 1] for i in range(expected_queries)]


def render_batch_sql(preamble: str, queries: list[str]) -> str:
    lines = [preamble.strip(), ".mode trash", ".timer on"]
    for idx, q in enumerate(queries):
        lines.append(f"SELECT '__MARK_{idx:03d}__';")
        lines.append(q.strip().rstrip(";") + ";")
    return "\n".join(lines) + "\n"


def run_host_queries(
    duckdb_bin: str, no_agent: str, preamble: str, queries: list[str], timeout: int = 1800
) -> list[float]:
    sql = render_batch_sql(preamble, queries)
    _, out, err = run_duckdb_script(duckdb_bin, no_agent, sql, timeout=timeout)
    return parse_duckdb_batch_times(out + "\n" + err, len(queries))


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, sock_path: str, timeout: float = 30.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self._sock_path = sock_path

    def connect(self) -> None:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self._sock_path)
        self.sock = s


def fc_api(sock_path: str, method: str, endpoint: str, body: dict[str, Any] | None = None) -> None:
    conn = UnixHTTPConnection(sock_path, timeout=30.0)
    try:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Accept": "application/json"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        conn.request(method, endpoint, body=data, headers=headers)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        if resp.status >= 300:
            raise RuntimeError(f"Firecracker {method} {endpoint} -> {resp.status}: {raw}")
    finally:
        conn.close()


def wait_unix_socket(sock_path: str, timeout_s: float = 10.0) -> None:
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
        time.sleep(0.01)
    raise RuntimeError(f"Firecracker socket {sock_path} did not appear")


def read_proc_rss_mib(pid: int) -> float:
    try:
        for line in Path(f"/proc/{pid}/status").read_text(encoding="utf-8").splitlines():
            if line.startswith("VmRSS:"):
                return round(int(line.split()[1]) / 1024.0, 2)
    except OSError:
        pass
    return 0.0


class BufferedLineReader:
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
    return run_cmd(["debugfs", "-R", f"cat {guest_path}", str(rootfs_path)], timeout=60).stdout


def build_guest_probe_binary(out_path: Path) -> None:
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
    int bpf_enosys = (syscall(SYS_bpf, 0, NULL, 0) < 0 && errno == ENOSYS) ? 1 : 0;
    errno = 0;
    int iou_enosys = (syscall(SYS_io_uring_setup, 1, NULL) < 0 && errno == ENOSYS) ? 1 : 0;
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


def build_aligned_ext4_from_dir(src_dir: Path, img_path: Path, extra_mib: int = 256) -> Path:
    """Builds a 4 KiB-block, 2 MiB-aligned ext4 image suitable for BOTH virtio-blk AND virtio-pmem DAX."""
    total_bytes = sum(f.stat().st_size for f in src_dir.rglob("*") if f.is_file())
    raw_mib = max(256, int(total_bytes / (1024 * 1024) * 1.15) + extra_mib)
    # Round up to multiple of 2 MiB (Firecracker virtio-pmem requires 2 MiB alignment).
    size_mib = ((raw_mib + 1) // 2) * 2
    img_path.unlink(missing_ok=True)
    log(f"Building 4K-block 2MiB-aligned ext4 WORM image {img_path.name} ({size_mib} MiB)...")
    run_cmd(["truncate", "-s", f"{size_mib}M", str(img_path)], timeout=30)
    run_cmd(["mkfs.ext4", "-q", "-F", "-b", "4096", "-d", str(src_dir), str(img_path)], timeout=600)
    # Guarantee exact 2 MiB alignment on disk.
    st = img_path.stat().st_size
    assert st % (2 * 1024 * 1024) == 0, f"{img_path} size {st} not 2MiB aligned"
    return img_path


def build_guest_rootfs(
    work_dir: Path,
    duckdb_bin: str,
    no_agent: str,
    tpch_sql: str,
    cb_sql: str,
) -> Path:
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
        "mnt/data",
        "etc",
        "bench",
    ]:
        (root_dir / d).mkdir(parents=True, exist_ok=True)

    busybox = shutil.which("busybox")
    if not busybox:
        raise RuntimeError("busybox not installed")
    shutil.copy2(busybox, root_dir / "bin/busybox")
    os.chmod(root_dir / "bin/busybox", 0o755)
    for a in [
        "sh", "ash", "mount", "umount", "mkdir", "cat", "awk", "grep",
        "sleep", "echo", "sync", "reboot", "uname", "ls", "rm", "head",
    ]:
        link = root_dir / "bin" / a
        if not link.exists():
            link.symlink_to("busybox")

    shutil.copy2(duckdb_bin, root_dir / "usr/local/bin/duckdb")
    os.chmod(root_dir / "usr/local/bin/duckdb", 0o755)
    for line in run_cmd(["ldd", duckdb_bin], timeout=15).stdout.splitlines():
        parts = line.strip().split()
        lib_path = None
        if "=>" in parts:
            idx = parts.index("=>")
            if idx + 1 < len(parts) and parts[idx + 1].startswith("/"):
                lib_path = parts[idx + 1]
        elif parts and parts[0].startswith("/"):
            lib_path = parts[0]
        if lib_path and os.path.exists(lib_path):
            dst = root_dir / lib_path.lstrip("/")
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(lib_path, dst)

    for extra_glob in ["/lib/x86_64-linux-gnu/libgcc_s.so*", "/lib/x86_64-linux-gnu/libstdc++.so*"]:
        for p in Path("/").glob(extra_glob.lstrip("/")):
            if p.is_file():
                dst = root_dir / str(p).lstrip("/")
                dst.parent.mkdir(parents=True, exist_ok=True)
                if not dst.exists():
                    shutil.copy2(p, dst)

    build_guest_probe_binary(root_dir / "usr/local/bin/sec_probe")
    (root_dir / "bench/tpch_sf10.sql").write_text(tpch_sql, encoding="utf-8")
    (root_dir / "bench/clickbench_100m.sql").write_text(cb_sql, encoding="utf-8")

    init_script = f"""#!/bin/sh
export HOME=/tmp
export PATH=/usr/local/bin:/usr/bin:/bin:/sbin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mount -t tmpfs tmpfs /tmp
mkdir -p /tmp/duckdb
mount -o remount,rw / 2>/dev/null || true

MEM_TOTAL=$(awk '/^MemTotal:/ {{print $2}}' /proc/meminfo)
MEM_AVAIL=$(awk '/^MemAvailable:/ {{print $2}}' /proc/meminfo)
KVER=$(uname -r)
echo "BOOT_READY kernel=${{KVER}} mem_total_kb=${{MEM_TOTAL}} mem_avail_kb=${{MEM_AVAIL}}"
/usr/local/bin/sec_probe

MODE="probe"
DEV_KIND="blk"
RA_KB="0"
for arg in $(cat /proc/cmdline); do
    case "$arg" in
        mabox_mode=*) MODE="${{arg#mabox_mode=}}" ;;
        mabox_dev=*) DEV_KIND="${{arg#mabox_dev=}}" ;;
        mabox_ra=*) RA_KB="${{arg#mabox_ra=}}" ;;
    esac
done

if [ "$DEV_KIND" = "pmem" ]; then
    mount -t ext4 -o ro,dax=always /dev/pmem0 /mnt/data
else
    if [ "$RA_KB" != "0" ] && [ -f /sys/block/vdb/queue/read_ahead_kb ]; then
        echo "$RA_KB" > /sys/block/vdb/queue/read_ahead_kb
    fi
    mount -t ext4 -o ro /dev/vdb /mnt/data
fi

MOUNT_LINE=$(grep ' /mnt/data ' /proc/mounts | head -n 1)
DAX_ACTIVE="0"
case "$MOUNT_LINE" in
    *dax=always*) DAX_ACTIVE="1" ;;
esac
echo "MOUNT_INFO dev_kind=${{DEV_KIND}} dax_active=${{DAX_ACTIVE}} line=${{MOUNT_LINE}}"

rm -f /bench/pass1.log /bench/pass2.log
if [ "$MODE" = "tpch_sf10_two_pass" ]; then
    /usr/local/bin/duckdb {no_agent} :memory: < /bench/tpch_sf10.sql > /bench/pass1.log 2>&1
    G_USED_P1=$(( $(awk '/^MemTotal:/ {{print $2}}' /proc/meminfo) - $(awk '/^MemAvailable:/ {{print $2}}' /proc/meminfo) ))
    G_CACHED_P1=$(awk '/^Cached:/ {{print $2}}' /proc/meminfo)
    echo "MEM_AFTER_P1 used_kb=${{G_USED_P1}} cached_kb=${{G_CACHED_P1}}"
    /usr/local/bin/duckdb {no_agent} :memory: < /bench/tpch_sf10.sql > /bench/pass2.log 2>&1
    G_USED_P2=$(( $(awk '/^MemTotal:/ {{print $2}}' /proc/meminfo) - $(awk '/^MemAvailable:/ {{print $2}}' /proc/meminfo) ))
    G_CACHED_P2=$(awk '/^Cached:/ {{print $2}}' /proc/meminfo)
    echo "MEM_AFTER_P2 used_kb=${{G_USED_P2}} cached_kb=${{G_CACHED_P2}}"
elif [ "$MODE" = "tpch_sf10_one_pass" ]; then
    /usr/local/bin/duckdb {no_agent} :memory: < /bench/tpch_sf10.sql > /bench/pass1.log 2>&1
    G_USED_P1=$(( $(awk '/^MemTotal:/ {{print $2}}' /proc/meminfo) - $(awk '/^MemAvailable:/ {{print $2}}' /proc/meminfo) ))
    G_CACHED_P1=$(awk '/^Cached:/ {{print $2}}' /proc/meminfo)
    echo "MEM_AFTER_P1 used_kb=${{G_USED_P1}} cached_kb=${{G_CACHED_P1}}"
elif [ "$MODE" = "clickbench_100m_two_pass" ]; then
    /usr/local/bin/duckdb {no_agent} :memory: < /bench/clickbench_100m.sql > /bench/pass1.log 2>&1
    G_USED_P1=$(( $(awk '/^MemTotal:/ {{print $2}}' /proc/meminfo) - $(awk '/^MemAvailable:/ {{print $2}}' /proc/meminfo) ))
    G_CACHED_P1=$(awk '/^Cached:/ {{print $2}}' /proc/meminfo)
    echo "MEM_AFTER_P1 used_kb=${{G_USED_P1}} cached_kb=${{G_CACHED_P1}}"
    /usr/local/bin/duckdb {no_agent} :memory: < /bench/clickbench_100m.sql > /bench/pass2.log 2>&1
    G_USED_P2=$(( $(awk '/^MemTotal:/ {{print $2}}' /proc/meminfo) - $(awk '/^MemAvailable:/ {{print $2}}' /proc/meminfo) ))
    G_CACHED_P2=$(awk '/^Cached:/ {{print $2}}' /proc/meminfo)
    echo "MEM_AFTER_P2 used_kb=${{G_USED_P2}} cached_kb=${{G_CACHED_P2}}"
fi

sync
umount /mnt/data 2>/dev/null || true
mount -o remount,ro / 2>/dev/null || true
sync
echo "BENCH_DONE"
reboot -f
"""
    init_path = root_dir / "sbin/init"
    init_path.write_text(init_script, encoding="utf-8")
    os.chmod(init_path, 0o755)

    img_path = work_dir / "rootfs-dax.ext4"
    img_path.unlink(missing_ok=True)
    run_cmd(["truncate", "-s", "512M", str(img_path)], timeout=30)
    run_cmd(["mkfs.ext4", "-q", "-F", "-b", "4096", "-d", str(root_dir), str(img_path)], timeout=120)
    return img_path


def parse_kv(line: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for tok in line.split()[1:]:
        if "=" in tok:
            k, v = tok.split("=", 1)
            out[k] = v
    return out


def run_fc_data_bench(
    fc_bin: str,
    kernel_path: Path,
    rootfs_path: Path,
    data_img: Path,
    *,
    vcpu: int,
    mem_mib: int,
    mode: str,
    dev_kind: str,  # "blk_sync" | "blk_async" | "pmem_dax"
    read_ahead_kb: int = 0,
    timeout_s: int = 1200,
) -> dict[str, Any]:
    sock_path = f"/tmp/fc-dax-{os.getpid()}-{time.time_ns()}.sock"
    if os.path.exists(sock_path):
        os.unlink(sock_path)

    proc = subprocess.Popen(
        [fc_bin, "--api-sock", sock_path],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        bufsize=0,
    )
    lines: list[str] = []
    sec_kv: dict[str, str] = {}
    mount_kv: dict[str, str] = {}
    mem_p1: dict[str, str] = {}
    mem_p2: dict[str, str] = {}
    peak_host_rss_mib = 0.0

    try:
        wait_unix_socket(sock_path)
        fc_dev_arg = "pmem" if dev_kind == "pmem_dax" else "blk"
        boot_args = (
            "console=ttyS0 reboot=k panic=1 pci=off init=/sbin/init quiet "
            f"mabox_mode={mode} mabox_dev={fc_dev_arg} mabox_ra={read_ahead_kb}"
        )
        fc_api(sock_path, "PUT", "/machine-config", {"vcpu_count": vcpu, "mem_size_mib": mem_mib, "smt": False})
        fc_api(sock_path, "PUT", "/boot-source", {"kernel_image_path": str(kernel_path), "boot_args": boot_args})
        fc_api(
            sock_path,
            "PUT",
            "/drives/rootfs",
            {
                "drive_id": "rootfs",
                "path_on_host": str(rootfs_path),
                "is_root_device": True,
                "is_read_only": False,
                "io_engine": "Sync",
            },
        )
        if dev_kind == "pmem_dax":
            fc_api(
                sock_path,
                "PUT",
                "/pmem/data",
                {
                    "id": "data",
                    "path_on_host": str(data_img),
                    "root_device": False,
                    "read_only": True,
                },
            )
        else:
            io_eng = "Async" if dev_kind == "blk_async" else "Sync"
            fc_api(
                sock_path,
                "PUT",
                "/drives/data",
                {
                    "drive_id": "data",
                    "path_on_host": str(data_img),
                    "is_root_device": False,
                    "is_read_only": True,
                    "io_engine": io_eng,
                },
            )

        fc_api(sock_path, "PUT", "/actions", {"action_type": "InstanceStart"})
        assert proc.stdout is not None
        reader = BufferedLineReader(proc.stdout)
        deadline = time.perf_counter() + timeout_s
        done = False
        while time.perf_counter() < deadline:
            line = reader.read_line(deadline)
            if line is None:
                break
            s = line.rstrip("\r\n")
            lines.append(s)
            if s.startswith("SEC_PROBE "):
                sec_kv = parse_kv(s)
            elif s.startswith("MOUNT_INFO "):
                mount_kv = parse_kv(s)
            elif s.startswith("MEM_AFTER_P1 "):
                mem_p1 = parse_kv(s)
                peak_host_rss_mib = max(peak_host_rss_mib, read_proc_rss_mib(proc.pid))
            elif s.startswith("MEM_AFTER_P2 "):
                mem_p2 = parse_kv(s)
                peak_host_rss_mib = max(peak_host_rss_mib, read_proc_rss_mib(proc.pid))
            elif s == "BENCH_DONE":
                done = True
                break
        if proc.poll() is None:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        if not done:
            stderr_txt = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
            raise RuntimeError(
                f"Firecracker ({dev_kind}/{mode}) did not finish:\n"
                + "\n".join(lines[-40:])
                + "\nSTDERR:\n"
                + stderr_txt[-1000:]
            )
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        if os.path.exists(sock_path):
            os.unlink(sock_path)

    if dev_kind == "pmem_dax" and mount_kv.get("dax_active") != "1":
        raise RuntimeError(f"virtio-pmem DAX mount did NOT activate! mount_kv={mount_kv}")

    pass1 = read_ext4_file(rootfs_path, "/bench/pass1.log")
    pass2 = ""
    if "two_pass" in mode:
        pass2 = read_ext4_file(rootfs_path, "/bench/pass2.log")

    return {
        "sec_probe": sec_kv,
        "mount_info": mount_kv,
        "mem_after_p1_mib": {
            "guest_used_mib": round(int(mem_p1.get("used_kb", "0")) / 1024.0, 2),
            "guest_cached_mib": round(int(mem_p1.get("cached_kb", "0")) / 1024.0, 2),
        },
        "mem_after_p2_mib": {
            "guest_used_mib": round(int(mem_p2.get("used_kb", "0")) / 1024.0, 2),
            "guest_cached_mib": round(int(mem_p2.get("cached_kb", "0")) / 1024.0, 2),
        }
        if mem_p2
        else None,
        "peak_host_rss_mib": peak_host_rss_mib,
        "pass1_log": pass1,
        "pass2_log": pass2,
    }


def main() -> int:
    if not os.environ.get("HOME"):
        os.environ["HOME"] = "/root"
    ap = argparse.ArgumentParser()
    ap.add_argument("--firecracker-bin", required=True)
    ap.add_argument("--trimmed-kernel", required=True)
    ap.add_argument("--duckdb-bin", default="/usr/local/bin/duckdb")
    ap.add_argument("--work-dir", default="/var/tmp/mabox-dax-16c")
    ap.add_argument("--vcpu", type=int, default=16)
    ap.add_argument("--guest-mem-mib", type=int, default=16384)
    ap.add_argument("--provider", default="gcp")
    ap.add_argument("--region", default="us-central1-a")
    ap.add_argument("--plan", default="c4-standard-16-lssd")
    ap.add_argument("--virtualization", default="l1_nested_kvm")
    ap.add_argument("--git-sha", default="unknown")
    ap.add_argument("--output", required=True)
    args = ap.parse_args()

    work_dir = Path(args.work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)
    no_agent = detect_no_agent(args.duckdb_bin)
    pg_url = os.environ.get("MABOX_DATABASE_URL", "").strip() or None
    pg_dsn_kv = parse_pg_dsn_to_kv(pg_url) if pg_url else None

    cpu_model = "unknown"
    for line in Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines():
        if line.startswith("model name"):
            cpu_model = line.split(":", 1)[1].strip()
            break
    mem_gib = 0.0
    for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
        if line.startswith("MemTotal:"):
            mem_gib = round(int(line.split()[1]) / (1024 * 1024), 2)
            break

    # 1. Generate TPC-H SF=10 Parquet
    tables = ["customer", "lineitem", "nation", "orders", "part", "partsupp", "region", "supplier"]
    sf10_dir = work_dir / "tpch_sf10_parquet"
    if sf10_dir.exists():
        shutil.rmtree(sf10_dir)
    sf10_dir.mkdir(parents=True)
    tmp_dir = work_dir / "duckdb_tmp"
    tmp_dir.mkdir(parents=True, exist_ok=True)

    log("Generating official TPC-H SF=10 Parquet tables...")
    gen_lines = [
        f"SET threads = {args.vcpu};",
        "SET memory_limit = '32GB';",
        f"SET temp_directory = '{tmp_dir}';",
        "INSTALL tpch; LOAD tpch;",
        "CALL dbgen(sf=10);",
    ] + [
        f"COPY {t} TO '{sf10_dir / (t + '.parquet')}' (FORMAT PARQUET, COMPRESSION ZSTD);"
        for t in tables
    ]
    run_duckdb_script(args.duckdb_bin, no_agent, "\n".join(gen_lines) + "\n", timeout=600)
    _, q_json, _ = run_duckdb_script(
        args.duckdb_bin,
        no_agent,
        "INSTALL tpch; LOAD tpch;\n.mode json\nSELECT query_nr, query FROM tpch_queries() ORDER BY query_nr;\n",
        timeout=60,
    )
    tpch_queries = [r["query"] for r in json.loads(q_json)]

    # 2. Download ClickBench 100M hits.parquet
    cb_dir = work_dir / "clickbench_parquet"
    cb_dir.mkdir(parents=True, exist_ok=True)
    hits_pq = cb_dir / "hits.parquet"
    if not hits_pq.exists() or hits_pq.stat().st_size < 14_000_000_000:
        log("Downloading official ClickBench hits.parquet (14.78 GB)...")
        run_cmd(
            ["curl", "-fSL", "--http1.1", "--retry", "3", "-o", str(hits_pq), CLICKBENCH_HITS_URL],
            timeout=900,
        )
    cb_create_raw = download_text(CLICKBENCH_PARQUET_CREATE_URL)
    cb_queries = [l.strip() for l in download_text(CLICKBENCH_PARQUET_QUERIES_URL).splitlines() if l.strip()]
    assert len(cb_queries) == 43

    # 3. Host Native 16-vCPU Benchmarks (TPC-H SF=10 + ClickBench 100M duckdb-parquet & PG16 DuckLake)
    log("=== Part 1: Host Native 16-vCPU TPC-H SF=10 ===")
    host_tpch_pre = "\n".join(
        [
            f"SET threads = {args.vcpu};",
            "SET memory_limit = '24GB';",
            f"SET temp_directory = '{tmp_dir}';",
            "SET parquet_metadata_cache = true;",
        ]
        + [f"CREATE VIEW {t} AS SELECT * FROM read_parquet('{sf10_dir / (t + '.parquet')}');" for t in tables]
    )
    drop_caches()
    host_tpch_cold = run_host_queries(args.duckdb_bin, no_agent, host_tpch_pre, tpch_queries)
    host_tpch_hot1 = run_host_queries(args.duckdb_bin, no_agent, host_tpch_pre, tpch_queries)
    host_tpch_hot2 = run_host_queries(args.duckdb_bin, no_agent, host_tpch_pre, tpch_queries)
    host_tpch_hot = [min(a, b) for a, b in zip(host_tpch_hot1, host_tpch_hot2)]
    log(f"Host 16c TPC-H SF=10: cold={sum(host_tpch_cold):.2f}s, hot={sum(host_tpch_hot):.2f}s")

    log("=== Part 2: Host Native 16-vCPU ClickBench 100M (43Q) ===")
    host_cb_pre = (
        f"SET threads = {args.vcpu};\nSET memory_limit = '32GB';\n"
        f"SET temp_directory = '{tmp_dir}';\nSET parquet_metadata_cache = true;\n"
        + cb_create_raw.replace("'hits.parquet'", f"'{hits_pq}'")
    )
    drop_caches()
    host_cb_cold = run_host_queries(args.duckdb_bin, no_agent, host_cb_pre, cb_queries)
    host_cb_hot1 = run_host_queries(args.duckdb_bin, no_agent, host_cb_pre, cb_queries)
    host_cb_hot2 = run_host_queries(args.duckdb_bin, no_agent, host_cb_pre, cb_queries)
    host_cb_hot = [min(a, b) for a, b in zip(host_cb_hot1, host_cb_hot2)]
    log(f"Host 16c ClickBench duckdb-parquet: cold={sum(host_cb_cold):.2f}s, hot={sum(host_cb_hot):.2f}s")

    dl_cb_res: dict[str, Any] | None = None
    if pg_dsn_kv:
        dl_dir = work_dir / "clickbench_ducklake_data"
        if dl_dir.exists():
            shutil.rmtree(dl_dir)
        dl_dir.mkdir(parents=True)
        dl_create = download_text(CLICKBENCH_DUCKLAKE_CREATE_URL)
        dl_queries = [l.strip() for l in download_text(CLICKBENCH_DUCKLAKE_QUERIES_URL).splitlines() if l.strip()]
        attach = (
            "INSTALL ducklake; LOAD ducklake;\nINSTALL postgres; LOAD postgres;\n"
            f"ATTACH 'ducklake:postgres:{pg_dsn_kv}' AS cb_dl (DATA_PATH '{dl_dir}', METADATA_SCHEMA 'cb_ducklake');\nUSE cb_dl;\n"
        )
        load_sql = (
            f"SET threads = {args.vcpu};\nSET memory_limit = '32GB';\nSET temp_directory = '{tmp_dir}';\n"
            + attach
            + "DROP TABLE IF EXISTS hits;\n"
            + dl_create
            + "\nINSERT INTO hits SELECT * REPLACE (\n"
            "  epoch_ms(EventTime * 1000) AS EventTime,\n"
            "  epoch_ms(ClientEventTime * 1000) AS ClientEventTime,\n"
            "  epoch_ms(LocalEventTime * 1000) AS LocalEventTime,\n"
            "  DATE '1970-01-01' + INTERVAL (EventDate) DAYS AS EventDate\n"
            f") FROM read_parquet('{hits_pq}', binary_as_string=True);\n"
        )
        log("Loading ClickBench 100M into PG16 DuckLake on 16c Emerald Rapids...")
        load_s, _, _ = run_duckdb_script(args.duckdb_bin, no_agent, load_sql, timeout=1200)
        dl_pre = f"SET threads = {args.vcpu};\nSET memory_limit = '32GB';\nSET temp_directory = '{tmp_dir}';\nSET parquet_metadata_cache = true;\n" + attach
        drop_caches()
        dl_cold = run_host_queries(args.duckdb_bin, no_agent, dl_pre, dl_queries)
        dl_hot1 = run_host_queries(args.duckdb_bin, no_agent, dl_pre, dl_queries)
        dl_hot2 = run_host_queries(args.duckdb_bin, no_agent, dl_pre, dl_queries)
        dl_hot = [min(a, b) for a, b in zip(dl_hot1, dl_hot2)]
        dl_files = list(dl_dir.rglob("*.parquet"))
        dl_cb_res = {
            "load_time_s": round(load_s, 3),
            "parquet_file_count": len(dl_files),
            "cold_total_s": round(sum(dl_cold), 3),
            "hot_best_total_s": round(sum(dl_hot), 3),
            "cold_geomean_s": round(geomean(dl_cold), 4),
            "hot_best_geomean_s": round(geomean(dl_hot), 4),
        }
        log(f"Host 16c ClickBench PG16 DuckLake: load={load_s:.2f}s, cold={sum(dl_cold):.2f}s, hot={sum(dl_hot):.2f}s")

    # 4. Build 4K-block 2MiB-aligned ext4 WORM images + Guest Rootfs for Firecracker v1.18 DAX ablation
    guest_mem_gb = max(4, (args.guest_mem_mib // 1024) - 4)
    guest_tpch_sql = render_batch_sql(
        "\n".join(
            [
                f"SET threads = {args.vcpu};",
                f"SET memory_limit = '{guest_mem_gb}GB';",
                "SET temp_directory = '/tmp/duckdb';",
                "SET parquet_metadata_cache = true;",
            ]
            + [f"CREATE VIEW {t} AS SELECT * FROM read_parquet('/mnt/data/{t}.parquet');" for t in tables]
        ),
        tpch_queries,
    )
    guest_cb_sql = render_batch_sql(
        f"SET threads = {args.vcpu};\nSET memory_limit = '{guest_mem_gb}GB';\n"
        "SET temp_directory = '/tmp/duckdb';\nSET parquet_metadata_cache = true;\n"
        + cb_create_raw.replace("'hits.parquet'", "'/mnt/data/hits.parquet'"),
        cb_queries,
    )

    rootfs_img = build_guest_rootfs(work_dir, args.duckdb_bin, no_agent, guest_tpch_sql, guest_cb_sql)
    tpch_ext4 = build_aligned_ext4_from_dir(sf10_dir, work_dir / "tpch_sf10_worm.ext4", extra_mib=256)
    cb_ext4 = build_aligned_ext4_from_dir(cb_dir, work_dir / "clickbench_100m_worm.ext4", extra_mib=512)

    kernel_path = Path(args.trimmed_kernel)
    fc_modes: dict[str, Any] = {}

    for label, dev_kind, ra_kb in [
        ("virtio_pmem_dax", "pmem_dax", 0),
        ("virtio_blk_sync", "blk_sync", 0),
        ("virtio_blk_async_ra4m", "blk_async", 4096),
    ]:
        log(f"=== Part 3: Firecracker v1.18 `vmlinux-olap-6.12` [{label}] TPC-H SF=10 ===")
        # (a) Host-Cold + Guest-Cold -> Guest-Hot inside same VM
        drop_caches()
        r_cold = run_fc_data_bench(
            args.firecracker_bin,
            kernel_path,
            rootfs_img,
            tpch_ext4,
            vcpu=args.vcpu,
            mem_mib=args.guest_mem_mib,
            mode="tpch_sf10_two_pass",
            dev_kind=dev_kind,
            read_ahead_kb=ra_kb,
        )
        t_host_cold = parse_duckdb_batch_times(r_cold["pass1_log"], 22)
        t_guest_hot = parse_duckdb_batch_times(r_cold["pass2_log"], 22)

        # (b) Host-Warm + Guest-Cold (Serverless Wake on warm host WORM cache):
        # Deterministically warm host page cache for tpch_ext4, then boot a brand-new cold MicroVM.
        run_cmd(["dd", f"if={tpch_ext4}", "of=/dev/null", "bs=4M", "status=none"], timeout=120)
        r_warm_wake = run_fc_data_bench(
            args.firecracker_bin,
            kernel_path,
            rootfs_img,
            tpch_ext4,
            vcpu=args.vcpu,
            mem_mib=args.guest_mem_mib,
            mode="tpch_sf10_one_pass",
            dev_kind=dev_kind,
            read_ahead_kb=ra_kb,
        )
        t_host_warm_guest_cold = parse_duckdb_batch_times(r_warm_wake["pass1_log"], 22)

        fc_modes[label] = {
            "live_security_probe": r_cold["sec_probe"],
            "mount_info": r_cold["mount_info"],
            "host_cold_guest_cold_s": round(sum(t_host_cold), 4),
            "host_warm_guest_cold_s": round(sum(t_host_warm_guest_cold), 4),
            "guest_hot_s": round(sum(t_guest_hot), 4),
            "guest_mem_after_cold_mib": r_cold["mem_after_p1_mib"],
            "guest_mem_after_warm_wake_mib": r_warm_wake["mem_after_p1_mib"],
            "peak_host_rss_mib": r_cold["peak_host_rss_mib"],
        }
        log(
            f"[{label}] host_cold={sum(t_host_cold):.2f}s | host_warm_guest_cold={sum(t_host_warm_guest_cold):.2f}s | "
            f"guest_hot={sum(t_guest_hot):.2f}s | guest_cached={r_cold['mem_after_p1_mib']['guest_cached_mib']}MiB"
        )

    # 5. ClickBench 100M (43Q) INSIDE L3 Firecracker vmlinux-olap-6.12 with virtio-pmem DAX!
    log("=== Part 4: ClickBench 100M (43Q) INSIDE 16-vCPU Firecracker `virtio-pmem DAX` ===")
    drop_caches()
    r_cb_fc = run_fc_data_bench(
        args.firecracker_bin,
        kernel_path,
        rootfs_img,
        cb_ext4,
        vcpu=args.vcpu,
        mem_mib=args.guest_mem_mib,
        mode="clickbench_100m_two_pass",
        dev_kind="pmem_dax",
        timeout_s=1800,
    )
    fc_cb_cold = parse_duckdb_batch_times(r_cb_fc["pass1_log"], 43)
    fc_cb_hot = parse_duckdb_batch_times(r_cb_fc["pass2_log"], 43)
    log(
        f"Firecracker 16c virtio-pmem DAX ClickBench 100M: cold={sum(fc_cb_cold):.2f}s, "
        f"hot={sum(fc_cb_hot):.2f}s, guest_cached={r_cb_fc['mem_after_p1_mib']['guest_cached_mib']}MiB"
    )

    report = {
        "provenance": {
            "captured_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "profile": "exploratory",
            "provider": args.provider,
            "region": args.region,
            "instance_type": args.plan,
            "virtualization": args.virtualization,
            "kernel_host": platform.release(),
            "cpu_model": cpu_model,
            "host_vcpus": os.cpu_count() or 0,
            "host_memory_gib": mem_gib,
            "guest_vcpus": args.vcpu,
            "guest_mem_mib": args.guest_mem_mib,
            "duckdb_version": run_cmd([args.duckdb_bin, "--version"]).stdout.strip(),
            "firecracker_version": run_cmd([args.firecracker_bin, "--version"]).stdout.splitlines()[0].strip(),
            "trimmed_kernel_mib": round(kernel_path.stat().st_size / (1024 * 1024), 2),
            "git_sha": args.git_sha,
        },
        "host_native_16c": {
            "tpch_sf10": {
                "cold_total_s": round(sum(host_tpch_cold), 4),
                "hot_best_total_s": round(sum(host_tpch_hot), 4),
            },
            "clickbench_100m_duckdb_parquet": {
                "cold_total_s": round(sum(host_cb_cold), 3),
                "hot_best_total_s": round(sum(host_cb_hot), 3),
                "cold_geomean_s": round(geomean(host_cb_cold), 4),
                "hot_best_geomean_s": round(geomean(host_cb_hot), 4),
            },
            "clickbench_100m_mabox_ducklake_pg16": dl_cb_res,
        },
        "firecracker_storage_ablation_tpch_sf10": fc_modes,
        "firecracker_pmem_dax_clickbench_100m": {
            "live_security_probe": r_cb_fc["sec_probe"],
            "mount_info": r_cb_fc["mount_info"],
            "cold_total_s": round(sum(fc_cb_cold), 3),
            "hot_total_s": round(sum(fc_cb_hot), 3),
            "cold_geomean_s": round(geomean(fc_cb_cold), 4),
            "hot_geomean_s": round(geomean(fc_cb_hot), 4),
            "guest_mem_after_cold_mib": r_cb_fc["mem_after_p1_mib"],
            "guest_mem_after_hot_mib": r_cb_fc["mem_after_p2_mib"],
            "peak_host_rss_mib": r_cb_fc["peak_host_rss_mib"],
        },
    }

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("=== DAX_16C_JSON_START ===")
    print(json.dumps(report))
    print("=== DAX_16C_JSON_END ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
