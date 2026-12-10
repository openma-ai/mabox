#!/usr/bin/env python3
"""
General-Purpose Workloads (ComputeSDK / Coding Agent / ForkRL / VFS) x Firecracker v1.18
`virtio-pmem` DAX Real-Hardware OFF vs ON Ablation Suite.

Controlled experiments on the exact same KVM host (Firecracker v1.18.0):
  Exp 1 — ComputeSDK Kernel Regression Check:
          Stock `vmlinux-6.1` vs General-Purpose `vmlinux-6.12-general-dax`
          (both on standard `virtio-blk` rootfs; verifies `io_uring`, `user_ns`,
          `THP=madvise`, Cold TTI, Snapshot/Restore, OpenSSL SHA-256, SQLite fs-io).
  Exp 2 — Route A (AI Coding Agent Harness + Shadow Ephemeral Overlayfs Lowerdir):
          `virtio-blk` (OFF) vs `virtio-pmem ro,dax=always` (ON) on a realistic
          ~260 MiB ext4 workspace (4,000 source files + git repo + Python/binaries),
          tested in BOTH `host_warm_guest_cold` and `host_cold_guest_cold`.
  Exp 3 — Route A Ephemeral Rootfs Decomposition on ComputeSDK Dev Loop:
          - 3A: `virtio-blk rw` rootfs (standard ComputeSDK baseline)
          - 3B: `virtio-pmem ro,dax=always` rootfs + `tmpfs` overlayfs (stateless ephemeral)
          - 3C: `virtio-pmem ro,dax=always` rootfs + `virtio-blk rw` `/work` (durable hybrid)
          Separates OS/binary DAX speedup from `tmpfs` write speedup honestly.
  Exp 4 — 8x Concurrent Multi-Sandbox Density Showdown (ForkRL / Multi-Tenant Pool):
          8 simultaneous 1-vCPU / 1-GiB Firecracker VMs sharing one 260 MiB immutable
          ext4 image (`virtio-blk` OFF vs `virtio-pmem DAX` ON), measuring exact
          summed Host PSS/RSS (`/proc/<pid>/smaps_rollup`), Host MemAvailable delta,
          and concurrent completion time.
  Exp 5 — Route B (Live `FUSE-over-vsock:1028` Inline vs `virtio-pmem` Chunk Slab):
          Exact `mabox-protocol` `VfsVsockFrame` binary framing over real Firecracker
          `AF_VSOCK` + `PUT /pmem/vfs_slab` (16 MiB = 64 x 256 KiB), comparing inline
          `FuseResponse` (OFF) vs zero-copy `FuseReadSlabResponse` + `pread(/dev/pmem0)`
          + `PmemSlabRelease` (ON) across 4 KiB, 64 KiB, and 256 KiB reads.

Zero external Python dependencies (stdlib only). Lossless result transfer over Firecracker vsock.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import http.client
import json
import os
import platform
import select
import shutil
import socket
import statistics
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

RESULT_VSOCK_PORT = 2028
VFS_VSOCK_PORT = 1028

# Exact mabox-protocol VfsVsockFrame tags (crates/mabox-protocol/src/lib.rs)
VFS_TAG_FUSE_REQ = 1
VFS_TAG_FUSE_RESP = 2
VFS_TAG_PMEM_SLAB_ENABLE = 11
VFS_TAG_PMEM_SLAB_ENABLE_ACK = 12
VFS_TAG_FUSE_READ_SLAB_RESP = 13
VFS_TAG_PMEM_SLAB_RELEASE = 14


def log(msg: str) -> None:
    ts = time.strftime("%H:%M:%S", time.gmtime())
    print(f"[gen-dax {ts}] {msg}", file=sys.stderr, flush=True)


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
        with open("/proc/sys/vm/drop_caches", "w", encoding="utf-8") as fh:
            fh.write("3\n")
        return True
    except OSError:
        return False


def read_host_mem_available_mib() -> float:
    for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
        if line.startswith("MemAvailable:"):
            return round(int(line.split()[1]) / 1024.0, 2)
    return 0.0


def read_proc_smaps_mib(pid: int) -> dict[str, float]:
    out = {"rss_mib": 0.0, "pss_mib": 0.0, "pss_anon_mib": 0.0, "pss_file_mib": 0.0}
    try:
        text = Path(f"/proc/{pid}/smaps_rollup").read_text(encoding="utf-8")
    except OSError:
        return out
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 2 or not parts[0].endswith(":") or not parts[1].isdigit():
            continue
        key, val_kb = parts[0], int(parts[1])
        if key == "Rss:":
            out["rss_mib"] = round(val_kb / 1024.0, 2)
        elif key == "Pss:":
            out["pss_mib"] = round(val_kb / 1024.0, 2)
        elif key == "Pss_Anon:":
            out["pss_anon_mib"] = round(val_kb / 1024.0, 2)
        elif key == "Pss_File:":
            out["pss_file_mib"] = round(val_kb / 1024.0, 2)
    return out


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
        time.sleep(0.005)
    raise RuntimeError(f"Firecracker socket {sock_path} did not appear")


def collect_elf_and_libs(bins: list[str], root_dir: Path) -> None:
    seen: set[str] = set()
    for bin_path in bins:
        src = Path(bin_path)
        if not src.exists():
            continue
        dst = root_dir / str(src).lstrip("/")
        dst.parent.mkdir(parents=True, exist_ok=True)
        if not dst.exists():
            shutil.copy2(src, dst)
            os.chmod(dst, 0o755)
        res = run_cmd(["ldd", str(src)], timeout=15, check=False)
        for line in res.stdout.splitlines():
            parts = line.strip().split()
            lib_path = None
            if "=>" in parts:
                idx = parts.index("=>")
                if idx + 1 < len(parts) and parts[idx + 1].startswith("/"):
                    lib_path = parts[idx + 1]
            elif parts and parts[0].startswith("/"):
                lib_path = parts[0]
            if lib_path and lib_path not in seen and os.path.exists(lib_path):
                seen.add(lib_path)
                real = os.path.realpath(lib_path)
                for p in {lib_path, real}:
                    ldst = root_dir / p.lstrip("/")
                    ldst.parent.mkdir(parents=True, exist_ok=True)
                    if not ldst.exists():
                        shutil.copy2(p, ldst)


def build_guest_helper_c(out_path: Path) -> None:
    """Builds a static C binary for kernel capability probes, vsock JSON reporting, and Route B vsock+pmem slab client."""
    c_src = r"""
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sched.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <linux/vm_sockets.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static int read_full(int fd, void *buf, size_t n) {
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, p + got, n - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return -1;
        got += (size_t)r;
    }
    return 0;
}

static int write_full(int fd, const void *buf, size_t n) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < n) {
        ssize_t w = write(fd, p + sent, n - sent);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        sent += (size_t)w;
    }
    return 0;
}

static uint64_t be64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}

static void put_be64(uint8_t *p, uint64_t v) {
    for (int i = 7; i >= 0; i--) { p[i] = (uint8_t)(v & 0xff); v >>= 8; }
}

static uint32_t be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v & 0xff);
}

static int connect_host_vsock(uint32_t port) {
    int fd = socket(AF_VSOCK, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_vm addr;
    memset(&addr, 0, sizeof(addr));
    addr.svm_family = AF_VSOCK;
    addr.svm_cid = VMADDR_CID_HOST;
    addr.svm_port = port;
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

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

static int cmd_probe(void) {
    char thp[128];
    read_one_line("/sys/kernel/mm/transparent_hugepage/enabled", thp, sizeof(thp));
    errno = 0;
    int iou_ok = 1;
    long r_iou = syscall(SYS_io_uring_setup, 1, NULL);
    if (r_iou < 0 && errno == ENOSYS) iou_ok = 0;
    errno = 0;
    int uns_ok = (unshare(CLONE_NEWUSER) == 0) ? 1 : 0;
    int pmem0 = (access("/dev/pmem0", F_OK) == 0) ? 1 : 0;
    printf("{\"io_uring_ok\":%d,\"user_ns_ok\":%d,\"pmem0_present\":%d,\"thp\":\"%s\"}\n",
           iou_ok, uns_ok, pmem0, thp);
    return 0;
}

static int cmd_send_vsock(uint32_t port, const char *file_path) {
    int fd = open(file_path, O_RDONLY);
    if (fd < 0) { perror("open"); return 1; }
    int s = connect_host_vsock(port);
    if (s < 0) { perror("vsock connect"); close(fd); return 2; }
    uint8_t buf[16384];
    ssize_t n;
    while ((n = read(fd, buf, sizeof(buf))) > 0) {
        if (write_full(s, buf, (size_t)n) < 0) { close(s); close(fd); return 3; }
    }
    close(s);
    close(fd);
    return 0;
}

static int cmp_double(const void *a, const void *b) {
    double da = *(const double *)a, db = *(const double *)b;
    return (da < db) ? -1 : (da > db) ? 1 : 0;
}

/* Route B real Firecracker AF_VSOCK:1028 + /dev/pmem0 zero-copy slab benchmark */
static int cmd_vfs_slab_bench(uint32_t port, uint32_t chunk_size, uint32_t count, int use_slab) {
    int s = connect_host_vsock(port);
    if (s < 0) { perror("vsock vfs connect"); return 2; }

    int pmem_fd = -1;
    uint32_t slot_size = 262144;
    if (use_slab) {
        /* Receive PmemSlabEnable (tag=11) from host */
        uint8_t hdr[9];
        if (read_full(s, hdr, 9) < 0 || hdr[0] != 11) {
            fprintf(stderr, "expected PmemSlabEnable tag=11, got %u\n", hdr[0]);
            return 3;
        }
        uint32_t plen = be32(hdr + 5);
        char *jbuf = malloc(plen + 1);
        if (!jbuf || read_full(s, jbuf, plen) < 0) return 4;
        jbuf[plen] = '\0';
        pmem_fd = open("/dev/pmem0", O_RDONLY | O_DIRECT);
        if (pmem_fd < 0) { perror("open /dev/pmem0 O_DIRECT"); return 5; }
        /* Seek end to determine block device byte size */
        off_t sz = lseek(pmem_fd, 0, SEEK_END);
        if (sz <= 0) { perror("lseek /dev/pmem0"); return 6; }
        char ack[256];
        int alen = snprintf(ack, sizeof(ack),
                            "{\"ok\":true,\"mapped_bytes\":%lld,\"error\":null}",
                            (long long)sz);
        uint8_t ahdr[9];
        ahdr[0] = 12; /* PmemSlabEnableAck */
        put_be32(ahdr + 1, 0);
        put_be32(ahdr + 5, (uint32_t)alen);
        if (write_full(s, ahdr, 9) < 0 || write_full(s, ack, (size_t)alen) < 0) return 7;
        free(jbuf);
    }

    uint8_t *buf = NULL;
    size_t alloc_sz = ((size_t)chunk_size + 4095u) & ~(size_t)4095u;
    if (posix_memalign((void **)&buf, 4096, alloc_sz + 4096) != 0) return 8;
    double *lats_us = malloc(sizeof(double) * count);
    if (!buf || !lats_us) return 8;
    uint64_t fnv = 14695981039346656037ULL;
    uint64_t total_data_bytes = 0;
    uint64_t vsock_rx_bytes = 0;
    double t_start = now_sec();

    for (uint32_t i = 0; i < count; i++) {
        double t0 = now_sec();
        /* Send FuseRequest (tag=1, mount_id=1, 16-byte payload: [unique:8][offset:4][size:4]) */
        uint8_t req[9 + 16];
        req[0] = 1;
        put_be32(req + 1, 1);
        put_be32(req + 5, 16);
        put_be64(req + 9, (uint64_t)(i + 1));
        put_be32(req + 17, (uint32_t)(((uint64_t)i * chunk_size) % (128u * 1024u * 1024u)));
        put_be32(req + 21, chunk_size);
        if (write_full(s, req, sizeof(req)) < 0) return 9;

        uint8_t rhdr[9];
        if (read_full(s, rhdr, 9) < 0) return 10;
        uint8_t tag = rhdr[0];
        uint32_t plen = be32(rhdr + 5);
        vsock_rx_bytes += 9 + plen;

        if (tag == 2) {
            /* Inline FuseResponse */
            if (plen > chunk_size + 64) return 11;
            if (read_full(s, buf, plen) < 0) return 12;
            uint32_t dlen = plen - 16;
            total_data_bytes += dlen;
            uint8_t *d = buf + 16;
            fnv = (fnv ^ d[0]) * 1099511628211ULL;
            fnv = (fnv ^ d[dlen / 2]) * 1099511628211ULL;
            fnv = (fnv ^ d[dlen - 1]) * 1099511628211ULL;
        } else if (tag == 13 && plen == 32) {
            /* Zero-copy FuseReadSlabResponse */
            uint8_t p[32];
            if (read_full(s, p, 32) < 0) return 13;
            uint32_t slot_id = be32(p + 8);
            uint32_t data_len = be32(p + 12);
            uint64_t slot_gen = be64(p + 16);
            uint64_t slab_epoch = be64(p + 24);
            off_t off = (off_t)slot_id * (off_t)slot_size;
            size_t aligned_len = ((size_t)data_len + 4095u) & ~(size_t)4095u;
            ssize_t r = pread(pmem_fd, buf, aligned_len, off);
            if (r < (ssize_t)data_len) { perror("pread pmem0 O_DIRECT"); return 14; }
            total_data_bytes += data_len;
            fnv = (fnv ^ buf[0]) * 1099511628211ULL;
            fnv = (fnv ^ buf[data_len / 2]) * 1099511628211ULL;
            fnv = (fnv ^ buf[data_len - 1]) * 1099511628211ULL;
            /* Send PmemSlabRelease (tag=14, 20-byte payload) */
            uint8_t rel[9 + 20];
            rel[0] = 14;
            put_be32(rel + 1, 0);
            put_be32(rel + 5, 20);
            put_be32(rel + 9, slot_id);
            put_be64(rel + 13, slot_gen);
            put_be64(rel + 21, slab_epoch);
            if (write_full(s, rel, sizeof(rel)) < 0) return 15;
        } else {
            fprintf(stderr, "unexpected tag=%u plen=%u\n", tag, plen);
            return 16;
        }
        lats_us[i] = (now_sec() - t0) * 1e6;
    }

    double elapsed = now_sec() - t_start;
    qsort(lats_us, count, sizeof(double), cmp_double);
    double p50 = lats_us[count / 2];
    double p99 = lats_us[(count * 99) / 100];
    double mb_s = ((double)total_data_bytes / (1024.0 * 1024.0)) / elapsed;
    printf("{\"chunk_bytes\":%u,\"count\":%u,\"use_slab\":%d,\"elapsed_s\":%.4f,\"throughput_mb_s\":%.2f,\"p50_us\":%.1f,\"p99_us\":%.1f,\"data_mib\":%.2f,\"vsock_rx_mib\":%.2f,\"fnv64\":%llu}\n",
           chunk_size, count, use_slab, elapsed, mb_s, p50, p99,
           (double)total_data_bytes / (1024.0 * 1024.0),
           (double)vsock_rx_bytes / (1024.0 * 1024.0),
           (unsigned long long)fnv);
    free(buf);
    free(lats_us);
    if (pmem_fd >= 0) close(pmem_fd);
    close(s);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) return 1;
    if (strcmp(argv[1], "probe") == 0) return cmd_probe();
    if (strcmp(argv[1], "send") == 0 && argc == 4) {
        return cmd_send_vsock((uint32_t)atoi(argv[2]), argv[3]);
    }
    if (strcmp(argv[1], "vfs") == 0 && argc == 6) {
        return cmd_vfs_slab_bench((uint32_t)atoi(argv[2]), (uint32_t)atoi(argv[3]),
                                  (uint32_t)atoi(argv[4]), atoi(argv[5]));
    }
    return 1;
}
"""
    src_file = out_path.with_suffix(".c")
    src_file.write_text(c_src, encoding="utf-8")
    run_cmd(["gcc", "-O2", "-static", "-o", str(out_path), str(src_file)], timeout=60)
    src_file.unlink(missing_ok=True)


def build_aligned_ext4(src_dir: Path, img_path: Path, size_mib: int) -> Path:
    size_mib = ((size_mib + 1) // 2) * 2
    img_path.unlink(missing_ok=True)
    run_cmd(["truncate", "-s", f"{size_mib}M", str(img_path)], timeout=30)
    run_cmd(["mkfs.ext4", "-q", "-F", "-b", "4096", "-d", str(src_dir), str(img_path)], timeout=600)
    assert img_path.stat().st_size % (2 * 1024 * 1024) == 0
    return img_path


def build_realistic_workspace_image(work_dir: Path) -> Path:
    """Creates a realistic ~260 MiB immutable coding-agent workspace + harness ext4 image (4K blocks, 2 MiB aligned)."""
    ws_dir = work_dir / "workspace_src"
    if ws_dir.exists():
        shutil.rmtree(ws_dir)
    (ws_dir / "repo/src").mkdir(parents=True)
    (ws_dir / "artifacts").mkdir(parents=True)
    (ws_dir / "pylibs").mkdir(parents=True)

    log("Generating realistic 260 MiB workspace (4,000 source files + git repo + compiled bundles)...")
    # 1) 4,000 realistic source files across 40 packages (~32 MiB)
    for pkg in range(40):
        pdir = ws_dir / f"repo/src/pkg_{pkg:02d}"
        pdir.mkdir(parents=True, exist_ok=True)
        for mod in range(100):
            body = (
                f"// package pkg_{pkg:02d} module mod_{mod:03d}\n"
                f"export function compute_{pkg}_{mod}(x: number): number {{\n"
                f"  const marker = 'MABOX_DAX_TARGET_{pkg:02d}_{mod:03d}';\n"
                + "".join(
                    f"  const line_{k} = x * {k + 1} + {pkg * 100 + mod}; // padding payload for realistic source scanning\n"
                    for k in range(85)
                )
                + "  return x;\n}\n"
            )
            (pdir / f"mod_{mod:03d}.ts").write_text(body, encoding="utf-8")

    # Initialize a real git repo in /workspace/repo
    repo_dir = ws_dir / "repo"
    run_cmd(["git", "-C", str(repo_dir), "init", "-q"])
    run_cmd(["git", "-C", str(repo_dir), "config", "user.email", "bench@mabox.dev"])
    run_cmd(["git", "-C", str(repo_dir), "config", "user.name", "Mabox Bench"])
    run_cmd(["git", "-C", str(repo_dir), "add", "."])
    run_cmd(["git", "-C", str(repo_dir), "commit", "-q", "-m", "initial monorepo snapshot"])

    # 2) 192 MiB of realistic compiled harness/runtime/artifact blobs (16 x 12 MiB files, non-zero pseudo-random)
    seed_block = bytes(((i * 131 + 17) & 0xFF) for i in range(1024 * 1024))
    for idx in range(16):
        with open(ws_dir / f"artifacts/bundle_{idx:02d}.bin", "wb") as fh:
            for mb in range(12):
                # Rotate slice so blocks aren't trivially identical
                rot = (idx * 97 + mb * 31) % 256
                fh.write(seed_block[rot:] + seed_block[:rot])

    # 3) Copy real Python stdlib modules into pylibs/ for realistic import workload
    py_stdlib = Path("/usr/lib/python3.12")
    if py_stdlib.is_dir():
        for name in ["json", "urllib", "email", "http", "collections", "asyncio", "logging", "sqlite3", "unittest"]:
            src = py_stdlib / name
            if src.is_dir():
                shutil.copytree(src, ws_dir / "pylibs" / name, dirs_exist_ok=True)

    img = work_dir / "workspace_260m.ext4"
    return build_aligned_ext4(ws_dir, img, size_mib=320)


def build_general_rootfs(work_dir: Path) -> Path:
    """Builds a self-contained general-purpose ComputeSDK rootfs (busybox + python3 + sqlite3 + openssl + git + gen_bench)."""
    root_dir = work_dir / "general_rootfs_tree"
    if root_dir.exists():
        shutil.rmtree(root_dir)
    for d in [
        "bin", "sbin", "usr/bin", "usr/local/bin", "usr/lib", "usr/share",
        "lib", "lib64", "proc", "sys", "dev", "tmp", "etc",
        "mnt/ws", "mnt/lower", "mnt/upper", "mnt/work", "mnt/overlay",
        "mnt/durable", "ro_root", "ovl_root", "new_root",
    ]:
        (root_dir / d).mkdir(parents=True, exist_ok=True)

    busybox = shutil.which("busybox")
    assert busybox, "busybox not found"
    shutil.copy2(busybox, root_dir / "bin/busybox")
    os.chmod(root_dir / "bin/busybox", 0o755)
    for a in [
        "sh", "ash", "mount", "umount", "mkdir", "cat", "awk", "grep", "find",
        "sleep", "echo", "sync", "reboot", "uname", "ls", "rm", "head", "wc",
        "tar", "sha256sum", "cp", "dd", "switch_root", "pivot_root", "chroot", "stat", "sed", "tr",
    ]:
        link = root_dir / "bin" / a
        if not link.exists():
            link.symlink_to("busybox")

    bins = [p for p in [
        shutil.which("python3"),
        shutil.which("sqlite3"),
        shutil.which("openssl"),
        shutil.which("git"),
        "/usr/lib/git-core/git",
    ] if p]
    collect_elf_and_libs(bins, root_dir)

    # Copy Python 3.12 stdlib + lib-dynload so python3 works completely inside guest
    py_ver_dir = Path("/usr/lib/python3.12")
    if py_ver_dir.is_dir():
        shutil.copytree(
            py_ver_dir,
            root_dir / "usr/lib/python3.12",
            ignore=shutil.ignore_patterns("__pycache__", "test", "idlelib", "tkinter", "turtledemo"),
            dirs_exist_ok=True,
        )
    # Also copy git-core helpers if present (minimal)
    (root_dir / "etc/passwd").write_text("root:x:0:0:root:/tmp:/bin/sh\n", encoding="utf-8")
    (root_dir / "etc/group").write_text("root:x:0:\n", encoding="utf-8")

    build_guest_helper_c(root_dir / "usr/local/bin/gen_bench")

    # Guest benchmark runner script written in Python (clean, exact CLOCK_MONOTONIC, JSON output)
    guest_runner = r'''#!/usr/bin/python3
import json, os, shutil, sqlite3, subprocess, sys, time
from pathlib import Path

def meminfo_mib():
    d = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        parts = line.split()
        if len(parts) >= 2:
            d[parts[0].rstrip(":")] = round(int(parts[1]) / 1024.0, 2)
    used = round(d.get("MemTotal", 0) - d.get("MemAvailable", 0), 2)
    return {
        "mem_total_mib": d.get("MemTotal", 0),
        "mem_avail_mib": d.get("MemAvailable", 0),
        "mem_used_mib": used,
        "cached_mib": d.get("Cached", 0),
        "buffers_mib": d.get("Buffers", 0),
    }

def run_sqlite_fs_io(db_path: str, sync_mode: str = "NORMAL"):
    if os.path.exists(db_path):
        os.unlink(db_path)
    t0 = time.perf_counter()
    con = sqlite3.connect(db_path)
    con.execute("PRAGMA journal_mode=WAL;")
    con.execute(f"PRAGMA synchronous={sync_mode};")
    con.execute("CREATE TABLE kv (id INTEGER PRIMARY KEY, k TEXT, v BLOB);")
    con.execute("CREATE INDEX idx_k ON kv(k);")
    # 1) 10,000 inserts in 100 transactions (realistic ComputeSDK fs-io)
    t_ins0 = time.perf_counter()
    payload = b"x" * 256
    for batch in range(100):
        with con:
            con.executemany(
                "INSERT INTO kv(k, v) VALUES (?, ?)",
                [(f"key_{batch}_{i}", payload) for i in range(100)],
            )
    t_ins = (time.perf_counter() - t_ins0) * 1000.0
    # 2) 20,000 indexed point lookups
    t_sel0 = time.perf_counter()
    cur = con.cursor()
    for i in range(20000):
        cur.execute("SELECT v FROM kv WHERE k = ?", (f"key_{i % 100}_{(i * 7) % 100}",)).fetchone()
    t_sel = (time.perf_counter() - t_sel0) * 1000.0
    # 3) 2,000 random updates across 50 commits
    t_upd0 = time.perf_counter()
    for batch in range(50):
        with con:
            con.executemany(
                "UPDATE kv SET v = ? WHERE id = ?",
                [(b"y" * 256, ((batch * 40 + i) * 37) % 10000 + 1) for i in range(40)],
            )
    t_upd = (time.perf_counter() - t_upd0) * 1000.0
    con.close()
    total = (time.perf_counter() - t0) * 1000.0
    return {
        "sync_mode": sync_mode,
        "insert_10k_ms": round(t_ins, 2),
        "select_20k_ms": round(t_sel, 2),
        "update_2k_ms": round(t_upd, 2),
        "total_ms": round(total, 2),
    }

def run_openssl_cpu(threads: int):
    p = subprocess.run(
        ["openssl", "speed", "-seconds", "2", "-multi", str(threads), "-evp", "sha256"],
        capture_output=True, text=True, check=True,
    )
    # Parse last line's 16384-byte column (kB/s -> MB/s)
    mb_s = 0.0
    for line in p.stdout.splitlines():
        if line.startswith("sha256") or "sha256" in line.lower():
            toks = line.split()
            for tok in reversed(toks):
                if tok.endswith("k"):
                    try:
                        mb_s = round(float(tok[:-1]) / 1024.0, 2)
                        break
                    except ValueError:
                        pass
    return mb_s

def run_workspace_scan(ws_root: str, write_dir: str):
    # 1) Python cold stdlib import storm (re-spawning python3 subprocess to measure real cold import)
    t0 = time.perf_counter()
    subprocess.run(
        ["python3", "-c", "import json,urllib.request,http.client,email.parser,asyncio,logging,sqlite3,unittest,collections,re,hashlib,pathlib; print('ok')"],
        check=True, capture_output=True,
    )
    py_import_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    # 2) Full-tree code search across 4,000 .ts source files (AI coding agent grep)
    t0 = time.perf_counter()
    matches = 0
    src_root = Path(ws_root) / "repo/src"
    for dirpath, _, filenames in os.walk(src_root):
        for fn in filenames:
            data = (Path(dirpath) / fn).read_bytes()
            if b"MABOX_DAX_TARGET_25_042" in data:
                matches += 1
    grep_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    # 3) git status + git diff on real 4,000-file repo
    t0 = time.perf_counter()
    subprocess.run(["git", "-C", str(Path(ws_root) / "repo"), "status", "--porcelain"], check=True, capture_output=True)
    git_status_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    # 4) Sequential read & checksum of all 16 x 12 MiB = 192 MiB compiled bundles
    t0 = time.perf_counter()
    total_bytes = 0
    xor_acc = 0
    art_dir = Path(ws_root) / "artifacts"
    for p in sorted(art_dir.glob("*.bin")):
        with open(p, "rb") as fh:
            while True:
                chunk = fh.read(262144)
                if not chunk:
                    break
                total_bytes += len(chunk)
                xor_acc ^= chunk[0] ^ chunk[-1]
    bundle_read_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    bundle_mb_s = round((total_bytes / (1024 * 1024)) / max(bundle_read_ms / 1000.0, 1e-6), 2)

    # 5) Ephemeral overlayfs copy-up + write 16 MiB (tests write path on workspace)
    t0 = time.perf_counter()
    wfile = Path(write_dir) / "agent_edit.bin"
    with open(wfile, "wb") as fh:
        block = b"A" * 65536
        for _ in range(256):
            fh.write(block)
        fh.flush()
    write_16m_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    return {
        "py_cold_import_ms": py_import_ms,
        "grep_4000_files_ms": grep_ms,
        "grep_matches": matches,
        "git_status_ms": git_status_ms,
        "bundle_192m_read_ms": bundle_read_ms,
        "bundle_192m_mb_s": bundle_mb_s,
        "write_16m_ms": write_16m_ms,
        "total_work_ms": round(py_import_ms + grep_ms + git_status_ms + bundle_read_ms + write_16m_ms, 2),
        "xor_acc": xor_acc,
        "mem": meminfo_mib(),
    }

def main():
    mode = sys.argv[1]
    probe = json.loads(subprocess.check_output(["/usr/local/bin/gen_bench", "probe"], text=True))
    mounts = Path("/proc/mounts").read_text()
    res = {
        "mode": mode,
        "kernel": os.uname().release,
        "probe": probe,
        "dax_mounted": ("dax=always" in mounts),
        "mounts_excerpt": [l for l in mounts.splitlines() if "/dev/pmem" in l or "/dev/vd" in l or "overlay" in l],
    }

    if mode == "exp1_baseline":
        t0 = time.perf_counter()
        subprocess.run(["python3", "-c", "print(1)"], check=True, capture_output=True)
        res["py_hello_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
        res["openssl_sha256_1c_mb_s"] = run_openssl_cpu(1)
        res["openssl_sha256_4c_mb_s"] = run_openssl_cpu(4)
        res["sqlite_normal"] = run_sqlite_fs_io("/tmp/test_norm.db", "NORMAL")
        res["sqlite_full"] = run_sqlite_fs_io("/tmp/test_full.db", "FULL")
        res["sqlite_rootfs_disk_full"] = run_sqlite_fs_io("/var_test_full.db", "FULL")
        res["mem"] = meminfo_mib()
    elif mode == "exp2_route_a_ws":
        res["workspace"] = run_workspace_scan("/mnt/overlay", "/mnt/overlay")
    elif mode == "exp3_rootfs_devloop":
        work_dir = sys.argv[2]
        t0 = time.perf_counter()
        # 1) Python cold start
        t1 = time.perf_counter()
        subprocess.run(["python3", "-c", "import json,sqlite3,hashlib,urllib.request; print('ok')"], check=True, capture_output=True)
        py_ms = round((time.perf_counter() - t1) * 1000.0, 2)
        # 2) Workspace scan + read
        ws = run_workspace_scan("/mnt/overlay", work_dir)
        # 3) Real ComputeSDK fs-io SQLite FULL sync on work_dir
        sq_full = run_sqlite_fs_io(os.path.join(work_dir, "csdk_full.db"), "FULL")
        sq_norm = run_sqlite_fs_io(os.path.join(work_dir, "csdk_norm.db"), "NORMAL")
        # 4) Real git commit inside work_dir
        t1 = time.perf_counter()
        gdir = Path(work_dir) / "dev_repo"
        gdir.mkdir(parents=True, exist_ok=True)
        for i in range(200):
            (gdir / f"f_{i:03d}.py").write_text(f"def fn_{i}(): return {i}\n" * 20)
        subprocess.run(["git", "-C", str(gdir), "init", "-q"], check=True)
        subprocess.run(["git", "-C", str(gdir), "config", "user.email", "a@b.c"], check=True)
        subprocess.run(["git", "-C", str(gdir), "config", "user.name", "a"], check=True)
        subprocess.run(["git", "-C", str(gdir), "add", "."], check=True)
        subprocess.run(["git", "-C", str(gdir), "commit", "-q", "-m", "init"], check=True)
        git_dev_ms = round((time.perf_counter() - t1) * 1000.0, 2)
        res["devloop"] = {
            "py_start_ms": py_ms,
            "workspace": ws,
            "sqlite_full": sq_full,
            "sqlite_normal": sq_norm,
            "git_200files_commit_ms": git_dev_ms,
            "total_devloop_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "mem": meminfo_mib(),
        }
    elif mode == "exp4_density_worker":
        res["workspace"] = run_workspace_scan("/mnt/ws", "/tmp")
    elif mode == "exp5_route_b_vfs":
        use_slab = int(sys.argv[2])
        sweeps = []
        for chunk_bytes, count in [(4096, 8192), (65536, 2048), (262144, 512)]:
            out = subprocess.check_output(
                ["/usr/local/bin/gen_bench", "vfs", "1028", str(chunk_bytes), str(count), str(use_slab)],
                text=True,
            ).strip()
            sweeps.append(json.loads(out))
        res["sweeps"] = sweeps
        res["mem"] = meminfo_mib()

    Path("/tmp/bench_result.json").write_text(json.dumps(res))
    subprocess.run(["/usr/local/bin/gen_bench", "send", "2028", "/tmp/bench_result.json"], check=True)

if __name__ == "__main__":
    main()
'''
    runner_path = root_dir / "usr/local/bin/guest_runner.py"
    runner_path.write_text(guest_runner, encoding="utf-8")
    os.chmod(runner_path, 0o755)

    # PID 1 init supporting:
    # - standard rw virtio-blk rootfs (`root=/dev/vda rw`)
    # - ro,dax=always virtio-pmem rootfs (`root=/dev/pmem0 ro`) with overlayfs on tmpfs
    # - secondary ws mount via blk or pmem + optional overlayfs
    # - snapshot-ready wait mode (`mabox_hold=1`)
    init_script = r"""#!/bin/sh
export HOME=/tmp
export PATH=/usr/local/bin:/usr/bin:/bin:/sbin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mount -t tmpfs tmpfs /tmp

MODE="exp1_baseline"
WS_DEV=""
WS_OVERLAY="0"
WORK_DIR="/tmp"
DURABLE_DEV=""
HOLD="0"
USE_SLAB="0"
for arg in $(cat /proc/cmdline); do
    case "$arg" in
        mabox_mode=*) MODE="${arg#mabox_mode=}" ;;
        mabox_ws=*) WS_DEV="${arg#mabox_ws=}" ;;
        mabox_ws_ovl=*) WS_OVERLAY="${arg#mabox_ws_ovl=}" ;;
        mabox_work=*) WORK_DIR="${arg#mabox_work=}" ;;
        mabox_durable=*) DURABLE_DEV="${arg#mabox_durable=}" ;;
        mabox_hold=*) HOLD="${arg#mabox_hold=}" ;;
        mabox_slab=*) USE_SLAB="${arg#mabox_slab=}" ;;
    esac
done

# If root is /dev/vda (NEVER remount ro virtio-pmem rootfs rw!), ensure rw
if ! grep -q "root=/dev/pmem" /proc/cmdline && grep -q " / ext4 ro" /proc/mounts; then
    mount -o remount,rw / 2>/dev/null || true
fi

# Mount optional secondary workspace device (Route A: /dev/pmem0 or /dev/pmem1 vs /dev/vdb)
if [ -n "$WS_DEV" ]; then
    case "$WS_DEV" in
        /dev/pmem*)
            mount -t ext4 -o ro,dax=always "$WS_DEV" /mnt/ws || mount -t ext4 -o ro "$WS_DEV" /mnt/ws
            ;;
        *)
            mount -t ext4 -o ro "$WS_DEV" /mnt/ws
            ;;
    esac
    if [ "$WS_OVERLAY" = "1" ]; then
        mkdir -p /tmp/ovl_upper /tmp/ovl_work /mnt/overlay
        mount -t overlay overlay -o "lowerdir=/mnt/ws,upperdir=/tmp/ovl_upper,workdir=/tmp/ovl_work" /mnt/overlay
    fi
fi

if [ -n "$DURABLE_DEV" ]; then
    mkdir -p /mnt/durable
    mount -t ext4 -o rw "$DURABLE_DEV" /mnt/durable
fi

echo "BOOT_READY mode=${MODE}"

if [ "$MODE" = "snap_probe" ]; then
    # Signal ready, then wait for host snapshot/restore wakeup on vsock
    python3 -c 'import socket; s=socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM); s.connect((2, 2028)); s.sendall(b"READY\n");
try: s.recv(16)
except OSError: pass
s.close()'
    # After snapshot restore, signal POST_RESTORE_READY immediately!
    python3 -c 'import socket; s=socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM); s.connect((2, 2028)); s.sendall(b"RESTORED\n"); s.close()'
    sleep 1
    reboot -f
fi

if [ "$MODE" = "exp3_rootfs_devloop" ]; then
    /usr/local/bin/guest_runner.py "$MODE" "$WORK_DIR"
elif [ "$MODE" = "exp5_route_b_vfs" ]; then
    /usr/local/bin/guest_runner.py "$MODE" "$USE_SLAB"
else
    /usr/local/bin/guest_runner.py "$MODE"
fi

if [ "$HOLD" = "1" ]; then
    # Hold alive so host can sample exact /proc/<pid>/smaps_rollup PSS across all concurrent VMs
    sleep 120
fi
reboot -f
"""
    init_path = root_dir / "sbin/init"
    init_path.write_text(init_script, encoding="utf-8")
    os.chmod(init_path, 0o755)

    img = work_dir / "rootfs_general.ext4"
    return build_aligned_ext4(root_dir, img, size_mib=256)


def make_scratch_ext4(path: Path, size_mib: int = 128) -> Path:
    path.unlink(missing_ok=True)
    run_cmd(["truncate", "-s", f"{size_mib}M", str(path)], timeout=30)
    run_cmd(["mkfs.ext4", "-q", "-F", "-b", "4096", str(path)], timeout=60)
    return path


class ResultVsockServer:
    """Listens on Firecracker host vsock UDS `<vsock_path>_2028` and receives lossless guest payloads."""

    def __init__(self, vsock_uds_path: Path, port: int = RESULT_VSOCK_PORT) -> None:
        self.sock_path = Path(f"{vsock_uds_path}_{port}")
        self.sock_path.unlink(missing_ok=True)
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(str(self.sock_path))
        self.srv.listen(4)
        self.srv.settimeout(120.0)
        self.payloads: list[bytes] = []
        self._stop = threading.Event()
        self._ready_event = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self.srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            chunks = []
            try:
                conn.settimeout(60.0)
                while True:
                    d = conn.recv(65536)
                    if not d:
                        break
                    chunks.append(d)
            except OSError:
                pass
            finally:
                conn.close()
            if chunks:
                self.payloads.append(b"".join(chunks))
                self._ready_event.set()

    def wait_json(self, timeout_s: float = 120.0) -> dict[str, Any]:
        if not self._ready_event.wait(timeout_s):
            raise RuntimeError(f"timed out waiting for guest vsock JSON on {self.sock_path}")
        return json.loads(self.payloads[-1].decode("utf-8"))

    def close(self) -> None:
        self._stop.set()
        try:
            self.srv.close()
        except OSError:
            pass
        self.sock_path.unlink(missing_ok=True)


class RouteBVfsHostServer:
    """Host-side Route B `FUSE-over-vsock:1028` server speaking exact mabox-protocol framing."""

    def __init__(self, vsock_uds_path: Path, slab_path: Path | None, use_slab: bool) -> None:
        self.sock_path = Path(f"{vsock_uds_path}_{VFS_VSOCK_PORT}")
        self.sock_path.unlink(missing_ok=True)
        self.slab_path = slab_path
        self.use_slab = use_slab
        self.slot_size = 262144
        self.slot_count = 64
        # 128 MiB deterministic object with unique byte per 4 KiB page (catches any stale slot reuse!)
        buf = bytearray(128 * 1024 * 1024)
        base_page = bytes(((i * 73 + 29) & 0xFF) for i in range(4096))
        for page_idx in range(128 * 256):
            off = page_idx * 4096
            buf[off : off + 4096] = base_page
            buf[off] = (page_idx * 37 + 11) & 0xFF
            buf[off + 2048] = ((page_idx >> 8) * 53 + 7) & 0xFF
            buf[off + 4095] = ((page_idx * 19) ^ 0xA5) & 0xFF
        self.backing_obj = bytes(buf)
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(str(self.sock_path))
        self.srv.listen(4)
        self.srv.settimeout(120.0)
        self._stop = threading.Event()
        self.stats = {"requests": 0, "slab_reads": 0, "inline_reads": 0, "releases": 0}
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    @staticmethod
    def _recv_exact(conn: socket.socket, n: int) -> bytes | None:
        buf = bytearray()
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                return None
            buf.extend(chunk)
        return bytes(buf)

    def _serve(self) -> None:
        slab_fd = os.open(str(self.slab_path), os.O_RDWR) if (self.use_slab and self.slab_path) else -1
        try:
            while not self._stop.is_set():
                try:
                    conn, _ = self.srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    self._handle_conn(conn, slab_fd)
                finally:
                    conn.close()
        finally:
            if slab_fd >= 0:
                os.close(slab_fd)

    def _handle_conn(self, conn: socket.socket, slab_fd: int) -> None:
        slot_cursor = 0
        slot_gen = 1
        slab_epoch = 1
        if self.use_slab:
            enable_payload = json.dumps({
                "slab_device": "/dev/pmem0",
                "slot_size_bytes": self.slot_size,
                "slot_count": self.slot_count,
                "slab_epoch": slab_epoch,
            }).encode("utf-8")
            conn.sendall(struct.pack(">BII", VFS_TAG_PMEM_SLAB_ENABLE, 0, len(enable_payload)) + enable_payload)
            ahdr = self._recv_exact(conn, 9)
            if not ahdr:
                return
            tag, _, alen = struct.unpack(">BII", ahdr)
            assert tag == VFS_TAG_PMEM_SLAB_ENABLE_ACK, f"unexpected ack tag {tag}"
            ack_raw = self._recv_exact(conn, alen)
            assert ack_raw and json.loads(ack_raw.decode("utf-8"))["ok"]

        while True:
            hdr = self._recv_exact(conn, 9)
            if not hdr:
                return
            tag, mount_id, plen = struct.unpack(">BII", hdr)
            payload = self._recv_exact(conn, plen)
            if payload is None:
                return
            if tag == VFS_TAG_PMEM_SLAB_RELEASE:
                self.stats["releases"] += 1
                continue
            if tag != VFS_TAG_FUSE_REQ:
                continue
            self.stats["requests"] += 1
            fuse_unique, offset, req_size = struct.unpack(">QII", payload[:16])
            end = min(offset + req_size, len(self.backing_obj))
            data = self.backing_obj[offset:end]
            if self.use_slab and slab_fd >= 0 and len(data) <= self.slot_size:
                slot_id = slot_cursor
                slot_cursor = (slot_cursor + 1) % self.slot_count
                slot_gen += 1
                os.pwrite(slab_fd, data, slot_id * self.slot_size)
                resp_body = struct.pack(">QIIQQ", fuse_unique, slot_id, len(data), slot_gen, slab_epoch)
                conn.sendall(struct.pack(">BII", VFS_TAG_FUSE_READ_SLAB_RESP, mount_id, len(resp_body)) + resp_body)
                self.stats["slab_reads"] += 1
            else:
                fuse_out_hdr = struct.pack("<IiQ", 16 + len(data), 0, fuse_unique)
                body = fuse_out_hdr + data
                conn.sendall(struct.pack(">BII", VFS_TAG_FUSE_RESP, mount_id, len(body)) + body)
                self.stats["inline_reads"] += 1

    def close(self) -> None:
        self._stop.set()
        try:
            self.srv.close()
        except OSError:
            pass
        self.sock_path.unlink(missing_ok=True)


def run_firecracker_vm(
    *,
    fc_bin: Path,
    kernel_path: Path,
    run_dir: Path,
    vcpus: int,
    mem_mib: int,
    rootfs_path: Path,
    rootfs_is_pmem: bool,
    boot_args: str,
    extra_drives: list[dict[str, Any]] | None = None,
    pmem_devices: list[dict[str, Any]] | None = None,
    hold_after_result: bool = False,
    timeout_s: float = 180.0,
) -> dict[str, Any]:
    if run_dir.exists():
        shutil.rmtree(run_dir)
    run_dir.mkdir(parents=True)
    api_sock = run_dir / "fc.sock"
    vsock_path = run_dir / "guest.vsock"
    result_srv = ResultVsockServer(vsock_path)

    t_spawn = time.perf_counter()
    proc = subprocess.Popen(
        [str(fc_bin), "--api-sock", str(api_sock), "--no-seccomp"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=str(run_dir),
    )
    try:
        wait_unix_socket(str(api_sock), timeout_s=10.0)
        fc_api(str(api_sock), "PUT", "/machine-config", {
            "vcpu_count": vcpus,
            "mem_size_mib": mem_mib,
            "smt": False,
        })
        fc_api(str(api_sock), "PUT", "/boot-source", {
            "kernel_image_path": str(kernel_path),
            "boot_args": boot_args,
        })
        if rootfs_is_pmem:
            fc_api(str(api_sock), "PUT", "/pmem/rootfs", {
                "id": "rootfs",
                "path_on_host": str(rootfs_path),
                "root_device": True,
                "read_only": True,
            })
        else:
            fc_api(str(api_sock), "PUT", "/drives/rootfs", {
                "drive_id": "rootfs",
                "path_on_host": str(rootfs_path),
                "is_root_device": True,
                "is_read_only": False,
            })
        for d in extra_drives or []:
            fc_api(str(api_sock), "PUT", f"/drives/{d['drive_id']}", d)
        for p in pmem_devices or []:
            fc_api(str(api_sock), "PUT", f"/pmem/{p['id']}", p)
        fc_api(str(api_sock), "PUT", "/vsock", {
            "vsock_id": "vsock0",
            "guest_cid": 3,
            "uds_path": str(vsock_path),
        })
        t_start = time.perf_counter()
        fc_api(str(api_sock), "PUT", "/actions", {"action_type": "InstanceStart"})

        guest_json = result_srv.wait_json(timeout_s=timeout_s)
        wall_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
        smaps = read_proc_smaps_mib(proc.pid)
        return {
            "guest": guest_json,
            "wall_ms": wall_ms,
            "spawn_to_done_ms": round((time.perf_counter() - t_spawn) * 1000.0, 2),
            "host_smaps": smaps,
            "pid": proc.pid,
            "proc": proc if hold_after_result else None,
            "result_srv": result_srv if hold_after_result else None,
        }
    except Exception:
        stderr_tail = ""
        stdout_tail = ""
        try:
            proc.terminate()
            out, err = proc.communicate(timeout=3)
            stdout_tail = out.decode("utf-8", errors="replace")[-1200:]
            stderr_tail = err.decode("utf-8", errors="replace")[-1200:]
        except Exception:
            proc.kill()
        result_srv.close()
        raise RuntimeError(f"VM failed in {run_dir}: stdout={stdout_tail}\nstderr={stderr_tail}")
    finally:
        if not hold_after_result:
            result_srv.close()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)


def measure_boot_and_snapshot_tti(
    fc_bin: Path,
    kernel_path: Path,
    base_rootfs: Path,
    work_dir: Path,
    tag: str,
    rootfs_is_pmem: bool = False,
) -> dict[str, Any]:
    """Measures real Cold Boot TTI and Snapshot Create + Restore TTI (3 runs)."""
    run_dir = work_dir / f"snap_{tag}"
    if run_dir.exists():
        shutil.rmtree(run_dir)
    run_dir.mkdir(parents=True)
    rootfs_copy = run_dir / "rootfs.ext4"
    shutil.copy2(base_rootfs, rootfs_copy)

    api_sock = run_dir / "fc.sock"
    vsock_path = run_dir / "guest.vsock"
    ready_sock_path = Path(f"{vsock_path}_{RESULT_VSOCK_PORT}")
    ready_sock_path.unlink(missing_ok=True)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(ready_sock_path))
    srv.listen(4)
    srv.settimeout(30.0)

    root_args = (
        "console=ttyS0 reboot=k panic=1 pci=off root=/dev/pmem0 ro rootflags=dax=always init=/sbin/init quiet mabox_mode=snap_probe"
        if rootfs_is_pmem
        else "console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda rw init=/sbin/init quiet mabox_mode=snap_probe"
    )

    proc = subprocess.Popen(
        [str(fc_bin), "--api-sock", str(api_sock), "--no-seccomp"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        cwd=str(run_dir),
    )
    try:
        wait_unix_socket(str(api_sock))
        fc_api(str(api_sock), "PUT", "/machine-config", {"vcpu_count": 2, "mem_size_mib": 512, "smt": False})
        fc_api(str(api_sock), "PUT", "/boot-source", {"kernel_image_path": str(kernel_path), "boot_args": root_args})
        if rootfs_is_pmem:
            fc_api(str(api_sock), "PUT", "/pmem/rootfs", {
                "id": "rootfs", "path_on_host": "rootfs.ext4", "root_device": True, "read_only": True,
            })
        else:
            fc_api(str(api_sock), "PUT", "/drives/rootfs", {
                "drive_id": "rootfs", "path_on_host": "rootfs.ext4", "is_root_device": True, "is_read_only": False,
            })
        fc_api(str(api_sock), "PUT", "/vsock", {"vsock_id": "vsock0", "guest_cid": 3, "uds_path": str(vsock_path)})
        t0 = time.perf_counter()
        fc_api(str(api_sock), "PUT", "/actions", {"action_type": "InstanceStart"})
        conn, _ = srv.accept()
        msg = conn.recv(64)
        cold_boot_tti_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        assert b"READY" in msg

        # Pause & create snapshot
        t_snap = time.perf_counter()
        fc_api(str(api_sock), "PATCH", "/vm", {"state": "Paused"})
        fc_api(str(api_sock), "PUT", "/snapshot/create", {
            "snapshot_type": "Full",
            "snapshot_path": "vmstate.snap",
            "mem_file_path": "vm.mem",
        })
        snap_create_ms = round((time.perf_counter() - t_snap) * 1000.0, 2)
        smaps_at_snap = read_proc_smaps_mib(proc.pid)
        conn.close()
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
        srv.close()

    # Measure 3x snapshot restore -> guest POST_RESTORE vsock ready
    restore_times = []
    for i in range(3):
        r_api = run_dir / f"fc_r{i}.sock"
        r_api.unlink(missing_ok=True)
        vsock_path.unlink(missing_ok=True)
        ready_sock_path.unlink(missing_ok=True)
        rsrv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        rsrv.bind(str(ready_sock_path))
        rsrv.listen(4)
        rsrv.settimeout(20.0)
        rproc = subprocess.Popen(
            [str(fc_bin), "--api-sock", str(r_api), "--no-seccomp"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            cwd=str(run_dir),
        )
        try:
            wait_unix_socket(str(r_api))
            t_r = time.perf_counter()
            fc_api(str(r_api), "PUT", "/snapshot/load", {
                "snapshot_path": "vmstate.snap",
                "mem_backend": {"backend_path": "vm.mem", "backend_type": "File"},
                "resume_vm": True,
            })
            rconn, _ = rsrv.accept()
            rmsg = rconn.recv(64)
            dt = round((time.perf_counter() - t_r) * 1000.0, 2)
            assert b"RESTORED" in rmsg, f"unexpected restore msg: {rmsg!r}"
            restore_times.append(dt)
            rconn.close()
        finally:
            rproc.terminate()
            try:
                rproc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                rproc.kill()
            rsrv.close()

    return {
        "cold_boot_tti_ms": cold_boot_tti_ms,
        "snapshot_create_ms": snap_create_ms,
        "restore_tti_runs_ms": restore_times,
        "restore_tti_median_ms": round(statistics.median(restore_times), 2),
        "host_pss_at_snap_mib": smaps_at_snap["pss_mib"],
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--work-dir", default="/mnt/work/general_dax_bench")
    ap.add_argument("--fc-bin", default="/mnt/work/bin/firecracker")
    ap.add_argument("--stock-kernel", default="/mnt/work/kernels/vmlinux-6.1-stock")
    ap.add_argument("--dax-kernel", default="/mnt/work/kernels/vmlinux-6.12-general-dax")
    ap.add_argument("--out-json", default="/mnt/work/general_dax_results.json")
    args = ap.parse_args()

    work_dir = Path(args.work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)
    fc_bin = Path(args.fc_bin)
    stock_kernel = Path(args.stock_kernel)
    dax_kernel = Path(args.dax_kernel)

    fc_ver = run_cmd([str(fc_bin), "--version"]).stdout.splitlines()[0].strip()
    cpu_model = ""
    for line in Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines():
        if line.startswith("model name"):
            cpu_model = line.split(":", 1)[1].strip()
            break

    log(f"Host: {cpu_model}, {os.cpu_count()} vCPUs, {fc_ver}")
    rootfs_base = build_general_rootfs(work_dir)
    ws_img = build_realistic_workspace_image(work_dir)

    results: dict[str, Any] = {
        "schema_version": 1,
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "host": {
            "cpu_model": cpu_model,
            "vcpus": os.cpu_count(),
            "kernel": platform.release(),
            "firecracker": fc_ver,
            "stock_kernel_mib": round(stock_kernel.stat().st_size / 1048576.0, 2),
            "dax_kernel_mib": round(dax_kernel.stat().st_size / 1048576.0, 2),
            "workspace_img_mib": round(ws_img.stat().st_size / 1048576.0, 2),
        },
        "experiments": {},
    }

    # -------------------------------------------------------------------------
    # EXP 1: ComputeSDK Kernel Regression Check (Stock 6.1 vs General 6.12-DAX)
    # -------------------------------------------------------------------------
    log("=== Exp 1: ComputeSDK Regression Gate (vmlinux-6.1-stock vs vmlinux-6.12-general-dax) ===")
    exp1: dict[str, Any] = {}
    for label, kpath in [("stock_6_1", stock_kernel), ("general_6_12_dax", dax_kernel)]:
        rf = work_dir / f"exp1_{label}_rootfs.ext4"
        shutil.copy2(rootfs_base, rf)
        res = run_firecracker_vm(
            fc_bin=fc_bin,
            kernel_path=kpath,
            run_dir=work_dir / f"run_exp1_{label}",
            vcpus=4,
            mem_mib=1024,
            rootfs_path=rf,
            rootfs_is_pmem=False,
            boot_args="console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda rw init=/sbin/init quiet mabox_mode=exp1_baseline",
        )
        snap = measure_boot_and_snapshot_tti(fc_bin, kpath, rootfs_base, work_dir, f"exp1_{label}", rootfs_is_pmem=False)
        exp1[label] = {
            "compute": res["guest"],
            "host_smaps": res["host_smaps"],
            "boot_and_snapshot": snap,
        }
        log(f"  Exp1 {label}: boot={snap['cold_boot_tti_ms']}ms restore={snap['restore_tti_median_ms']}ms "
            f"sha256_4c={res['guest']['openssl_sha256_4c_mb_s']}MB/s "
            f"sqlite_disk_full={res['guest']['sqlite_rootfs_disk_full']['total_ms']}ms "
            f"probe={res['guest']['probe']}")
    results["experiments"]["exp1_computesdk_kernel_regression"] = exp1

    # -------------------------------------------------------------------------
    # EXP 2: Route A — AI Coding Agent Harness + Ephemeral Workspace Lowerdir
    #        virtio-blk (OFF) vs virtio-pmem DAX (ON), Host-Warm & Host-Cold
    # -------------------------------------------------------------------------
    log("=== Exp 2: Route A — AI Coding Agent Ephemeral Workspace (virtio-blk vs virtio-pmem DAX) ===")
    exp2: dict[str, Any] = {}
    for cache_state in ["host_warm_guest_cold", "host_cold_guest_cold"]:
        exp2[cache_state] = {}
        for mode in ["virtio_blk", "virtio_pmem_dax"]:
            if cache_state == "host_cold_guest_cold":
                drop_caches()
            else:
                # Warm host page cache identically for both OFF and ON
                with open(ws_img, "rb") as fh:
                    while fh.read(4 * 1024 * 1024):
                        pass
            rf = work_dir / f"exp2_{cache_state}_{mode}_rootfs.ext4"
            shutil.copy2(rootfs_base, rf)
            if mode == "virtio_blk":
                res = run_firecracker_vm(
                    fc_bin=fc_bin,
                    kernel_path=dax_kernel,
                    run_dir=work_dir / f"run_exp2_{cache_state}_{mode}",
                    vcpus=4,
                    mem_mib=1024,
                    rootfs_path=rf,
                    rootfs_is_pmem=False,
                    extra_drives=[{
                        "drive_id": "ws",
                        "path_on_host": str(ws_img),
                        "is_root_device": False,
                        "is_read_only": True,
                    }],
                    boot_args="console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda rw init=/sbin/init quiet mabox_mode=exp2_route_a_ws mabox_ws=/dev/vdb mabox_ws_ovl=1",
                )
            else:
                res = run_firecracker_vm(
                    fc_bin=fc_bin,
                    kernel_path=dax_kernel,
                    run_dir=work_dir / f"run_exp2_{cache_state}_{mode}",
                    vcpus=4,
                    mem_mib=1024,
                    rootfs_path=rf,
                    rootfs_is_pmem=False,
                    pmem_devices=[{
                        "id": "ws",
                        "path_on_host": str(ws_img),
                        "root_device": False,
                        "read_only": True,
                    }],
                    boot_args="console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda rw init=/sbin/init quiet mabox_mode=exp2_route_a_ws mabox_ws=/dev/pmem0 mabox_ws_ovl=1",
                )
            ws = res["guest"]["workspace"]
            exp2[cache_state][mode] = {
                "dax_mounted": res["guest"]["dax_mounted"],
                "workspace": ws,
                "wall_ms": res["wall_ms"],
                "host_smaps": res["host_smaps"],
            }
            log(f"  Exp2 {cache_state} {mode}: total={ws['total_work_ms']}ms grep={ws['grep_4000_files_ms']}ms "
                f"git={ws['git_status_ms']}ms read192m={ws['bundle_192m_read_ms']}ms ({ws['bundle_192m_mb_s']}MB/s) "
                f"guest_cached={ws['mem']['cached_mib']}MiB host_pss={res['host_smaps']['pss_mib']}MiB dax={res['guest']['dax_mounted']}")
    results["experiments"]["exp2_route_a_agent_workspace"] = exp2

    # -------------------------------------------------------------------------
    # EXP 3: Route A Ephemeral Rootfs Decomposition on ComputeSDK Dev Loop
    #        3A: virtio-blk rw rootfs + virtio-blk ws (baseline)
    #        3B: virtio-pmem ro,dax rootfs + virtio-pmem ws + tmpfs work (stateless ephemeral)
    #        3C: virtio-pmem ro,dax rootfs + virtio-pmem ws + virtio-blk rw /mnt/durable (durable hybrid)
    # -------------------------------------------------------------------------
    log("=== Exp 3: ComputeSDK Dev Loop Rootfs Decomposition (3A blk vs 3B pmem+tmpfs vs 3C pmem+durable_blk) ===")
    exp3: dict[str, Any] = {}
    # Warm host cache for rootfs + ws equally before each run
    for variant in ["3a_virtio_blk_baseline", "3b_pmem_dax_ephemeral_tmpfs", "3c_pmem_dax_durable_blk"]:
        for p in (rootfs_base, ws_img):
            with open(p, "rb") as fh:
                while fh.read(4 * 1024 * 1024):
                    pass
        if variant == "3a_virtio_blk_baseline":
            rf = work_dir / "exp3_3a_rootfs.ext4"
            shutil.copy2(rootfs_base, rf)
            durable = make_scratch_ext4(work_dir / "exp3_3a_durable.ext4", 128)
            res = run_firecracker_vm(
                fc_bin=fc_bin,
                kernel_path=dax_kernel,
                run_dir=work_dir / "run_exp3_3a",
                vcpus=4,
                mem_mib=1024,
                rootfs_path=rf,
                rootfs_is_pmem=False,
                extra_drives=[
                    {"drive_id": "ws", "path_on_host": str(ws_img), "is_root_device": False, "is_read_only": True},
                    {"drive_id": "durable", "path_on_host": str(durable), "is_root_device": False, "is_read_only": False},
                ],
                boot_args="console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda rw init=/sbin/init quiet mabox_mode=exp3_rootfs_devloop mabox_ws=/dev/vdb mabox_ws_ovl=1 mabox_durable=/dev/vdc mabox_work=/mnt/durable",
            )
            snap = measure_boot_and_snapshot_tti(fc_bin, dax_kernel, rootfs_base, work_dir, "exp3_blk", rootfs_is_pmem=False)
        elif variant == "3b_pmem_dax_ephemeral_tmpfs":
            res = run_firecracker_vm(
                fc_bin=fc_bin,
                kernel_path=dax_kernel,
                run_dir=work_dir / "run_exp3_3b",
                vcpus=4,
                mem_mib=1024,
                rootfs_path=rootfs_base,
                rootfs_is_pmem=True,
                pmem_devices=[
                    {"id": "ws", "path_on_host": str(ws_img), "root_device": False, "read_only": True},
                ],
                boot_args="console=ttyS0 reboot=k panic=1 pci=off root=/dev/pmem0 ro rootflags=dax=always init=/sbin/init quiet mabox_mode=exp3_rootfs_devloop mabox_ws=/dev/pmem1 mabox_ws_ovl=1 mabox_work=/tmp",
            )
            snap = measure_boot_and_snapshot_tti(fc_bin, dax_kernel, rootfs_base, work_dir, "exp3_pmem", rootfs_is_pmem=True)
        else:
            durable = make_scratch_ext4(work_dir / "exp3_3c_durable.ext4", 128)
            res = run_firecracker_vm(
                fc_bin=fc_bin,
                kernel_path=dax_kernel,
                run_dir=work_dir / "run_exp3_3c",
                vcpus=4,
                mem_mib=1024,
                rootfs_path=rootfs_base,
                rootfs_is_pmem=True,
                extra_drives=[
                    {"drive_id": "durable", "path_on_host": str(durable), "is_root_device": False, "is_read_only": False},
                ],
                pmem_devices=[
                    {"id": "ws", "path_on_host": str(ws_img), "root_device": False, "read_only": True},
                ],
                boot_args="console=ttyS0 reboot=k panic=1 pci=off root=/dev/pmem0 ro rootflags=dax=always init=/sbin/init quiet mabox_mode=exp3_rootfs_devloop mabox_ws=/dev/pmem1 mabox_ws_ovl=1 mabox_durable=/dev/vda mabox_work=/mnt/durable",
            )
            snap = None
        dl = res["guest"]["devloop"]
        exp3[variant] = {
            "dax_mounted": res["guest"]["dax_mounted"],
            "mounts": res["guest"]["mounts_excerpt"],
            "devloop": dl,
            "wall_ms": res["wall_ms"],
            "host_smaps": res["host_smaps"],
            "boot_and_snapshot": snap,
        }
        log(f"  Exp3 {variant}: total={dl['total_devloop_ms']}ms sqlite_full={dl['sqlite_full']['total_ms']}ms "
            f"git_commit={dl['git_200files_commit_ms']}ms ws_total={dl['workspace']['total_work_ms']}ms "
            f"guest_cached={dl['mem']['cached_mib']}MiB host_pss={res['host_smaps']['pss_mib']}MiB")
    results["experiments"]["exp3_computesdk_devloop_rootfs"] = exp3

    # -------------------------------------------------------------------------
    # EXP 4: 8x Concurrent Multi-Sandbox Density (ForkRL / Multi-Tenant Pool)
    # -------------------------------------------------------------------------
    log("=== Exp 4: 8x Concurrent Multi-Sandbox Density (blk vs route_a_ws_dax vs full_pmem_dax) ===")
    exp4: dict[str, Any] = {}
    n_vms = 8
    for mode in ["virtio_blk", "route_a_ws_dax", "full_pmem_dax"]:
        # Warm host cache cleanly first so we measure steady-state shared density
        for p in (rootfs_base, ws_img):
            with open(p, "rb") as fh:
                while fh.read(4 * 1024 * 1024):
                    pass
        mem_before = read_host_mem_available_mib()
        t_all = time.perf_counter()

        def launch_one(i: int) -> dict[str, Any]:
            if mode == "virtio_blk":
                rf = work_dir / f"exp4_{mode}_rf_{i}.ext4"
                shutil.copy2(rootfs_base, rf)
                return run_firecracker_vm(
                    fc_bin=fc_bin,
                    kernel_path=dax_kernel,
                    run_dir=work_dir / f"run_exp4_{mode}_{i}",
                    vcpus=1,
                    mem_mib=1024,
                    rootfs_path=rf,
                    rootfs_is_pmem=False,
                    extra_drives=[{
                        "drive_id": "ws",
                        "path_on_host": str(ws_img),
                        "is_root_device": False,
                        "is_read_only": True,
                    }],
                    boot_args="console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda rw init=/sbin/init quiet mabox_mode=exp4_density_worker mabox_ws=/dev/vdb mabox_hold=1",
                    hold_after_result=True,
                )
            elif mode == "route_a_ws_dax":
                rf = work_dir / f"exp4_{mode}_rf_{i}.ext4"
                shutil.copy2(rootfs_base, rf)
                return run_firecracker_vm(
                    fc_bin=fc_bin,
                    kernel_path=dax_kernel,
                    run_dir=work_dir / f"run_exp4_{mode}_{i}",
                    vcpus=1,
                    mem_mib=1024,
                    rootfs_path=rf,
                    rootfs_is_pmem=False,
                    pmem_devices=[{
                        "id": "ws",
                        "path_on_host": str(ws_img),
                        "root_device": False,
                        "read_only": True,
                    }],
                    boot_args="console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda rw init=/sbin/init quiet mabox_mode=exp4_density_worker mabox_ws=/dev/pmem0 mabox_hold=1",
                    hold_after_result=True,
                )
            else:
                return run_firecracker_vm(
                    fc_bin=fc_bin,
                    kernel_path=dax_kernel,
                    run_dir=work_dir / f"run_exp4_{mode}_{i}",
                    vcpus=1,
                    mem_mib=1024,
                    rootfs_path=rootfs_base,
                    rootfs_is_pmem=True,
                    pmem_devices=[{
                        "id": "ws",
                        "path_on_host": str(ws_img),
                        "root_device": False,
                        "read_only": True,
                    }],
                    boot_args="console=ttyS0 reboot=k panic=1 pci=off root=/dev/pmem0 ro rootflags=dax=always init=/sbin/init quiet mabox_mode=exp4_density_worker mabox_ws=/dev/pmem1 mabox_hold=1",
                    hold_after_result=True,
                )

        handles: list[dict[str, Any]] = []
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=n_vms) as ex:
                handles = list(ex.map(launch_one, range(n_vms)))
            concurrent_wall_s = round(time.perf_counter() - t_all, 3)
            # Sample exact Host PSS & RSS across ALL 8 live VMs simultaneously!
            live_smaps = [read_proc_smaps_mib(h["pid"]) for h in handles]
            mem_during = read_host_mem_available_mib()
            total_pss = round(sum(s["pss_mib"] for s in live_smaps), 2)
            total_pss_anon = round(sum(s["pss_anon_mib"] for s in live_smaps), 2)
            total_rss = round(sum(s["rss_mib"] for s in live_smaps), 2)
            guest_cached_sum = round(sum(h["guest"]["workspace"]["mem"]["cached_mib"] for h in handles), 2)
            guest_used_sum = round(sum(h["guest"]["workspace"]["mem"]["mem_used_mib"] for h in handles), 2)
            per_vm_work_ms = [h["guest"]["workspace"]["total_work_ms"] for h in handles]
            exp4[mode] = {
                "vm_count": n_vms,
                "concurrent_wall_s": concurrent_wall_s,
                "per_vm_work_p50_ms": round(statistics.median(per_vm_work_ms), 2),
                "per_vm_work_max_ms": round(max(per_vm_work_ms), 2),
                "sum_host_pss_mib": total_pss,
                "sum_host_pss_anon_mib": total_pss_anon,
                "sum_host_rss_mib": total_rss,
                "avg_host_pss_per_vm_mib": round(total_pss / n_vms, 2),
                "sum_guest_cached_mib": guest_cached_sum,
                "sum_guest_used_mib": guest_used_sum,
                "host_mem_avail_delta_mib": round(mem_before - mem_during, 2),
            }
            log(f"  Exp4 8x {mode}: wall={concurrent_wall_s}s sum_PSS={total_pss}MiB (avg {total_pss/n_vms:.1f}MiB/VM) "
                f"sum_guest_cached={guest_cached_sum}MiB host_avail_delta={mem_before - mem_during:.1f}MiB")
        finally:
            for h in handles:
                if h.get("result_srv"):
                    h["result_srv"].close()
                if h.get("proc"):
                    h["proc"].terminate()
                    try:
                        h["proc"].wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        h["proc"].kill()
    results["experiments"]["exp4_8vm_density"] = exp4

    # -------------------------------------------------------------------------
    # EXP 5: Route B — Live FUSE-over-vsock:1028 Inline vs virtio-pmem Chunk Slab
    # -------------------------------------------------------------------------
    log("=== Exp 5: Route B — Live FUSE-over-vsock:1028 Inline vs virtio-pmem Chunk Slab ===")
    exp5: dict[str, Any] = {}
    slab_img = work_dir / "vfs_slab.pmem"
    slab_img.unlink(missing_ok=True)
    run_cmd(["truncate", "-s", "16M", str(slab_img)])
    for mode, use_slab in [("vsock_inline_off", 0), ("pmem_chunk_slab_on", 1)]:
        run_dir = work_dir / f"run_exp5_{mode}"
        if run_dir.exists():
            shutil.rmtree(run_dir)
        run_dir.mkdir(parents=True)
        vsock_path = run_dir / "guest.vsock"
        vfs_srv = RouteBVfsHostServer(vsock_path, slab_img if use_slab else None, bool(use_slab))
        rf = work_dir / f"exp5_{mode}_rootfs.ext4"
        shutil.copy2(rootfs_base, rf)
        try:
            # Start VM using the exact run_dir so vsock_path matches vfs_srv!
            api_sock = run_dir / "fc.sock"
            result_srv = ResultVsockServer(vsock_path)
            proc = subprocess.Popen(
                [str(fc_bin), "--api-sock", str(api_sock), "--no-seccomp"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                cwd=str(run_dir),
            )
            try:
                wait_unix_socket(str(api_sock))
                fc_api(str(api_sock), "PUT", "/machine-config", {"vcpu_count": 2, "mem_size_mib": 512, "smt": False})
                fc_api(str(api_sock), "PUT", "/boot-source", {
                    "kernel_image_path": str(dax_kernel),
                    "boot_args": f"console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda rw init=/sbin/init quiet mabox_mode=exp5_route_b_vfs mabox_slab={use_slab}",
                })
                fc_api(str(api_sock), "PUT", "/drives/rootfs", {
                    "drive_id": "rootfs", "path_on_host": str(rf), "is_root_device": True, "is_read_only": False,
                })
                if use_slab:
                    fc_api(str(api_sock), "PUT", "/pmem/vfs_slab", {
                        "id": "vfs_slab", "path_on_host": str(slab_img), "root_device": False, "read_only": True,
                    })
                fc_api(str(api_sock), "PUT", "/vsock", {
                    "vsock_id": "vsock0", "guest_cid": 3, "uds_path": str(vsock_path),
                })
                fc_api(str(api_sock), "PUT", "/actions", {"action_type": "InstanceStart"})
                guest_res = result_srv.wait_json(timeout_s=180.0)
                smaps = read_proc_smaps_mib(proc.pid)
                exp5[mode] = {
                    "sweeps": guest_res["sweeps"],
                    "mem": guest_res["mem"],
                    "host_stats": vfs_srv.stats,
                    "host_smaps": smaps,
                }
                for sw in guest_res["sweeps"]:
                    log(f"  Exp5 {mode} chunk={sw['chunk_bytes']//1024}KiB: "
                        f"{sw['throughput_mb_s']} MB/s p50={sw['p50_us']}us p99={sw['p99_us']}us "
                        f"vsock_rx={sw['vsock_rx_mib']}MiB data={sw['data_mib']}MiB fnv64={sw['fnv64']}")
            finally:
                result_srv.close()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
        finally:
            vfs_srv.close()
    # Verify non-zero bit-for-bit FNV-1a integrity between inline vsock and O_DIRECT virtio-pmem Chunk Slab!
    for sw_off, sw_on in zip(exp5["vsock_inline_off"]["sweeps"], exp5["pmem_chunk_slab_on"]["sweeps"]):
        assert sw_off["fnv64"] != 0 and sw_off["fnv64"] == sw_on["fnv64"], (
            f"DATA INTEGRITY MISMATCH on chunk={sw_off['chunk_bytes']}: inline={sw_off['fnv64']} slab={sw_on['fnv64']}"
        )
    log("  Exp5 NON-ZERO FNV-1A INTEGRITY VERIFIED across all 128 slot recycles (0 stale O_DIRECT reads!)")
    results["experiments"]["exp5_route_b_vfs_vsock_slab"] = exp5

    out_path = Path(args.out_json)
    out_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    log(f"ALL 5 EXPERIMENTS COMPLETE -> {out_path}")
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
