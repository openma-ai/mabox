#!/usr/bin/env bash

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUNTIME_DEPS_FILE="${ROOT_DIR}/runtime-deps.toml"
DEFAULT_ALPINE_BRANCH="v3.20"
if [[ -f "$RUNTIME_DEPS_FILE" ]]; then
    _alpine_from_manifest="$(awk '
        $0 ~ /^[[:space:]]*\[alpine_rootfs\][[:space:]]*$/ { in_sec = 1; next }
        $0 ~ /^[[:space:]]*\[/ { in_sec = 0; next }
        in_sec && $0 ~ /^[[:space:]]*branch[[:space:]]*=/ {
            sub(/^[^=]*=/, "", $0)
            gsub(/^[[:space:]]*"|"[[:space:]]*$/, "", $0)
            print $0
            exit
        }
    ' "$RUNTIME_DEPS_FILE")"
    if [[ -n "$_alpine_from_manifest" ]]; then
        DEFAULT_ALPINE_BRANCH="$_alpine_from_manifest"
    fi
fi
ARTIFACTS_DIR="${MABOX_ARTIFACTS_DIR:-${HOME}/.mabox/artifacts}"
CACHE_DIR="${MABOX_CACHE_DIR:-${HOME}/.mabox/cache}"
ROOTFS_SIZE_MIB="${MABOX_ROOTFS_SIZE_MIB:-512}"
FORCE_REBUILD="${MABOX_FORCE_REBUILD:-0}"
ALPINE_BRANCH="${MABOX_ALPINE_BRANCH:-${DEFAULT_ALPINE_BRANCH}}"
ALPINE_MIRROR="${MABOX_ALPINE_MIRROR:-https://dl-cdn.alpinelinux.org/alpine}"
OUTPUT_TARBALL="${MABOX_OUTPUT_TARBALL:-}"
PRINT_MODULES=0

# Canonical minimal guest kernel modules packed into initramfs.img (and staged
# under /lib/modules/<kver>/ in rootfs.ext4). Resolved transitively via
# modules.dep; any module built into vmlinux or arch-specific is skipped cleanly.
BOOT_KERNEL_MODULES=(
    virtio_pci
    virtio_blk
    virtio_console
    virtio_balloon
    virtio_rng
    virtio_net
    vsock
    vmw_vsock_virtio_transport_common
    vmw_vsock_virtio_transport
    virtiofs
    binfmt_misc
    crc32c_generic
    crc32c_intel
    crc32_arm64
    libcrc32c
    ext4
)

CONTAINER_KERNEL_MODULES=(
    overlay
    veth
    bridge
    br_netfilter
    nf_conntrack
    nf_nat
    nf_tables
    nft_compat
    nft_ct
    nft_nat
    nft_masq
    nft_chain_nat
    ip_tables
    iptable_filter
    iptable_nat
    iptable_raw
    xt_conntrack
    xt_MASQUERADE
    xt_addrtype
    xt_nat
    xt_tcpudp
    xt_comment
    vxlan
)

usage() {
    cat <<'EOF'
Usage: scripts/build-local-vm-artifacts.sh [options]

Builds local Linux guest VM artifacts (vmlinux, fast-boot initramfs.img with
minimal container runtime kernel modules, and ext4 rootfs.ext4) natively with
zero Docker.

Options:
  --force          Rebuild artifacts even if already present
  --print-modules  Print JSON manifest of requested kernel modules and exit 0
  -h, --help       Show this help
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --force)
            FORCE_REBUILD=1
            shift
            ;;
        --print-modules)
            PRINT_MODULES=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

join_json_array() {
    local out=""
    local item
    for item in "$@"; do
        if [[ -n "$out" ]]; then
            out+=", "
        fi
        out+="\"${item}\""
    done
    printf '%s' "$out"
}

if (( PRINT_MODULES == 1 )); then
    cat <<EOF
{
  "schema": "mabox-vm-kernel-modules-v1",
  "alpine_branch": "${ALPINE_BRANCH}",
  "boot_modules": [$(join_json_array "${BOOT_KERNEL_MODULES[@]}")],
  "container_modules": [$(join_json_array "${CONTAINER_KERNEL_MODULES[@]}")],
  "all_modules": [$(join_json_array "${BOOT_KERNEL_MODULES[@]}" "${CONTAINER_KERNEL_MODULES[@]}")]
}
EOF
    exit 0
fi

HOST_OS="$(uname -s)"
HOST_ARCH="$(uname -m)"
TARGET_ARCH="${MABOX_TARGET_ARCH:-$HOST_ARCH}"
case "$TARGET_ARCH" in
    arm64|aarch64)
        RUST_ARCH="aarch64"
        LINUX_ARCH="aarch64"
        ;;
    x86_64|amd64)
        RUST_ARCH="x86_64"
        LINUX_ARCH="x86_64"
        ;;
    *)
        echo "unsupported target architecture: $TARGET_ARCH" >&2
        exit 1
        ;;
esac

MUSL_TARGET="${RUST_ARCH}-unknown-linux-musl"

if [[ "$FORCE_REBUILD" != "1" ]] \
    && [[ -z "$OUTPUT_TARBALL" ]] \
    && [[ -s "$ARTIFACTS_DIR/vmlinux" ]] \
    && [[ -s "$ARTIFACTS_DIR/initramfs.img" ]] \
    && [[ -s "$ARTIFACTS_DIR/rootfs.ext4" ]]; then
    echo "mabox artifacts already present in $ARTIFACTS_DIR (set MABOX_FORCE_REBUILD=1 or pass --force to rebuild)"
    exit 0
fi

for cmd in cargo rustup python3 curl; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "error: required tool '$cmd' not found on PATH" >&2
        exit 1
    fi
done

if [[ "$HOST_OS" == "Darwin" ]]; then
    for cmd in swiftc codesign; do
        if ! command -v "$cmd" >/dev/null 2>&1; then
            echo "error: required macOS Xcode Command Line Tool '$cmd' not found (install with: xcode-select --install)" >&2
            exit 1
        fi
    done
fi

mkdir -p "$ARTIFACTS_DIR" "$CACHE_DIR"
TMP_WORK="$(mktemp -d "${TMPDIR:-/tmp}/mabox-artifacts.XXXXXX")"
trap 'rm -rf "$TMP_WORK"' EXIT

echo "==> Building static Linux mabox-guest-agent (${MUSL_TARGET}) natively (zero Docker)"
if ! rustup target list --installed | grep -qx "$MUSL_TARGET"; then
    echo "    installing rustup target ${MUSL_TARGET}"
    rustup target add "$MUSL_TARGET"
fi

CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT_DIR/target}" \
RUSTFLAGS="-C target-feature=+crt-static -C linker=rust-lld" \
    cargo build --manifest-path "$ROOT_DIR/Cargo.toml" \
        --release --locked -p mabox-guest-agent --target "$MUSL_TARGET"

GUEST_AGENT_BIN="$TMP_WORK/mabox-guest-agent"
cp "${CARGO_TARGET_DIR:-$ROOT_DIR/target}/${MUSL_TARGET}/release/mabox-guest-agent" "$GUEST_AGENT_BIN"
chmod 0755 "$GUEST_AGENT_BIN"

if [[ ! -s "$GUEST_AGENT_BIN" ]]; then
    echo "error: failed to produce static mabox-guest-agent binary" >&2
    exit 1
fi

echo "==> Fetching Alpine ${ALPINE_BRANCH} (${LINUX_ARCH}) kernel, initramfs & rootfs packages directly over HTTPS (zero Docker)"
APK_CACHE_DIR="${CACHE_DIR}/alpine/${ALPINE_BRANCH}/${LINUX_ARCH}"
mkdir -p "$APK_CACHE_DIR"

PROD_MODULES_CSV="$(IFS=,; echo "${BOOT_KERNEL_MODULES[*]},${CONTAINER_KERNEL_MODULES[*]}")"
CONTAINER_MODULES_CSV="$(IFS=,; echo "${CONTAINER_KERNEL_MODULES[*]}")"

python3 - \
    "$ALPINE_MIRROR" \
    "$ALPINE_BRANCH" \
    "$LINUX_ARCH" \
    "$APK_CACHE_DIR" \
    "$TMP_WORK" \
    "$HOST_OS" \
    "$PROD_MODULES_CSV" \
    "$CONTAINER_MODULES_CSV" <<'PY'
import concurrent.futures
import gzip
import hashlib
import io
import json
import lzma
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import zlib

mirror, branch, arch, cache_dir, work_dir, host_os, prod_modules_csv, container_modules_csv = sys.argv[1:9]
prod_wanted_modules = [m for m in prod_modules_csv.split(",") if m]
container_wanted_modules = [m for m in container_modules_csv.split(",") if m]
repo_url = f"{mirror.rstrip('/')}/{branch}/main/{arch}"

def download_file(url: str, dest: str) -> None:
    if os.path.isfile(dest) and os.path.getsize(dest) > 0:
        return
    import time as _time
    tmp = f"{dest}.tmp.{os.getpid()}.{abs(hash(dest)) % 100000}"
    last_err = None
    for attempt in range(4):
        try:
            subprocess.run(
                [
                    "curl",
                    "-fsSL",
                    "--connect-timeout",
                    "15",
                    "--max-time",
                    "120",
                    "--retry",
                    "3",
                    "--retry-delay",
                    "1",
                    "--retry-all-errors",
                    "-o",
                    tmp,
                    url,
                ],
                check=True,
            )
            os.replace(tmp, dest)
            return
        except subprocess.CalledProcessError as err:
            last_err = err
            if os.path.exists(tmp):
                os.remove(tmp)
            _time.sleep(0.5 * (attempt + 1))
    raise last_err

def decompress_gzip_streams(raw: bytes) -> list[bytes]:
    streams = []
    mv = memoryview(raw)
    while len(mv) > 0:
        dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
        chunk = dec.decompress(mv) + dec.flush()
        streams.append(chunk)
        unused = dec.unused_data
        if not unused:
            break
        mv = memoryview(unused)
    return streams

def iter_apk_entries(apk_path: str):
    """Yields (TarInfo, bytes|None) from all tar streams inside an Alpine .apk."""
    raw = open(apk_path, "rb").read()
    for stream in decompress_gzip_streams(raw):
        if not stream:
            continue
        try:
            tf = tarfile.open(fileobj=io.BytesIO(stream), mode="r:")
        except tarfile.TarError:
            continue
        with tf:
            for member in tf.getmembers():
                name = member.name.lstrip("./")
                if not name or name.startswith(".SIGN.") or name in (".PKGINFO", ".pre-install", ".post-install", ".pre-upgrade", ".post-upgrade", ".pre-deinstall", ".post-deinstall", ".trigger"):
                    continue
                payload = None
                if member.isfile():
                    fh = tf.extractfile(member)
                    payload = fh.read() if fh is not None else b""
                yield name, member, payload

# 1. Fetch & parse APKINDEX.tar.gz (refresh if older than 24h or missing)
apkindex_path = os.path.join(cache_dir, "APKINDEX.tar.gz")
if not (os.path.isfile(apkindex_path) and os.path.getsize(apkindex_path) > 0):
    download_file(f"{repo_url}/APKINDEX.tar.gz", apkindex_path)

apkindex_text = ""
for name, _member, payload in iter_apk_entries(apkindex_path):
    if name == "APKINDEX" and payload is not None:
        apkindex_text = payload.decode("utf-8", errors="replace")
        break
if not apkindex_text:
    raise RuntimeError(f"failed to read APKINDEX from {apkindex_path}")

pkgs = {}
provides = {}
dep_split_re = re.compile(r"[<>=~].*$")

for block in apkindex_text.split("\n\n"):
    block = block.strip()
    if not block:
        continue
    rec = {}
    for line in block.splitlines():
        if len(line) >= 2 and line[1] == ":":
            rec[line[0]] = line[2:]
    name = rec.get("P")
    ver = rec.get("V")
    if not name or not ver:
        continue
    deps = [d for d in rec.get("D", "").split() if d and not d.startswith("!")]
    provs = [p for p in rec.get("p", "").split() if p]
    install_if = [x for x in rec.get("i", "").split() if x]
    pkgs[name] = {
        "name": name,
        "version": ver,
        "deps": deps,
        "provides": provs,
        "install_if": install_if,
    }
    provides.setdefault(name, []).append(name)
    for p in provs:
        key = dep_split_re.sub("", p)
        provides.setdefault(key, []).append(name)

PREFERRED = {
    "/bin/sh": "busybox-binsh",
    "cmd:sh": "busybox-binsh",
    "so:libc.musl-aarch64.so.1": "musl",
    "so:libc.musl-x86_64.so.1": "musl",
}

def resolve_closure(roots: list[str]) -> list[str]:
    seen = set()
    provided_keys = set()
    order = []
    queue = list(roots)

    def mark_installed(pkg_name: str) -> None:
        seen.add(pkg_name)
        order.append(pkg_name)
        provided_keys.add(pkg_name)
        for p in pkgs[pkg_name]["provides"]:
            provided_keys.add(dep_split_re.sub("", p))
        for d in pkgs[pkg_name]["deps"]:
            queue.append(d)

    changed = True
    while queue or changed:
        while queue:
            raw_dep = queue.pop(0)
            key = dep_split_re.sub("", raw_dep)
            if key in PREFERRED and PREFERRED[key] in pkgs:
                chosen = PREFERRED[key]
            elif key in pkgs:
                chosen = key
            else:
                cands = provides.get(key, [])
                if not cands:
                    continue
                chosen = "busybox" if "busybox" in cands else cands[0]
            if chosen in seen:
                continue
            mark_installed(chosen)
        changed = False
        for cand_name, info in pkgs.items():
            if cand_name in seen or not info["install_if"]:
                continue
            if all(
                dep_split_re.sub("", cond) in provided_keys
                for cond in info["install_if"]
                if not cond.startswith("!")
            ):
                mark_installed(cand_name)
                changed = True
    return order

kernel_pkgs = ["linux-virt", "busybox-static"]
builder_pkgs = resolve_closure(["apk-tools-static", "e2fsprogs"])
extra_pkgs = [p for p in os.environ.get("MABOX_EXTRA_ROOTFS_PKGS", "").split() if p]
rootfs_pkgs = resolve_closure([
    "alpine-baselayout",
    "busybox",
    "ca-certificates",
    "curl",
    "e2fsprogs",
    "git",
    "iproute2",
    "coreutils",
    *extra_pkgs,
])

all_needed = sorted(set(kernel_pkgs + builder_pkgs + rootfs_pkgs))
print(f"    resolved {len(all_needed)} Alpine packages (cache: {cache_dir})")

def apk_filename(pkg_name: str) -> str:
    p = pkgs[pkg_name]
    return f"{p['name']}-{p['version']}.apk"

def fetch_pkg(pkg_name: str) -> str:
    fname = apk_filename(pkg_name)
    dest = os.path.join(cache_dir, fname)
    download_file(f"{repo_url}/{fname}", dest)
    return dest

with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
    futs = [pool.submit(fetch_pkg, name) for name in all_needed]
    for f in futs:
        f.result()

# 2. Extract uncompressed vmlinux + kernel modules from linux-virt
linux_virt_apk = os.path.join(cache_dir, apk_filename("linux-virt"))
vmlinuz_bytes = None
modules_dep = None
kernel_release = None
module_meta_blobs = {}
module_blobs = {}
for name, _member, payload in iter_apk_entries(linux_virt_apk):
    if name == "boot/vmlinuz-virt" and payload is not None:
        vmlinuz_bytes = payload
    elif name.startswith("lib/modules/") and payload is not None:
        parts = name.split("/", 3)
        if len(parts) == 4:
            if kernel_release is None:
                kernel_release = parts[2]
            rel_path = parts[3]
            if rel_path == "modules.dep":
                modules_dep = payload.decode("utf-8", errors="replace")
            elif rel_path in ("modules.builtin", "modules.order", "modules.alias"):
                module_meta_blobs[rel_path] = payload
            else:
                module_blobs[rel_path] = payload

if not vmlinuz_bytes:
    raise RuntimeError("boot/vmlinuz-virt not found in linux-virt apk")

def extract_raw_vmlinux(data: bytes) -> bytes:
    if len(data) >= 0x40 and data[0x38:0x3C] == b"ARMd":
        return data
    if len(data) >= 0x28 and data[4:8] == b"zimg":
        off, size = struct.unpack_from("<II", data, 8)
        comp = data[24:40].split(b"\x00", 1)[0]
        payload = data[off : off + size]
        if comp == b"gzip":
            return gzip.decompress(payload)
        if comp == b"zstd":
            return subprocess.check_output(["zstd", "-dc"], input=payload)
        return payload
    if data[:2] == b"\x1f\x8b":
        return gzip.decompress(data)
    return data

raw_vmlinux = extract_raw_vmlinux(vmlinuz_bytes)
vmlinux_out = os.path.join(work_dir, "vmlinux")
with open(vmlinux_out, "wb") as fh:
    fh.write(raw_vmlinux)
os.chmod(vmlinux_out, 0o644)
print(f"    extracted uncompressed kernel vmlinux ({len(raw_vmlinux) // (1024 * 1024)} MiB)")

# Resolve minimal kernel module dependency order
deps_map = {}
by_name = {}
for line in (modules_dep or "").splitlines():
    line = line.strip()
    if not line or ":" not in line:
        continue
    mod, reqs = line.split(":", 1)
    mod = mod.strip()
    deps_map[mod] = [r for r in reqs.strip().split() if r]
    base = os.path.basename(mod)
    for suffix in (".ko.gz", ".ko.zst", ".ko.xz", ".ko"):
        if base.endswith(suffix):
            short = base[: -len(suffix)]
            by_name[short] = mod
            by_name[short.replace("-", "_")] = mod
            break

def resolve_modules(wanted: list[str]) -> list[tuple[str, str, bytes]]:
    order = []
    visited = set()
    def visit(rel: str):
        if rel in visited:
            return
        visited.add(rel)
        for parent in reversed(deps_map.get(rel, [])):
            visit(parent)
        order.append(rel)
    for w in wanted:
        rel = by_name.get(w) or by_name.get(w.replace("-", "_"))
        if rel:
            visit(rel)
    result = []
    for rel in order:
        blob = module_blobs.get(rel)
        if blob is None:
            continue
        base = os.path.basename(rel)
        if base.endswith(".ko.gz"):
            dst_name = base[:-6] + ".ko"
            blob = gzip.decompress(blob)
        elif base.endswith(".ko.xz"):
            dst_name = base[:-6] + ".ko"
            blob = lzma.decompress(blob)
        elif base.endswith(".ko.zst"):
            dst_name = base[:-7] + ".ko"
            blob = subprocess.check_output(["zstd", "-dc"], input=blob)
        else:
            dst_name = base
        result.append((rel, dst_name, blob))
    return result

# Extract busybox.static
busybox_static_apk = os.path.join(cache_dir, apk_filename("busybox-static"))
busybox_bytes = None
for name, _member, payload in iter_apk_entries(busybox_static_apk):
    if name == "bin/busybox.static" and payload is not None:
        busybox_bytes = payload
        break
if not busybox_bytes:
    raise RuntimeError("bin/busybox.static not found in busybox-static apk")

# Pure-Python CPIO newc builder (deterministic uid=0/gid=0, zero host cpio quirks)
class CpioBuilder:
    def __init__(self):
        self.entries = {}
        self.ino = 1

    def add_dir(self, path: str, mode: int = 0o755):
        p = path.strip("/")
        if not p:
            return
        parts = p.split("/")
        for idx in range(1, len(parts) + 1):
            sub = "/".join(parts[:idx])
            if sub not in self.entries:
                self.entries[sub] = (stat.S_IFDIR | mode, b"")

    def add_file(self, path: str, data: bytes, mode: int = 0o644):
        p = path.strip("/")
        parent = os.path.dirname(p)
        if parent:
            self.add_dir(parent)
        self.entries[p] = (stat.S_IFREG | (mode & 0o7777), data)

    def add_symlink(self, path: str, target: str):
        p = path.strip("/")
        parent = os.path.dirname(p)
        if parent:
            self.add_dir(parent)
        self.entries[p] = (stat.S_IFLNK | 0o777, target.encode("utf-8"))

    def build_gzip(self) -> bytes:
        out = bytearray()
        def write_rec(name: str, mode: int, data: bytes, ino: int):
            name_b = name.encode("utf-8") + b"\x00"
            nlink = 2 if stat.S_ISDIR(mode) else 1
            header = (
                f"070701"
                f"{ino:08x}"
                f"{mode:08x}"
                f"{0:08x}"  # uid
                f"{0:08x}"  # gid
                f"{nlink:08x}"
                f"{0:08x}"  # mtime
                f"{len(data):08x}"
                f"{0:08x}{0:08x}{0:08x}{0:08x}"
                f"{len(name_b):08x}"
                f"{0:08x}"
            ).encode("ascii")
            out.extend(header)
            out.extend(name_b)
            pad_name = (-len(out)) % 4
            if pad_name:
                out.extend(b"\x00" * pad_name)
            out.extend(data)
            pad_data = (-len(out)) % 4
            if pad_data:
                out.extend(b"\x00" * pad_data)

        for ino, path in enumerate(sorted(self.entries.keys()), start=1):
            mode, data = self.entries[path]
            write_rec(path, mode, data, ino)
        write_rec("TRAILER!!!", 0, b"", 0)
        return gzip.compress(bytes(out), compresslevel=1)

# 3. Build production fast-boot initramfs.img (virtio + vsock + container runtime modules)
prod_mods = resolve_modules(prod_wanted_modules)

prod_cpio = CpioBuilder()
for d in ("bin", "lib/modules", "proc", "sys", "dev", "mnt/root"):
    prod_cpio.add_dir(d)
prod_cpio.add_file("bin/busybox", busybox_bytes, 0o755)
for applet in ("sh", "mount", "umount", "mkdir", "sleep", "insmod", "switch_root", "echo", "ls"):
    prod_cpio.add_symlink(f"bin/{applet}", "busybox")

prod_load_lines = []
for _rel_path, mod_name, blob in prod_mods:
    prod_cpio.add_file(f"lib/modules/{mod_name}", blob, 0o644)
    prod_load_lines.append(f"insmod /lib/modules/{mod_name} 2>/dev/null || true")

prod_init = (
    "#!/bin/sh\n"
    "export PATH=/bin\n"
    "mount -t proc proc /proc\n"
    "mount -t sysfs sysfs /sys\n"
    "mount -t devtmpfs devtmpfs /dev\n"
    + "\n".join(prod_load_lines)
    + "\n"
    "i=0\n"
    'while [ ! -b /dev/vda ] && [ "$i" -lt 100 ]; do\n'
    "    sleep 0.02\n"
    "    i=$((i + 1))\n"
    "done\n"
    "mount -t ext4 -o rw /dev/vda /mnt/root\n"
    "umount /proc /sys /dev 2>/dev/null || true\n"
    "exec switch_root /mnt/root /sbin/mabox-init\n"
)
prod_cpio.add_file("init", prod_init.encode("utf-8"), 0o755)
prod_initrd_path = os.path.join(work_dir, "initramfs.img")
with open(prod_initrd_path, "wb") as fh:
    fh.write(prod_cpio.build_gzip())
print(f"    packed {len(prod_mods)} kernel modules into initramfs.img ({os.path.getsize(prod_initrd_path) // 1024} KiB)")

packed_mod_names = [mod_name[:-3] if mod_name.endswith(".ko") else mod_name for _, mod_name, _ in prod_mods]
with open(os.path.join(work_dir, "packed-modules.json"), "w", encoding="utf-8") as fh:
    json.dump({"kernel_release": kernel_release, "modules": packed_mod_names}, fh, indent=2)

# 4. Stage offline local APK repository & minimal /lib/modules tree for rootfs assembly
share_dir = os.path.join(work_dir, "build_share")
repo_arch_dir = os.path.join(share_dir, "repo", arch)
os.makedirs(repo_arch_dir, exist_ok=True)
if kernel_release and prod_mods:
    staged_mod_root = os.path.join(share_dir, "lib_modules", kernel_release)
    os.makedirs(staged_mod_root, exist_ok=True)
    staged_rel_set = set()
    for rel_path, _mod_name, _blob in prod_mods:
        raw_mod = module_blobs.get(rel_path)
        if raw_mod is None:
            continue
        dst_mod = os.path.join(staged_mod_root, rel_path)
        os.makedirs(os.path.dirname(dst_mod), exist_ok=True)
        with open(dst_mod, "wb") as fh:
            fh.write(raw_mod)
        os.chmod(dst_mod, 0o644)
        staged_rel_set.add(rel_path)
    filtered_dep_lines = []
    for rel_path in sorted(staged_rel_set):
        reqs = [r for r in deps_map.get(rel_path, []) if r in staged_rel_set]
        filtered_dep_lines.append(f"{rel_path}: {' '.join(reqs)}".rstrip())
    with open(os.path.join(staged_mod_root, "modules.dep"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(filtered_dep_lines) + ("\n" if filtered_dep_lines else ""))
    for meta_name, meta_blob in module_meta_blobs.items():
        with open(os.path.join(staged_mod_root, meta_name), "wb") as fh:
            fh.write(meta_blob)
with open(os.path.join(share_dir, "mabox-containers.conf"), "w", encoding="utf-8") as fh:
    fh.write("# Minimal container runtime kernel modules preloaded by Mabox\n")
    for mod in container_wanted_modules:
        fh.write(f"{mod}\n")
shutil.copy2(apkindex_path, os.path.join(repo_arch_dir, "APKINDEX.tar.gz"))
for pkg_name in rootfs_pkgs:
    fname = apk_filename(pkg_name)
    src = os.path.join(cache_dir, fname)
    dst = os.path.join(repo_arch_dir, fname)
    try:
        os.link(src, dst)
    except OSError:
        shutil.copy2(src, dst)

# Also extract apk.static for Linux native rootfs building
apk_static_apk = os.path.join(cache_dir, apk_filename("apk-tools-static"))
for name, _member, payload in iter_apk_entries(apk_static_apk):
    if name == "sbin/apk.static" and payload is not None:
        out_apk_static = os.path.join(work_dir, "apk.static")
        with open(out_apk_static, "wb") as fh:
            fh.write(payload)
        os.chmod(out_apk_static, 0o755)
        break

# 5. On macOS, build ephemeral self-bootstrapping builder-initramfs.img for Apple Virtualization.framework
if host_os == "Darwin":
    builder_mods = resolve_modules([
        "virtio_pci",
        "virtio_blk",
        "virtio_console",
        "virtiofs",
        "crc32c_generic",
        "crc32c_intel",
        "crc32_arm64",
        "libcrc32c",
        "ext4",
    ])
    b_cpio = CpioBuilder()
    for d in ("bin", "sbin", "lib/modules", "proc", "sys", "dev", "tmp", "mnt/build", "mnt/root"):
        b_cpio.add_dir(d)
    b_cpio.add_file("bin/busybox", busybox_bytes, 0o755)
    for applet in (
        "sh", "mount", "umount", "mkdir", "sleep", "insmod", "cp", "chmod",
        "ln", "sync", "poweroff", "echo", "ls", "cat", "rm", "mknod",
    ):
        b_cpio.add_symlink(f"bin/{applet}", "busybox")

    for pkg_name in builder_pkgs:
        apk_path = os.path.join(cache_dir, apk_filename(pkg_name))
        for name, member, payload in iter_apk_entries(apk_path):
            if member.isdir():
                b_cpio.add_dir(name, member.mode & 0o777)
            elif member.issym():
                b_cpio.add_symlink(name, member.linkname)
            elif member.isfile() and payload is not None:
                b_cpio.add_file(name, payload, member.mode & 0o7777)

    b_load_lines = []
    for _rel_path, mod_name, blob in builder_mods:
        b_cpio.add_file(f"lib/modules/{mod_name}", blob, 0o644)
        b_load_lines.append(f"insmod /lib/modules/{mod_name} 2>/dev/null || true")

    b_init = (
        "#!/bin/sh\n"
        "export PATH=/sbin:/usr/sbin:/bin:/usr/bin\n"
        "mount -t proc proc /proc\n"
        "mount -t sysfs sysfs /sys\n"
        "mount -t devtmpfs devtmpfs /dev\n"
        + "\n".join(b_load_lines)
        + "\n"
        "run_step() {\n"
        '    if ! "$@"; then\n'
        '        echo "MABOX_ROOTFS_BUILD_FAILED: $*"\n'
        "        poweroff -f\n"
        "    fi\n"
        "}\n"
        "i=0\n"
        'while [ ! -b /dev/vda ] && [ "$i" -lt 100 ]; do\n'
        "    sleep 0.02\n"
        "    i=$((i + 1))\n"
        "done\n"
        "run_step mount -t virtiofs -o ro mabox_build /mnt/build\n"
        "run_step mke2fs -q -t ext4 -L mabox-rootfs -F /dev/vda\n"
        "run_step mount -t ext4 -o rw /dev/vda /mnt/root\n"
        "run_step mkdir -p /mnt/root/proc /mnt/root/sys /mnt/root/dev /mnt/root/etc/apk\n"
        "run_step mount -o bind /dev /mnt/root/dev\n"
        "run_step mount -o bind /proc /mnt/root/proc\n"
        "echo '/mnt/build/repo' > /mnt/root/etc/apk/repositories\n"
        "run_step apk.static --no-progress --root /mnt/root --initdb --no-cache --no-network --allow-untrusted "
        f"--arch {arch} "
        "--repositories-file /mnt/root/etc/apk/repositories "
        f"add {' '.join(['alpine-baselayout', 'busybox', 'ca-certificates', 'curl', 'e2fsprogs', 'git', 'iproute2', 'coreutils', *extra_pkgs])}\n"
        "run_step umount /mnt/root/proc /mnt/root/dev\n"
        "run_step mkdir -p /mnt/root/dev/pts /mnt/root/tmp /mnt/root/run "
        "/mnt/root/sys/fs/cgroup /mnt/root/lib/modules /mnt/root/etc/modules-load.d "
        "/mnt/root/etc/mabox /mnt/root/mnt/mabox_stage "
        "/mnt/root/usr/local/bin /mnt/root/sbin /mnt/root/workspace\n"
        "if [ -d /mnt/build/lib_modules ]; then run_step cp -R /mnt/build/lib_modules/. /mnt/root/lib/modules; fi\n"
        "if [ -f /mnt/build/mabox-containers.conf ]; then run_step cp /mnt/build/mabox-containers.conf /mnt/root/etc/modules-load.d/mabox-containers.conf; fi\n"
        "run_step cp /mnt/build/mabox-guest-agent /mnt/root/usr/local/bin/mabox-guest-agent\n"
        "run_step chmod 0755 /mnt/root/usr/local/bin/mabox-guest-agent\n"
        "run_step ln -sf /usr/local/bin/mabox-guest-agent /mnt/root/sbin/mabox-init\n"
        "sync\n"
        "run_step umount /mnt/root\n"
        "echo 'MABOX_ROOTFS_BUILD_OK'\n"
        "poweroff -f\n"
    )
    b_cpio.add_file("init", b_init.encode("utf-8"), 0o755)
    b_initrd_path = os.path.join(work_dir, "builder-initramfs.img")
    with open(b_initrd_path, "wb") as fh:
        fh.write(b_cpio.build_gzip())
    print(f"    packed zero-Docker Apple VZ builder initramfs ({os.path.getsize(b_initrd_path) // 1024} KiB)")
PY

cp "$GUEST_AGENT_BIN" "$TMP_WORK/build_share/mabox-guest-agent"
chmod 0755 "$TMP_WORK/build_share/mabox-guest-agent"

if [[ "$HOST_OS" == "Darwin" ]]; then
    echo "==> Formatting & populating genuine Linux ext4 rootfs via native Apple Virtualization.framework (zero Docker)"
    VZ_SWIFT="$ROOT_DIR/crates/mabox-node/src/vz_helper.swift"
    SWIFT_HASH="$(shasum -a 256 "$VZ_SWIFT" | awk '{print substr($1, 1, 16)}')"
    HELPER_BIN_DIR="${CACHE_DIR}/bin"
    mkdir -p "$HELPER_BIN_DIR"
    HELPER_BIN="${HELPER_BIN_DIR}/mabox-vz-helper-${SWIFT_HASH}"

    if [[ ! -x "$HELPER_BIN" ]]; then
        HELPER_STAGE="$TMP_WORK/helper-build"
        mkdir -p "$HELPER_STAGE"
        cat > "$HELPER_STAGE/entitlements.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.virtualization</key>
    <true/>
</dict>
</plist>
PLIST
        swiftc -O -framework Virtualization "$VZ_SWIFT" -o "$HELPER_STAGE/mabox-vz-helper"
        codesign --force --sign - --entitlements "$HELPER_STAGE/entitlements.plist" "$HELPER_STAGE/mabox-vz-helper" >/dev/null 2>&1
        mv -f "$HELPER_STAGE/mabox-vz-helper" "$HELPER_BIN"
    fi

    # Create sparse ext4 target disk image
    python3 - "$TMP_WORK/rootfs.ext4" "$ROOTFS_SIZE_MIB" <<'PY'
import sys
path, mib = sys.argv[1], int(sys.argv[2])
with open(path, "wb") as fh:
    fh.truncate(mib * 1024 * 1024)
PY

    # Short /tmp socket dir (macOS AF_UNIX path limit is 104 bytes)
    VZ_SOCK_DIR="$(mktemp -d "/tmp/mabox-init-vz.XXXXXX")"
    trap 'rm -rf "$TMP_WORK" "$VZ_SOCK_DIR"' EXIT

    python3 - "$TMP_WORK" "$VZ_SOCK_DIR" <<'PY'
import json
import os
import sys

work, sock_dir = sys.argv[1], sys.argv[2]
cfg = {
    "kernel_path": os.path.join(work, "vmlinux"),
    "initrd_path": os.path.join(work, "builder-initramfs.img"),
    "boot_args": "console=hvc0 rdinit=/init quiet",
    "rootfs_path": os.path.join(work, "rootfs.ext4"),
    "console_log_path": os.path.join(work, "builder-console.log"),
    "ctl_socket_path": os.path.join(sock_dir, "ctl.sock"),
    "vsock_socket_path": os.path.join(sock_dir, "v.sock"),
    "proxy_vsock_port": 1025,
    "vcpu_count": 2,
    "memory_mib": 512,
    "machine_identifier_path": os.path.join(work, "builder-machine-id.bin"),
    "restore_state_path": None,
    "shares": [
        {
            "tag": "mabox_build",
            "host_path": os.path.join(work, "build_share"),
            "read_only": True,
        }
    ],
    "enable_nat": False,
    "enable_rosetta": False,
}
with open(os.path.join(work, "builder-vm.json"), "w", encoding="utf-8") as fh:
    json.dump(cfg, fh, indent=2)
PY

    python3 - "$HELPER_BIN" "$TMP_WORK/builder-vm.json" "$TMP_WORK/builder-console.log" <<'PY'
import os
import subprocess
import sys

helper, cfg_path, console_log = sys.argv[1:4]
proc = subprocess.Popen(
    [helper, "--config", cfg_path],
    stdin=subprocess.DEVNULL,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    text=True,
)
try:
    stdout, stderr = proc.communicate(timeout=90)
except subprocess.TimeoutExpired:
    proc.kill()
    proc.communicate()
    log = open(console_log, "r", errors="replace").read() if os.path.isfile(console_log) else ""
    raise SystemExit(f"error: Apple VZ rootfs builder VM timed out after 90s\n{log[-2000:]}")

log = open(console_log, "r", errors="replace").read() if os.path.isfile(console_log) else ""
if proc.returncode != 0 or "MABOX_ROOTFS_BUILD_OK" not in log:
    raise SystemExit(
        f"error: Apple VZ rootfs builder failed (rc={proc.returncode}): {stderr.strip()}\n--- guest console ---\n{log[-6000:]}"
    )
PY
elif [[ "$HOST_OS" == "Linux" ]]; then
    echo "==> Building native Linux ext4 rootfs and namespace rootfs directory (zero Docker)"
    MKE2FS_BIN="$(command -v mke2fs || echo /sbin/mke2fs)"
    if [[ ! -x "$MKE2FS_BIN" ]]; then
        echo "error: mke2fs not found (install e2fsprogs)" >&2
        exit 1
    fi
    ROOTFS_DIR="$TMP_WORK/rootfs"
    mkdir -p "$ROOTFS_DIR/etc/apk"
    echo "$TMP_WORK/build_share/repo" > "$ROOTFS_DIR/etc/apk/repositories"

    build_linux_rootfs() {
        # MABOX_EXTRA_ROOTFS_PKGS is an intentionally space-separated package list.
        # shellcheck disable=SC2086
        "$TMP_WORK/apk.static" --root "$ROOTFS_DIR" --initdb --no-cache --no-network --allow-untrusted \
            --arch "$LINUX_ARCH" \
            --repositories-file "$ROOTFS_DIR/etc/apk/repositories" \
            add alpine-baselayout busybox ca-certificates curl e2fsprogs git iproute2 coreutils ${MABOX_EXTRA_ROOTFS_PKGS:-} >/dev/null
        mkdir -p \
            "$ROOTFS_DIR/proc" "$ROOTFS_DIR/sys" "$ROOTFS_DIR/sys/fs/cgroup" \
            "$ROOTFS_DIR/dev" "$ROOTFS_DIR/dev/pts" \
            "$ROOTFS_DIR/tmp" "$ROOTFS_DIR/run" "$ROOTFS_DIR/lib/modules" \
            "$ROOTFS_DIR/etc/modules-load.d" "$ROOTFS_DIR/etc/mabox" \
            "$ROOTFS_DIR/mnt/mabox_stage" \
            "$ROOTFS_DIR/usr/local/bin" "$ROOTFS_DIR/sbin" "$ROOTFS_DIR/workspace"
        if [[ -d "$TMP_WORK/build_share/lib_modules" ]]; then
            cp -a "$TMP_WORK/build_share/lib_modules/." "$ROOTFS_DIR/lib/modules/"
        fi
        if [[ -f "$TMP_WORK/build_share/mabox-containers.conf" ]]; then
            cp "$TMP_WORK/build_share/mabox-containers.conf" "$ROOTFS_DIR/etc/modules-load.d/mabox-containers.conf"
        fi
        cp "$GUEST_AGENT_BIN" "$ROOTFS_DIR/usr/local/bin/mabox-guest-agent"
        chmod 0755 "$ROOTFS_DIR/usr/local/bin/mabox-guest-agent"
        ln -sf /usr/local/bin/mabox-guest-agent "$ROOTFS_DIR/sbin/mabox-init"
        truncate -s "${ROOTFS_SIZE_MIB}M" "$TMP_WORK/rootfs.ext4"
        "$MKE2FS_BIN" -q -t ext4 -d "$ROOTFS_DIR" -L mabox-rootfs -F "$TMP_WORK/rootfs.ext4"
    }

    if [[ "$(id -u)" == "0" ]]; then
        build_linux_rootfs
    elif command -v unshare >/dev/null 2>&1 && unshare -r true >/dev/null 2>&1; then
        export TMP_WORK ROOTFS_DIR LINUX_ARCH GUEST_AGENT_BIN ROOTFS_SIZE_MIB MKE2FS_BIN
        export MABOX_EXTRA_ROOTFS_PKGS="${MABOX_EXTRA_ROOTFS_PKGS:-}"
        export -f build_linux_rootfs
        unshare -r bash -euo pipefail -c 'build_linux_rootfs'
    elif command -v sudo >/dev/null 2>&1 && sudo -n true >/dev/null 2>&1; then
        # Ubuntu 24.04+ restricts unprivileged userns via AppArmor, so fall back
        # to passwordless sudo for apk.static chroot scripts and root-owned ext4 packing.
        export TMP_WORK ROOTFS_DIR LINUX_ARCH GUEST_AGENT_BIN ROOTFS_SIZE_MIB MKE2FS_BIN
        export MABOX_EXTRA_ROOTFS_PKGS="${MABOX_EXTRA_ROOTFS_PKGS:-}"
        HOST_UID="$(id -u)"
        HOST_GID="$(id -g)"
        {
            declare -f build_linux_rootfs
            cat <<'SUDO_EOF'
build_linux_rootfs
chown "$1:$2" "$TMP_WORK/rootfs.ext4"
# mke2fs has already packed /dev/* device nodes into rootfs.ext4; strip char/block
# special files from the host namespace copy so unprivileged cp -a cannot hit EPERM.
find "$ROOTFS_DIR/dev" \( -type c -o -type b \) -delete 2>/dev/null || true
chown -R "$1:$2" "$ROOTFS_DIR"
find "$ROOTFS_DIR" -type d -exec chmod u+rwx {} +
SUDO_EOF
        } | sudo -n --preserve-env=TMP_WORK,ROOTFS_DIR,LINUX_ARCH,GUEST_AGENT_BIN,ROOTFS_SIZE_MIB,MKE2FS_BIN,MABOX_EXTRA_ROOTFS_PKGS \
            bash -euo pipefail -s -- "$HOST_UID" "$HOST_GID"
    else
        build_linux_rootfs
    fi

    rm -rf "$ARTIFACTS_DIR/rootfs"
    cp -a "$ROOTFS_DIR" "$ARTIFACTS_DIR/rootfs"
else
    echo "error: native zero-Docker artifact building is supported on macOS and Linux; on ${HOST_OS}, run 'mabox init --url <release-tarball>' or run inside WSL2" >&2
    exit 1
fi

# Atomically install artifacts and manifest.json
cp "$TMP_WORK/vmlinux" "$ARTIFACTS_DIR/vmlinux.tmp"
cp "$TMP_WORK/initramfs.img" "$ARTIFACTS_DIR/initramfs.img.tmp"
cp "$TMP_WORK/rootfs.ext4" "$ARTIFACTS_DIR/rootfs.ext4.tmp"
mv -f "$ARTIFACTS_DIR/vmlinux.tmp" "$ARTIFACTS_DIR/vmlinux"
mv -f "$ARTIFACTS_DIR/initramfs.img.tmp" "$ARTIFACTS_DIR/initramfs.img"
mv -f "$ARTIFACTS_DIR/rootfs.ext4.tmp" "$ARTIFACTS_DIR/rootfs.ext4"

python3 - "$ARTIFACTS_DIR" "$LINUX_ARCH" "$ALPINE_BRANCH" "$TMP_WORK/packed-modules.json" <<'PY'
import hashlib
import json
import os
import sys

out_dir, arch, branch, packed_mods_path = sys.argv[1:5]
files = {}
for name in ("vmlinux", "initramfs.img", "rootfs.ext4"):
    p = os.path.join(out_dir, name)
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    files[name] = {"size_bytes": os.path.getsize(p), "sha256": h.hexdigest()}
packed_info = {}
if os.path.isfile(packed_mods_path):
    with open(packed_mods_path, "r", encoding="utf-8") as fh:
        packed_info = json.load(fh)
manifest = {
    "arch": arch,
    "alpine_branch": branch,
    "kernel_release": packed_info.get("kernel_release"),
    "kernel_modules": packed_info.get("modules", []),
    "files": files,
}
tmp = os.path.join(out_dir, "manifest.json.tmp")
with open(tmp, "w", encoding="utf-8") as fh:
    json.dump(manifest, fh, indent=2)
os.replace(tmp, os.path.join(out_dir, "manifest.json"))
PY

if [[ -n "$OUTPUT_TARBALL" ]]; then
    mkdir -p "$(dirname "$OUTPUT_TARBALL")"
    TAR_EXTRA=()
    if tar --version 2>&1 | grep -qi bsdtar; then
        TAR_EXTRA=(--no-xattrs)
    fi
    COPYFILE_DISABLE=1 tar "${TAR_EXTRA[@]}" -C "$ARTIFACTS_DIR" -czf "$OUTPUT_TARBALL" \
        vmlinux initramfs.img rootfs.ext4 manifest.json
    python3 - "$OUTPUT_TARBALL" <<'PY'
import hashlib
import os
import sys

tb = sys.argv[1]
h = hashlib.sha256()
with open(tb, "rb") as fh:
    for chunk in iter(lambda: fh.read(1024 * 1024), b""):
        h.update(chunk)
with open(tb + ".sha256", "w", encoding="utf-8") as fh:
    fh.write(f"{h.hexdigest()}  {os.path.basename(tb)}\n")
PY
    echo "==> Packaged release tarball: $OUTPUT_TARBALL (and ${OUTPUT_TARBALL}.sha256)"
fi

ls -lh "$ARTIFACTS_DIR/vmlinux" "$ARTIFACTS_DIR/initramfs.img" "$ARTIFACTS_DIR/rootfs.ext4" "$ARTIFACTS_DIR/manifest.json"
echo "==> Done! Native zero-Docker VM artifacts installed in $ARTIFACTS_DIR"
