#!/usr/bin/env bash
#
# Build Mabox's standard general-purpose developer base rootfs (ext4) with
# static `mabox-guest-agent` as PID 1 (`/sbin/mabox-init`).
#
# Installed toolchain (matching standard coding-agent & CI runner templates such
# as E2B / Daytona / Vercel / GitHub Actions ubuntu-24.04; ADR-013 PR E):
#   - Node.js 24 LTS (`node`, `npm`), `pnpm`, `bun`
#   - Rust stable toolchain (`rustc`, `cargo`, `rustfmt`, `cargo-fmt`, `cargo-clippy`)
#   - `git`, `curl`, `ca-certificates`, `tar`, `unzip`, `zstd`, `fio`
#   - `python3` (`python3-venv`, `python3-pip`), `sqlite3`
#   - `build-essential` (`gcc`, `g++`, `make`, `libc6-dev`), `pkg-config`, `libssl-dev`, `libasound2-dev`, `libdbus-1-dev`
#   - Standard sandbox network/shell & container utilities (`iproute2`, `iputils-ping`, `iptables`, `kmod`, `jq`, `procps`, `openssh-client`, `docker.io`, `fuse3`, `fuse-overlayfs`)
#
# STRICT ANTI-GAMING CONTRACT:
#   This image contains ONLY general-purpose developer toolchain packages.
#   It MUST NEVER pre-install benchmark repositories (`opencode`, `Better-Auth`,
#   `Mastra`, `spotify-player`, etc.) or pre-populate project `node_modules` /
#   Cargo registries / package caches.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUTPUT_ROOTFS="${MABOX_DEV_ROOTFS_OUT:-${ROOT_DIR}/dev-rootfs.ext4}"
# Default 24 GiB: the GitHub Actions hosted-runner disk floor (14 GB free) is
# the de-facto baseline coding agents and CI jobs assume (`npm`/`bun install` +
# native addon builds of large monorepos + nested Docker layers exhaust 16 GiB
# once Node 24, Rust, Bun, and docker.io are installed). The image is sparse
# with lazily initialised inode tables/journal, so on-disk and reflink/clone
# cost stays ~= the used bytes and zero chunks are deduplicated remotely.
ROOTFS_SIZE_MIB="${MABOX_DEV_ROOTFS_SIZE_MIB:-24576}"
DEBIAN_SUITE="${MABOX_DEBIAN_SUITE:-bookworm}"
DEBIAN_MIRROR="${MABOX_DEBIAN_MIRROR:-http://deb.debian.org/debian}"
NODE_MAJOR="${MABOX_NODE_MAJOR:-24}"
TARGET_ARCH="${MABOX_TARGET_ARCH:-$(uname -m)}"
GUEST_AGENT_BIN="${MABOX_GUEST_AGENT_BIN:-}"
KERNEL_MODULES_DIR="${MABOX_KERNEL_MODULES_DIR:-}"
BUILD_METHOD="${MABOX_DEV_ROOTFS_METHOD:-auto}"
DRY_RUN=0
PRINT_MANIFEST=0

STANDARD_DEV_APT_PACKAGES=(
    ca-certificates
    curl
    git
    tar
    unzip
    zstd
    fio
    python3
    python3-pip
    python3-venv
    sqlite3
    build-essential
    pkg-config
    libssl-dev
    libasound2-dev
    libdbus-1-dev
    iproute2
    iputils-ping
    iptables
    kmod
    jq
    procps
    openssh-client
    gnupg
    xz-utils
    docker.io
    fuse3
    fuse-overlayfs
)

# Minimal container runtime kernel modules required by dockerd / containerd /
# runc inside Firecracker L3 microVMs (matches scripts/build-local-vm-artifacts.sh).
CONTAINER_RUNTIME_KERNEL_MODULES=(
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
Usage: scripts/build-dev-rootfs.sh [options]

Builds Mabox's standard general-purpose developer ext4 rootfs image containing
Node.js 24 LTS, npm, pnpm, bun, Rust stable, git, curl, ca-certificates, tar, unzip, python3, sqlite3,
build-essential, and static mabox-guest-agent as /sbin/mabox-init.

Options:
  --output <path>       Output ext4 file path (default: ./dev-rootfs.ext4)
  --size-mib <int>      Sparse ext4 image size in MiB (default: 24576)
  --arch <arch>         Target arch: x86_64/amd64 or aarch64/arm64
  --guest-agent <path>         Path to pre-built static Linux mabox-guest-agent binary
  --kernel-modules-dir <path>  Optional Debian/Linux /lib/modules/<kver> tree to stage minimal container modules from
  --method <mode>              Build backend: auto, debootstrap, or docker (default: auto)
  --print-manifest      Print JSON package & anti-gaming manifest and exit 0
  --dry-run             Validate configuration and print planned actions without building
  -h, --help            Show this help
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --output)
            OUTPUT_ROOTFS="${2:?--output requires a path}"
            shift 2
            ;;
        --size-mib)
            ROOTFS_SIZE_MIB="${2:?--size-mib requires an integer}"
            shift 2
            ;;
        --arch)
            TARGET_ARCH="${2:?--arch requires a value}"
            shift 2
            ;;
        --guest-agent)
            GUEST_AGENT_BIN="${2:?--guest-agent requires a path}"
            shift 2
            ;;
        --kernel-modules-dir)
            KERNEL_MODULES_DIR="${2:?--kernel-modules-dir requires a path}"
            shift 2
            ;;
        --method)
            BUILD_METHOD="${2:?--method requires auto|debootstrap|docker}"
            shift 2
            ;;
        --print-manifest)
            PRINT_MANIFEST=1
            shift
            ;;
        --dry-run)
            DRY_RUN=1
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

case "$TARGET_ARCH" in
    x86_64|amd64)
        DEB_ARCH="amd64"
        RUST_ARCH="x86_64"
        DOCKER_PLATFORM="linux/amd64"
        ;;
    aarch64|arm64)
        DEB_ARCH="arm64"
        RUST_ARCH="aarch64"
        DOCKER_PLATFORM="linux/arm64"
        ;;
    *)
        echo "error: unsupported target architecture: $TARGET_ARCH" >&2
        exit 1
        ;;
esac

if ! [[ "$ROOTFS_SIZE_MIB" =~ ^[0-9]+$ ]] || (( ROOTFS_SIZE_MIB < 1024 )); then
    echo "error: --size-mib must be an integer >= 1024 (got: $ROOTFS_SIZE_MIB)" >&2
    exit 1
fi

if ! [[ "$NODE_MAJOR" =~ ^[0-9]+$ ]] || (( NODE_MAJOR < 18 )); then
    echo "error: MABOX_NODE_MAJOR must be an integer >= 18 (got: $NODE_MAJOR)" >&2
    exit 1
fi

print_manifest_json() {
    local pkgs_json=""
    local pkg
    for pkg in "${STANDARD_DEV_APT_PACKAGES[@]}"; do
        if [[ -n "$pkgs_json" ]]; then
            pkgs_json+=", "
        fi
        pkgs_json+="\"${pkg}\""
    done
    local mods_json=""
    local mod
    for mod in "${CONTAINER_RUNTIME_KERNEL_MODULES[@]}"; do
        if [[ -n "$mods_json" ]]; then
            mods_json+=", "
        fi
        mods_json+="\"${mod}\""
    done
    cat <<EOF
{
  "schema": "mabox-dev-rootfs-v1",
  "base_distro": "debian-${DEBIAN_SUITE}",
  "arch": "${DEB_ARCH}",
  "size_mib": ${ROOTFS_SIZE_MIB},
  "init_path": "/sbin/mabox-init",
  "node_major": ${NODE_MAJOR},
  "packages": [${pkgs_json}, "nodejs", "pnpm", "bun", "rustc", "cargo"],
  "container_kernel_modules": [${mods_json}],
  "anti_gaming": {
    "pre_cached_benchmark_repos": false,
    "pre_populated_node_modules": false,
    "pre_warmed_package_caches": false
  }
}
EOF
}

if (( PRINT_MANIFEST == 1 )); then
    print_manifest_json
    exit 0
fi

resolve_method() {
    case "$BUILD_METHOD" in
        debootstrap|docker)
            echo "$BUILD_METHOD"
            ;;
        auto)
            if [[ "$(uname -s)" == "Linux" ]] && (( EUID == 0 )) && command -v debootstrap >/dev/null 2>&1; then
                echo "debootstrap"
            elif command -v docker >/dev/null 2>&1; then
                echo "docker"
            else
                echo "error: neither root+debootstrap nor docker is available; install debootstrap or docker" >&2
                exit 1
            fi
            ;;
        *)
            echo "error: unsupported --method: $BUILD_METHOD (use auto, debootstrap, or docker)" >&2
            exit 1
            ;;
    esac
}

if (( DRY_RUN == 1 )); then
    echo "==> Dry-run: standard developer rootfs plan"
    print_manifest_json
    echo "    output: ${OUTPUT_ROOTFS}"
    echo "    method: ${BUILD_METHOD}"
    exit 0
fi

METHOD="$(resolve_method)"

if ! command -v mke2fs >/dev/null 2>&1 && ! command -v mkfs.ext4 >/dev/null 2>&1; then
    echo "error: e2fsprogs (mke2fs / mkfs.ext4) is required to pack ext4 image" >&2
    exit 1
fi

TMP_WORK="$(mktemp -d "${TMPDIR:-/tmp}/mabox-dev-rootfs.XXXXXX")"
cleanup() {
    if [[ -d "${TMP_WORK}/rootfs/proc" ]] && mountpoint -q "${TMP_WORK}/rootfs/proc" 2>/dev/null; then
        umount -lf "${TMP_WORK}/rootfs/proc" || true
    fi
    if [[ -d "${TMP_WORK}/rootfs/sys" ]] && mountpoint -q "${TMP_WORK}/rootfs/sys" 2>/dev/null; then
        umount -lf "${TMP_WORK}/rootfs/sys" || true
    fi
    if [[ -d "${TMP_WORK}/rootfs/dev" ]] && mountpoint -q "${TMP_WORK}/rootfs/dev" 2>/dev/null; then
        umount -lf "${TMP_WORK}/rootfs/dev" || true
    fi
    rm -rf "$TMP_WORK"
}
trap cleanup EXIT

ensure_guest_agent() {
    if [[ -n "$GUEST_AGENT_BIN" ]]; then
        if [[ ! -f "$GUEST_AGENT_BIN" ]]; then
            echo "error: MABOX_GUEST_AGENT_BIN not found: $GUEST_AGENT_BIN" >&2
            exit 1
        fi
        cp "$GUEST_AGENT_BIN" "${TMP_WORK}/mabox-guest-agent"
        chmod 0755 "${TMP_WORK}/mabox-guest-agent"
        return
    fi

    local musl_target="${RUST_ARCH}-unknown-linux-musl"
    echo "==> Building static mabox-guest-agent (${musl_target})"
    if ! rustup target list --installed | grep -qx "$musl_target"; then
        rustup target add "$musl_target"
    fi
    RUSTFLAGS="-C target-feature=+crt-static -C linker=rust-lld" \
        cargo build --manifest-path "${ROOT_DIR}/Cargo.toml" \
            --release --locked -p mabox-guest-agent --target "$musl_target"
    cp "${ROOT_DIR}/target/${musl_target}/release/mabox-guest-agent" "${TMP_WORK}/mabox-guest-agent"
    chmod 0755 "${TMP_WORK}/mabox-guest-agent"
}

ensure_guest_agent

ROOTFS_DIR="${TMP_WORK}/rootfs"
mkdir -p "$ROOTFS_DIR"

if [[ "$METHOD" == "debootstrap" ]]; then
    echo "==> Bootstrapping Debian ${DEBIAN_SUITE} (${DEB_ARCH}) via debootstrap"
    debootstrap --arch="$DEB_ARCH" --variant=minbase "$DEBIAN_SUITE" "$ROOTFS_DIR" "$DEBIAN_MIRROR"

    mount --bind /dev "${ROOTFS_DIR}/dev"
    mount -t proc proc "${ROOTFS_DIR}/proc"
    mount -t sysfs sysfs "${ROOTFS_DIR}/sys"
    cp /etc/resolv.conf "${ROOTFS_DIR}/etc/resolv.conf"

    cat > "${ROOTFS_DIR}/usr/sbin/policy-rc.d" <<'EOF'
#!/bin/sh
exit 101
EOF
    chmod 0755 "${ROOTFS_DIR}/usr/sbin/policy-rc.d"

    chroot "$ROOTFS_DIR" /usr/bin/env DEBIAN_FRONTEND=noninteractive bash -euo pipefail -c "
        apt-get update
        apt-get install -y --no-install-recommends ${STANDARD_DEV_APT_PACKAGES[*]}
        mkdir -p /etc/apt/keyrings
        curl -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key \
            | gpg --dearmor -o /etc/apt/keyrings/nodesource.gpg
        echo 'deb [signed-by=/etc/apt/keyrings/nodesource.gpg] https://deb.nodesource.com/node_${NODE_MAJOR}.x nodistro main' \
            > /etc/apt/sources.list.d/nodesource.list
        apt-get update
        apt-get install -y --no-install-recommends nodejs
        npm install -g pnpm@10
        curl -fsSL https://bun.sh/install | BUN_INSTALL=/usr/local bash
        curl -fsSL https://sh.rustup.rs | RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/usr/local/cargo \
            sh -s -- -y \
            --default-toolchain stable --profile minimal --component rustfmt,clippy --no-modify-path
        chmod -R a+rX /usr/local/rustup /usr/local/cargo
        test -x /usr/local/bin/bun
        test -x /usr/local/cargo/bin/cargo
        test -x /usr/local/cargo/bin/rustc
        test -x /usr/local/cargo/bin/cargo-fmt
        test -x /usr/local/cargo/bin/cargo-clippy
        command -v pnpm >/dev/null
        command -v fio >/dev/null
        command -v dockerd >/dev/null
        command -v docker >/dev/null
        command -v containerd >/dev/null
        command -v runc >/dev/null
        command -v fuse-overlayfs >/dev/null
        command -v fusermount3 >/dev/null
        apt-get clean
        rm -rf /var/lib/apt/lists/* /tmp/* /var/tmp/* /root/.npm /root/.cache /root/.bun \
            /usr/local/share/.cache /usr/local/cargo/registry /usr/local/cargo/git
    "
    rm -f "${ROOTFS_DIR}/usr/sbin/policy-rc.d"

    umount -lf "${ROOTFS_DIR}/dev" || true
    umount -lf "${ROOTFS_DIR}/proc" || true
    umount -lf "${ROOTFS_DIR}/sys" || true
else
    echo "==> Building Debian ${DEBIAN_SUITE} (${DOCKER_PLATFORM}) developer rootfs via docker"
    cat > "${TMP_WORK}/Dockerfile" <<EOF
FROM debian:${DEBIAN_SUITE}-slim
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \\
    && apt-get install -y --no-install-recommends ${STANDARD_DEV_APT_PACKAGES[*]} \\
    && mkdir -p /etc/apt/keyrings \\
    && curl -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key \\
       | gpg --dearmor -o /etc/apt/keyrings/nodesource.gpg \\
    && echo "deb [signed-by=/etc/apt/keyrings/nodesource.gpg] https://deb.nodesource.com/node_${NODE_MAJOR}.x nodistro main" \\
       > /etc/apt/sources.list.d/nodesource.list \\
    && apt-get update \\
    && apt-get install -y --no-install-recommends nodejs \\
    && npm install -g pnpm@10 \\
    && curl -fsSL https://bun.sh/install | BUN_INSTALL=/usr/local bash \\
    && curl -fsSL https://sh.rustup.rs | RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/usr/local/cargo \\
       sh -s -- -y \\
       --default-toolchain stable --profile minimal --component rustfmt,clippy --no-modify-path \\
    && chmod -R a+rX /usr/local/rustup /usr/local/cargo \\
    && test -x /usr/local/bin/bun \\
    && test -x /usr/local/cargo/bin/cargo \\
    && test -x /usr/local/cargo/bin/rustc \\
    && test -x /usr/local/cargo/bin/cargo-fmt \\
    && test -x /usr/local/cargo/bin/cargo-clippy \\
    && command -v pnpm >/dev/null \\
    && command -v fio >/dev/null \\
    && command -v dockerd >/dev/null \\
    && command -v docker >/dev/null \\
    && command -v containerd >/dev/null \\
    && command -v runc >/dev/null \\
    && command -v fuse-overlayfs >/dev/null \\
    && command -v fusermount3 >/dev/null \\
    && apt-get clean \\
    && rm -rf /var/lib/apt/lists/* /tmp/* /var/tmp/* /root/.npm /root/.cache /root/.bun /usr/local/share/.cache /usr/local/cargo/registry /usr/local/cargo/git
EOF
    IMAGE_TAG="mabox-dev-rootfs-tmp:$$"
    docker build --platform "$DOCKER_PLATFORM" -t "$IMAGE_TAG" "$TMP_WORK"
    CONTAINER_ID="$(docker create --platform "$DOCKER_PLATFORM" "$IMAGE_TAG" /bin/true)"
    docker export "$CONTAINER_ID" | tar -C "$ROOTFS_DIR" -xf -
    docker rm -f "$CONTAINER_ID" >/dev/null
    docker rmi -f "$IMAGE_TAG" >/dev/null || true
fi

# Expose Rust toolchain wrappers on /usr/local/bin so non-interactive `/bin/sh -c`
# invocations find `cargo`/`rustc`/`rustfmt`/`cargo-fmt`/`cargo-clippy` without sourcing profile scripts.
mkdir -p "${ROOTFS_DIR}/usr/local/bin"
for tool in cargo rustc rustfmt cargo-fmt cargo-clippy clippy-driver rustup; do
    cat > "${ROOTFS_DIR}/usr/local/bin/${tool}" <<WRAP
#!/bin/sh
export RUSTUP_HOME="\${RUSTUP_HOME:-/usr/local/rustup}"
exec /usr/local/cargo/bin/${tool} "\$@"
WRAP
    chmod 0755 "${ROOTFS_DIR}/usr/local/bin/${tool}"
done

# Inject static mabox-guest-agent as PID 1 (`/sbin/mabox-init`) and prepare mount points.
mkdir -p \
    "${ROOTFS_DIR}/sbin" "${ROOTFS_DIR}/workspace" "${ROOTFS_DIR}/proc" \
    "${ROOTFS_DIR}/sys" "${ROOTFS_DIR}/sys/fs/cgroup" "${ROOTFS_DIR}/dev" \
    "${ROOTFS_DIR}/dev/pts" "${ROOTFS_DIR}/run" "${ROOTFS_DIR}/tmp" \
    "${ROOTFS_DIR}/lib/modules" "${ROOTFS_DIR}/etc/modules-load.d"
chmod 1777 "${ROOTFS_DIR}/tmp"
cp "${TMP_WORK}/mabox-guest-agent" "${ROOTFS_DIR}/sbin/mabox-init"
chmod 0755 "${ROOTFS_DIR}/sbin/mabox-init"
ln -sf /sbin/mabox-init "${ROOTFS_DIR}/sbin/init"
printf 'nameserver 1.1.1.1\nnameserver 8.8.8.8\n' > "${ROOTFS_DIR}/etc/resolv.conf"
{
    echo "# Minimal container runtime kernel modules required by dockerd / containerd / runc"
    for mod in "${CONTAINER_RUNTIME_KERNEL_MODULES[@]}"; do
        echo "$mod"
    done
} > "${ROOTFS_DIR}/etc/modules-load.d/mabox-containers.conf"

# Optionally stage minimal container runtime kernel modules + transitive deps
# from a Debian/Linux /lib/modules/<kver> tree cleanly and idempotently.
if [[ -n "$KERNEL_MODULES_DIR" ]]; then
    if [[ ! -d "$KERNEL_MODULES_DIR" ]] || [[ ! -f "${KERNEL_MODULES_DIR}/modules.dep" ]]; then
        echo "error: --kernel-modules-dir must contain modules.dep: ${KERNEL_MODULES_DIR}" >&2
        exit 1
    fi
    KERNEL_MODULES_CSV="$(IFS=,; echo "${CONTAINER_RUNTIME_KERNEL_MODULES[*]}")"
    python3 - "$KERNEL_MODULES_DIR" "${ROOTFS_DIR}/lib/modules" "$KERNEL_MODULES_CSV" <<'PY'
import os
import shutil
import sys

src_dir, dst_modules_root, wanted_csv = sys.argv[1:4]
wanted = [m for m in wanted_csv.split(",") if m]
kver = os.path.basename(os.path.normpath(src_dir))
dst_dir = os.path.join(dst_modules_root, kver)
os.makedirs(dst_dir, exist_ok=True)

deps_map = {}
by_name = {}
with open(os.path.join(src_dir, "modules.dep"), "r", encoding="utf-8", errors="replace") as fh:
    for raw_line in fh:
        line = raw_line.strip()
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

order = []
visited = set()
def visit(rel: str) -> None:
    if rel in visited:
        return
    visited.add(rel)
    for parent in reversed(deps_map.get(rel, [])):
        visit(parent)
    order.append(rel)

for name in wanted:
    rel = by_name.get(name) or by_name.get(name.replace("-", "_"))
    if rel:
        visit(rel)

staged = set()
for rel in order:
    src_mod = os.path.join(src_dir, rel)
    if not os.path.isfile(src_mod):
        continue
    dst_mod = os.path.join(dst_dir, rel)
    os.makedirs(os.path.dirname(dst_mod), exist_ok=True)
    shutil.copy2(src_mod, dst_mod)
    staged.add(rel)

dep_lines = []
for rel in sorted(staged):
    reqs = [r for r in deps_map.get(rel, []) if r in staged]
    dep_lines.append(f"{rel}: {' '.join(reqs)}".rstrip())
with open(os.path.join(dst_dir, "modules.dep"), "w", encoding="utf-8") as fh:
    fh.write("\n".join(dep_lines) + ("\n" if dep_lines else ""))

for meta in ("modules.builtin", "modules.order", "modules.alias"):
    src_meta = os.path.join(src_dir, meta)
    if os.path.isfile(src_meta):
        shutil.copy2(src_meta, os.path.join(dst_dir, meta))
print(f"==> Staged {len(staged)} container runtime kernel modules into /lib/modules/{kver}")
PY
fi
print_manifest_json > "${ROOTFS_DIR}/etc/mabox-rootfs-manifest.json"

# Anti-gaming hygiene verification: refuse to pack if any benchmark repo or cached packages leaked in.
if [[ -d "${ROOTFS_DIR}/workspace/node_modules" ]] \
    || [[ -d "${ROOTFS_DIR}/root/.npm" ]] \
    || [[ -d "${ROOTFS_DIR}/root/.bun" ]] \
    || [[ -d "${ROOTFS_DIR}/usr/local/cargo/registry" ]] \
    || [[ -d "${ROOTFS_DIR}/usr/local/cargo/git" ]]; then
    echo "error: anti-gaming check failed: unexpected pre-cached packages in rootfs" >&2
    exit 1
fi

echo "==> Packing ext4 image (${ROOTFS_SIZE_MIB} MiB) -> ${OUTPUT_ROOTFS}"
mkdir -p "$(dirname "$OUTPUT_ROOTFS")"
TMP_IMG="${OUTPUT_ROOTFS}.tmp.$$"
rm -f "$TMP_IMG"
truncate -s "${ROOTFS_SIZE_MIB}M" "$TMP_IMG"
if command -v mke2fs >/dev/null 2>&1; then
    mke2fs -q -t ext4 -E lazy_itable_init=1,lazy_journal_init=1 -d "$ROOTFS_DIR" -L mabox-dev -F "$TMP_IMG"
else
    mkfs.ext4 -q -E lazy_itable_init=1,lazy_journal_init=1 -d "$ROOTFS_DIR" -L mabox-dev -F "$TMP_IMG"
fi
mv -f "$TMP_IMG" "$OUTPUT_ROOTFS"
echo "==> Done: ${OUTPUT_ROOTFS} ($(du -h "$OUTPUT_ROOTFS" | awk '{print $1}'))"
