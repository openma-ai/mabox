#!/usr/bin/env bash
#
# Build a Firecracker guest `vmlinux` from Firecracker's own CI microVM kernel
# config plus the container-runtime options that config omits.
#
# Why: the stock Firecracker CI kernel (`vmlinux-6.1.x`) ships without
# netfilter/nftables, FUSE and TUN. Inside a sandbox that means `dockerd` fails
# at bring-up (`iptables: Failed to initialize nft: Protocol not supported`),
# Docker port publishing / MASQUERADE / embedded DNS cannot work, and
# `fuse-overlayfs`, rootless containers and VPN/tun tooling are unavailable.
#
# Everything is built in (`=y`): no module loading at boot, no initramfs, and
# no change to the snapshot/restore boot path. The script fails closed if any
# requested option does not survive `make olddefconfig`.
#
# Usage:
#   scripts/build-firecracker-kernel.sh [--version 6.1.155] [--arch x86_64|aarch64]
#                                       [--out <dir>] [--jobs N] [--print-options]

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUNTIME_DEPS_FILE="${ROOT_DIR}/runtime-deps.toml"

read_runtime_dep() {
    local section="$1" key="$2" default_val="$3"
    if [[ ! -f "$RUNTIME_DEPS_FILE" ]]; then
        printf '%s' "$default_val"
        return
    fi
    local val
    val="$(awk -v sec="[$section]" -v k="$key" '
        $0 ~ /^[[:space:]]*#/ || $0 ~ /^[[:space:]]*$/ { next }
        $0 ~ /^[[:space:]]*\[.*\][[:space:]]*$/ { in_sec = ($0 == sec); next }
        in_sec {
            split($0, a, "=")
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", a[1])
            if (a[1] == k) {
                sub(/^[^=]*=/, "", $0)
                gsub(/^[[:space:]]*"|"[[:space:]]*$/, "", $0)
                print $0
                exit
            }
        }
    ' "$RUNTIME_DEPS_FILE")"
    printf '%s' "${val:-$default_val}"
}

DEFAULT_KERNEL_VERSION="$(read_runtime_dep guest_kernel version 6.1.155)"
DEFAULT_FC_CONFIG_REF="$(read_runtime_dep guest_kernel firecracker_config_ref v1.18.0)"

KERNEL_VERSION="${MABOX_KERNEL_VERSION:-${DEFAULT_KERNEL_VERSION}}"
TARGET_ARCH="${MABOX_TARGET_ARCH:-$(uname -m)}"
# HOME may be unset under service managers / remote exec agents (set -u).
USER_HOME="${HOME:-$( (getent passwd "$(id -u)" 2>/dev/null || true) | cut -d: -f6)}"
OUT_DIR="${MABOX_KERNEL_OUT_DIR:-${USER_HOME:-/tmp}/.mabox/artifacts}"
JOBS="${MABOX_KERNEL_JOBS:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)}"
FIRECRACKER_CONFIG_REF="${MABOX_FIRECRACKER_CONFIG_REF:-${DEFAULT_FC_CONFIG_REF}}"
PRINT_OPTIONS=0

# Required mabox microVM + container runtime options:
# - virtio-rng (#104), virtio-pmem + DAX, virtio-balloon (#224/#238), FUSE/virtiofs (#143)
# - DAMON physical-address reclaim for opt-in/profile-scoped guest cold file-backed
#   page-cache reclamation (paired with virtio-balloon free_page_reporting)
# - dockerd / containerd / runc / podman, bridge NAT/MASQUERADE/conntrack, overlayfs, tun.
CONTAINER_KERNEL_OPTIONS=(
    HW_RANDOM_VIRTIO VIRTIO_PMEM BLK_DEV_PMEM FS_DAX VIRTIO_BALLOON VIRTIO_FS
    DAMON DAMON_PADDR DAMON_SYSFS DAMON_RECLAIM
    NAMESPACES NET_NS PID_NS IPC_NS UTS_NS USER_NS CGROUPS CGROUP_BPF BPF_SYSCALL
    POSIX_MQUEUE KEYS SECCOMP OVERLAY_FS FUSE_FS TUN VETH BRIDGE BRIDGE_NETFILTER
    VXLAN MACVLAN IPVLAN DUMMY
    NETFILTER NETFILTER_ADVANCED NETFILTER_NETLINK NF_CONNTRACK NF_NAT
    NF_TABLES NF_TABLES_INET NF_TABLES_IPV4 NF_TABLES_IPV6
    NFT_CT NFT_NAT NFT_MASQ NFT_REDIR NFT_COMPAT NFT_REJECT
    NETFILTER_XTABLES NETFILTER_XT_NAT NETFILTER_XT_MARK
    NETFILTER_XT_MATCH_ADDRTYPE NETFILTER_XT_MATCH_CONNTRACK
    NETFILTER_XT_MATCH_COMMENT NETFILTER_XT_MATCH_MULTIPORT
    NETFILTER_XT_TARGET_MASQUERADE NETFILTER_XT_TARGET_REDIRECT
    IP_NF_IPTABLES IP_NF_FILTER IP_NF_NAT IP_NF_MANGLE IP_NF_RAW
    IP_NF_TARGET_MASQUERADE IP_NF_TARGET_REDIRECT IP_NF_TARGET_REJECT
    IP6_NF_IPTABLES IP6_NF_FILTER IP6_NF_NAT IP6_NF_MANGLE IP6_NF_RAW
    IP6_NF_TARGET_MASQUERADE
)

usage() {
    sed -n '2,19p' "$0" | sed 's/^# \{0,1\}//'
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --version) KERNEL_VERSION="${2:?--version requires a value}"; shift 2 ;;
        --arch) TARGET_ARCH="${2:?--arch requires a value}"; shift 2 ;;
        --out) OUT_DIR="${2:?--out requires a path}"; shift 2 ;;
        --jobs) JOBS="${2:?--jobs requires a value}"; shift 2 ;;
        --print-options) PRINT_OPTIONS=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "error: unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

if (( PRINT_OPTIONS == 1 )); then
    printf '%s\n' "${CONTAINER_KERNEL_OPTIONS[@]}"
    exit 0
fi

case "$TARGET_ARCH" in
    x86_64|amd64) FC_ARCH="x86_64"; MAKE_ARCH="x86_64"; IMAGE_PATH="vmlinux" ;;
    aarch64|arm64) FC_ARCH="aarch64"; MAKE_ARCH="arm64"; IMAGE_PATH="arch/arm64/boot/Image" ;;
    *) echo "error: unsupported architecture: $TARGET_ARCH" >&2; exit 2 ;;
esac

KERNEL_SERIES="$(echo "$KERNEL_VERSION" | cut -d. -f1-2)"
KERNEL_MAJOR="$(echo "$KERNEL_VERSION" | cut -d. -f1)"
FC_CONFIG_URL="https://raw.githubusercontent.com/firecracker-microvm/firecracker/${FIRECRACKER_CONFIG_REF}/resources/guest_configs/microvm-kernel-ci-${FC_ARCH}-${KERNEL_SERIES}.config"
KERNEL_URL="https://cdn.kernel.org/pub/linux/kernel/v${KERNEL_MAJOR}.x/linux-${KERNEL_VERSION}.tar.xz"

for cmd in curl tar make gcc flex bison bc perl; do
    command -v "$cmd" >/dev/null 2>&1 || { echo "error: required tool '$cmd' not found" >&2; exit 1; }
done

WORK="$(mktemp -d "${TMPDIR:-/tmp}/mabox-fc-kernel.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

echo "==> Fetching Linux ${KERNEL_VERSION} and Firecracker ${FC_ARCH} ${KERNEL_SERIES} CI config"
curl -fsSL "$KERNEL_URL" | tar -xJ -C "$WORK"
SRC="${WORK}/linux-${KERNEL_VERSION}"
curl -fsSL "$FC_CONFIG_URL" -o "${SRC}/.config"

echo "==> Enabling ${#CONTAINER_KERNEL_OPTIONS[@]} container runtime options (=y)"
for opt in "${CONTAINER_KERNEL_OPTIONS[@]}"; do
    "${SRC}/scripts/config" --file "${SRC}/.config" --enable "$opt"
done
make -C "$SRC" ARCH="$MAKE_ARCH" olddefconfig >/dev/null

missing=()
for opt in "${CONTAINER_KERNEL_OPTIONS[@]}"; do
    grep -qx "CONFIG_${opt}=y" "${SRC}/.config" || missing+=("$opt")
done
if (( ${#missing[@]} > 0 )); then
    echo "error: options rejected by olddefconfig (dependency not met): ${missing[*]}" >&2
    exit 1
fi

echo "==> Building ${IMAGE_PATH} with ${JOBS} jobs"
make -C "$SRC" ARCH="$MAKE_ARCH" -j"$JOBS" "$( [[ "$MAKE_ARCH" == "x86_64" ]] && echo vmlinux || echo Image )" >/dev/null

mkdir -p "$OUT_DIR"
install -m 0644 "${SRC}/${IMAGE_PATH}" "${OUT_DIR}/vmlinux.tmp"
mv -f "${OUT_DIR}/vmlinux.tmp" "${OUT_DIR}/vmlinux"
install -m 0644 "${SRC}/.config" "${OUT_DIR}/vmlinux.config"
cat >"${OUT_DIR}/vmlinux.manifest.json" <<EOF
{
  "schema": "mabox-firecracker-kernel-v1",
  "kernel_version": "${KERNEL_VERSION}",
  "arch": "${FC_ARCH}",
  "base_config": "${FC_CONFIG_URL}",
  "container_options": [$(printf '"%s",' "${CONTAINER_KERNEL_OPTIONS[@]}" | sed 's/,$//')]
}
EOF
echo "==> Done: ${OUT_DIR}/vmlinux ($(du -h "${OUT_DIR}/vmlinux" | awk '{print $1}'))"
