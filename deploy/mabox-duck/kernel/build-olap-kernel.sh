#!/usr/bin/env bash
# Reproducible builder for `mabox-duck` minimal Firecracker x86_64 OLAP kernel (`vmlinux-olap`).
#
# Uses `make KCONFIG_ALLCONFIG=duck-olap-6.12.config allnoconfig` (fail-closed whitelist)
# so only explicitly required Firecracker virtio, ext4/FUSE, THP, and vsock subsystems
# are compiled in. Produces an uncompressed ELF `vmlinux` ready for `MABOX_KERNEL_IMAGE`.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KERNEL_VERSION="${MABOX_OLAP_KERNEL_VERSION:-6.12.19}"
KERNEL_MAJOR="${KERNEL_VERSION%%.*}"
CONFIG_FRAGMENT="${MABOX_OLAP_KERNEL_CONFIG:-${SCRIPT_DIR}/duck-olap-6.12.config}"
WORK_DIR="${MABOX_OLAP_KERNEL_WORKDIR:-/var/tmp/mabox-olap-kernel-build}"
OUT_PATH="${1:-${WORK_DIR}/vmlinux-olap-${KERNEL_VERSION}}"
JOBS="${MABOX_KERNEL_BUILD_JOBS:-$(nproc 2>/dev/null || echo 4)}"

if [[ "$(uname -s)" != "Linux" || "$(uname -m)" != "x86_64" ]]; then
    echo "error: build-olap-kernel.sh must run on Linux x86_64 (found $(uname -s)/$(uname -m))" >&2
    exit 1
fi

for tool in make gcc flex bison bc curl tar sha256sum; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "error: missing required kernel build tool '$tool'" >&2
        exit 1
    fi
done

mkdir -p "$WORK_DIR"
TARBALL="${WORK_DIR}/linux-${KERNEL_VERSION}.tar.xz"
SRC_DIR="${WORK_DIR}/linux-${KERNEL_VERSION}"

if [[ ! -s "$TARBALL" ]]; then
    URL="https://cdn.kernel.org/pub/linux/kernel/v${KERNEL_MAJOR}.x/linux-${KERNEL_VERSION}.tar.xz"
    echo "==> Downloading Linux ${KERNEL_VERSION} from ${URL}..."
    curl -fSL --retry 3 -o "${TARBALL}.tmp" "$URL"
    mv "${TARBALL}.tmp" "$TARBALL"
fi

if [[ ! -d "$SRC_DIR" ]]; then
    echo "==> Extracting ${TARBALL}..."
    tar -xf "$TARBALL" -C "$WORK_DIR"
fi

cd "$SRC_DIR"
echo "==> Generating fail-closed whitelist .config via allnoconfig..."
cp "$CONFIG_FRAGMENT" .olap_allconfig
make ARCH=x86_64 KCONFIG_ALLCONFIG=.olap_allconfig allnoconfig >/dev/null

# Verify critical security & OLAP invariants in resolved .config before compiling.
INVARIANT_FAILS=0
verify_disabled() {
    local sym="$1"
    if grep -q "^${sym}=y" .config || grep -q "^${sym}=m" .config; then
        echo "error: security/trim invariant violated: ${sym} must NOT be enabled" >&2
        INVARIANT_FAILS=$((INVARIANT_FAILS + 1))
    fi
}

verify_enabled() {
    local sym="$1"
    if ! grep -q "^${sym}=y" .config; then
        echo "error: OLAP kernel invariant violated: ${sym} must be enabled (=y)" >&2
        INVARIANT_FAILS=$((INVARIANT_FAILS + 1))
    fi
}

verify_disabled CONFIG_MODULES
verify_disabled CONFIG_BPF_SYSCALL
verify_disabled CONFIG_IO_URING
verify_disabled CONFIG_USER_NS
verify_disabled CONFIG_NETFILTER
verify_disabled CONFIG_IPV6
verify_disabled CONFIG_USB_SUPPORT
verify_disabled CONFIG_DRM
verify_disabled CONFIG_SOUND

verify_enabled CONFIG_ACPI
verify_enabled CONFIG_PCI
verify_enabled CONFIG_PNPACPI
verify_enabled CONFIG_SERIAL_8250_PNP
verify_enabled CONFIG_BLK_MQ_VIRTIO
verify_enabled CONFIG_TRANSPARENT_HUGEPAGE
verify_enabled CONFIG_VIRTIO_BLK
verify_enabled CONFIG_VIRTIO_PMEM
verify_enabled CONFIG_BLK_DEV_PMEM
verify_enabled CONFIG_FS_DAX
verify_enabled CONFIG_FS_DAX_PMD
verify_enabled CONFIG_VIRTIO_MMIO
verify_enabled CONFIG_VIRTIO_VSOCKETS
verify_enabled CONFIG_EXT4_FS
verify_enabled CONFIG_FUSE_FS
verify_enabled CONFIG_SECCOMP_FILTER
verify_enabled CONFIG_PREEMPT_NONE
verify_enabled CONFIG_FUTEX
verify_enabled CONFIG_POSIX_TIMERS
verify_enabled CONFIG_EPOLL

if [[ "$INVARIANT_FAILS" -gt 0 ]]; then
    echo "error: ${INVARIANT_FAILS} kernel config invariant(s) failed" >&2
    exit 1
fi

ENABLED_COUNT="$(grep -c '=y$' .config || true)"
echo "==> Resolved whitelist .config verified (${ENABLED_COUNT} symbols =y, 0 modules)."
echo "==> Compiling uncompressed vmlinux with -j${JOBS}..."
START_TS="$(date +%s)"
make ARCH=x86_64 -j"$JOBS" vmlinux >/dev/null
END_TS="$(date +%s)"

mkdir -p "$(dirname "$OUT_PATH")"
cp -f vmlinux "$OUT_PATH"
cp -f .config "${OUT_PATH}.config"
SIZE_BYTES="$(stat -c%s "$OUT_PATH")"
SIZE_MIB="$(awk -v b="$SIZE_BYTES" 'BEGIN { printf "%.2f", b / (1024*1024) }')"
SHA256="$(sha256sum "$OUT_PATH" | awk '{print $1}')"

echo "==> Built ${OUT_PATH}"
echo "    build_seconds:   $((END_TS - START_TS))s"
echo "    size_bytes:      ${SIZE_BYTES} (${SIZE_MIB} MiB)"
echo "    enabled_symbols: ${ENABLED_COUNT}"
echo "    sha256:          ${SHA256}"
