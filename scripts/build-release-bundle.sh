#!/usr/bin/env bash
#
# Build a unified, self-contained Linux production release bundle for mabox:
#   mabox-bundle-<tag>-linux-<arch>.tar.gz (+ .sha256 + bundle-manifest.json)
#
# Contents:
#   bin/         All production Rust binaries (mabox, mabox-node-agent,
#                mabox-control-server, mabox-autoscaler, mabox-edge-proxy,
#                mabox-daemon, mabox-dcs, mabox-ublk-daemon, mabox-vm-shim,
#                mabox-node-supervisor, static musl mabox-guest-agent & mabox-pause)
#   artifacts/   SHA-256 verified pinned Firecracker & static crun binaries (runtime-deps.toml),
#                pinned Firecracker guest kernel `vmlinux` (with virtio-rng,
#                virtio-pmem/DAX, virtio-balloon, FUSE/virtiofs, nftables),
#                ext4 `rootfs.ext4` (containing matching static mabox-guest-agent),
#                and `initramfs.img`
#   runtime-deps.toml
#   bundle-manifest.json
#
# Usage:
#   scripts/build-release-bundle.sh [--tag v0.2.0] [--out dist]
#                                   [--prebuilt-kernel /path/to/vmlinux]
#                                   [--max-glibc 2.35]
#                                   [--skip-guest-artifacts]

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUNTIME_DEPS_FILE="${ROOT_DIR}/runtime-deps.toml"
[[ -f "$RUNTIME_DEPS_FILE" ]] || { echo "error: missing ${RUNTIME_DEPS_FILE}" >&2; exit 1; }

read_runtime_dep() {
    local section="$1" key="$2"
    awk -v sec="[$section]" -v k="$key" '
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
    ' "$RUNTIME_DEPS_FILE"
}

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    else
        shasum -a 256 "$1" | awk '{print $1}'
    fi
}

TAG="$(git -C "$ROOT_DIR" describe --tags --always 2>/dev/null || echo dev)"
OUT_DIR="${ROOT_DIR}/dist"
PREBUILT_KERNEL=""
MAX_GLIBC=""
SKIP_GUEST_ARTIFACTS=0
HOST_ARCH="$(uname -m)"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --tag) TAG="${2:?--tag requires a value}"; shift 2 ;;
        --out) OUT_DIR="${2:?--out requires a value}"; shift 2 ;;
        --prebuilt-kernel) PREBUILT_KERNEL="${2:?--prebuilt-kernel requires a path}"; shift 2 ;;
        --max-glibc) MAX_GLIBC="${2:?--max-glibc requires a value}"; shift 2 ;;
        --skip-guest-artifacts) SKIP_GUEST_ARTIFACTS=1; shift ;;
        -h|--help)
            sed -n '2,25p' "$0"
            exit 0
            ;;
        *)
            echo "error: unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

case "$HOST_ARCH" in
    x86_64|amd64)
        BUNDLE_ARCH="x86_64"
        CRUN_ARCH="amd64"
        RUST_TARGET="x86_64-unknown-linux-gnu"
        MUSL_TARGET="x86_64-unknown-linux-musl"
        FC_SHA256="$(read_runtime_dep firecracker sha256_x86_64)"
        CRUN_SHA256="$(read_runtime_dep crun sha256_x86_64)"
        ;;
    aarch64|arm64)
        BUNDLE_ARCH="aarch64"
        CRUN_ARCH="arm64"
        RUST_TARGET="aarch64-unknown-linux-gnu"
        MUSL_TARGET="aarch64-unknown-linux-musl"
        FC_SHA256="$(read_runtime_dep firecracker sha256_aarch64)"
        CRUN_SHA256="$(read_runtime_dep crun sha256_aarch64)"
        ;;
    *)
        echo "error: unsupported Linux architecture: ${HOST_ARCH}" >&2
        exit 2
        ;;
esac

FC_VERSION="$(read_runtime_dep firecracker version)"
FC_MIN_FULL="$(read_runtime_dep firecracker min_full_feature)"
GVISOR_VERSION="$(read_runtime_dep gvisor version)"
CRUN_VERSION="$(read_runtime_dep crun version)"
GUEST_KERNEL_VERSION="$(read_runtime_dep guest_kernel version)"
GUEST_KERNEL_CONFIG_REF="$(read_runtime_dep guest_kernel firecracker_config_ref)"
HOST_KERNEL_MIN="$(read_runtime_dep host_kernel min_supported)"
HOST_KERNEL_FULL="$(read_runtime_dep host_kernel min_full_feature)"
HOST_KERNEL_REC="$(read_runtime_dep host_kernel recommended)"

[[ -n "$FC_VERSION" && -n "$FC_SHA256" ]] || {
    echo "error: firecracker version/sha256 missing in ${RUNTIME_DEPS_FILE}" >&2
    exit 1
}
[[ -n "$CRUN_VERSION" && -n "$CRUN_SHA256" ]] || {
    echo "error: crun version/sha256 missing in ${RUNTIME_DEPS_FILE}" >&2
    exit 1
}

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
STAGE="${WORK}/mabox-bundle-${TAG}-linux-${BUNDLE_ARCH}"
mkdir -p "${STAGE}/bin" "${STAGE}/artifacts" "$OUT_DIR"

echo "==> [1/4] Building production mabox binaries (${RUST_TARGET})"
(
    cd "$ROOT_DIR"
    cargo build --release --locked --target "${RUST_TARGET}" \
        -p mabox-cli --bin mabox \
        -p mabox-node --bin mabox-node-agent \
        -p mabox-control --bin mabox-control-server --bin mabox-autoscaler \
        -p mabox-proxy --bin mabox-edge-proxy \
        -p mabox-daemon --bin mabox-daemon \
        -p mabox-dcs --bin mabox-dcs \
        -p mabox-ublk --bin mabox-ublk-daemon \
        -p mabox-vm-shim --bin mabox-vm-shim --bin mabox-node-supervisor
    cargo build --release --locked --target "${MUSL_TARGET}" \
        -p mabox-pause --bin mabox-pause
)

BIN_NAMES=(
    mabox
    mabox-node-agent
    mabox-control-server
    mabox-autoscaler
    mabox-edge-proxy
    mabox-daemon
    mabox-dcs
    mabox-ublk-daemon
    mabox-vm-shim
    mabox-node-supervisor
)

TARGET_RELEASE_DIR="${ROOT_DIR}/target/${RUST_TARGET}/release"
STAGED_GNU_BINS=()
for bin in "${BIN_NAMES[@]}"; do
    install -m 0755 "${TARGET_RELEASE_DIR}/${bin}" "${STAGE}/bin/${bin}"
    STAGED_GNU_BINS+=("${STAGE}/bin/${bin}")
done
install -m 0755 "${ROOT_DIR}/target/${MUSL_TARGET}/release/mabox-pause" "${STAGE}/bin/mabox-pause"

if [[ -n "$MAX_GLIBC" ]]; then
    echo "==> Verifying Linux glibc <= ${MAX_GLIBC} compatibility"
    "${ROOT_DIR}/scripts/check-glibc-compat.sh" "$MAX_GLIBC" "${STAGED_GNU_BINS[@]}" "${STAGE}/bin/mabox-pause"
fi

echo "==> [2/4] Fetching & verifying pinned Firecracker v${FC_VERSION} (${BUNDLE_ARCH})"
FC_TGZ="${WORK}/firecracker-v${FC_VERSION}-${BUNDLE_ARCH}.tgz"
FC_URL="https://github.com/firecracker-microvm/firecracker/releases/download/v${FC_VERSION}/firecracker-v${FC_VERSION}-${BUNDLE_ARCH}.tgz"
curl -fsSL "$FC_URL" -o "$FC_TGZ"
ACTUAL_FC_SHA="$(sha256_of "$FC_TGZ")"
if [[ "$ACTUAL_FC_SHA" != "$FC_SHA256" ]]; then
    echo "error: Firecracker SHA-256 mismatch: expected ${FC_SHA256}, got ${ACTUAL_FC_SHA}" >&2
    exit 1
fi
tar -xzf "$FC_TGZ" -C "$WORK"
install -m 0755 \
    "${WORK}/release-v${FC_VERSION}-${BUNDLE_ARCH}/firecracker-v${FC_VERSION}-${BUNDLE_ARCH}" \
    "${STAGE}/artifacts/firecracker"

echo "==> [2b/4] Fetching & verifying pinned static crun v${CRUN_VERSION} (${CRUN_ARCH})"
CRUN_BIN="${WORK}/crun-${CRUN_VERSION}-linux-${CRUN_ARCH}"
CRUN_URL="https://github.com/containers/crun/releases/download/${CRUN_VERSION}/crun-${CRUN_VERSION}-linux-${CRUN_ARCH}"
curl -fsSL "$CRUN_URL" -o "$CRUN_BIN"
ACTUAL_CRUN_SHA="$(sha256_of "$CRUN_BIN")"
if [[ "$ACTUAL_CRUN_SHA" != "$CRUN_SHA256" ]]; then
    echo "error: crun SHA-256 mismatch: expected ${CRUN_SHA256}, got ${ACTUAL_CRUN_SHA}" >&2
    exit 1
fi
install -m 0755 "$CRUN_BIN" "${STAGE}/artifacts/crun"

if (( SKIP_GUEST_ARTIFACTS == 0 )); then
    echo "==> [3/4] Building static musl mabox-guest-agent, rootfs.ext4, and Firecracker vmlinux (${GUEST_KERNEL_VERSION})"
    GUEST_STAGE="${WORK}/guest-local"
    MABOX_ARTIFACTS_DIR="$GUEST_STAGE" MABOX_FORCE_REBUILD=1 \
        "${ROOT_DIR}/scripts/build-local-vm-artifacts.sh"
    install -m 0644 "${GUEST_STAGE}/rootfs.ext4" "${STAGE}/artifacts/rootfs.ext4"
    install -m 0644 "${GUEST_STAGE}/initramfs.img" "${STAGE}/artifacts/initramfs.img"
    if [[ -x "${ROOT_DIR}/target/${MUSL_TARGET}/release/mabox-guest-agent" ]]; then
        install -m 0755 "${ROOT_DIR}/target/${MUSL_TARGET}/release/mabox-guest-agent" \
            "${STAGE}/bin/mabox-guest-agent"
    fi

    if [[ -n "$PREBUILT_KERNEL" ]]; then
        install -m 0644 "$PREBUILT_KERNEL" "${STAGE}/artifacts/vmlinux"
    else
        KERNEL_OUT="${WORK}/fc-kernel"
        "${ROOT_DIR}/scripts/build-firecracker-kernel.sh" \
            --version "$GUEST_KERNEL_VERSION" \
            --arch "$BUNDLE_ARCH" \
            --out "$KERNEL_OUT"
        if [[ "$BUNDLE_ARCH" == "x86_64" ]]; then
            install -m 0644 "${KERNEL_OUT}/vmlinux" "${STAGE}/artifacts/vmlinux"
        else
            install -m 0644 "${KERNEL_OUT}/Image" "${STAGE}/artifacts/vmlinux"
        fi
    fi
else
    echo "==> [3/4] Skipping guest kernel/rootfs build (--skip-guest-artifacts)"
fi

echo "==> [4/4] Writing runtime-deps.toml, bundle-manifest.json, and release tarball"
cp "$RUNTIME_DEPS_FILE" "${STAGE}/runtime-deps.toml"
cp "${ROOT_DIR}/README.md" "${ROOT_DIR}/LICENSE" "${STAGE}/"

GIT_SHA="$(git -C "$ROOT_DIR" rev-parse HEAD 2>/dev/null || echo unknown)"
BUILT_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

python3 - "$STAGE" "$TAG" "$BUNDLE_ARCH" "$GIT_SHA" "$BUILT_AT" \
    "$FC_VERSION" "$FC_MIN_FULL" "$CRUN_VERSION" "$GUEST_KERNEL_VERSION" "$GUEST_KERNEL_CONFIG_REF" \
    "$HOST_KERNEL_MIN" "$HOST_KERNEL_FULL" "$HOST_KERNEL_REC" "$GVISOR_VERSION" "$MAX_GLIBC" <<'PY'
import hashlib, json, os, sys
(
    stage, tag, arch, git_sha, built_at,
    fc_ver, fc_min_full, crun_ver, gk_ver, gk_ref,
    hk_min, hk_full, hk_rec, gvisor_ver, max_glibc
) = sys.argv[1:16]

files = {}
for sub in ("bin", "artifacts"):
    d = os.path.join(stage, sub)
    if not os.path.isdir(d):
        continue
    for name in sorted(os.listdir(d)):
        p = os.path.join(d, name)
        if not os.path.isfile(p):
            continue
        h = hashlib.sha256()
        with open(p, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
        files[f"{sub}/{name}"] = {
            "size_bytes": os.path.getsize(p),
            "sha256": h.hexdigest(),
        }

manifest = {
    "schema": "mabox-release-bundle-v1",
    "tag": tag,
    "arch": arch,
    "git_sha": git_sha,
    "built_at_utc": built_at,
    "baselines": {
        "firecracker_version": fc_ver,
        "firecracker_min_full_feature": fc_min_full,
        "crun_version": crun_ver,
        "guest_kernel_version": gk_ver,
        "guest_kernel_config_ref": gk_ref,
        "host_kernel_min_supported": hk_min,
        "host_kernel_min_full_feature": hk_full,
        "host_kernel_recommended": hk_rec,
        "gvisor_version": gvisor_ver,
        "max_glibc_version": max_glibc or None,
    },
    "files": files,
}
with open(os.path.join(stage, "bundle-manifest.json"), "w", encoding="utf-8") as f:
    json.dump(manifest, f, indent=2)
    f.write("\n")
PY

ARCHIVE="mabox-bundle-${TAG}-linux-${BUNDLE_ARCH}.tar.gz"
tar -C "$STAGE" -czf "${OUT_DIR}/${ARCHIVE}" .
(
    cd "$OUT_DIR"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$ARCHIVE" > "${ARCHIVE}.sha256"
    else
        shasum -a 256 "$ARCHIVE" > "${ARCHIVE}.sha256"
    fi
)
cp "${STAGE}/bundle-manifest.json" "${OUT_DIR}/bundle-manifest-linux-${BUNDLE_ARCH}.json"
echo "==> Done: ${OUT_DIR}/${ARCHIVE}"
cat "${OUT_DIR}/${ARCHIVE}.sha256"
