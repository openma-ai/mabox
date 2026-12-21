#!/usr/bin/env bash
#
# One-shot Linux gVisor (L2) worker installer for non-KVM cloud VMs and bare-metal
# hosts (Ubuntu 22.04 / 24.04 LTS, Debian 12+, x86_64 or aarch64).
#
# Responsibilities:
#   1. Install Linux L2 runtime dependencies (`erofs-utils`, `iproute2`, `nftables`,
#      `conntrack`, `zstd`, `curl`, `ca-certificates`).
#   2. Fetch and SHA-256-verify the pinned gVisor release (`gvisor.tar.zstd`)
#      from `runtime-deps.toml` and unpack `runsc`, `containerd-shim-runsc-v1`,
#      and its co-located `gvisor-bin/` directory into `/usr/local/bin`.
#   3. Verify static `mabox-pause` and `mabox-node-agent` binaries (optionally
#      fetching a prebuilt server/bundle tarball if configured).
#   4. Configure Linux sysctls (`ip_forward`, `route_localnet`, `inotify`) and
#      a systemd `mabox-node-agent.service` running `MABOX_RUNTIME=gvisor`.
#
# Optional env vars:
#   MABOX_INSTALL_ONLY=true         Install runsc + erofs-utils + sysctls only
#                                   (skip systemd node-agent setup; ideal for local `mabox dev --runtime gvisor`)
#   MABOX_GVISOR_VERSION            Override gVisor release tag (default: runtime-deps.toml)
#   MABOX_GVISOR_SHA256             Override gVisor tarball SHA-256 (default: runtime-deps.toml)
#   MABOX_GVISOR_INSTALL_DIR        Install prefix for runsc + gvisor-bin/ (default: /usr/local/bin)
#   MABOX_BIN_DIR                   Directory containing mabox-node-agent & mabox-pause (default: /opt/mabox/bin)
#   MABOX_STATE_DIR                 Worker state directory (default: /var/lib/mabox)
#   MABOX_NODE_ID                   Required unless MABOX_INSTALL_ONLY=true
#   MABOX_CONTROL_ENDPOINT          Control plane URL (e.g. https://172.31.10.10:8443)
#   MABOX_NODE_REGISTRATION_TOKEN   Shared registration token
#   MABOX_NODE_POOL                 Worker scheduling pool (default: default)

set -euo pipefail

log() {
    printf '[%s] [mabox-gvisor-setup] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"
}

die() {
    printf '[%s] [mabox-gvisor-setup] ERROR: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >&2
    exit 1
}

[[ "$(id -u)" -eq 0 ]] || die "must run as root"
[[ "$(uname -s)" == "Linux" ]] || die "gVisor setup is only supported on Linux"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUNTIME_DEPS_FILE="${MABOX_RUNTIME_DEPS_FILE:-${SCRIPT_DIR}/../../runtime-deps.toml}"

read_runtime_dep() {
    local section="$1" key="$2"
    [[ -f "$RUNTIME_DEPS_FILE" ]] || return 0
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

case "$(uname -m)" in
    x86_64|amd64)
        GVISOR_ARCH="x86_64"
        DEFAULT_SHA256="$(read_runtime_dep gvisor sha256_x86_64)"
        ;;
    aarch64|arm64)
        GVISOR_ARCH="aarch64"
        DEFAULT_SHA256="$(read_runtime_dep gvisor sha256_aarch64)"
        ;;
    *)
        die "unsupported Linux architecture for gVisor: $(uname -m)"
        ;;
esac

DEFAULT_VERSION="$(read_runtime_dep gvisor version)"
MABOX_INSTALL_ONLY="${MABOX_INSTALL_ONLY:-false}"
MABOX_GVISOR_VERSION="${MABOX_GVISOR_VERSION:-${DEFAULT_VERSION:-20261214.0}}"
MABOX_GVISOR_SHA256="${MABOX_GVISOR_SHA256:-${DEFAULT_SHA256}}"
MABOX_GVISOR_INSTALL_DIR="${MABOX_GVISOR_INSTALL_DIR:-/usr/local/bin}"
MABOX_BIN_DIR="${MABOX_BIN_DIR:-/opt/mabox/bin}"
MABOX_STATE_DIR="${MABOX_STATE_DIR:-/var/lib/mabox}"
MABOX_NODE_ID="${MABOX_NODE_ID:-}"
MABOX_CONTROL_ENDPOINT="${MABOX_CONTROL_ENDPOINT:-}"
MABOX_NODE_REGISTRATION_TOKEN="${MABOX_NODE_REGISTRATION_TOKEN:-}"
MABOX_NODE_POOL="${MABOX_NODE_POOL:-default}"

if command -v apt-get >/dev/null 2>&1; then
    log "Installing Linux L2 dependencies (erofs-utils, iproute2, nftables, conntrack, zstd)..."
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends \
        erofs-utils iproute2 nftables conntrack zstd curl ca-certificates tar
else
    log "apt-get not detected; expecting erofs-utils, iproute2, nftables, conntrack, zstd, curl, tar to be preinstalled."
fi

GVISOR_TMP_DIR=""
cleanup_tmp() {
    if [[ -n "$GVISOR_TMP_DIR" && -d "$GVISOR_TMP_DIR" ]]; then
        rm -rf "$GVISOR_TMP_DIR"
    fi
}
trap cleanup_tmp EXIT

install_pinned_gvisor() {
    local url tarball actual_sha
    url="https://storage.googleapis.com/gvisor/releases/release/${MABOX_GVISOR_VERSION}/${GVISOR_ARCH}/gvisor.tar.zstd"
    GVISOR_TMP_DIR="$(mktemp -d)"
    tarball="${GVISOR_TMP_DIR}/gvisor.tar.zstd"

    log "Downloading pinned gVisor ${MABOX_GVISOR_VERSION} (${GVISOR_ARCH})..."
    curl -fsSL --retry 3 --retry-delay 2 "$url" -o "$tarball"

    if [[ -n "$MABOX_GVISOR_SHA256" ]]; then
        actual_sha="$(sha256sum "$tarball" | awk '{print $1}')"
        if [[ "$actual_sha" != "$MABOX_GVISOR_SHA256" ]]; then
            die "gVisor SHA-256 mismatch: expected ${MABOX_GVISOR_SHA256}, got ${actual_sha}"
        fi
        log "Verified gVisor SHA-256: ${actual_sha}"
    else
        log "WARNING: MABOX_GVISOR_SHA256 unset and runtime-deps.toml unavailable; skipping SHA-256 check."
    fi

    mkdir -p "$MABOX_GVISOR_INSTALL_DIR"
    # Extract runsc, containerd-shim-runsc-v1, and co-located gvisor-bin/ together.
    tar --zstd -xf "$tarball" -C "$MABOX_GVISOR_INSTALL_DIR"
    chmod 0755 "${MABOX_GVISOR_INSTALL_DIR}/runsc"
    if [[ -f "${MABOX_GVISOR_INSTALL_DIR}/containerd-shim-runsc-v1" ]]; then
        chmod 0755 "${MABOX_GVISOR_INSTALL_DIR}/containerd-shim-runsc-v1"
    fi
    "${MABOX_GVISOR_INSTALL_DIR}/runsc" --version
}

install_pinned_gvisor

if command -v mkfs.erofs >/dev/null 2>&1; then
    log "mkfs.erofs detected: $(mkfs.erofs --version 2>&1 | head -n1)"
else
    log "WARNING: mkfs.erofs not found in PATH; gVisor will fall back to unpacked OCI overlay rootfs."
fi

log "Configuring Linux L2 sysctls for VethNftables & high-density gVisor sandboxes..."
cat >/etc/sysctl.d/90-mabox-gvisor.conf <<'EOF'
net.ipv4.ip_forward = 1
net.ipv4.conf.all.route_localnet = 1
fs.inotify.max_user_instances = 8192
fs.inotify.max_user_watches = 1048576
EOF
sysctl --system >/dev/null 2>&1 || sysctl -p /etc/sysctl.d/90-mabox-gvisor.conf || true

if [[ "$MABOX_INSTALL_ONLY" == "true" ]]; then
    log "MABOX_INSTALL_ONLY=true: gVisor host prerequisites installed cleanly."
    exit 0
fi

[[ -n "$MABOX_NODE_ID" ]] || die "MABOX_NODE_ID is required (or pass MABOX_INSTALL_ONLY=true)"
[[ -n "$MABOX_CONTROL_ENDPOINT" ]] || die "MABOX_CONTROL_ENDPOINT is required (or pass MABOX_INSTALL_ONLY=true)"
[[ -x "${MABOX_BIN_DIR}/mabox-node-agent" ]] || die "missing executable ${MABOX_BIN_DIR}/mabox-node-agent"

MABOX_PAUSE_BIN=""
if [[ -x "${MABOX_BIN_DIR}/mabox-pause" ]]; then
    MABOX_PAUSE_BIN="${MABOX_BIN_DIR}/mabox-pause"
elif command -v mabox-pause >/dev/null 2>&1; then
    MABOX_PAUSE_BIN="$(command -v mabox-pause)"
else
    log "WARNING: static mabox-pause not found in ${MABOX_BIN_DIR}; scratch/distroless OCI images without /bin/sh may fail to boot."
fi

mkdir -p /etc/mabox "$MABOX_STATE_DIR"
cat >/etc/mabox/node-agent.env <<EOF
MABOX_RUNTIME=gvisor
MABOX_RUNSC_BIN=${MABOX_GVISOR_INSTALL_DIR}/runsc
MABOX_NODE_ID=${MABOX_NODE_ID}
MABOX_NODE_POOL=${MABOX_NODE_POOL}
MABOX_CONTROL_ENDPOINT=${MABOX_CONTROL_ENDPOINT}
MABOX_NODE_REGISTRATION_TOKEN=${MABOX_NODE_REGISTRATION_TOKEN}
MABOX_STATE_DIR=${MABOX_STATE_DIR}
MABOX_GVISOR_NETWORK_MODE=sandbox
MABOX_GVISOR_PAUSE_BIN=${MABOX_PAUSE_BIN}
EOF
chmod 0600 /etc/mabox/node-agent.env

cat >/etc/systemd/system/mabox-node-agent.service <<EOF
[Unit]
Description=Mabox L2 gVisor Node Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=/etc/mabox/node-agent.env
ExecStart=${MABOX_BIN_DIR}/mabox-node-agent
Restart=always
RestartSec=2
LimitNOFILE=1048576
TasksMax=infinity
KillMode=process
TimeoutStopSec=45

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now mabox-node-agent.service
log "mabox-node-agent (gVisor L2) started cleanly."
