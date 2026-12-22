#!/usr/bin/env bash
#
# Full-stack production installer for a Mabox Bare-Metal / KVM Worker node
# (Ubuntu 24.04 LTS, x86_64 or arm64).
#
# Responsibilities:
#   1. Verify /dev/kvm, /dev/vhost-vsock, /dev/net/tun, and load ublk_drv (/dev/ublk-control).
#   2. Auto-discover attached local NVMe instance-store drives, assemble RAID-0 (if >=2)
#      or format single NVMe as XFS (reflink=1,crc=1) mounted at /mnt/mabox.
#      (Optional MABOX_ALLOW_LOOP_XFS=true fallback for L1 nested-KVM spillover nodes.)
#   3. Co-locate /mnt/mabox/artifacts and /mnt/mabox/state on the SAME XFS mount so
#      FICLONE zero-copy reflinks work at ~0.2ms with zero cross-FS EBS hits.
#   4. Configure ALL 7 production switches + intra-cluster Peer CAS + Prometheus metrics
#      in /etc/mabox/node-agent.env.
#   5. Optionally bake the `default` Golden Snapshot (2C/2G TAP, warmup `node -v`) and
#      publish it + RootfsChunkIndex to real S3/GCS.
#   6. Install mabox-node-agent.service with KillMode=process + TimeoutStopSec=45
#      + /etc/needrestart/conf.d/90-mabox.conf for lossless Track A reattach restarts.
#
# Required env vars:
#   MABOX_NODE_ID                   Unique worker ID matching CN in /etc/mabox/certs/<id>.pem
#   MABOX_PRIVATE_IP                Private VPC IP of this worker (for Peer CAS advertise)
#   MABOX_CONTROL_PRIVATE_IP        Private VPC IP of the control/edge host
#   MABOX_NODE_REGISTRATION_TOKEN   Shared registration/tunnel token
#   MABOX_OBJECT_STORE_PROVIDER     s3 or gcs
#   MABOX_OBJECT_STORE_BUCKET       Real cloud bucket name
#
# Optional env vars:
#   MABOX_BUNDLE_VERSION            Prebuilt GitHub Release tag (e.g. v0.2.0) to fetch & verify
#                                   mabox-bundle-<tag>-linux-<arch>.tar.gz (zero compilation!)
#   MABOX_BUNDLE_URL                Direct URL or local path to a prebuilt mabox-bundle tarball
#   MABOX_BIN_DIR                   Directory with mabox binaries (default: /opt/mabox/bin)
#   MABOX_ARTIFACT_SRC_DIR          Source directory with firecracker/vmlinux/dev-rootfs.ext4 (default: /opt/mabox/artifacts)
#   MABOX_OBJECT_STORE_REGION       Cloud region (default: us-east-1 for s3)
#   MABOX_OBJECT_STORE_ENDPOINT     Explicit object store URL (auto-derived for AWS S3 / GCS)
#   MABOX_PEER_AUTH_TOKEN           Shared intra-cluster Peer CAS token (recommended)
#   MABOX_HOST_PRESET               balanced (default) | agent-density | ci-dedicated
#   MABOX_NODE_POOL                 Worker scheduling pool (default: default)
#   MABOX_MEMORY_OVERCOMMIT_RATIO   Default: 1.5 (1.0 when ci-dedicated)
#   MABOX_CPU_OVERCOMMIT_RATIO      Default: 1.5 (1.0 when ci-dedicated)
#   MABOX_BAKE_GOLDEN               true | false (default: false; set true on first L0 node)
#   MABOX_BAKE_GOLDEN_8C            true | false (default: false; also bake 8C/16G ci-runner Golden Snapshot for DAX/CI)
#   MABOX_PROFILES_FILE             Pre-baked profiles.json path to load (default: /etc/mabox/profiles.json)
#   MABOX_ALLOW_LOOP_XFS            true | false (default: false; allow sparse XFS loop on L1 nodes without local NVMe)
#   MABOX_LOOP_XFS_GIB              Sparse XFS loop size in GiB when MABOX_ALLOW_LOOP_XFS=true (default: 40)

set -euo pipefail

log() {
    printf '[%s] [mabox-worker-setup] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"
}

die() {
    printf '[%s] [mabox-worker-setup] ERROR: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >&2
    exit 1
}

[[ "$(id -u)" -eq 0 ]] || die "must run as root"

MABOX_BUNDLE_VERSION="${MABOX_BUNDLE_VERSION:-}"
MABOX_BUNDLE_URL="${MABOX_BUNDLE_URL:-}"
MABOX_BIN_DIR="${MABOX_BIN_DIR:-/opt/mabox/bin}"
MABOX_ARTIFACT_SRC_DIR="${MABOX_ARTIFACT_SRC_DIR:-/opt/mabox/artifacts}"
MABOX_NODE_ID="${MABOX_NODE_ID:-}"
MABOX_PRIVATE_IP="${MABOX_PRIVATE_IP:-}"
MABOX_CONTROL_PRIVATE_IP="${MABOX_CONTROL_PRIVATE_IP:-}"
MABOX_NODE_REGISTRATION_TOKEN="${MABOX_NODE_REGISTRATION_TOKEN:-}"
MABOX_OBJECT_STORE_PROVIDER="${MABOX_OBJECT_STORE_PROVIDER:-}"
MABOX_OBJECT_STORE_BUCKET="${MABOX_OBJECT_STORE_BUCKET:-}"
MABOX_OBJECT_STORE_REGION="${MABOX_OBJECT_STORE_REGION:-us-east-1}"
MABOX_OBJECT_STORE_ENDPOINT="${MABOX_OBJECT_STORE_ENDPOINT:-}"
MABOX_PEER_AUTH_TOKEN="${MABOX_PEER_AUTH_TOKEN:-}"
MABOX_HOST_PRESET="${MABOX_HOST_PRESET:-balanced}"
MABOX_NODE_POOL="${MABOX_NODE_POOL:-default}"
MABOX_BAKE_GOLDEN="${MABOX_BAKE_GOLDEN:-false}"
MABOX_BAKE_GOLDEN_8C="${MABOX_BAKE_GOLDEN_8C:-false}"
MABOX_PROFILES_FILE="${MABOX_PROFILES_FILE:-/etc/mabox/profiles.json}"
MABOX_ALLOW_LOOP_XFS="${MABOX_ALLOW_LOOP_XFS:-false}"
MABOX_LOOP_XFS_GIB="${MABOX_LOOP_XFS_GIB:-40}"

if [[ "$MABOX_HOST_PRESET" == "ci-dedicated" ]]; then
    MABOX_MEMORY_OVERCOMMIT_RATIO="${MABOX_MEMORY_OVERCOMMIT_RATIO:-1.0}"
    MABOX_CPU_OVERCOMMIT_RATIO="${MABOX_CPU_OVERCOMMIT_RATIO:-1.0}"
else
    MABOX_MEMORY_OVERCOMMIT_RATIO="${MABOX_MEMORY_OVERCOMMIT_RATIO:-1.5}"
    MABOX_CPU_OVERCOMMIT_RATIO="${MABOX_CPU_OVERCOMMIT_RATIO:-1.5}"
fi

[[ -n "$MABOX_NODE_ID" ]] || die "MABOX_NODE_ID is required"
[[ -n "$MABOX_PRIVATE_IP" ]] || die "MABOX_PRIVATE_IP is required"
[[ -n "$MABOX_CONTROL_PRIVATE_IP" ]] || die "MABOX_CONTROL_PRIVATE_IP is required"
[[ -n "$MABOX_NODE_REGISTRATION_TOKEN" ]] || die "MABOX_NODE_REGISTRATION_TOKEN is required"
[[ "$MABOX_OBJECT_STORE_PROVIDER" == "s3" || "$MABOX_OBJECT_STORE_PROVIDER" == "gcs" ]] \
    || die "MABOX_OBJECT_STORE_PROVIDER must be 's3' or 'gcs'"
[[ -n "$MABOX_OBJECT_STORE_BUCKET" ]] || die "MABOX_OBJECT_STORE_BUCKET is required"

if [[ -z "$MABOX_OBJECT_STORE_ENDPOINT" ]]; then
    if [[ "$MABOX_OBJECT_STORE_PROVIDER" == "s3" ]]; then
        MABOX_OBJECT_STORE_ENDPOINT="https://s3.${MABOX_OBJECT_STORE_REGION}.amazonaws.com"
    else
        MABOX_OBJECT_STORE_ENDPOINT="https://storage.googleapis.com"
    fi
fi

install_prebuilt_bundle_if_configured() {
    local bundle_src="$MABOX_BUNDLE_URL"
    if [[ -z "$bundle_src" && -n "$MABOX_BUNDLE_VERSION" ]]; then
        local arch
        case "$(uname -m)" in
            x86_64|amd64) arch="x86_64" ;;
            aarch64|arm64) arch="aarch64" ;;
            *) die "unsupported host architecture for prebuilt bundle: $(uname -m)" ;;
        esac
        bundle_src="https://github.com/openma-ai/mabox/releases/download/${MABOX_BUNDLE_VERSION}/mabox-bundle-${MABOX_BUNDLE_VERSION}-linux-${arch}.tar.gz"
    fi
    [[ -n "$bundle_src" ]] || return 0

    log "Installing unified prebuilt bundle from ${bundle_src}..."
    local tmp_dir tarball
    tmp_dir="$(mktemp -d)"
    tarball="${tmp_dir}/mabox-bundle.tar.gz"
    if [[ -f "$bundle_src" ]]; then
        cp "$bundle_src" "$tarball"
        if [[ -f "${bundle_src}.sha256" ]]; then
            local expected actual
            expected="$(awk '{print $1}' "${bundle_src}.sha256")"
            actual="$(sha256sum "$tarball" | awk '{print $1}')"
            [[ "$expected" == "$actual" ]] || die "bundle SHA-256 mismatch: expected ${expected}, got ${actual}"
        fi
    else
        curl -fsSL "$bundle_src" -o "$tarball"
        if curl -fsSL "${bundle_src}.sha256" -o "${tarball}.sha256" 2>/dev/null; then
            local expected actual
            expected="$(awk '{print $1}' "${tarball}.sha256")"
            actual="$(sha256sum "$tarball" | awk '{print $1}')"
            [[ "$expected" == "$actual" ]] || die "bundle SHA-256 mismatch: expected ${expected}, got ${actual}"
        fi
    fi

    mkdir -p "$MABOX_BIN_DIR" "$MABOX_ARTIFACT_SRC_DIR" "${tmp_dir}/unpacked"
    tar -xzf "$tarball" -C "${tmp_dir}/unpacked"
    if [[ -d "${tmp_dir}/unpacked/bin" ]]; then
        install -m 0755 "${tmp_dir}/unpacked/bin/"* "$MABOX_BIN_DIR/"
    fi
    if [[ -d "${tmp_dir}/unpacked/artifacts" ]]; then
        cp -a "${tmp_dir}/unpacked/artifacts/." "$MABOX_ARTIFACT_SRC_DIR/"
        [[ -f "${MABOX_ARTIFACT_SRC_DIR}/firecracker" ]] && chmod 0755 "${MABOX_ARTIFACT_SRC_DIR}/firecracker"
        if [[ -f "${MABOX_ARTIFACT_SRC_DIR}/rootfs.ext4" && ! -f "${MABOX_ARTIFACT_SRC_DIR}/dev-rootfs.ext4" ]]; then
            ln -sf "${MABOX_ARTIFACT_SRC_DIR}/rootfs.ext4" "${MABOX_ARTIFACT_SRC_DIR}/dev-rootfs.ext4"
        fi
    fi
    rm -rf "$tmp_dir"
    log "Installed unified prebuilt binaries into ${MABOX_BIN_DIR} and artifacts into ${MABOX_ARTIFACT_SRC_DIR}"
}

install_prebuilt_bundle_if_configured

for bin in mabox-node-agent mabox-ublk-daemon mabox-vm-shim; do
    [[ -x "${MABOX_BIN_DIR}/${bin}" ]] || die "missing executable ${MABOX_BIN_DIR}/${bin} (set MABOX_BUNDLE_VERSION or MABOX_BUNDLE_URL to fetch prebuilt binaries)"
done

for pem in /etc/mabox/certs/ca.pem "/etc/mabox/certs/${MABOX_NODE_ID}.pem" "/etc/mabox/certs/${MABOX_NODE_ID}.key"; do
    [[ -f "$pem" ]] || die "missing mTLS certificate ${pem}"
done

install_host_packages() {
    log "Installing host prerequisites (xfsprogs, mdadm, nftables, iproute2, conntrack)..."
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends \
        xfsprogs mdadm nftables iproute2 conntrack curl jq util-linux
}

verify_kernel_devices() {
    local kver k_maj k_min
    kver="$(uname -r)"
    k_maj="$(echo "$kver" | cut -d. -f1)"
    k_min="$(echo "$kver" | cut -d. -f2 | sed 's/[^0-9].*//')"
    if (( k_maj < 5 || (k_maj == 5 && k_min < 15) )); then
        die "host Linux kernel ${kver} is below minimum supported 5.15 (recommended 6.12 LTS; see runtime-deps.toml)"
    elif (( k_maj < 6 || (k_maj == 6 && k_min < 1) )); then
        log "WARNING: host kernel ${kver} is below full-feature baseline 6.1 (recommended 6.12 LTS); ublk_drv and io_uring SEND_ZC unavailable"
    elif (( k_maj == 6 && k_min < 9 )); then
        log "Host kernel ${kver} meets full-feature baseline (>= 6.1); upgrade to >= 6.9 (6.12 LTS recommended) to unlock FUSE_PASSTHROUGH"
    else
        log "Verified host Linux kernel ${kver} (>= 6.9, all kernel fast paths including FUSE_PASSTHROUGH supported)"
    fi

    if [[ -x "${MABOX_ARTIFACT_SRC_DIR}/firecracker" ]]; then
        local fc_line fc_ver fc_maj fc_min
        fc_line="$("${MABOX_ARTIFACT_SRC_DIR}/firecracker" --version 2>/dev/null | head -n1 || true)"
        fc_ver="$(echo "$fc_line" | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+' | head -n1 || true)"
        if [[ -n "$fc_ver" ]]; then
            fc_maj="$(echo "$fc_ver" | cut -d. -f1)"
            fc_min="$(echo "$fc_ver" | cut -d. -f2)"
            if (( fc_maj < 1 || (fc_maj == 1 && fc_min < 10) )); then
                die "Firecracker v${fc_ver} is below minimum supported v1.10.0 (recommended v1.18.0; see runtime-deps.toml)"
            elif (( fc_maj == 1 && fc_min < 14 )); then
                log "WARNING: Firecracker v${fc_ver} is below full-feature baseline v1.14.0 (recommended v1.18.0); free_page_reporting/pmem/sync_snapshot_files may degrade"
            else
                log "Verified Firecracker v${fc_ver} (>= v1.14.0 full-feature baseline)"
            fi
        fi
    fi

    log "Loading KVM, vhost_vsock, tun, and ublk_drv kernel modules..."
    modprobe kvm 2>/dev/null || true
    modprobe kvm_intel 2>/dev/null || true
    modprobe kvm_amd 2>/dev/null || true
    modprobe vhost_vsock 2>/dev/null || true
    modprobe tun 2>/dev/null || true
    modprobe ublk_drv 2>/dev/null || true

    for dev in /dev/kvm /dev/vhost-vsock /dev/net/tun; do
        [[ -r "$dev" && -w "$dev" ]] || die "missing required device ${dev}"
    done
    if [[ -e /dev/ublk-control ]]; then
        log "Verified /dev/ublk-control (Linux ublk lazy rootfs enabled)"
    else
        log "WARNING: /dev/ublk-control unavailable on kernel $(uname -r); lazy ublk rootfs will fall back cleanly"
    fi

    # Auto-reserve a modest 2 MiB hugetlbfs pool on large (>= 64 GiB) bare-metal
    # workers so Firecracker can auto-promote 2 MiB EPT mappings on large cold-boot
    # and persistent-volume microVMs without starving 4 KiB RAM headroom.
    local hugepages_mib="${MABOX_HUGEPAGES_2M_MIB:-auto}"
    local nr_hugepages=0
    if [[ "$hugepages_mib" == "auto" ]]; then
        local total_ram_kib total_ram_mib
        total_ram_kib="$(awk '/^MemTotal:/ {print $2}' /proc/meminfo 2>/dev/null || echo 0)"
        total_ram_mib=$((total_ram_kib / 1024))
        if (( total_ram_mib >= 65536 )); then
            # 15% of host RAM, capped at 24 GiB (fits an 8C/16G + 4C/8G VM simultaneously).
            local pct_mib=$(( (total_ram_mib * 15) / 100 ))
            if (( pct_mib > 24576 )); then
                pct_mib=24576
            fi
            nr_hugepages=$(( pct_mib / 2 ))
        fi
    elif [[ "$hugepages_mib" =~ ^[0-9]+$ ]] && (( hugepages_mib > 0 )); then
        nr_hugepages=$(( hugepages_mib / 2 ))
    fi

    # Enable IPv4 forwarding + generous socket/conntrack limits for 100+ concurrent TAP microVMs
    cat > /etc/sysctl.d/99-mabox-worker.conf <<EOF
net.ipv4.ip_forward = 1
net.core.somaxconn = 16384
net.netfilter.nf_conntrack_max = 524288
fs.inotify.max_user_instances = 8192
fs.inotify.max_user_watches = 524288
vm.max_map_count = 1048576
$(if (( nr_hugepages > 0 )); then echo "vm.nr_hugepages = ${nr_hugepages}"; fi)
EOF
    sysctl --system >/dev/null 2>&1 || true
    if (( nr_hugepages > 0 )); then
        local alloc_hp
        alloc_hp="$(cat /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages 2>/dev/null || echo 0)"
        log "Configured 2 MiB hugetlbfs pool: requested=${nr_hugepages} allocated=${alloc_hp} ($((alloc_hp * 2)) MiB)"
    fi
}

provision_nvme_xfs() {
    local mount_point="/mnt/mabox"
    mkdir -p "$mount_point"

    if mountpoint -q "$mount_point"; then
        xfs_info "$mount_point" 2>/dev/null | grep -q 'reflink=1' \
            || die "${mount_point} is mounted without XFS reflink=1"
        log "Verified existing XFS reflink=1 mount at ${mount_point}"
        return 0
    fi

    # Find unmounted, non-root NVMe block devices (exclude root disk parent)
    local root_src root_pkname
    root_src="$(findmnt -n -o SOURCE /)"
    root_pkname="$(lsblk -no PKNAME "$root_src" 2>/dev/null | head -n1 || true)"

    local -a nvme_devs=()
    while IFS= read -r dev_name; do
        [[ -n "$dev_name" ]] || continue
        [[ "$dev_name" == "$root_pkname" ]] && continue
        local full="/dev/${dev_name}"
        if ! lsblk -no MOUNTPOINT "$full" | grep -q '[^[:space:]]'; then
            nvme_devs+=("$full")
        fi
    done < <(lsblk -ndo NAME,TYPE | awk '$2=="disk" && $1 ~ /^nvme[0-9]+n[0-9]+$/ {print $1}')

    if [[ "${#nvme_devs[@]}" -ge 2 ]]; then
        log "Assembling RAID-0 (/dev/md0) across ${#nvme_devs[@]} local NVMe drives: ${nvme_devs[*]}..."
        if [[ ! -b /dev/md0 ]]; then
            mdadm --create --verbose /dev/md0 --level=0 --raid-devices="${#nvme_devs[@]}" "${nvme_devs[@]}"
        fi
        mkfs.xfs -f -m reflink=1,crc=1 /dev/md0
        mount -t xfs -o defaults,noatime,discard /dev/md0 "$mount_point"
    elif [[ "${#nvme_devs[@]}" -eq 1 ]]; then
        log "Formatting single local NVMe drive ${nvme_devs[0]} as XFS reflink=1..."
        mkfs.xfs -f -m reflink=1,crc=1 "${nvme_devs[0]}"
        mount -t xfs -o defaults,noatime,discard "${nvme_devs[0]}" "$mount_point"
    elif [[ "$MABOX_ALLOW_LOOP_XFS" == "true" ]]; then
        log "No local NVMe drives found; creating ${MABOX_LOOP_XFS_GIB} GiB sparse XFS reflink=1 loop image (L1 fallback)..."
        local loop_img="/var/lib/mabox-xfs.img"
        if [[ ! -f "$loop_img" ]]; then
            truncate -s "${MABOX_LOOP_XFS_GIB}G" "$loop_img"
            mkfs.xfs -f -m reflink=1,crc=1 "$loop_img"
        fi
        mount -t xfs -o loop,noatime "$loop_img" "$mount_point"
    else
        die "no local NVMe drives found; set MABOX_ALLOW_LOOP_XFS=true explicitly for non-NVMe L1 spillover nodes"
    fi

    xfs_info "$mount_point" | grep -q 'reflink=1' || die "failed to verify XFS reflink=1 on ${mount_point}"
    log "Mounted local XFS reflink=1 storage at ${mount_point}"
}

stage_artifacts_same_fs() {
    local dst="/mnt/mabox/artifacts"
    mkdir -p "$dst" /mnt/mabox/state

    for f in firecracker vmlinux; do
        if [[ -f "${MABOX_ARTIFACT_SRC_DIR}/${f}" ]]; then
            cp -f "${MABOX_ARTIFACT_SRC_DIR}/${f}" "${dst}/${f}"
        fi
        [[ -f "${dst}/${f}" ]] || die "missing required artifact ${dst}/${f}"
    done
    chmod +x "${dst}/firecracker"

    if [[ -f "${MABOX_ARTIFACT_SRC_DIR}/dev-rootfs.ext4" && ! -f "${dst}/dev-rootfs.ext4" ]]; then
        log "Co-locating dev-rootfs.ext4 onto /mnt/mabox/artifacts (same XFS mount as state for 0.2ms reflink)..."
        cp -f "${MABOX_ARTIFACT_SRC_DIR}/dev-rootfs.ext4" "${dst}/dev-rootfs.ext4"
    fi
    for ga_src in "${MABOX_ARTIFACT_SRC_DIR}/mabox-guest-agent" "${MABOX_BIN_DIR}/mabox-guest-agent"; do
        if [[ -f "$ga_src" ]]; then
            cp -f "$ga_src" "${dst}/mabox-guest-agent"
            chmod +x "${dst}/mabox-guest-agent"
            break
        fi
    done
}

write_worker_env_and_service() {
    install -d -m 0755 /etc/mabox

    local arch boot_args
    arch="$(uname -m)"
    if [[ "$arch" == "aarch64" ]]; then
        boot_args="reboot=k panic=1 quiet loglevel=0 init=/sbin/mabox-init"
    else
        boot_args="reboot=k panic=1 pci=off quiet loglevel=0 8250.nr_uarts=0 i8042.noaux init=/sbin/mabox-init"
    fi

    cat > /etc/mabox/node-agent.env <<EOF
PATH="${MABOX_BIN_DIR}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
MABOX_RUNTIME="firecracker"
MABOX_HOST_PRESET="${MABOX_HOST_PRESET}"
MABOX_NODE_ID="${MABOX_NODE_ID}"
MABOX_NODE_POOL="${MABOX_NODE_POOL}"
MABOX_FIRECRACKER_BIN="/mnt/mabox/artifacts/firecracker"
MABOX_KERNEL_IMAGE="/mnt/mabox/artifacts/vmlinux"
MABOX_ARTIFACT_ROOTFS="/mnt/mabox/artifacts/dev-rootfs.ext4"
MABOX_BOOT_ARGS="${boot_args}"
MABOX_STATE_DIR="/mnt/mabox/state"
MABOX_CONTROL_ENDPOINT="https://${MABOX_CONTROL_PRIVATE_IP}:8443"
MABOX_EDGE_TUNNEL_ADDRS="${MABOX_CONTROL_PRIVATE_IP}:9443"
MABOX_NODE_REGISTRATION_TOKEN="${MABOX_NODE_REGISTRATION_TOKEN}"
MABOX_TLS_CA_FILE="/etc/mabox/certs/ca.pem"
MABOX_TLS_CLIENT_CERT_FILE="/etc/mabox/certs/${MABOX_NODE_ID}.pem"
MABOX_TLS_CLIENT_KEY_FILE="/etc/mabox/certs/${MABOX_NODE_ID}.key"
MABOX_TAP_NETWORKING="true"
MABOX_TAP_POOL_ENABLED="true"
MABOX_CPU_OVERCOMMIT_RATIO="${MABOX_CPU_OVERCOMMIT_RATIO}"
MABOX_MEMORY_OVERCOMMIT_RATIO="${MABOX_MEMORY_OVERCOMMIT_RATIO}"
MABOX_MEMORY_MAX_UTILIZATION_PCT="85"
MABOX_BALLOON_RECLAIM_THRESHOLD_PCT="75"
MABOX_STORAGE_BACKEND="object"
MABOX_OBJECT_STORE_PROVIDER="${MABOX_OBJECT_STORE_PROVIDER}"
MABOX_OBJECT_STORE_BUCKET="${MABOX_OBJECT_STORE_BUCKET}"
MABOX_OBJECT_STORE_REGION="${MABOX_OBJECT_STORE_REGION}"
MABOX_OBJECT_STORE_ENDPOINT="${MABOX_OBJECT_STORE_ENDPOINT}"
MABOX_UBLK_LAZY_ROOTFS="true"
MABOX_CHUNKED_LAZY_ROOTFS="true"
MABOX_CHUNKED_LAZY_MEMORY="true"
MABOX_PREFER_SHARED_LOCAL_MEMORY="true"
MABOX_PEER_LISTEN_ADDR="0.0.0.0:9555"
MABOX_PEER_ADVERTISE_ADDR="${MABOX_PRIVATE_IP}:9555"
MABOX_PEER_AUTH_TOKEN="${MABOX_PEER_AUTH_TOKEN}"
MABOX_NODE_METRICS_ADDR="0.0.0.0:9102"
MABOX_CHECKPOINT_TIMING="1"
MABOX_LOG="info"
EOF
    chmod 0600 /etc/mabox/node-agent.env

    # Optional explicit S3/GCS credentials if passed by operator (otherwise IAM instance role / ADC is used)
    for key in AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN \
        MABOX_OBJECT_STORE_ACCESS_KEY_ID MABOX_OBJECT_STORE_SECRET_ACCESS_KEY MABOX_OBJECT_STORE_SESSION_TOKEN; do
        if [[ -n "${!key:-}" ]]; then
            printf '%s="%s"\n' "$key" "${!key}" >> /etc/mabox/node-agent.env
        fi
    done

    if [[ "$MABOX_BAKE_GOLDEN" == "true" || "$MABOX_BAKE_GOLDEN_8C" == "true" ]]; then
        [[ -f /mnt/mabox/artifacts/dev-rootfs.ext4 ]] \
            || die "MABOX_BAKE_GOLDEN requires /mnt/mabox/artifacts/dev-rootfs.ext4"
        set -a
        # shellcheck disable=SC1091
        source /etc/mabox/node-agent.env
        set +a
        if [[ "$MABOX_BAKE_GOLDEN" == "true" ]]; then
            log "Baking default Golden Snapshot (2 vCPU / 2048 MiB, TAP enabled, warmup 'node -v')..."
            "${MABOX_BIN_DIR}/mabox-node-agent" bake-golden \
                --profile default \
                --rootfs /mnt/mabox/artifacts/dev-rootfs.ext4 \
                --vcpu 2 \
                --memory-mib 2048 \
                --warmup-cmd "node -v" \
                --out-profiles-json "$MABOX_PROFILES_FILE"
            log "Default 2C/2G Golden Snapshot baked and merged into ${MABOX_PROFILES_FILE}"
        fi
        if [[ "$MABOX_BAKE_GOLDEN_8C" == "true" ]]; then
            log "Baking 8C/16G ci-runner Golden Snapshot (8 vCPU / 16384 MiB, TAP enabled, warmup 'node -v')..."
            "${MABOX_BIN_DIR}/mabox-node-agent" bake-golden \
                --profile ci-runner \
                --sandbox-id golden-ci-8c-16g \
                --rootfs /mnt/mabox/artifacts/dev-rootfs.ext4 \
                --vcpu 8 \
                --memory-mib 16384 \
                --warmup-cmd "node -v" \
                --out-profiles-json "$MABOX_PROFILES_FILE"
            log "8C/16G ci-runner Golden Snapshot baked and merged into ${MABOX_PROFILES_FILE}"
        fi
    fi

    cat > /usr/local/bin/mabox-worker-launch.sh <<EOF
#!/usr/bin/env bash
set -euo pipefail
set -a
# shellcheck disable=SC1091
source /etc/mabox/node-agent.env
set +a
if [[ -s "${MABOX_PROFILES_FILE}" ]]; then
    export MABOX_PROFILES_JSON
    MABOX_PROFILES_JSON="\$(cat "${MABOX_PROFILES_FILE}")"
fi
exec "${MABOX_BIN_DIR}/mabox-node-agent" serve-control
EOF
    chmod 0755 /usr/local/bin/mabox-worker-launch.sh

    cat > /usr/local/bin/mabox-worker-cleanup-orphans.sh <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
# When Track A reattach is enabled (default), mabox-node-agent itself reattaches
# live VMs and sweeps only non-reattached orphan slots on startup.
if [[ -f /etc/mabox/node-agent.env ]]; then
    set -a
    # shellcheck disable=SC1091
    source /etc/mabox/node-agent.env
    set +a
fi
case "${MABOX_REATTACH_ON_RESTART:-true}" in
    0|false|FALSE|no|NO|off|OFF) ;;
    *) exit 0 ;;
esac
for ns in $(ip netns list | awk '{print $1}' | grep '^mbx_ns_' || true); do
    ip netns delete "$ns" 2>/dev/null || true
done
for dev in $(ip -o link show | awk -F: '{print $2}' | tr -d ' ' | cut -d@ -f1 | grep -E '^mbx(veth|tap)' || true); do
    ip link delete "$dev" 2>/dev/null || true
done
nft delete table inet mbx_fw_host 2>/dev/null || true
EOF
    chmod 0755 /usr/local/bin/mabox-worker-cleanup-orphans.sh

    mkdir -p /etc/needrestart/conf.d
    cat > /etc/needrestart/conf.d/90-mabox.conf <<'EOF'
# Mabox defense-in-depth exclusion for Ubuntu needrestart (unattended-upgrades).
$nrconf{override_rc}{qr(^mabox-node-agent\.service$)} = 0;
$nrconf{override_rc}{qr(^mabox-control-server\.service$)} = 0;
$nrconf{override_rc}{qr(^mabox-edge-proxy\.service$)} = 0;
$nrconf{override_rc}{qr(^mabox-vm-shim)} = 0;
$nrconf{override_rc}{qr(^firecracker)} = 0;
EOF

    cat > /etc/systemd/system/mabox-node-agent.service <<'EOF'
[Unit]
Description=Mabox Production KVM/Firecracker Worker Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStartPre=/usr/local/bin/mabox-worker-cleanup-orphans.sh
ExecStart=/usr/local/bin/mabox-worker-launch.sh
ExecReload=/bin/kill -USR2 $MAINPID
Restart=on-failure
RestartSec=3
LimitNOFILE=1048576
LimitMEMLOCK=infinity
KillMode=process
KillSignal=SIGTERM
TimeoutStopSec=45

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    systemctl enable --now mabox-node-agent.service
    systemctl restart mabox-node-agent.service
    sleep 4
    systemctl is-active --quiet mabox-node-agent.service \
        || die "mabox-node-agent.service failed to start; inspect journalctl -u mabox-node-agent"

    local netns_count
    netns_count="$(ip netns list | grep -c '^mbx_ns_' || true)"
    log "SUCCESS: ${MABOX_NODE_ID} active (preset=${MABOX_HOST_PRESET}, pool=${MABOX_NODE_POOL}, prewarmed_netns=${netns_count})"
}

configure_worker_network_sysctl() {
    log "Applying production TCP worker sysctls (slow-start-after-idle=0, 32 MiB buffers, best-effort BBR)..."
    cat > /etc/sysctl.d/90-mabox-net.conf <<'EOF'
# Mabox Worker TCP throughput and MaboxMux/Peer-CAS latency tuning (Issue #310)
net.ipv4.tcp_slow_start_after_idle = 0
net.core.rmem_max = 33554432
net.core.wmem_max = 33554432
net.ipv4.tcp_rmem = 4096 131072 33554432
net.ipv4.tcp_wmem = 4096 65536 33554432
EOF
    sysctl --system >/dev/null 2>&1 || true
    modprobe tcp_bbr >/dev/null 2>&1 || true
    if sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null | grep -qw bbr; then
        cat >> /etc/sysctl.d/90-mabox-net.conf <<'EOF'
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
EOF
        sysctl -w net.core.default_qdisc=fq >/dev/null 2>&1 || true
        sysctl -w net.ipv4.tcp_congestion_control=bbr >/dev/null 2>&1 || true
    fi
}

install_host_packages
verify_kernel_devices
configure_worker_network_sysctl
provision_nvme_xfs
stage_artifacts_same_fs
write_worker_env_and_service
