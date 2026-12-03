#!/usr/bin/env bash
#
# GCE KVM Worker startup script for K8s-free 0->N mabox deployments.
#
# Responsibilities:
#   1. Verify /dev/kvm, /dev/vhost-vsock, and /dev/net/tun availability.
#   2. Provision an XFS (reflink=1,crc=1) volume at /var/lib/mabox on an
#      attached NVMe Local SSD, or fall back to a sparse XFS reflink=1
#      loopback image so Linux FICLONE CoW always works.
#   3. Read configuration from GCE instance metadata and secrets from Google
#      Secret Manager.
#   4. Stage runtime artifacts (optional GCS prefix download) and write
#      /etc/mabox/node-agent.env in strict 1:1 non-overcommit mode.
#   5. Install and start mabox-node-agent.service with TimeoutStopSec=60 so
#      Spot preemption SIGTERM cleanly checkpoints active sandboxes to GCS.

set -euo pipefail

METADATA_BASE="http://metadata.google.internal/computeMetadata/v1"
STATE_DIR="/var/lib/mabox"
ENV_FILE="/etc/mabox/node-agent.env"
SERVICE_FILE="/etc/systemd/system/mabox-node-agent.service"
LOOP_IMG="/var/lib/mabox-xfs.img"

log() {
    printf '[%s] [mabox-worker-startup] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"
}

die() {
    printf '[%s] [mabox-worker-startup] ERROR: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >&2
    exit 1
}

gce_meta() {
    local path="$1"
    curl -fsS --connect-timeout 2 --max-time 5 \
        -H "Metadata-Flavor: Google" \
        "${METADATA_BASE}/${path}" 2>/dev/null || true
}

gce_attr() {
    local key="$1"
    local default_value="${2:-}"
    local value
    value="$(gce_meta "instance/attributes/${key}")"
    if [[ -n "$value" ]]; then
        printf '%s' "$value"
    else
        printf '%s' "$default_value"
    fi
}

fetch_secret() {
    local project_id="$1"
    local secret_name="$2"

    if command -v gcloud >/dev/null 2>&1; then
        gcloud secrets versions access latest \
            --secret="${secret_name}" \
            --project="${project_id}"
        return 0
    fi

    # Fallback: fetch directly from Secret Manager REST API using instance ADC token.
    local token_json access_token payload_json
    token_json="$(gce_meta "instance/service-accounts/default/token")"
    [[ -n "$token_json" ]] || die "unable to obtain GCE service account access token"
    access_token="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])' <<<"$token_json")"
    payload_json="$(curl -fsS --connect-timeout 5 --max-time 15 \
        -H "Authorization: Bearer ${access_token}" \
        "https://secretmanager.googleapis.com/v1/projects/${project_id}/secrets/${secret_name}/versions/latest:access")"
    python3 -c 'import base64,json,sys; print(base64.b64decode(json.load(sys.stdin)["payload"]["data"]).decode("utf-8"), end="")' <<<"$payload_json"
}

verify_kvm_devices() {
    log "Verifying KVM, vhost-vsock, and TUN devices..."

    if [[ ! -e /dev/kvm ]]; then
        modprobe kvm 2>/dev/null || true
        modprobe kvm_intel 2>/dev/null || true
        modprobe kvm_amd 2>/dev/null || true
    fi
    if [[ ! -e /dev/vhost-vsock ]]; then
        modprobe vhost_vsock 2>/dev/null || true
    fi
    if [[ ! -e /dev/net/tun ]]; then
        modprobe tun 2>/dev/null || true
    fi

    local dev
    for dev in /dev/kvm /dev/vhost-vsock /dev/net/tun; do
        if [[ ! -r "$dev" || ! -w "$dev" ]]; then
            die "required device ${dev} is missing or not readable/writable (GCP requires KVM-capable machine types: Intel c3/n4/n2, AMD n4d with --enable-nested-virtualization, or native *-metal bare metal; AMD c3d/n2d and ARM L1 VMs do not support nested KVM)"
        fi
    done

    log "Verified /dev/kvm, /dev/vhost-vsock, and /dev/net/tun"
}

configure_host_ksm() {
    local enable_ksm="$1"
    if [[ "$enable_ksm" != "true" && "$enable_ksm" != "1" ]]; then
        return 0
    fi
    if [[ -w /sys/kernel/mm/ksm/run ]]; then
        echo 1 >/sys/kernel/mm/ksm/run 2>/dev/null || true
        [[ -w /sys/kernel/mm/ksm/sleep_millisecs ]] && echo 20 >/sys/kernel/mm/ksm/sleep_millisecs 2>/dev/null || true
        [[ -w /sys/kernel/mm/ksm/pages_to_scan ]] && echo 1000 >/sys/kernel/mm/ksm/pages_to_scan 2>/dev/null || true
        [[ -w /sys/kernel/mm/ksm/merge_across_nodes ]] && echo 1 >/sys/kernel/mm/ksm/merge_across_nodes 2>/dev/null || true
        log "Enabled Linux KSM page deduplication for high-density microVM hosting"
    fi
}

ensure_xfsprogs() {
    if command -v mkfs.xfs >/dev/null 2>&1 && command -v xfs_info >/dev/null 2>&1; then
        return 0
    fi
    if command -v apt-get >/dev/null 2>&1; then
        log "Installing xfsprogs for XFS reflink=1 CoW support..."
        DEBIAN_FRONTEND=noninteractive apt-get update -qq
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends xfsprogs
    else
        die "mkfs.xfs/xfs_info not found and apt-get is unavailable; pre-install xfsprogs in the worker VM image"
    fi
}

verify_xfs_reflink() {
    local mountpoint="$1"
    if ! xfs_info "$mountpoint" 2>/dev/null | grep -q 'reflink=1'; then
        die "${mountpoint} is not mounted as XFS with reflink=1 enabled"
    fi
    log "Confirmed XFS reflink=1 (Linux FICLONE CoW) active on ${mountpoint}"
}

provision_xfs_state_dir() {
    ensure_xfsprogs
    mkdir -p "$STATE_DIR"

    if mountpoint -q "$STATE_DIR"; then
        local current_fs
        current_fs="$(findmnt -n -o FSTYPE --target "$STATE_DIR" 2>/dev/null || true)"
        if [[ "$current_fs" == "xfs" ]]; then
            verify_xfs_reflink "$STATE_DIR"
            return 0
        fi
        die "${STATE_DIR} is already mounted as ${current_fs} instead of XFS reflink=1"
    fi

    local ssd_dev
    ssd_dev="$(gce_attr "mabox-local-ssd-device" "/dev/disk/by-id/google-local-nvme-ssd-0")"

    if [[ -b "$ssd_dev" ]]; then
        log "Formatting attached Local SSD ${ssd_dev} as XFS (reflink=1,crc=1)..."
        mkfs.xfs -f -m reflink=1,crc=1 "$ssd_dev"
        mount -t xfs -o defaults,noatime,discard "$ssd_dev" "$STATE_DIR"
        verify_xfs_reflink "$STATE_DIR"
        return 0
    fi

    # Fallback when no Local SSD is attached (e.g. n4-highcpu-8 on Hyperdisk):
    # back /var/lib/mabox with a sparse XFS reflink=1 loopback image so Linux
    # FICLONE CoW remains active instead of degrading to full file copies.
    local loop_gib
    loop_gib="$(gce_attr "mabox-xfs-loop-size-gib" "32")"
    if [[ ! "$loop_gib" =~ ^[1-9][0-9]*$ ]]; then
        die "mabox-xfs-loop-size-gib must be a positive integer (got: ${loop_gib})"
    fi

    if [[ ! -f "$LOOP_IMG" ]]; then
        log "No Local SSD detected (${ssd_dev}); creating sparse ${loop_gib} GiB XFS reflink=1 loopback image at ${LOOP_IMG}..."
        truncate -s "${loop_gib}G" "$LOOP_IMG"
        mkfs.xfs -f -m reflink=1,crc=1 "$LOOP_IMG"
    else
        log "Reusing existing XFS loopback image at ${LOOP_IMG}..."
    fi

    mount -t xfs -o loop,noatime "$LOOP_IMG" "$STATE_DIR"
    if ! grep -Fq "${LOOP_IMG} ${STATE_DIR} " /etc/fstab 2>/dev/null; then
        printf '%s %s xfs loop,noatime,nofail 0 0\n' "$LOOP_IMG" "$STATE_DIR" >> /etc/fstab
    fi
    verify_xfs_reflink "$STATE_DIR"
}

download_gcs_object() {
    local src="$1"
    local dst="$2"
    if command -v gcloud >/dev/null 2>&1; then
        gcloud storage cp "$src" "$dst"
    elif command -v gsutil >/dev/null 2>&1; then
        gsutil cp "$src" "$dst"
    else
        die "cannot download ${src}: neither gcloud nor gsutil is installed"
    fi
}

verify_sha256_if_present() {
    local file_path="$1"
    local expected_sha="$2"
    if [[ -z "$expected_sha" ]]; then
        return 0
    fi
    local actual_sha
    actual_sha="$(sha256sum "$file_path" | awk '{print $1}')"
    if [[ "${actual_sha,,}" != "${expected_sha,,}" ]]; then
        rm -f "$file_path"
        die "SHA-256 verification failed for ${file_path}: expected=${expected_sha} actual=${actual_sha}"
    fi
    log "Verified SHA-256 (${actual_sha:0:12}...) for ${file_path}"
}

stage_artifacts_if_needed() {
    local prefix="$1"
    local node_agent_bin="$2"
    local vm_shim_bin="$3"
    local firecracker_bin="$4"
    local kernel_image="$5"
    local artifact_rootfs="$6"
    local slots_dir="$7"
    local node_agent_sha="${8:-}"
    local vm_shim_sha="${9:-}"
    local firecracker_sha="${10:-}"
    local kernel_sha="${11:-}"

    mkdir -p "$slots_dir"

    if [[ -n "$prefix" ]]; then
        prefix="${prefix%/}"
        mkdir -p "$(dirname "$node_agent_bin")" "$(dirname "$vm_shim_bin")" \
            "$(dirname "$firecracker_bin")" "$(dirname "$kernel_image")" \
            "$(dirname "$artifact_rootfs")"

        if [[ ! -x "$node_agent_bin" ]]; then
            log "Downloading mabox-node-agent from ${prefix}/mabox-node-agent..."
            download_gcs_object "${prefix}/mabox-node-agent" "$node_agent_bin"
            verify_sha256_if_present "$node_agent_bin" "$node_agent_sha"
            chmod 0755 "$node_agent_bin"
        fi
        if [[ ! -x "$vm_shim_bin" ]]; then
            log "Downloading optional mabox-vm-shim from ${prefix}/mabox-vm-shim..."
            if download_gcs_object "${prefix}/mabox-vm-shim" "$vm_shim_bin" 2>/dev/null; then
                verify_sha256_if_present "$vm_shim_bin" "$vm_shim_sha"
                chmod 0755 "$vm_shim_bin"
            else
                rm -f "$vm_shim_bin"
            fi
        fi
        if [[ ! -x "$firecracker_bin" ]]; then
            log "Downloading firecracker from ${prefix}/firecracker..."
            download_gcs_object "${prefix}/firecracker" "$firecracker_bin"
            verify_sha256_if_present "$firecracker_bin" "$firecracker_sha"
            chmod 0755 "$firecracker_bin"
        fi
        if [[ ! -s "$kernel_image" ]]; then
            log "Downloading vmlinux from ${prefix}/vmlinux..."
            download_gcs_object "${prefix}/vmlinux" "$kernel_image"
            verify_sha256_if_present "$kernel_image" "$kernel_sha"
        fi
        if [[ ! -s "$artifact_rootfs" ]]; then
            log "Downloading rootfs.ext4 from ${prefix}/rootfs.ext4..."
            download_gcs_object "${prefix}/rootfs.ext4" "$artifact_rootfs"
        fi
    fi

    [[ -x "$node_agent_bin" ]] || die "mabox-node-agent binary missing or not executable: ${node_agent_bin}"
    [[ -x "$firecracker_bin" ]] || die "firecracker binary missing or not executable: ${firecracker_bin}"
    [[ -s "$kernel_image" ]] || die "kernel image missing or empty: ${kernel_image}"
    [[ -s "$artifact_rootfs" ]] || die "artifact rootfs missing or empty: ${artifact_rootfs}"
}

write_systemd_unit() {
    local node_agent_bin="$1"

    cat >"$SERVICE_FILE" <<EOF
[Unit]
Description=mabox Firecracker KVM Worker Node Agent
Documentation=https://github.com/mabox-project/mabox
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=${ENV_FILE}
ExecStart=${node_agent_bin} serve-control
# Track A zero-pause agent handover (ADR-012): KillMode=process ensures
# systemd sends reload/restart signals ONLY to mabox-node-agent while leaving
# detached mabox-vm-shim + Firecracker children running with 0ms VM pause.
KillMode=process
ExecReload=/bin/kill -USR2 \$MAINPID
Restart=always
RestartSec=2
# Allow graceful SIGTERM checkpoint + GCS upload on GCE Spot preemption
# (30s preemption notice / up to 60s controlled drain).
KillSignal=SIGTERM
TimeoutStopSec=60
LimitNOFILE=1048576
LimitMEMLOCK=infinity
OOMScoreAdjust=-500

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    systemctl enable --now mabox-node-agent.service
    log "mabox-node-agent.service enabled and started (KillMode=process)"
}

main() {
    if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
        die "must run as root"
    fi

    verify_kvm_devices
    provision_xfs_state_dir

    local project_id instance_name zone_path zone region
    project_id="$(gce_meta "project/project-id")"
    instance_name="$(gce_meta "instance/name")"
    zone_path="$(gce_meta "instance/zone")"
    zone="${zone_path##*/}"
    region="${zone%-*}"

    [[ -n "$project_id" ]] || die "failed to read GCP project ID from instance metadata"
    [[ -n "$instance_name" ]] || die "failed to read GCE instance name from instance metadata"

    local control_endpoint gcs_bucket gcs_region gcs_endpoint profiles_json
    local node_pool edge_tunnel_addrs edge_tunnel_secret_name edge_tunnel_secret
    local cpu_overcommit_ratio memory_overcommit_ratio memory_reserve_mib
    local memory_max_util_pct cpu_max_util_pct balloon_reclaim_pct gcp_preemption_probe enable_ksm
    local prefer_shared_local_memory free_page_reporting hot_cache_mib warm_cache_mib
    control_endpoint="$(gce_attr "mabox-control-endpoint")"
    gcs_bucket="$(gce_attr "mabox-gcs-bucket")"
    gcs_region="$(gce_attr "mabox-gcs-region" "${region:-us-central1}")"
    gcs_endpoint="$(gce_attr "mabox-gcs-endpoint" "https://storage.googleapis.com")"
    profiles_json="$(gce_attr "mabox-profiles-json")"
    node_pool="$(gce_attr "mabox-node-pool" "default")"
    edge_tunnel_addrs="$(gce_attr "mabox-edge-tunnel-addrs")"
    edge_tunnel_secret_name="$(gce_attr "mabox-edge-tunnel-secret-name")"
    edge_tunnel_secret="$(gce_attr "mabox-edge-tunnel-secret")"
    if [[ -z "$edge_tunnel_secret" && -n "$edge_tunnel_secret_name" ]]; then
        log "Fetching MABOX_EDGE_TUNNEL_SECRET from Secret Manager (${edge_tunnel_secret_name})..."
        edge_tunnel_secret="$(fetch_secret "$project_id" "$edge_tunnel_secret_name")"
    fi
    cpu_overcommit_ratio="$(gce_attr "mabox-cpu-overcommit-ratio" "1.0")"
    memory_overcommit_ratio="$(gce_attr "mabox-memory-overcommit-ratio" "1.0")"
    memory_reserve_mib="$(gce_attr "mabox-memory-reserve-mib" "512")"
    memory_max_util_pct="$(gce_attr "mabox-memory-max-utilization-pct" "85")"
    cpu_max_util_pct="$(gce_attr "mabox-cpu-max-utilization-pct" "0")"
    balloon_reclaim_pct="$(gce_attr "mabox-balloon-reclaim-threshold-pct" "75")"
    gcp_preemption_probe="$(gce_attr "mabox-gcp-preemption-probe" "true")"
    enable_ksm="$(gce_attr "mabox-enable-ksm" "true")"
    prefer_shared_local_memory="$(gce_attr "mabox-prefer-shared-local-memory" "true")"
    free_page_reporting="$(gce_attr "mabox-free-page-reporting" "true")"
    hot_cache_mib="$(gce_attr "mabox-hot-cache-mib" "2048")"
    warm_cache_mib="$(gce_attr "mabox-warm-cache-mib" "16384")"
    configure_host_ksm "$enable_ksm"

    [[ -n "$control_endpoint" ]] || die "instance metadata 'mabox-control-endpoint' is required"
    [[ -n "$gcs_bucket" ]] || die "instance metadata 'mabox-gcs-bucket' is required"

    local node_agent_bin vm_shim_bin firecracker_bin kernel_image staged_rootfs artifact_rootfs boot_args artifacts_prefix
    local release_id cpu_template reattach_enabled runtime_slots_dir stream_drain_timeout_secs
    local node_agent_sha vm_shim_sha firecracker_sha kernel_sha
    node_agent_bin="$(gce_attr "mabox-node-agent-bin" "/usr/local/bin/mabox-node-agent")"
    vm_shim_bin="$(gce_attr "mabox-vm-shim-bin" "/usr/local/bin/mabox-vm-shim")"
    firecracker_bin="$(gce_attr "mabox-firecracker-bin" "/opt/mabox/artifacts/firecracker")"
    kernel_image="$(gce_attr "mabox-kernel-image" "/opt/mabox/artifacts/vmlinux")"
    staged_rootfs="$(gce_attr "mabox-staged-rootfs" "/opt/mabox/artifacts/rootfs.ext4")"
    artifact_rootfs="$(gce_attr "mabox-artifact-rootfs" "/rootfs.ext4")"
    boot_args="$(gce_attr "mabox-boot-args" "console=ttyS0 reboot=k panic=1 pci=off init=/usr/local/bin/mabox-guest-agent")"
    artifacts_prefix="$(gce_attr "mabox-artifacts-gcs-prefix")"
    release_id="$(gce_attr "mabox-release-id" "0.1.0")"
    cpu_template="$(gce_attr "mabox-cpu-template" "C3")"
    reattach_enabled="$(gce_attr "mabox-reattach-enabled" "true")"
    runtime_slots_dir="$(gce_attr "mabox-runtime-slots-dir" "/opt/mabox/slots")"
    stream_drain_timeout_secs="$(gce_attr "mabox-agent-stream-drain-timeout-secs" "300")"
    node_agent_sha="$(gce_attr "mabox-node-agent-sha256")"
    vm_shim_sha="$(gce_attr "mabox-vm-shim-sha256")"
    firecracker_sha="$(gce_attr "mabox-firecracker-sha256")"
    kernel_sha="$(gce_attr "mabox-kernel-sha256")"

    stage_artifacts_if_needed "$artifacts_prefix" "$node_agent_bin" "$vm_shim_bin" \
        "$firecracker_bin" "$kernel_image" "$staged_rootfs" "$runtime_slots_dir" \
        "$node_agent_sha" "$vm_shim_sha" "$firecracker_sha" "$kernel_sha"

    if [[ "$artifact_rootfs" != "$staged_rootfs" ]]; then
        rm -f "$artifact_rootfs"
        ln -f "$staged_rootfs" "$artifact_rootfs" 2>/dev/null || cp -f "$staged_rootfs" "$artifact_rootfs"
    fi

    # Resolve control plane and node registration tokens from Secret Manager
    # (or optional instance metadata override for ephemeral dev environments).
    local api_token_secret reg_token_secret control_api_token node_registration_token
    api_token_secret="$(gce_attr "mabox-control-api-token-secret" "mabox-control-api-token")"
    reg_token_secret="$(gce_attr "mabox-node-registration-token-secret" "mabox-node-registration-token")"

    control_api_token="$(gce_attr "mabox-control-api-token")"
    if [[ -z "$control_api_token" ]]; then
        log "Fetching MABOX_CONTROL_API_TOKEN from Secret Manager (${api_token_secret})..."
        control_api_token="$(fetch_secret "$project_id" "$api_token_secret")"
    fi
    [[ -n "$control_api_token" ]] || die "failed to resolve MABOX_CONTROL_API_TOKEN"

    node_registration_token="$(gce_attr "mabox-node-registration-token")"
    if [[ -z "$node_registration_token" ]]; then
        log "Fetching MABOX_NODE_REGISTRATION_TOKEN from Secret Manager (${reg_token_secret})..."
        node_registration_token="$(fetch_secret "$project_id" "$reg_token_secret")"
    fi
    [[ -n "$node_registration_token" ]] || die "failed to resolve MABOX_NODE_REGISTRATION_TOKEN"

    install -d -m 0750 /etc/mabox
    umask 077
    {
        printf 'MABOX_CLOUD_ONLY=true\n'
        printf 'MABOX_NODE_ID=%s\n' "$instance_name"
        printf 'MABOX_NODE_POOL=%s\n' "$node_pool"
        printf 'MABOX_RELEASE_ID=%s\n' "$release_id"
        printf 'MABOX_CPU_TEMPLATE=%s\n' "$cpu_template"
        printf 'MABOX_REATTACH_ENABLED=%s\n' "$reattach_enabled"
        printf 'MABOX_RUNTIME_SLOTS_DIR=%s\n' "$runtime_slots_dir"
        printf 'MABOX_AGENT_STREAM_DRAIN_TIMEOUT_SECS=%s\n' "$stream_drain_timeout_secs"
        if [[ -n "$edge_tunnel_addrs" ]]; then
            printf 'MABOX_EDGE_TUNNEL_ADDRS=%s\n' "$edge_tunnel_addrs"
        fi
        if [[ -n "$edge_tunnel_secret" ]]; then
            printf 'MABOX_EDGE_TUNNEL_SECRET=%s\n' "$edge_tunnel_secret"
        fi
        printf 'MABOX_STATE_DIR=%s\n' "$STATE_DIR"
        printf 'MABOX_CONTROL_ENDPOINT=%s\n' "$control_endpoint"
        printf 'MABOX_CONTROL_API_TOKEN=%s\n' "$control_api_token"
        printf 'MABOX_NODE_REGISTRATION_TOKEN=%s\n' "$node_registration_token"
        printf 'MABOX_FIRECRACKER_BIN=%s\n' "$firecracker_bin"
        printf 'MABOX_KERNEL_IMAGE=%s\n' "$kernel_image"
        printf 'MABOX_ARTIFACT_ROOTFS=%s\n' "$artifact_rootfs"
        printf 'MABOX_BOOT_ARGS=%s\n' "$boot_args"
        printf 'MABOX_STORAGE_BACKEND=object\n'
        printf 'MABOX_OBJECT_STORE_PROVIDER=gcs\n'
        printf 'MABOX_OBJECT_STORE_ENDPOINT=%s\n' "$gcs_endpoint"
        printf 'MABOX_OBJECT_STORE_BUCKET=%s\n' "$gcs_bucket"
        printf 'MABOX_OBJECT_STORE_REGION=%s\n' "$gcs_region"
        # Controlled capacity ratios (1.0/1.0 strict or e.g. 1.5/1.35 mild sponge)
        # + live Spot preemption probe + lazy chunked UFFD + incremental checkpoints.
        printf 'MABOX_CPU_OVERCOMMIT_RATIO=%s\n' "$cpu_overcommit_ratio"
        printf 'MABOX_MEMORY_OVERCOMMIT_RATIO=%s\n' "$memory_overcommit_ratio"
        printf 'MABOX_MEMORY_RESERVE_MIB=%s\n' "$memory_reserve_mib"
        printf 'MABOX_MEMORY_MAX_UTILIZATION_PCT=%s\n' "$memory_max_util_pct"
        printf 'MABOX_CPU_MAX_UTILIZATION_PCT=%s\n' "$cpu_max_util_pct"
        printf 'MABOX_BALLOON_RECLAIM_THRESHOLD_PCT=%s\n' "$balloon_reclaim_pct"
        printf 'MABOX_GCP_PREEMPTION_PROBE=%s\n' "$gcp_preemption_probe"
        printf 'MABOX_UFFD_LAZY_MEMORY=true\n'
        printf 'MABOX_PREFER_SHARED_LOCAL_MEMORY=%s\n' "$prefer_shared_local_memory"
        printf 'MABOX_FREE_PAGE_REPORTING=%s\n' "$free_page_reporting"
        printf 'MABOX_CHUNKED_LAZY_MEMORY=true\n'
        printf 'MABOX_INCREMENTAL_SNAPSHOTS=true\n'
        printf 'MABOX_EVICT_ON_PAUSE=true\n'
        printf 'MABOX_MAX_MEMORY_LAYERS=8\n'
        printf 'MABOX_HOT_CACHE_MIB=%s\n' "$hot_cache_mib"
        printf 'MABOX_WARM_CACHE_MIB=%s\n' "$warm_cache_mib"
        printf 'MABOX_OBJECT_STORE_COMPRESSION_MIN_BYTES=4096\n'
        printf 'MABOX_CONTROL_IDLE_POLL_MAX_MS=5000\n'
        printf 'MABOX_CONTROL_LONG_POLL_MS=25000\n'
        if [[ -n "$profiles_json" ]]; then
            printf 'MABOX_PROFILES_JSON=%s\n' "$profiles_json"
        fi
    } >"$ENV_FILE"
    chmod 0600 "$ENV_FILE"

    write_systemd_unit "$node_agent_bin"
}

main "$@"
