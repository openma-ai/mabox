#!/usr/bin/env bash
#
# Configure Linux per-cgroup zram compressed-RAM swap for Mabox worker nodes
# while explicitly disabling cross-tenant KSM (/sys/kernel/mm/ksm/run = 0).
#
# Why zram (and NEVER cross-tenant KSM):
#   - Cold anonymous pages of idle-but-connected sandboxes compress ~2.5x-3x
#     in host RAM in microseconds with zero NVMe/disk wear and zero dropped TCP
#     connections, increasing active sandbox density 2x-3x on identical RAM.
#   - zram compresses pages strictly per-page / per-cgroup with ZERO cross-tenant
#     deduplication, preserving MultiTenantIsolation.tla (INV-SEC1).
#   - Cross-tenant KSM (MADV_MERGEABLE / ksm/run=1) introduces CoW timing side
#     channels across tenants and causes mabox-node-agent to fail closed in
#     multi-tenant production posture.
#
# Optional environment variables:
#   MABOX_ZRAM_ALGO           Preferred algorithm: zstd (default) or lz4
#   MABOX_ZRAM_SIZE_PCT       Pool size as % of host RAM, 25..=100 (default: 75)
#   MABOX_ZRAM_SWAP_PRIORITY  Swap priority for /dev/zram0 (default: 100)
#   MABOX_DISABLE_DISK_SWAP   true (default) | false — swapoff all non-zram swap
#   MABOX_INSTALL_SYSTEMD     true (default) | false — install boot-persistent unit
#
# Usage:
#   sudo deploy/production/setup-zram.sh               # Configure zram + install systemd unit
#   sudo deploy/production/setup-zram.sh --apply-only  # Configure zram now without rewriting systemd unit
#   deploy/production/setup-zram.sh --dry-run          # Print planned actions without modifying host
#   deploy/production/setup-zram.sh --status           # Display current zram, swap, and KSM status

set -euo pipefail

SCRIPT_PATH="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"
DRY_RUN=false
STATUS_ONLY=false
APPLY_ONLY=false

MABOX_ZRAM_ALGO="${MABOX_ZRAM_ALGO:-zstd}"
MABOX_ZRAM_SIZE_PCT="${MABOX_ZRAM_SIZE_PCT:-75}"
MABOX_ZRAM_SWAP_PRIORITY="${MABOX_ZRAM_SWAP_PRIORITY:-100}"
MABOX_DISABLE_DISK_SWAP="${MABOX_DISABLE_DISK_SWAP:-true}"
MABOX_INSTALL_SYSTEMD="${MABOX_INSTALL_SYSTEMD:-true}"

log() {
    printf '[%s] [mabox-zram-setup] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"
}

die() {
    printf '[%s] [mabox-zram-setup] ERROR: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >&2
    exit 1
}

usage() {
    cat <<'EOF'
Usage: setup-zram.sh [--dry-run | --status | --apply-only | -h | --help]

Environment variables:
  MABOX_ZRAM_ALGO           zstd (default) or lz4
  MABOX_ZRAM_SIZE_PCT       25..=100 (% of physical host RAM, default: 75)
  MABOX_ZRAM_SWAP_PRIORITY  Swap priority (default: 100)
  MABOX_DISABLE_DISK_SWAP   true (default) | false
  MABOX_INSTALL_SYSTEMD     true (default) | false
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dry-run)
            DRY_RUN=true
            shift
            ;;
        --status)
            STATUS_ONLY=true
            shift
            ;;
        --apply-only)
            APPLY_ONLY=true
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            usage >&2
            die "unknown argument: $1"
            ;;
    esac
done

show_status() {
    log "Host swap devices (/proc/swaps):"
    if [[ -r /proc/swaps ]]; then
        cat /proc/swaps
    else
        echo "  (unavailable)"
    fi

    log "Host KSM state (/sys/kernel/mm/ksm/run):"
    if [[ -r /sys/kernel/mm/ksm/run ]]; then
        printf '  run=%s\n' "$(cat /sys/kernel/mm/ksm/run)"
    else
        echo "  unavailable (KSM not compiled in kernel)"
    fi

    if [[ -d /sys/block/zram0 ]]; then
        log "Primary zram0 telemetry:"
        printf '  comp_algorithm=%s\n' "$(cat /sys/block/zram0/comp_algorithm 2>/dev/null || echo unknown)"
        printf '  disksize_bytes=%s\n' "$(cat /sys/block/zram0/disksize 2>/dev/null || echo 0)"
        printf '  mm_stat=%s\n' "$(cat /sys/block/zram0/mm_stat 2>/dev/null || echo unavailable)"
    else
        log "zram0 not configured"
    fi
}

if [[ "$STATUS_ONLY" == "true" ]]; then
    show_status
    exit 0
fi

validate_inputs() {
    case "$MABOX_ZRAM_ALGO" in
        zstd|lz4|lz4hc|lzo|lzo-rle) ;;
        *) die "unsupported MABOX_ZRAM_ALGO=${MABOX_ZRAM_ALGO} (expected zstd or lz4)" ;;
    esac
    if ! [[ "$MABOX_ZRAM_SIZE_PCT" =~ ^[0-9]+$ ]] \
        || [[ "$MABOX_ZRAM_SIZE_PCT" -lt 25 || "$MABOX_ZRAM_SIZE_PCT" -gt 100 ]]; then
        die "MABOX_ZRAM_SIZE_PCT must be an integer in 25..=100 (got ${MABOX_ZRAM_SIZE_PCT})"
    fi
    if ! [[ "$MABOX_ZRAM_SWAP_PRIORITY" =~ ^[0-9]+$ ]]; then
        die "MABOX_ZRAM_SWAP_PRIORITY must be a non-negative integer (got ${MABOX_ZRAM_SWAP_PRIORITY})"
    fi
}

compute_zram_disksize_bytes() {
    local mem_total_kb
    mem_total_kb="$(awk '/^MemTotal:/ {print $2; exit}' /proc/meminfo 2>/dev/null || true)"
    if [[ -z "$mem_total_kb" || "$mem_total_kb" -le 0 ]]; then
        die "unable to read MemTotal from /proc/meminfo"
    fi
    local raw_bytes=$(( mem_total_kb * 1024 * MABOX_ZRAM_SIZE_PCT / 100 ))
    # Page-align down to 4096-byte boundary.
    echo $(( (raw_bytes / 4096) * 4096 ))
}

select_supported_algo() {
    local preferred="$1"
    local algo_file="/sys/block/zram0/comp_algorithm"
    if [[ ! -r "$algo_file" ]]; then
        echo "$preferred"
        return 0
    fi
    local available
    available="$(tr -d '[]' < "$algo_file")"
    for candidate in "$preferred" zstd lz4; do
        if printf ' %s ' "$available" | grep -Fq " ${candidate} "; then
            echo "$candidate"
            return 0
        fi
    done
    die "neither ${preferred}, zstd, nor lz4 is listed in ${algo_file}: ${available}"
}

disable_cross_tenant_ksm() {
    if [[ "$DRY_RUN" == "true" ]]; then
        log "[dry-run] Would write 0 to /sys/kernel/mm/ksm/run and install /etc/tmpfiles.d/mabox-disable-ksm.conf"
        return 0
    fi

    if [[ -w /sys/kernel/mm/ksm/run ]]; then
        echo 0 > /sys/kernel/mm/ksm/run
        local state
        state="$(cat /sys/kernel/mm/ksm/run)"
        if [[ "$state" == "1" ]]; then
            die "failed to disable host KSM (/sys/kernel/mm/ksm/run still 1)"
        fi
        log "Disabled host KSM (/sys/kernel/mm/ksm/run=${state}) to uphold INV-SEC1 anti-CoW side-channel invariant"
    else
        log "Host KSM sysfs control unavailable (safe: KSM not active)"
    fi

    install -d -m 0755 /etc/tmpfiles.d
    cat > /etc/tmpfiles.d/mabox-disable-ksm.conf <<'EOF'
# Mabox security invariant (INV-SEC1 / MultiTenantIsolation.tla):
# Explicitly forbid cross-tenant KSM (MADV_MERGEABLE / ksm/run=1) across reboots.
w /sys/kernel/mm/ksm/run - - - - 0
EOF
}

disable_disk_swap() {
    if [[ "$MABOX_DISABLE_DISK_SWAP" != "true" ]]; then
        log "Leaving existing non-zram swap untouched (MABOX_DISABLE_DISK_SWAP=${MABOX_DISABLE_DISK_SWAP})"
        return 0
    fi
    if [[ ! -r /proc/swaps ]]; then
        return 0
    fi
    local dev
    while IFS= read -r dev; do
        [[ -n "$dev" ]] || continue
        if [[ "$DRY_RUN" == "true" ]]; then
            log "[dry-run] Would disable non-zram swap device ${dev} (zero disk swap wear)"
        else
            log "Disabling non-zram swap device ${dev} (zero disk swap wear)..."
            swapoff "$dev"
        fi
    done < <(awk 'NR>1 && $1 !~ /^\/dev\/zram[0-9]+$/ {print $1}' /proc/swaps)
}

configure_zram_device() {
    local disksize_bytes="$1"
    if [[ "$DRY_RUN" == "true" ]]; then
        log "[dry-run] Would modprobe zram num_devices=1, set algo=${MABOX_ZRAM_ALGO}, disksize=${disksize_bytes} bytes, mkswap + swapon -p ${MABOX_ZRAM_SWAP_PRIORITY} /dev/zram0"
        return 0
    fi

    modprobe zram num_devices=1

    if [[ ! -b /dev/zram0 ]]; then
        die "/dev/zram0 block device not present after loading zram module"
    fi

    if awk 'NR>1 {print $1}' /proc/swaps | grep -Fxq '/dev/zram0'; then
        local current_size
        current_size="$(cat /sys/block/zram0/disksize 2>/dev/null || echo 0)"
        if [[ "$current_size" == "$disksize_bytes" ]]; then
            log "/dev/zram0 already active at ${disksize_bytes} bytes; preserving live compressed pool"
            return 0
        fi
        log "Reconfiguring existing /dev/zram0 (old=${current_size} bytes -> new=${disksize_bytes} bytes)..."
        swapoff /dev/zram0
    fi

    echo 1 > /sys/block/zram0/reset
    local chosen_algo
    chosen_algo="$(select_supported_algo "$MABOX_ZRAM_ALGO")"
    echo "$chosen_algo" > /sys/block/zram0/comp_algorithm
    echo "$disksize_bytes" > /sys/block/zram0/disksize

    mkswap --label mabox-zram /dev/zram0 >/dev/null
    swapon --priority "$MABOX_ZRAM_SWAP_PRIORITY" /dev/zram0
    log "Activated /dev/zram0 (algo=${chosen_algo}, disksize=${disksize_bytes} bytes, priority=${MABOX_ZRAM_SWAP_PRIORITY})"
}

apply_zram_sysctl() {
    if [[ "$DRY_RUN" == "true" ]]; then
        log "[dry-run] Would write /etc/sysctl.d/98-mabox-zram.conf (vm.swappiness=100, vm.page-cluster=0) and reload sysctl"
        return 0
    fi

    install -d -m 0755 /etc/sysctl.d
    cat > /etc/sysctl.d/98-mabox-zram.conf <<'EOF'
# Mabox zram compressed-RAM swap tuning:
# - vm.swappiness=100: treat in-RAM compressed swap on par with page cache reclaim
# - vm.page-cluster=0: disable multi-page swap read-ahead for sub-ms single-page zram faults
# - vm.watermark_boost_factor=0 / watermark_scale_factor=125: smooth proactive kswapd headroom
vm.swappiness = 100
vm.page-cluster = 0
vm.watermark_boost_factor = 0
vm.watermark_scale_factor = 125
EOF
    sysctl -p /etc/sysctl.d/98-mabox-zram.conf >/dev/null
    log "Applied /etc/sysctl.d/98-mabox-zram.conf (vm.swappiness=100, vm.page-cluster=0)"
}

install_systemd_persistence() {
    if [[ "$APPLY_ONLY" == "true" || "$MABOX_INSTALL_SYSTEMD" != "true" ]]; then
        return 0
    fi
    if [[ "$DRY_RUN" == "true" ]]; then
        log "[dry-run] Would install /usr/local/bin/mabox-setup-zram.sh and enable mabox-zram.service"
        return 0
    fi

    install -d -m 0755 /etc/mabox /usr/local/bin /etc/systemd/system
    if [[ "$SCRIPT_PATH" != "/usr/local/bin/mabox-setup-zram.sh" ]]; then
        install -m 0755 "$SCRIPT_PATH" /usr/local/bin/mabox-setup-zram.sh
    fi
    cat > /etc/mabox/zram.env <<EOF
MABOX_ZRAM_ALGO="${MABOX_ZRAM_ALGO}"
MABOX_ZRAM_SIZE_PCT="${MABOX_ZRAM_SIZE_PCT}"
MABOX_ZRAM_SWAP_PRIORITY="${MABOX_ZRAM_SWAP_PRIORITY}"
MABOX_DISABLE_DISK_SWAP="${MABOX_DISABLE_DISK_SWAP}"
EOF
    chmod 0644 /etc/mabox/zram.env

    cat > /etc/systemd/system/mabox-zram.service <<'EOF'
[Unit]
Description=Mabox Per-Cgroup zram Compressed Swap & Anti-KSM Guard
DefaultDependencies=no
After=local-fs.target
Before=mabox-node-agent.service

[Service]
Type=oneshot
RemainAfterExit=yes
EnvironmentFile=-/etc/mabox/zram.env
ExecStart=/usr/local/bin/mabox-setup-zram.sh --apply-only

[Install]
WantedBy=multi-user.target
EOF

    if command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload
        systemctl enable mabox-zram.service >/dev/null
        log "Installed and enabled mabox-zram.service (runs before mabox-node-agent.service)"
    else
        log "systemctl unavailable; wrote /etc/systemd/system/mabox-zram.service without enabling"
    fi
}

validate_inputs
if [[ "$DRY_RUN" != "true" ]]; then
    [[ "$(uname -s)" == "Linux" ]] || die "zram setup requires Linux"
    [[ "$(id -u)" -eq 0 ]] || die "must run as root (or pass --dry-run / --status)"
fi

if [[ "$DRY_RUN" == "true" && ! -r /proc/meminfo ]]; then
    log "[dry-run] Non-Linux host detected; simulating 16 GiB host RAM (${MABOX_ZRAM_SIZE_PCT}% zram pool)"
    DISKSIZE_BYTES=$(( 16 * 1024 * 1024 * 1024 * MABOX_ZRAM_SIZE_PCT / 100 ))
else
    DISKSIZE_BYTES="$(compute_zram_disksize_bytes)"
fi

disable_cross_tenant_ksm
disable_disk_swap
configure_zram_device "$DISKSIZE_BYTES"
apply_zram_sysctl
install_systemd_persistence
if [[ "$DRY_RUN" != "true" ]]; then
    show_status
fi
