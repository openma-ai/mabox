#!/usr/bin/env bash
#
# Real-Linux E2E smoke test for KVM-free L1 `crun` and L2 `gVisor` (`runsc`)
# arbitrary OCI execution, Linux `overlayfs`, isolated `/30` `veth` + `netns`,
# atomic `nftables` unconditional IMDS (`169.254.169.254`) blocking, `DirectTcp`
# HTTP Serverless ingress, and static `mabox-pause` PID 1 handling.
#
# Usage (as root on any Linux VM with crun and/or runsc + iproute2 + nftables):
#   sudo ./deploy/serverless/smoke-linux-oci.sh --runtime both
#   sudo ./deploy/serverless/smoke-linux-oci.sh --runtime crun --port 18080
#   sudo ./deploy/serverless/smoke-linux-oci.sh --runtime gvisor --skip-cargo

set -euo pipefail

RUNTIME="both"
HTTP_PORT="18080"
SKIP_CARGO="false"
PAUSE_BIN="${MABOX_PAUSE_BIN:-/opt/mabox/artifacts/mabox-pause}"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --runtime)
            RUNTIME="${2:?missing value for --runtime}"
            shift 2
            ;;
        --port)
            HTTP_PORT="${2:?missing value for --port}"
            shift 2
            ;;
        --pause-bin)
            PAUSE_BIN="${2:?missing value for --pause-bin}"
            shift 2
            ;;
        --skip-cargo)
            SKIP_CARGO="true"
            shift
            ;;
        *)
            echo "Usage: $0 [--runtime crun|gvisor|both] [--port 18080] [--pause-bin PATH] [--skip-cargo]" >&2
            exit 2
            ;;
    esac
done

log() { printf '[smoke-linux-oci] %s\n' "$*"; }
fail() { printf '[smoke-linux-oci] FAIL: %s\n' "$*" >&2; exit 1; }

[[ "$(uname -s)" == "Linux" ]] || fail "this smoke test must run on Linux (got $(uname -s))"
[[ "${EUID:-$(id -u)}" -eq 0 ]] || fail "must run as root for overlayfs, ip netns, and nftables"
for bin in ip nft mount umount curl; do
    command -v "$bin" >/dev/null 2>&1 || fail "missing required Linux tool: ${bin}"
done

TMP_ROOT="$(mktemp -d /tmp/mabox-smoke-oci.XXXXXX)"
CLEANUP_NETNS=()
CLEANUP_VETH=()
CLEANUP_NFT=()
CLEANUP_MOUNTS=()
CLEANUP_CRUN=()
CLEANUP_RUNSC=()

cleanup() {
    set +e
    for cid in "${CLEANUP_CRUN[@]:-}"; do
        [[ -n "$cid" ]] || continue
        crun --root "${TMP_ROOT}/crun-state" kill "$cid" KILL >/dev/null 2>&1 || true
        crun --root "${TMP_ROOT}/crun-state" delete --force "$cid" >/dev/null 2>&1 || true
    done
    for cid in "${CLEANUP_RUNSC[@]:-}"; do
        [[ -n "$cid" ]] || continue
        runsc --root "${TMP_ROOT}/gvisor-state" kill "$cid" KILL >/dev/null 2>&1 || true
        runsc --root "${TMP_ROOT}/gvisor-state" delete --force "$cid" >/dev/null 2>&1 || true
    done
    for tbl in "${CLEANUP_NFT[@]:-}"; do
        [[ -n "$tbl" ]] || continue
        nft delete table inet "$tbl" >/dev/null 2>&1 || true
    done
    for veth in "${CLEANUP_VETH[@]:-}"; do
        [[ -n "$veth" ]] || continue
        ip link del "$veth" >/dev/null 2>&1 || true
    done
    for ns in "${CLEANUP_NETNS[@]:-}"; do
        [[ -n "$ns" ]] || continue
        ip netns delete "$ns" >/dev/null 2>&1 || true
    done
    for mnt in "${CLEANUP_MOUNTS[@]:-}"; do
        [[ -n "$mnt" ]] || continue
        umount -l "$mnt" >/dev/null 2>&1 || true
    done
    # runsc creates a bind-mounted null-netns under its --root directory.
    umount -l "${TMP_ROOT}/gvisor-state/null-netns" >/dev/null 2>&1 || true
    rm -rf "$TMP_ROOT"
}
trap cleanup EXIT

prepare_min_rootfs() {
    local dst="$1"
    mkdir -p "${dst}/bin" "${dst}/etc" "${dst}/proc" "${dst}/dev" "${dst}/tmp" "${dst}/sys" "${dst}/workspace"
    if command -v busybox >/dev/null 2>&1; then
        cp -L "$(command -v busybox)" "${dst}/bin/busybox"
        chmod 0755 "${dst}/bin/busybox"
        ln -sfn busybox "${dst}/bin/sh"
        ln -sfn busybox "${dst}/bin/nc"
        ln -sfn busybox "${dst}/bin/sleep"
        ln -sfn busybox "${dst}/bin/wget"
    else
        fail "install busybox-static (apt-get install -y busybox-static) for self-contained rootfs smoke test"
    fi
    printf 'nameserver 1.1.1.1\n' >"${dst}/etc/resolv.conf"
}

verify_overlayfs() {
    log "1) Verifying Linux overlayfs (immutable lowerdir + writable upperdir)..."
    local lower="${TMP_ROOT}/ov-lower"
    local upper="${TMP_ROOT}/ov-upper"
    local work="${TMP_ROOT}/ov-work"
    local merged="${TMP_ROOT}/ov-merged"
    mkdir -p "$lower" "$upper" "$work" "$merged"
    printf 'base-immutable\n' >"${lower}/base.txt"
    modprobe overlay 2>/dev/null || true
    mount -t overlay overlay -o "lowerdir=${lower},upperdir=${upper},workdir=${work}" "$merged"
    CLEANUP_MOUNTS+=("$merged")

    printf 'upper-write\n' >"${merged}/sandbox.txt"
    [[ -f "${upper}/sandbox.txt" ]] || fail "overlayfs write did not land in upperdir"
    [[ ! -e "${lower}/sandbox.txt" ]] || fail "overlayfs mutated immutable lowerdir"
    umount "$merged"
    log "   PASS: overlayfs lowerdir stayed clean while upperdir captured writes"
}

setup_veth_imds_guard() {
    local ns="$1"
    local hveth="$2"
    local cveth="$3"
    local host_ip="$4"
    local cont_ip="$5"
    local tbl="$6"

    sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
    ip netns add "$ns"
    CLEANUP_NETNS+=("$ns")
    ip link add "$hveth" type veth peer name "$cveth"
    CLEANUP_VETH+=("$hveth")
    ip link set "$cveth" netns "$ns"
    ip addr add "${host_ip}/30" dev "$hveth"
    ip link set "$hveth" up
    ip -n "$ns" link set lo up
    ip -n "$ns" link set "$cveth" name eth0
    ip -n "$ns" addr add "${cont_ip}/30" dev eth0
    ip -n "$ns" link set eth0 up
    ip -n "$ns" route add default via "$host_ip" dev eth0

    nft -f - <<EOF
table inet ${tbl}
delete table inet ${tbl}
table inet ${tbl} {
  chain input {
    type filter hook input priority 0; policy accept;
    iifname "${hveth}" ip saddr != ${cont_ip} drop
    iifname "${hveth}" ct state established,related accept
    iifname "${hveth}" drop
  }
  chain forward {
    type filter hook forward priority 0; policy accept;
    iifname "${hveth}" ip saddr != ${cont_ip} drop
    iifname "${hveth}" ip daddr 169.254.169.254 drop
    iifname "${hveth}" ip daddr 169.254.0.0/16 drop
    iifname "${hveth}" ip6 daddr fe80::/10 drop
    iifname "${hveth}" ct state established,related accept
    oifname "${hveth}" ct state established,related accept
    oifname "${hveth}" ip daddr ${cont_ip} accept
    iifname "${hveth}" drop
  }
}
EOF
    CLEANUP_NFT+=("$tbl")
}

verify_imds_blocked_in_netns() {
    local ns="$1"
    if ip netns exec "$ns" curl -fsS --connect-timeout 1 --max-time 2 \
        -H "Metadata-Flavor: Google" \
        http://169.254.169.254/computeMetadata/v1/project/project-id >/dev/null 2>&1; then
        fail "SECURITY REGRESSION: netns ${ns} reached cloud IMDS 169.254.169.254!"
    fi
    log "   PASS: cloud IMDS 169.254.169.254 unconditionally blocked from netns ${ns}"
}

smoke_runtime() {
    local kind="$1"
    local ns="mbx_smoke_${kind}"
    local hveth="mbxs${kind:0:2}h"
    local cveth="mbxs${kind:0:2}c"
    local host_ip cont_ip tbl
    if [[ "$kind" == "crun" ]]; then
        command -v crun >/dev/null 2>&1 || fail "crun not installed"
        host_ip="10.200.250.1"
        cont_ip="10.200.250.2"
        tbl="mbx_crun_smoke_fw"
    else
        command -v runsc >/dev/null 2>&1 || fail "runsc not installed"
        host_ip="10.201.250.1"
        cont_ip="10.201.250.2"
        tbl="mbx_gv_smoke_fw"
    fi

    log "2) Smoke-testing ${kind} with overlayfs + veth (${cont_ip}) + IMDS guard + DirectTcp HTTP..."
    setup_veth_imds_guard "$ns" "$hveth" "$cveth" "$host_ip" "$cont_ip" "$tbl"
    verify_imds_blocked_in_netns "$ns"

    local lower="${TMP_ROOT}/${kind}-lower"
    local bundle="${TMP_ROOT}/${kind}-bundle"
    local upper="${bundle}/upper"
    local work="${bundle}/work"
    local rootfs="${bundle}/rootfs"
    prepare_min_rootfs "$lower"
    mkdir -p "$upper" "$work" "$rootfs"
    mount -t overlay overlay -o "lowerdir=${lower},upperdir=${upper},workdir=${work}" "$rootfs"
    CLEANUP_MOUNTS+=("$rootfs")

    cat >"${bundle}/config.json" <<EOF
{
  "ociVersion": "1.0.2",
  "hostname": "mabox-smoke-${kind}",
  "process": {
    "terminal": false,
    "user": { "uid": 0, "gid": 0 },
    "args": ["/bin/sh", "-c", "while :; do printf 'HTTP/1.1 200 OK\\r\\nContent-Length: 9\\r\\nConnection: close\\r\\n\\r\\nsmoke-ok\\n' | /bin/nc -l -p ${HTTP_PORT}; done"],
    "env": ["PATH=/bin:/usr/bin", "PORT=${HTTP_PORT}"],
    "cwd": "/",
    "noNewPrivileges": true
  },
  "root": { "path": "rootfs", "readonly": false },
  "mounts": [
    { "destination": "/proc", "type": "proc", "source": "proc" },
    { "destination": "/dev", "type": "tmpfs", "source": "tmpfs", "options": ["nosuid","strictatime","mode=755","size=65536k"] }
  ],
  "linux": {
    "namespaces": [
      { "type": "pid" },
      { "type": "ipc" },
      { "type": "uts" },
      { "type": "mount" },
      { "type": "network", "path": "/var/run/netns/${ns}" }
    ]
  }
}
EOF

    local cid="mbx-smoke-${kind}-$$"
    if [[ "$kind" == "crun" ]]; then
        mkdir -p "${TMP_ROOT}/crun-state"
        crun --root "${TMP_ROOT}/crun-state" run -d --bundle "$bundle" "$cid"
        CLEANUP_CRUN+=("$cid")
    else
        mkdir -p "${TMP_ROOT}/gvisor-state"
        runsc --root "${TMP_ROOT}/gvisor-state" --platform=systrap --network=sandbox \
            run --detach --bundle "$bundle" "$cid"
        CLEANUP_RUNSC+=("$cid")
    fi

    local resp=""
    for _ in $(seq 1 20); do
        if resp="$(curl -fsS --connect-timeout 1 --max-time 2 "http://${cont_ip}:${HTTP_PORT}/" 2>/dev/null)"; then
            break
        fi
        sleep 0.25
    done
    [[ "$resp" == "smoke-ok" ]] || fail "${kind} DirectTcp HTTP ingress failed (got: ${resp:?empty})"
    log "   PASS: ${kind} DirectTcp HTTP ingress http://${cont_ip}:${HTTP_PORT}/ returned 'smoke-ok'"

    if [[ -x "$PAUSE_BIN" ]]; then
        log "   Checking static mabox-pause helper (${PAUSE_BIN}) SIGTERM exit..."
        "$PAUSE_BIN" &
        local ppid=$!
        sleep 0.1
        kill -TERM "$ppid"
        wait "$ppid" || fail "mabox-pause did not exit 0 on SIGTERM"
        log "   PASS: mabox-pause exited cleanly with status 0 on SIGTERM"
    fi
}

verify_overlayfs
case "$RUNTIME" in
    crun)
        smoke_runtime crun
        ;;
    gvisor)
        smoke_runtime gvisor
        ;;
    both)
        smoke_runtime crun
        smoke_runtime gvisor
        ;;
    *)
        fail "unsupported --runtime ${RUNTIME} (use crun, gvisor, or both)"
        ;;
esac

if [[ "$SKIP_CARGO" != "true" ]] && command -v cargo >/dev/null 2>&1 && [[ -f Cargo.toml ]]; then
    log "3) Running mabox-node Linux regression tests (crun + gvisor + isolate)..."
    cargo test -p mabox-node --lib -- crun::tests gvisor::tests isolate::tests
fi

log "ALL LINUX E2E SMOKE CHECKS PASSED!"
