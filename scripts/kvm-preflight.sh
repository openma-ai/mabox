#!/usr/bin/env bash

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

evidence_path="${MABOX_PREFLIGHT_OUTPUT:-target/evidence/kvm-preflight.json}"
firecracker_bin="${MABOX_FIRECRACKER_BIN:?set MABOX_FIRECRACKER_BIN}"
kernel_image="${MABOX_KERNEL_IMAGE:?set MABOX_KERNEL_IMAGE}"
rootfs="${MABOX_ROOTFS:?set MABOX_ROOTFS}"
state_dir="${MABOX_TEST_STATE_DIR:-${TMPDIR:-/tmp}/mabox-firecracker-test}"

if [[ "$(uname -s)" != "Linux" ]]; then
    echo "Firecracker integration requires Linux with KVM" >&2
    exit 1
fi

if [[ ! -r /dev/kvm || ! -w /dev/kvm ]]; then
    echo "Firecracker integration requires readable and writable /dev/kvm" >&2
    exit 1
fi

if [[ ! -x "$firecracker_bin" ]]; then
    echo "Firecracker binary is not executable: $firecracker_bin" >&2
    exit 1
fi
if [[ ! -f "$kernel_image" || ! -s "$kernel_image" ]]; then
    echo "kernel image is missing or empty: $kernel_image" >&2
    exit 1
fi
if [[ ! -f "$rootfs" || ! -s "$rootfs" ]]; then
    echo "rootfs is missing or empty: $rootfs" >&2
    exit 1
fi

mkdir -p "$state_dir" "$(dirname "$evidence_path")"
if [[ ! -w "$state_dir" ]]; then
    echo "state directory is not writable: $state_dir" >&2
    exit 1
fi

firecracker_version="$($firecracker_bin --version 2>&1)"
sha256() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    else
        shasum -a 256 "$1" | awk '{print $1}'
    fi
}

export MABOX_PREFLIGHT_EVIDENCE="$evidence_path"
export MABOX_PREFLIGHT_FIRECRACKER_VERSION="$firecracker_version"
firecracker_sha256="$(sha256 "$firecracker_bin")"
kernel_sha256="$(sha256 "$kernel_image")"
rootfs_sha256="$(sha256 "$rootfs")"
export MABOX_PREFLIGHT_FIRECRACKER_SHA256="$firecracker_sha256"
export MABOX_PREFLIGHT_KERNEL_SHA256="$kernel_sha256"
export MABOX_PREFLIGHT_ROOTFS_SHA256="$rootfs_sha256"
export MABOX_PREFLIGHT_STATE_DIR="$state_dir"

python3 - <<'PY'
import json
import os
from pathlib import Path

path = Path(os.environ["MABOX_PREFLIGHT_EVIDENCE"])
payload = {
    "status": "ready",
    "platform": os.uname().sysname,
    "kvm": {"path": "/dev/kvm", "readable": True, "writable": True},
    "firecracker": {
        "path": os.environ["MABOX_FIRECRACKER_BIN"],
        "version": os.environ["MABOX_PREFLIGHT_FIRECRACKER_VERSION"].strip(),
        "sha256": os.environ["MABOX_PREFLIGHT_FIRECRACKER_SHA256"],
    },
    "kernel": {
        "path": os.environ["MABOX_KERNEL_IMAGE"],
        "sha256": os.environ["MABOX_PREFLIGHT_KERNEL_SHA256"],
    },
    "rootfs": {
        "path": os.environ["MABOX_ROOTFS"],
        "sha256": os.environ["MABOX_PREFLIGHT_ROOTFS_SHA256"],
    },
    "state_dir": os.environ["MABOX_PREFLIGHT_STATE_DIR"],
}
path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(json.dumps(payload, sort_keys=True))
PY
