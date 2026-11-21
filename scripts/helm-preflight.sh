#!/usr/bin/env bash

set -euo pipefail

if [[ $# -ne 1 ]]; then
    echo "usage: scripts/helm-preflight.sh <rendered-manifest>" >&2
    exit 2
fi

manifest="$1"
[[ -s "$manifest" ]] || {
    echo "rendered manifest is empty: $manifest" >&2
    exit 1
}

required_patterns=(
    'name: kvm-preflight'
    '/dev/kvm'
    'mabox.io/kvm: "true"'
    'privileged: true'
    'serve-control'
    'name: artifact-loader'
    '/opt/mabox/artifacts'
    'subPath: rootfs.ext4'
    'name: MABOX_STORAGE_BACKEND'
    'name: MABOX_OBJECT_STORE_ENDPOINT'
    'name: MABOX_OBJECT_STORE_BUCKET'
)

for pattern in "${required_patterns[@]}"; do
    if ! grep -Fq "$pattern" "$manifest"; then
        echo "missing KVM worker preflight contract: $pattern" >&2
        exit 1
    fi
done

echo "KVM worker and artifact provisioning contracts verified in $manifest"
