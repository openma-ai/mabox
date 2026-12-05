#!/usr/bin/env bash
#
# Pre-bake a custom GCE worker image for mabox (K8s-free deployment).
#
# Supports four K8s-free worker profiles via WORKER_PROFILE:
#   - `kvm` (default): Intel nested-KVM Firecracker worker (`IsolationClass::MicroVm`, L3)
#   - `gvisor-gpu`: gVisor (`runsc` + `--nvproxy` GPU) worker (`IsolationClass::UserKernel`, L2)
#   - `crun`: daemonless hardened `crun` + cgroup v2 worker (`IsolationClass::Container`, L1)
#   - `isolate`: `wasmtime` WASI-HTTP + optional `workerd` L0 worker (`IsolationClass::Isolate`, L0)
#
# Usage:
#   PROJECT_ID=my-proj ZONE=us-central1-a \
#     ARTIFACTS_GCS_PREFIX=gs://my-bucket/artifacts/v0.1.0 \
#     WORKER_PROFILE=kvm \
#     ./deploy/serverless/bake-worker-image.sh

set -euo pipefail

PROJECT_ID="${PROJECT_ID:?PROJECT_ID is required}"
ZONE="${ZONE:-us-central1-a}"
WORKER_PROFILE="${WORKER_PROFILE:-kvm}"
ARTIFACTS_GCS_PREFIX="${ARTIFACTS_GCS_PREFIX:?ARTIFACTS_GCS_PREFIX (gs://bucket/prefix) is required}"
case "$WORKER_PROFILE" in
    gvisor-gpu)
        IMAGE_NAME="${IMAGE_NAME:-mabox-gvisor-gpu-worker-$(date -u +%Y%m%d%H%M)}"
        IMAGE_FAMILY="${IMAGE_FAMILY:-mabox-gvisor-gpu-worker}"
        ;;
    crun)
        IMAGE_NAME="${IMAGE_NAME:-mabox-crun-worker-$(date -u +%Y%m%d%H%M)}"
        IMAGE_FAMILY="${IMAGE_FAMILY:-mabox-crun-worker}"
        ;;
    isolate)
        IMAGE_NAME="${IMAGE_NAME:-mabox-isolate-worker-$(date -u +%Y%m%d%H%M)}"
        IMAGE_FAMILY="${IMAGE_FAMILY:-mabox-isolate-worker}"
        ;;
    *)
        IMAGE_NAME="${IMAGE_NAME:-mabox-kvm-worker-$(date -u +%Y%m%d%H%M)}"
        IMAGE_FAMILY="${IMAGE_FAMILY:-mabox-kvm-worker}"
        ;;
esac
RUNSC_URL="${RUNSC_URL:-https://storage.googleapis.com/gvisor/releases/release/latest/x86_64/runsc}"
WASMTIME_VERSION="${WASMTIME_VERSION:-v29.0.1}"
WORKERD_URL="${WORKERD_URL:-}"
BUILDER_VM="${BUILDER_VM:-mabox-image-builder-$(date -u +%s)}"
if [[ "$WORKER_PROFILE" == "kvm" ]]; then
    BUILDER_MACHINE_TYPE="${BUILDER_MACHINE_TYPE:-n4-highcpu-4}"
else
    BUILDER_MACHINE_TYPE="${BUILDER_MACHINE_TYPE:-e2-standard-4}"
fi
SOURCE_IMAGE_FAMILY="${SOURCE_IMAGE_FAMILY:-debian-12}"
SOURCE_IMAGE_PROJECT="${SOURCE_IMAGE_PROJECT:-debian-cloud}"
WORKER_SA="${WORKER_SA:-mabox-worker@${PROJECT_ID}.iam.gserviceaccount.com}"

cleanup() {
    gcloud compute instances delete "$BUILDER_VM" \
        --project="$PROJECT_ID" \
        --zone="$ZONE" \
        --quiet >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "[bake-worker-image] Launching temporary builder VM ${BUILDER_VM} (${BUILDER_MACHINE_TYPE}, profile=${WORKER_PROFILE}) in ${ZONE}..."
CREATE_ARGS=(
    --project="$PROJECT_ID"
    --zone="$ZONE"
    --machine-type="$BUILDER_MACHINE_TYPE"
    --image-family="$SOURCE_IMAGE_FAMILY"
    --image-project="$SOURCE_IMAGE_PROJECT"
    --service-account="$WORKER_SA"
    --scopes=cloud-platform
    --boot-disk-size=20GB
    --quiet
)
if [[ "$WORKER_PROFILE" == "kvm" ]]; then
    CREATE_ARGS+=(--enable-nested-virtualization)
fi
gcloud compute instances create "$BUILDER_VM" "${CREATE_ARGS[@]}"

echo "[bake-worker-image] Waiting for SSH readiness and staging xfsprogs + runtime artifacts..."
PREFIX="${ARTIFACTS_GCS_PREFIX%/}"
for _ in $(seq 1 30); do
    if gcloud compute ssh "$BUILDER_VM" \
        --project="$PROJECT_ID" \
        --zone="$ZONE" \
        --quiet \
        --command="true" >/dev/null 2>&1; then
        break
    fi
    sleep 3
done

gcloud compute ssh "$BUILDER_VM" \
    --project="$PROJECT_ID" \
    --zone="$ZONE" \
    --quiet \
    --command="sudo bash -euo pipefail -c '
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends xfsprogs curl ca-certificates
install -d -m 0755 /usr/local/bin /opt/mabox/artifacts /opt/mabox/slots /etc/mabox /var/lib/mabox
gcloud storage cp \"${PREFIX}/mabox-node-agent\" /usr/local/bin/mabox-node-agent
if gcloud storage cp \"${PREFIX}/mabox-vm-shim\" /usr/local/bin/mabox-vm-shim 2>/dev/null; then
    chmod 0755 /usr/local/bin/mabox-vm-shim
fi
if gcloud storage cp \"${PREFIX}/mabox-pause\" /opt/mabox/artifacts/mabox-pause 2>/dev/null; then
    chmod 0755 /opt/mabox/artifacts/mabox-pause
    ln -sfn /opt/mabox/artifacts/mabox-pause /usr/local/bin/mabox-pause
fi
if [[ \"${WORKER_PROFILE}\" == \"gvisor-gpu\" ]]; then
    apt-get install -y -qq --no-install-recommends iproute2 nftables
    if curl -fsSL \"${RUNSC_URL}\" -o /usr/local/bin/runsc 2>/dev/null; then
        chmod 0755 /usr/local/bin/runsc
    else
        apt-get install -y -qq --no-install-recommends gnupg
        curl -fsSL https://gvisor.dev/archive.key | gpg --dearmor -o /usr/share/keyrings/gvisor-archive-keyring.gpg
        echo \"deb [arch=amd64 signed-by=/usr/share/keyrings/gvisor-archive-keyring.gpg] https://storage.googleapis.com/gvisor/releases release main\" >/etc/apt/sources.list.d/gvisor.list
        apt-get update -qq
        apt-get install -y -qq --no-install-recommends runsc
        ln -sfn \"\$(command -v runsc)\" /usr/local/bin/runsc
    fi
    cat >/etc/mabox/gvisor-worker.env <<EOF
MABOX_RUNTIME=gvisor
MABOX_GVISOR_PLATFORM=systrap
MABOX_GVISOR_NETWORK=sandbox
MABOX_GVISOR_OVERLAYFS=true
MABOX_GVISOR_PULL_OCI=true
MABOX_GVISOR_READ_ONLY_ROOTFS=false
MABOX_GVISOR_NVPROXY=true
MABOX_ALLOWED_CLOUD_ISOLATION_CLASSES=user_kernel
MABOX_RUNSC_BIN=/usr/local/bin/runsc
MABOX_PAUSE_BIN=/opt/mabox/artifacts/mabox-pause
EOF
elif [[ \"${WORKER_PROFILE}\" == \"crun\" ]]; then
    apt-get install -y -qq --no-install-recommends crun iproute2 nftables
    cat >/etc/mabox/crun-worker.env <<EOF
MABOX_RUNTIME=crun
MABOX_ALLOWED_CLOUD_ISOLATION_CLASSES=container
MABOX_CRUN_NETWORK_MODE=veth
MABOX_CRUN_OVERLAYFS=true
MABOX_CRUN_PULL_OCI=true
MABOX_CRUN_READ_ONLY_ROOTFS=false
MABOX_PAUSE_BIN=/opt/mabox/artifacts/mabox-pause
EOF
elif [[ \"${WORKER_PROFILE}\" == \"isolate\" ]]; then
    apt-get install -y -qq --no-install-recommends xz-utils nftables
    ARCH=\$(uname -m)
    WT_URL=\"https://github.com/bytecodealliance/wasmtime/releases/download/${WASMTIME_VERSION}/wasmtime-${WASMTIME_VERSION}-\${ARCH}-linux.tar.xz\"
    curl -fsSL \"\${WT_URL}\" | tar -xJ --strip-components=1 -C /usr/local/bin --wildcards '*/wasmtime'
    chmod 0755 /usr/local/bin/wasmtime
    if [[ -n \"${WORKERD_URL}\" ]]; then
        curl -fsSL \"${WORKERD_URL}\" -o /usr/local/bin/workerd
        chmod 0755 /usr/local/bin/workerd
    fi
    cat >/etc/mabox/isolate-worker.env <<EOF
MABOX_RUNTIME=isolate
MABOX_ISOLATE_ENGINE=wasmtime
MABOX_ISOLATE_PRECOMPILE=true
MABOX_ISOLATE_PULL_OCI=true
MABOX_ISOLATE_READINESS_TIMEOUT_MS=5000
MABOX_WASMTIME_BIN=/usr/local/bin/wasmtime
MABOX_ALLOWED_CLOUD_ISOLATION_CLASSES=isolate
EOF
else
    gcloud storage cp \"${PREFIX}/firecracker\" /opt/mabox/artifacts/firecracker
    gcloud storage cp \"${PREFIX}/vmlinux\" /opt/mabox/artifacts/vmlinux
    gcloud storage cp \"${PREFIX}/rootfs.ext4\" /opt/mabox/artifacts/rootfs.ext4
    chmod 0755 /opt/mabox/artifacts/firecracker
    ln -sfn /opt/mabox/artifacts/rootfs.ext4 /rootfs.ext4
fi
if [[ -n \"${VERIFY_SHA256SUMS:-}\" ]]; then
    gcloud storage cp \"${PREFIX}/SHA256SUMS\" /tmp/mabox.SHA256SUMS
    (cd /opt/mabox/artifacts && sha256sum -c --ignore-missing /tmp/mabox.SHA256SUMS)
    rm -f /tmp/mabox.SHA256SUMS
fi
chmod 0755 /usr/local/bin/mabox-node-agent
apt-get clean
rm -rf /var/lib/apt/lists/*
sync
'"

echo "[bake-worker-image] Stopping builder VM ${BUILDER_VM}..."
gcloud compute instances stop "$BUILDER_VM" \
    --project="$PROJECT_ID" \
    --zone="$ZONE" \
    --quiet

IMAGE_CREATE_ARGS=(
    --project="$PROJECT_ID"
    --source-disk="$BUILDER_VM"
    --source-disk-zone="$ZONE"
    --family="$IMAGE_FAMILY"
    --quiet
)
if [[ "$WORKER_PROFILE" == "kvm" ]]; then
    echo "[bake-worker-image] Creating custom GCE KVM image ${IMAGE_NAME} (family: ${IMAGE_FAMILY}) with nested-virt license..."
    IMAGE_CREATE_ARGS+=(--licenses="https://www.googleapis.com/compute/v1/projects/vm-options/global/licenses/enable-vmx")
else
    echo "[bake-worker-image] Creating custom KVM-free GCE image ${IMAGE_NAME} (family: ${IMAGE_FAMILY}, profile=${WORKER_PROFILE})..."
fi
gcloud compute images create "$IMAGE_NAME" "${IMAGE_CREATE_ARGS[@]}"

echo "[bake-worker-image] Done! Set MABOX_GCE_IMAGE=${IMAGE_NAME} (or MABOX_GCE_IMAGE_FAMILY=${IMAGE_FAMILY}, MABOX_GCE_IMAGE_PROJECT=${PROJECT_ID})."
