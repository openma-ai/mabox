#!/usr/bin/env bash
#
# Pre-bake a custom GCE Intel nested-KVM worker image for mabox.
#
# Pre-staging xfsprogs, mabox-node-agent, firecracker, vmlinux, and rootfs.ext4
# into a custom GCE image eliminates apt-get and GCS artifact downloads on boot,
# reducing 0->1 and burst worker cold-start latency from ~35-50s down to ~15-20s.
#
# Usage:
#   PROJECT_ID=my-proj ZONE=us-central1-a \
#     ARTIFACTS_GCS_PREFIX=gs://my-bucket/artifacts/v0.1.0 \
#     IMAGE_NAME=mabox-kvm-worker-v1 \
#     ./deploy/serverless/bake-worker-image.sh

set -euo pipefail

PROJECT_ID="${PROJECT_ID:?PROJECT_ID is required}"
ZONE="${ZONE:-us-central1-a}"
ARTIFACTS_GCS_PREFIX="${ARTIFACTS_GCS_PREFIX:?ARTIFACTS_GCS_PREFIX (gs://bucket/prefix) is required}"
IMAGE_NAME="${IMAGE_NAME:-mabox-kvm-worker-$(date -u +%Y%m%d%H%M)}"
IMAGE_FAMILY="${IMAGE_FAMILY:-mabox-kvm-worker}"
BUILDER_VM="${BUILDER_VM:-mabox-image-builder-$(date -u +%s)}"
BUILDER_MACHINE_TYPE="${BUILDER_MACHINE_TYPE:-n4-highcpu-4}"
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

echo "[bake-worker-image] Launching temporary builder VM ${BUILDER_VM} (${BUILDER_MACHINE_TYPE}) in ${ZONE}..."
gcloud compute instances create "$BUILDER_VM" \
    --project="$PROJECT_ID" \
    --zone="$ZONE" \
    --machine-type="$BUILDER_MACHINE_TYPE" \
    --enable-nested-virtualization \
    --image-family="$SOURCE_IMAGE_FAMILY" \
    --image-project="$SOURCE_IMAGE_PROJECT" \
    --service-account="$WORKER_SA" \
    --scopes=cloud-platform \
    --boot-disk-size=20GB \
    --quiet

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
gcloud storage cp \"${PREFIX}/firecracker\" /opt/mabox/artifacts/firecracker
gcloud storage cp \"${PREFIX}/vmlinux\" /opt/mabox/artifacts/vmlinux
gcloud storage cp \"${PREFIX}/rootfs.ext4\" /opt/mabox/artifacts/rootfs.ext4
if [[ -n \"${VERIFY_SHA256SUMS:-}\" ]]; then
    gcloud storage cp \"${PREFIX}/SHA256SUMS\" /tmp/mabox.SHA256SUMS
    (cd /opt/mabox/artifacts && sha256sum -c --ignore-missing /tmp/mabox.SHA256SUMS)
    rm -f /tmp/mabox.SHA256SUMS
fi
chmod 0755 /usr/local/bin/mabox-node-agent /opt/mabox/artifacts/firecracker
ln -sfn /opt/mabox/artifacts/rootfs.ext4 /rootfs.ext4
apt-get clean
rm -rf /var/lib/apt/lists/*
sync
'"

echo "[bake-worker-image] Stopping builder VM ${BUILDER_VM}..."
gcloud compute instances stop "$BUILDER_VM" \
    --project="$PROJECT_ID" \
    --zone="$ZONE" \
    --quiet

echo "[bake-worker-image] Creating custom GCE image ${IMAGE_NAME} (family: ${IMAGE_FAMILY}) with nested-virt license..."
gcloud compute images create "$IMAGE_NAME" \
    --project="$PROJECT_ID" \
    --source-disk="$BUILDER_VM" \
    --source-disk-zone="$ZONE" \
    --family="$IMAGE_FAMILY" \
    --licenses="https://www.googleapis.com/compute/v1/projects/vm-options/global/licenses/enable-vmx" \
    --quiet

echo "[bake-worker-image] Done! Set MABOX_GCE_IMAGE=${IMAGE_NAME} (or MABOX_GCE_IMAGE_FAMILY=${IMAGE_FAMILY}, MABOX_GCE_IMAGE_PROJECT=${PROJECT_ID})."
