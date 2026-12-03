#!/usr/bin/env bash
#
# End-to-end GCP provisioning for a $0-idle Mabox deployment:
#   - Always Free e2-micro anchor (us-central1-a, 30GB pd-standard) hosting
#     PostgreSQL 17 + daily disk snapshot schedule + hourly pg_dump to GCS +
#     Caddy + mabox-edge-proxy + lightweight OTel Collector (GCP Observability)
#   - Cloud Run minScale: 0 mabox-control-server with Direct VPC Egress and
#     request-based billing (--cpu-throttling)
#   - Cloud Scheduler 1-minute autoscaler reconcile job (free tier)
#
# Usage:
#   PROJECT_ID=my-gcp-project \
#   BUCKET=my-mabox-bucket \
#   CONTROL_IMAGE=us-central1-docker.pkg.dev/my-gcp-project/mabox/control-server:latest \
#   ./deploy/serverless/setup-free-anchor-gcp.sh

set -euo pipefail

PROJECT_ID="${PROJECT_ID:?PROJECT_ID is required}"
BUCKET="${BUCKET:?BUCKET is required}"
CONTROL_IMAGE="${CONTROL_IMAGE:?CONTROL_IMAGE is required}"
REGION="${REGION:-us-central1}"
ZONE="${ZONE:-us-central1-a}"
ANCHOR_NAME="${ANCHOR_NAME:-mabox-anchor-${REGION}}"
ARTIFACT_PREFIX="${ARTIFACT_PREFIX:-gs://${BUCKET}/artifacts/v0.1.0}"
PREVIEW_DOMAIN="${PREVIEW_DOMAIN:-mabox.local}"
MIN_NODES="${MIN_NODES:-0}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

ensure_sa() {
  local name="$1" display="$2"
  if ! gcloud iam service-accounts describe "${name}@${PROJECT_ID}.iam.gserviceaccount.com" \
      --project="${PROJECT_ID}" --quiet >/dev/null 2>&1; then
    gcloud iam service-accounts create "${name}" \
      --project="${PROJECT_ID}" --display-name="${display}" --quiet
  fi
}

ensure_secret_random() {
  local name="$1" bytes="$2"
  if ! gcloud secrets describe "${name}" --project="${PROJECT_ID}" --quiet >/dev/null 2>&1; then
    gcloud secrets create "${name}" --project="${PROJECT_ID}" \
      --replication-policy=user-managed --locations="${REGION}" --quiet
    openssl rand -hex "${bytes}" | tr -d '\n' \
      | gcloud secrets versions add "${name}" --project="${PROJECT_ID}" --data-file=- --quiet >/dev/null
  fi
}

echo "=== [1/7] Enable required GCP APIs ==="
gcloud services enable --project="${PROJECT_ID}" --quiet \
  compute.googleapis.com run.googleapis.com secretmanager.googleapis.com \
  cloudscheduler.googleapis.com iam.googleapis.com artifactregistry.googleapis.com \
  cloudbuild.googleapis.com logging.googleapis.com monitoring.googleapis.com \
  cloudtrace.googleapis.com telemetry.googleapis.com observability.googleapis.com

echo "=== [2/7] Create least-privilege Service Accounts & IAM bindings ==="
ensure_sa mabox-anchor    "Mabox Free Anchor (PG17 + Edge + OTel)"
ensure_sa mabox-control   "Mabox Control Server (Cloud Run)"
ensure_sa mabox-worker    "Mabox Spot KVM Worker"
ensure_sa mabox-scheduler "Mabox Cloud Scheduler"

for role in roles/monitoring.metricWriter roles/cloudtrace.agent roles/telemetry.tracesWriter \
            roles/logging.logWriter roles/secretmanager.secretAccessor roles/compute.viewer; do
  gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
    --member="serviceAccount:mabox-anchor@${PROJECT_ID}.iam.gserviceaccount.com" \
    --role="${role}" --quiet >/dev/null
done

for role in roles/secretmanager.secretAccessor roles/compute.instanceAdmin.v1 \
            roles/monitoring.metricWriter roles/cloudtrace.agent roles/logging.logWriter; do
  gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
    --member="serviceAccount:mabox-control@${PROJECT_ID}.iam.gserviceaccount.com" \
    --role="${role}" --quiet >/dev/null
done
gcloud iam service-accounts add-iam-policy-binding \
  "mabox-worker@${PROJECT_ID}.iam.gserviceaccount.com" \
  --project="${PROJECT_ID}" \
  --member="serviceAccount:mabox-control@${PROJECT_ID}.iam.gserviceaccount.com" \
  --role="roles/iam.serviceAccountUser" --quiet >/dev/null

for role in roles/artifactregistry.reader roles/secretmanager.secretAccessor \
            roles/monitoring.metricWriter roles/cloudtrace.agent roles/logging.logWriter; do
  gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
    --member="serviceAccount:mabox-worker@${PROJECT_ID}.iam.gserviceaccount.com" \
    --role="${role}" --quiet >/dev/null
done

for sa in mabox-anchor mabox-control mabox-worker; do
  gcloud storage buckets add-iam-policy-binding "gs://${BUCKET}" \
    --member="serviceAccount:${sa}@${PROJECT_ID}.iam.gserviceaccount.com" \
    --role="roles/storage.objectAdmin" --quiet >/dev/null
done

echo "=== [3/7] Enable Private Google Access & Anchor public firewall (80,443 only) ==="
gcloud compute networks subnets update default \
  --project="${PROJECT_ID}" --region="${REGION}" --enable-private-ip-google-access --quiet
if ! gcloud compute firewall-rules describe mabox-anchor-public --project="${PROJECT_ID}" --quiet >/dev/null 2>&1; then
  gcloud compute firewall-rules create mabox-anchor-public \
    --project="${PROJECT_ID}" --network=default --direction=INGRESS --action=ALLOW \
    --rules=tcp:80,tcp:443 --source-ranges=0.0.0.0/0 --target-tags=mabox-anchor --quiet
fi

echo "=== [4/7] Reserve static internal VPC IP & create Secret Manager secrets ==="
if ! gcloud compute addresses describe mabox-anchor-internal --project="${PROJECT_ID}" --region="${REGION}" --quiet >/dev/null 2>&1; then
  gcloud compute addresses create mabox-anchor-internal \
    --project="${PROJECT_ID}" --region="${REGION}" --subnet=default --purpose=GCE_ENDPOINT --quiet
fi
ANCHOR_INTERNAL_IP="$(gcloud compute addresses describe mabox-anchor-internal --project="${PROJECT_ID}" --region="${REGION}" --format='value(address)' --quiet)"

ensure_secret_random mabox-control-api-token 32
ensure_secret_random mabox-node-registration-token 32
ensure_secret_random mabox-preview-signing-secret 32
ensure_secret_random mabox-pg-password 24

if ! gcloud secrets describe mabox-database-dsn --project="${PROJECT_ID}" --quiet >/dev/null 2>&1; then
  gcloud secrets create mabox-database-dsn --project="${PROJECT_ID}" \
    --replication-policy=user-managed --locations="${REGION}" --quiet
  PG_PASS="$(gcloud secrets versions access latest --secret=mabox-pg-password --project="${PROJECT_ID}" --quiet)"
  printf 'postgresql://mabox:%s@%s:5432/mabox?sslmode=require' "${PG_PASS}" "${ANCHOR_INTERNAL_IP}" \
    | gcloud secrets versions add mabox-database-dsn --project="${PROJECT_ID}" --data-file=- --quiet >/dev/null
  unset PG_PASS
fi

echo "=== [5/7] Provision Always Free e2-micro anchor (30GB pd-standard) + Daily Snapshot Schedule ==="
if ! gcloud compute resource-policies describe mabox-anchor-daily-snap --project="${PROJECT_ID}" --region="${REGION}" --quiet >/dev/null 2>&1; then
  gcloud compute resource-policies create snapshot-schedule mabox-anchor-daily-snap \
    --project="${PROJECT_ID}" --region="${REGION}" \
    --daily-schedule --start-time=09:00 --max-retention-days=7 \
    --on-source-disk-delete=keep-auto-snapshots --storage-location="${REGION}" --quiet
fi

if ! gcloud compute instances describe "${ANCHOR_NAME}" --project="${PROJECT_ID}" --zone="${ZONE}" --quiet >/dev/null 2>&1; then
  gcloud compute instances create "${ANCHOR_NAME}" \
    --project="${PROJECT_ID}" --zone="${ZONE}" \
    --machine-type=e2-micro --image-family=debian-12 --image-project=debian-cloud \
    --boot-disk-size=30GB --boot-disk-type=pd-standard \
    --private-network-ip="${ANCHOR_INTERNAL_IP}" --tags=mabox-anchor \
    --service-account="mabox-anchor@${PROJECT_ID}.iam.gserviceaccount.com" \
    --scopes=cloud-platform --quiet
fi
gcloud compute disks add-resource-policies "${ANCHOR_NAME}" \
  --project="${PROJECT_ID}" --zone="${ZONE}" \
  --resource-policies=mabox-anchor-daily-snap --quiet || true

ANCHOR_EXT_IP="$(gcloud compute instances describe "${ANCHOR_NAME}" --project="${PROJECT_ID}" --zone="${ZONE}" --format='value(networkInterfaces[0].accessConfigs[0].natIP)' --quiet)"

echo "=== [6/7] Bootstrap PG17, Caddy & OTel on anchor, then deploy Cloud Run (minScale=0) ==="
gcloud compute scp --quiet --tunnel-through-iap --project="${PROJECT_ID}" --zone="${ZONE}" \
  "${SCRIPT_DIR}/e2-micro-anchor-bootstrap.sh" "${SCRIPT_DIR}/otel-collector-gcp.yaml" \
  "${ANCHOR_NAME}:/tmp/"
gcloud compute ssh --quiet --tunnel-through-iap --project="${PROJECT_ID}" --zone="${ZONE}" "${ANCHOR_NAME}" \
  --command="chmod +x /tmp/e2-micro-anchor-bootstrap.sh && sudo PROJECT_ID=${PROJECT_ID} BUCKET=${BUCKET} ANCHOR_INTERNAL_IP=${ANCHOR_INTERNAL_IP} /tmp/e2-micro-anchor-bootstrap.sh"

ENV_YAML="$(mktemp)"
trap 'rm -f "${ENV_YAML}"' EXIT
cat >"${ENV_YAML}" <<EOF
MABOX_CONTROL_ADDR: "0.0.0.0:8080"
MABOX_CONTROL_PROFILE: "cloud"
MABOX_PROFILE: "cloud"
MABOX_CLOUD_ONLY: "true"
MABOX_REQUIRE_DATABASE: "true"
MABOX_DATABASE_SCHEMA: "normalized"
MABOX_AUTO_MIGRATE: "true"
MABOX_REQUIRE_AUTH: "true"
MABOX_METRICS_REQUIRE_AUTH: "true"
MABOX_RELEASE_ID: "0.1.0"
MABOX_CONTROL_DRAIN_PRE_STOP_MS: "1500"
MABOX_CONTROL_DRAIN_TIMEOUT_MS: "7000"
MABOX_SCHEDULER_STRATEGY: "most_loaded"
MABOX_ARTIFACT_ROOTFS: "/rootfs.ext4"
MABOX_REAPER_INTERVAL_MS: "5000"
MABOX_HEARTBEAT_WRITE_INTERVAL_MS: "15000"
MABOX_STORAGE_BACKEND: "object"
MABOX_OBJECT_STORE_PROVIDER: "gcs"
MABOX_OBJECT_STORE_ENDPOINT: "https://storage.googleapis.com"
MABOX_OBJECT_STORE_BUCKET: "${BUCKET}"
MABOX_OBJECT_STORE_REGION: "${REGION}"
MABOX_LOG_FORMAT: "json"
MABOX_LOG: "info"
OTEL_EXPORTER_OTLP_ENDPOINT: "http://${ANCHOR_INTERNAL_IP}:4318"
OTEL_SERVICE_NAME: "mabox-control-server"
MABOX_AUTOSCALER_ENABLED: "true"
MABOX_WORKER_DRIVER: "gce"
MABOX_GCE_TRANSPORT: "rest"
MABOX_AUTOSCALER_MIN_NODES: "${MIN_NODES}"
MABOX_AUTOSCALER_MAX_NODES: "16"
MABOX_AUTOSCALER_OVERSUBSCRIPTION_MODE: "mild_sponge"
MABOX_AUTOSCALER_IDLE_COOLDOWN_SECS: "300"
MABOX_AUTOSCALER_BURST_IDLE_COOLDOWN_SECS: "90"
MABOX_AUTOSCALER_SCALE_UP_UTILIZATION_PCT: "80"
MABOX_AUTOSCALER_SCALE_UP_ON_OVERCOMMIT: "true"
MABOX_AUTOSCALER_ENABLE_REBALANCE: "true"
MABOX_AUTOSCALER_ENABLE_DEFRAG: "true"
MABOX_AUTOSCALER_MAX_HOST_MEMORY_USED_PCT: "80"
MABOX_AUTOSCALER_MAX_HOST_CPU_USED_PCT: "80"
MABOX_GCE_PROJECT: "${PROJECT_ID}"
MABOX_GCE_ZONE: "${ZONE}"
MABOX_GCE_FALLBACK_ZONES: "${REGION}-b,${REGION}-c"
MABOX_GCE_SEED_MACHINE_TYPE: "c3-highcpu-4"
MABOX_GCE_MACHINE_TYPE: "n4-highcpu-8"
MABOX_GCE_FALLBACK_MACHINE_TYPES: "c3-highcpu-8,n4-highcpu-4"
MABOX_GCE_SPOT: "true"
MABOX_GCE_FALLBACK_TO_ON_DEMAND: "true"
MABOX_GCE_USE_BULK_INSERT: "true"
MABOX_GCE_NO_EXTERNAL_IP: "true"
MABOX_GCE_CPU_OVERCOMMIT_RATIO: "1.5"
MABOX_GCE_MEMORY_OVERCOMMIT_RATIO: "1.35"
MABOX_GCE_SERVICE_ACCOUNT: "mabox-worker@${PROJECT_ID}.iam.gserviceaccount.com"
MABOX_GCE_GCS_BUCKET: "${BUCKET}"
MABOX_GCE_ARTIFACTS_GCS_PREFIX: "${ARTIFACT_PREFIX}"
MABOX_GCE_STARTUP_SCRIPT: "/opt/mabox/gce-worker-startup.sh"
MABOX_GCE_RELEASE_ID: "0.1.0"
MABOX_GCE_CPU_TEMPLATE: "C3"
MABOX_GCE_REATTACH_ENABLED: "true"
MABOX_GCE_POOL: "default"
MABOX_GCE_EDGE_TUNNEL_ADDRS: "${ANCHOR_INTERNAL_IP}:9443"
MABOX_PREVIEW_DOMAIN: "${PREVIEW_DOMAIN}"
EOF

gcloud run deploy mabox-control-server \
  --project="${PROJECT_ID}" --region="${REGION}" \
  --image="${CONTROL_IMAGE}" \
  --service-account="mabox-control@${PROJECT_ID}.iam.gserviceaccount.com" \
  --execution-environment=gen2 --cpu=1 --memory=512Mi --concurrency=80 --timeout=300 \
  --min-instances=0 --max-instances=10 --cpu-boost --cpu-throttling --port=8080 \
  --network=default --subnet=default --vpc-egress=private-ranges-only \
  --ingress=all --allow-unauthenticated \
  --env-vars-file="${ENV_YAML}" \
  --set-secrets="MABOX_DATABASE_DSN=mabox-database-dsn:latest,MABOX_CONTROL_API_TOKEN=mabox-control-api-token:latest,MABOX_NODE_REGISTRATION_TOKEN=mabox-node-registration-token:latest,MABOX_PREVIEW_SIGNING_SECRET=mabox-preview-signing-secret:latest" \
  --quiet

CONTROL_URL="$(gcloud run services describe mabox-control-server --project="${PROJECT_ID}" --region="${REGION}" --format='value(status.url)' --quiet)"
gcloud run services update mabox-control-server \
  --project="${PROJECT_ID}" --region="${REGION}" \
  --update-env-vars="MABOX_CONTROL_PUBLIC_ENDPOINT=${CONTROL_URL}" --quiet

echo "=== [7/7] Start mabox-edge-proxy on anchor & configure Cloud Scheduler ==="
gcloud compute ssh --quiet --tunnel-through-iap --project="${PROJECT_ID}" --zone="${ZONE}" "${ANCHOR_NAME}" \
  --command="sudo PROJECT_ID=${PROJECT_ID} BUCKET=${BUCKET} ANCHOR_INTERNAL_IP=${ANCHOR_INTERNAL_IP} ARTIFACT_PREFIX=${ARTIFACT_PREFIX} CONTROL_ENDPOINT='${CONTROL_URL}' PREVIEW_DOMAIN='${PREVIEW_DOMAIN}' /tmp/e2-micro-anchor-bootstrap.sh && rm -f /tmp/e2-micro-anchor-bootstrap.sh /tmp/otel-collector-gcp.yaml"

API_TOKEN="$(gcloud secrets versions access latest --secret=mabox-control-api-token --project="${PROJECT_ID}" --quiet)"
if gcloud scheduler jobs describe mabox-autoscaler-reconcile --project="${PROJECT_ID}" --location="${REGION}" --quiet >/dev/null 2>&1; then
  gcloud scheduler jobs update http mabox-autoscaler-reconcile \
    --project="${PROJECT_ID}" --location="${REGION}" \
    --schedule="*/1 * * * *" --time-zone="Etc/UTC" \
    --uri="${CONTROL_URL}/v1/autoscaler/reconcile" --http-method=POST \
    --update-headers="Content-Type=application/json,Authorization=Bearer ${API_TOKEN}" \
    --message-body='{"holder":"cloud-scheduler"}' --quiet >/dev/null
else
  gcloud scheduler jobs create http mabox-autoscaler-reconcile \
    --project="${PROJECT_ID}" --location="${REGION}" \
    --schedule="*/1 * * * *" --time-zone="Etc/UTC" \
    --uri="${CONTROL_URL}/v1/autoscaler/reconcile" --http-method=POST \
    --headers="Content-Type=application/json,Authorization=Bearer ${API_TOKEN}" \
    --message-body='{"holder":"cloud-scheduler"}' --quiet >/dev/null
fi
unset API_TOKEN

echo "=== DEPLOYMENT READY ==="
echo "Control Plane (Cloud Run): ${CONTROL_URL}"
echo "Edge HTTP (Anchor):        http://${ANCHOR_EXT_IP}"
echo "Anchor Internal VPC IP:    ${ANCHOR_INTERNAL_IP}"
