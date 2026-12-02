#!/usr/bin/env bash

# Runs the cloud Helm profile against an ephemeral GKE Standard cluster. This
# is intentionally opt-in because cluster creation incurs cloud charges.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

project="${MABOX_GCP_PROJECT:?set MABOX_GCP_PROJECT}"
cluster="${MABOX_GKE_CLUSTER:-mabox-e2e}"
zone="${MABOX_GKE_ZONE:-us-central1-a}"
machine_type="${MABOX_GKE_MACHINE_TYPE:-n4-standard-8}"
disk_type="${MABOX_GKE_DISK_TYPE:-pd-balanced}"
node_count="${MABOX_GKE_NUM_NODES:-1}"
namespace="${MABOX_GKE_NAMESPACE:-mabox-e2e-$(date +%s)}"
release="${MABOX_GKE_RELEASE:-mabox-e2e}"
keep_resources="${MABOX_GKE_KEEP_RESOURCES:-false}"
reuse_cluster="${MABOX_GKE_REUSE_CLUSTER:-false}"
max_lifetime_minutes="${MABOX_GKE_MAX_LIFETIME_MINUTES:-180}"
created_cluster=false
deployed=false
namespace_created=false
port_forward_pid=""
evidence_dir="${MABOX_GKE_EVIDENCE_DIR:-target/evidence/gke}"
mkdir -p "$evidence_dir"

control_repository="${MABOX_CONTROL_IMAGE_REPOSITORY:?set MABOX_CONTROL_IMAGE_REPOSITORY}"
control_tag="${MABOX_CONTROL_IMAGE_TAG:-e2e}"
node_repository="${MABOX_NODE_IMAGE_REPOSITORY:?set MABOX_NODE_IMAGE_REPOSITORY}"
node_tag="${MABOX_NODE_IMAGE_TAG:-e2e}"
artifact_repository="${MABOX_ARTIFACT_IMAGE_REPOSITORY:?set MABOX_ARTIFACT_IMAGE_REPOSITORY}"
artifact_tag="${MABOX_ARTIFACT_IMAGE_TAG:-e2e}"
artifact_digest="${MABOX_ARTIFACT_IMAGE_DIGEST:-}"
node_boot_args="${MABOX_NODE_BOOT_ARGS:-}"
use_in_cluster_object_store="${MABOX_USE_IN_CLUSTER_OBJECT_STORE:-true}"
use_in_cluster_database="${MABOX_USE_IN_CLUSTER_POSTGRESQL:-true}"
object_store_provider="${MABOX_OBJECT_STORE_PROVIDER:-s3}"
object_store_bucket="${MABOX_OBJECT_STORE_BUCKET:-mabox}"
object_store_region="${MABOX_OBJECT_STORE_REGION:-us-central1}"
gcs_service_account="${MABOX_GCS_SERVICE_ACCOUNT:-}"
object_store_credentials_secret="${MABOX_OBJECT_STORE_CREDENTIALS_SECRET:-}"
object_store_access_key_id="${MABOX_OBJECT_STORE_ACCESS_KEY_ID:-}"
object_store_secret_access_key="${MABOX_OBJECT_STORE_SECRET_ACCESS_KEY:-}"
object_store_session_token="${MABOX_OBJECT_STORE_SESSION_TOKEN:-}"
database_dsn="${MABOX_DATABASE_DSN:-}"
database_credentials_secret="${MABOX_DATABASE_CREDENTIALS_SECRET:-}"
database_ca_file="${MABOX_DATABASE_CA_FILE:-}"
database_ca_secret="${MABOX_DATABASE_CA_SECRET:-}"
e2e_lease_ttl_ms="${MABOX_E2E_LEASE_TTL_MS:-120000}"
checkpoint_repeats="${MABOX_E2E_CHECKPOINT_REPEATS:-0}"
precompress_import="${MABOX_OBJECT_STORE_PRECOMPRESS_IMPORT:-false}"

if [[ ! "$checkpoint_repeats" =~ ^[0-9]+$ ]]; then
    echo "MABOX_E2E_CHECKPOINT_REPEATS must be a non-negative integer" >&2
    exit 1
fi

if [[ ! "$max_lifetime_minutes" =~ ^[1-9][0-9]*$ ]]; then
    echo "MABOX_GKE_MAX_LIFETIME_MINUTES must be a positive integer" >&2
    exit 1
fi

# Repeated durable checkpoints are a performance workload, not a lease
# expiry test. Keep the default two-minute lease for smoke runs, but give a
# repeat run enough time to complete its pause/resume samples and the final
# autopause check. Callers can still set an explicit lease for policy tests.
if [[ -z "${MABOX_E2E_LEASE_TTL_MS+x}" ]] && ((10#$checkpoint_repeats > 0)); then
    e2e_lease_ttl_ms=600000
fi

if [[ ! "$object_store_bucket" =~ ^[a-z0-9][a-z0-9.-]{0,61}[a-z0-9]$ ]]; then
    echo "MABOX_OBJECT_STORE_BUCKET must be a DNS-compatible bucket name" >&2
    exit 1
fi

object_store_root_user="${MABOX_OBJECT_STORE_ROOT_USER:-mabox}"
object_store_root_password="${MABOX_OBJECT_STORE_ROOT_PASSWORD:-$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')}"
object_store_image_repository="${MABOX_OBJECT_STORE_IMAGE_REPOSITORY:-adobe/s3mock}"
object_store_image_tag="${MABOX_OBJECT_STORE_IMAGE_TAG:-latest}"
object_store_api_port="${MABOX_OBJECT_STORE_API_PORT:-9090}"
object_store_console_port="${MABOX_OBJECT_STORE_CONSOLE_PORT:-9001}"
if [[ "$use_in_cluster_object_store" == true ]]; then
    object_store_endpoint="${MABOX_OBJECT_STORE_ENDPOINT:-http://${release}-object-store:${object_store_api_port}}"
    object_store_credentials_secret="${object_store_credentials_secret:-${release}-object-store}"
else
    object_store_endpoint="${MABOX_OBJECT_STORE_ENDPOINT:?set MABOX_OBJECT_STORE_ENDPOINT when MABOX_USE_IN_CLUSTER_OBJECT_STORE=false}"
fi

if [[ "$object_store_provider" == gcs && "$use_in_cluster_object_store" != true && -z "$gcs_service_account" ]]; then
    echo "MABOX_GCS_SERVICE_ACCOUNT is required for native GCS E2E" >&2
    exit 1
fi

if [[ "$use_in_cluster_database" != true && "$use_in_cluster_database" != false ]]; then
    echo "MABOX_USE_IN_CLUSTER_POSTGRESQL must be true or false" >&2
    exit 1
fi

if [[ "$use_in_cluster_database" != true ]]; then
    if [[ -n "$database_dsn" && -n "$database_credentials_secret" ]]; then
        echo "set only one of MABOX_DATABASE_DSN and MABOX_DATABASE_CREDENTIALS_SECRET" >&2
        exit 1
    fi
    if [[ -z "$database_dsn" && -z "$database_credentials_secret" ]]; then
        echo "set MABOX_DATABASE_DSN or MABOX_DATABASE_CREDENTIALS_SECRET when MABOX_USE_IN_CLUSTER_POSTGRESQL=false" >&2
        exit 1
    fi
    if [[ -n "$database_ca_file" && -n "$database_ca_secret" ]]; then
        echo "set only one of MABOX_DATABASE_CA_FILE and MABOX_DATABASE_CA_SECRET" >&2
        exit 1
    fi
    if [[ -n "$database_ca_file" ]]; then
        [[ -s "$database_ca_file" ]] || {
            echo "MABOX_DATABASE_CA_FILE must point to a non-empty PEM file: $database_ca_file" >&2
            exit 1
        }
        database_ca_secret="${release}-database-ca"
    fi
    database_credentials_secret="${database_credentials_secret:-${release}-control-credentials}"
fi

if [[ -n "$object_store_access_key_id" || -n "$object_store_secret_access_key" || -n "$object_store_session_token" ]]; then
    [[ -n "$object_store_access_key_id" && -n "$object_store_secret_access_key" ]] || {
        echo "object-store access and secret keys must be provided together" >&2
        exit 1
    }
    if [[ -z "$object_store_credentials_secret" ]]; then
        object_store_credentials_secret="${release}-object-store"
    fi
fi

summarize_checkpoints() {
    local node_log=$1
    local suffix=${2:-}
    local logs=("$node_log")
    if [[ -f "$evidence_dir/source-node-before-restart.log" ]]; then
        logs+=("$evidence_dir/source-node-before-restart.log")
    fi
    local timing_log="$evidence_dir/checkpoint-timing${suffix}.log"
    if grep -h "mabox_checkpoint_timing" "${logs[@]}" >"$timing_log"; then
        python3 scripts/summarize-checkpoint-timings.py "$timing_log" \
            >"$evidence_dir/checkpoint-timing-summary${suffix}.json"
    fi
    grep -h "mabox_checkpoint_storage\|mabox_uffd_stats\|mabox_proxy_stats\|mabox_disk_clone\|mabox_lazy_memory_stats" "${logs[@]}" \
        >"$evidence_dir/checkpoint-storage${suffix}.log" 2>/dev/null || true
}

cleanup() {
    local status=$?
    if [[ -n "$port_forward_pid" ]]; then
        kill "$port_forward_pid" 2>/dev/null || true
        wait "$port_forward_pid" 2>/dev/null || true
    fi
    if [[ "$status" != 0 && "$deployed" == true ]]; then
        kubectl get pods --namespace "$namespace" \
            -l "app.kubernetes.io/instance=$release" -o wide \
            >"$evidence_dir/pods-on-failure.txt" 2>&1 || true
        kubectl get events --namespace "$namespace" --sort-by=.lastTimestamp \
            >"$evidence_dir/events-on-failure.txt" 2>&1 || true
        kubectl describe pods --namespace "$namespace" \
            -l "app.kubernetes.io/instance=$release" \
            >"$evidence_dir/pods-describe-on-failure.txt" 2>&1 || true
        kubectl logs --namespace "$namespace" \
            -l "app.kubernetes.io/instance=$release,app.kubernetes.io/component=node" \
            --all-containers --prefix --tail=-1 \
            >"$evidence_dir/node-logs-on-failure.txt" 2>&1 || true
        summarize_checkpoints "$evidence_dir/node-logs-on-failure.txt" "-on-failure" || true
        kubectl logs --namespace "$namespace" \
            -l "app.kubernetes.io/instance=$release,app.kubernetes.io/component=control" \
            --all-containers --prefix --tail=-1 \
            >"$evidence_dir/control-logs-on-failure.txt" 2>&1 || true
        kubectl get service,endpoints,endpointslice \
            --namespace "$namespace" \
            -l "app.kubernetes.io/instance=$release" \
            -o wide >"$evidence_dir/control-endpoints-on-failure.txt" 2>&1 || true
    fi
    if [[ "$keep_resources" != true && "$deployed" == true ]]; then
        helm uninstall "$release" --namespace "$namespace" >/dev/null 2>&1 || true
        if [[ "$namespace_created" == true ]]; then
            kubectl delete namespace "$namespace" --wait=true >/dev/null 2>&1 || true
        fi
    fi
    if [[ "$keep_resources" != true && "$created_cluster" == true ]]; then
        gcloud container clusters delete "$cluster" \
            --project "$project" --zone "$zone" --quiet >/dev/null 2>&1 || true
    fi
    exit "$status"
}
trap cleanup EXIT

require_command() {
    command -v "$1" >/dev/null 2>&1 || {
        echo "missing required command: $1" >&2
        exit 1
    }
}

require_command gcloud
require_command kubectl
require_command helm
require_command curl
require_command python3

# Cloud Helm validation rejects sentinel credentials. Generate ephemeral
# values for this disposable validation cluster unless the caller supplies
# explicit test credentials.
postgres_password="${MABOX_POSTGRES_PASSWORD:-$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')}"
node_registration_token="${MABOX_NODE_REGISTRATION_TOKEN:-$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')}"
control_api_token="${MABOX_CONTROL_API_TOKEN:-$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')}"
api_headers=(-H "Authorization: Bearer $control_api_token")

if gcloud container clusters describe "$cluster" --project "$project" --zone "$zone" \
    >/dev/null 2>&1; then
    if [[ "$reuse_cluster" != true ]]; then
        echo "cluster already exists: $cluster (set MABOX_GKE_REUSE_CLUSTER=true to reuse it)" >&2
        exit 1
    fi
else
    ttl_unix=$(( $(date +%s) + max_lifetime_minutes * 60 ))
    gcloud container clusters create "$cluster" \
        --project "$project" \
        --zone "$zone" \
        --machine-type "$machine_type" \
        --num-nodes "$node_count" \
        --disk-type "$disk_type" \
        --enable-nested-virtualization \
        --workload-pool "${project}.svc.id.goog" \
        --enable-ip-alias \
        --labels "mabox-managed=true,mabox-ttl-unix=${ttl_unix}" \
        --quiet
    created_cluster=true
fi

gcloud container clusters get-credentials "$cluster" --project "$project" --zone "$zone"
while read -r node; do
    kubectl label "$node" mabox.io/kvm=true nested-virtualization=enabled --overwrite
done < <(kubectl get nodes -o name)
node_ids=()
while IFS= read -r node; do
    node_ids+=("$node")
done < <(kubectl get nodes -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}')
if [[ "${#node_ids[@]}" -eq 0 ]]; then
    echo "cluster has no schedulable nodes" >&2
    exit 1
fi
source_node="${MABOX_GKE_SOURCE_NODE:-${node_ids[0]}}"
target_node="${MABOX_GKE_TARGET_NODE:-${node_ids[1]:-${node_ids[0]}}}"
node_id="$source_node"
if [[ "$target_node" != "$source_node" ]]; then
    printf '%s\n' "$source_node" >"$evidence_dir/source-node.txt"
    printf '%s\n' "$target_node" >"$evidence_dir/target-node.txt"
fi

if kubectl get namespace "$namespace" >/dev/null 2>&1; then
    echo "using existing namespace: $namespace" >&2
else
    kubectl create namespace "$namespace" >/dev/null
    namespace_created=true
fi
deployed=true

if [[ "$object_store_provider" == gcs && -n "$gcs_service_account" ]]; then
    gcloud iam service-accounts add-iam-policy-binding "$gcs_service_account" \
        --project "$project" \
        --role roles/iam.workloadIdentityUser \
        --member "serviceAccount:${project}.svc.id.goog[${namespace}/${release}]" \
        --quiet >/dev/null
fi

if [[ "$use_in_cluster_object_store" != true && ( -n "$object_store_access_key_id" || -n "$object_store_secret_access_key" ) ]]; then
    if [[ -z "$object_store_access_key_id" || -z "$object_store_secret_access_key" ]]; then
        echo "MABOX_OBJECT_STORE_ACCESS_KEY_ID and MABOX_OBJECT_STORE_SECRET_ACCESS_KEY must be set together" >&2
        exit 1
    fi
    if [[ -z "$object_store_credentials_secret" ]]; then
        object_store_credentials_secret="${release}-object-store"
    fi
    secret_args=(
        --from-literal="access-key-id=$object_store_access_key_id"
        --from-literal="secret-access-key=$object_store_secret_access_key"
    )
    if [[ -n "$object_store_session_token" ]]; then
        secret_args+=(--from-literal="session-token=$object_store_session_token")
    fi
    kubectl create secret generic "$object_store_credentials_secret" \
        --namespace "$namespace" "${secret_args[@]}" \
        --dry-run=client -o yaml | kubectl apply -f - >/dev/null
fi

if [[ "$use_in_cluster_database" != true && -n "$database_dsn" ]]; then
    # Keep the DSN in a namespace-scoped Secret instead of Helm values or
    # evidence files. kubectl emits no Secret payload, so the DSN never enters
    # the E2E log or rendered chart output.
    kubectl create secret generic "$database_credentials_secret" \
        --namespace "$namespace" \
        --from-literal="database-dsn=$database_dsn" \
        --from-literal="node-registration-token=$node_registration_token" \
        --from-literal="control-api-token=$control_api_token" \
        --dry-run=client -o yaml | kubectl apply -f - >/dev/null
fi

if [[ "$use_in_cluster_database" != true && -n "$database_ca_file" ]]; then
    kubectl create secret generic "$database_ca_secret" \
        --namespace "$namespace" \
        --from-file="ca.crt=$database_ca_file" \
        --dry-run=client -o yaml | kubectl apply -f - >/dev/null
fi

helm_args=(
    upgrade --install "$release" deploy/helm/mabox
    --namespace "$namespace" --create-namespace
    -f deploy/helm/mabox/values.cloud.yaml
    --set-string "fullnameOverride=$release"
    --set-string "control.image.repository=$control_repository"
    --set-string "control.image.tag=$control_tag"
    --set control.persistence.enabled=false
    --set-string "node.image.repository=$node_repository"
    --set-string "node.image.tag=$node_tag"
    --set-string "artifacts.image.repository=$artifact_repository"
    --set-string "artifacts.image.tag=$artifact_tag"
    --set-string storage.backend=object
    --set-string "storage.objectStore.provider=$object_store_provider"
    --set-string "storage.objectStore.endpoint=$object_store_endpoint"
    --set-string "storage.objectStore.bucket=$object_store_bucket"
    --set-string "storage.objectStore.region=$object_store_region"
)
if [[ "$use_in_cluster_database" == true ]]; then
    helm_args+=(
        --set-string "postgresql.password=$postgres_password"
        --set-string "storage.nodeRegistrationToken=$node_registration_token"
        --set-string "storage.controlApiToken=$control_api_token"
    )
else
    helm_args+=(
        --set postgresql.enabled=false
        --set-string "storage.existingSecret=$database_credentials_secret"
    )
    if [[ -n "$database_ca_secret" ]]; then
        helm_args+=(--set-string "storage.databaseCaSecret=$database_ca_secret")
    fi
fi
if [[ "$use_in_cluster_object_store" == true ]]; then
    helm_args+=(
        --set objectStore.enabled=true
        --set-string "objectStore.image.repository=$object_store_image_repository"
        --set-string "objectStore.image.tag=$object_store_image_tag"
        --set "objectStore.apiPort=$object_store_api_port"
        --set "objectStore.consolePort=$object_store_console_port"
        --set-string "storage.objectStore.endpoint=$object_store_endpoint"
        --set-string "objectStore.rootUser=$object_store_root_user"
        --set-string "objectStore.rootPassword=$object_store_root_password"
        --set-string "storage.objectStore.credentialsSecret=$object_store_credentials_secret"
    )
    if [[ "$object_store_image_repository" == "adobe/s3mock" ]]; then
        helm_args+=(
            --set-json 'objectStore.args=[]'
            --set-string 'objectStore.env[0].name=COM_ADOBE_TESTING_S3MOCK_STORE_INITIAL_BUCKETS'
            --set-string "objectStore.env[0].value=$object_store_bucket"
        )
    fi
fi
if [[ -n "$object_store_credentials_secret" ]]; then
    helm_args+=(--set-string "storage.objectStore.credentialsSecret=$object_store_credentials_secret")
fi
if [[ -n "$artifact_digest" ]]; then
    helm_args+=(--set-string "artifacts.image.digest=$artifact_digest")
fi
if [[ -n "$node_boot_args" ]]; then
    helm_args+=(--set-string "node.bootArgs=$node_boot_args")
fi
# Emit checkpoint phase timings from the worker while preserving the cloud
# profile's Wave 3/4/5/6 cost-efficiency, strict-1:1, and UFFD env defaults
# (Helm `--set-json node.env=...` replaces the array atomically).
evict_on_pause="${MABOX_EVICT_ON_PAUSE:-true}"
incremental_snapshots="${MABOX_INCREMENTAL_SNAPSHOTS:-true}"
uffd_lazy_memory="${MABOX_UFFD_LAZY_MEMORY:-true}"
chunked_lazy_memory="${MABOX_CHUNKED_LAZY_MEMORY:-true}"
remote_prefetch_chunks="${MABOX_REMOTE_PREFETCH_CHUNKS:-2}"
e2e_oracle="${MABOX_E2E_ORACLE:-true}"
golden_bench="${MABOX_E2E_GOLDEN_BENCH:-true}"
xfs_loopback="${MABOX_GKE_XFS_LOOPBACK:-false}"
scheduler_strategy="${MABOX_SCHEDULER_STRATEGY:-most_loaded}"
compression_min_bytes="${MABOX_OBJECT_STORE_COMPRESSION_MIN_BYTES:-4096}"
idle_poll_max_ms="${MABOX_CONTROL_IDLE_POLL_MAX_MS:-5000}"
long_poll_ms="${MABOX_CONTROL_LONG_POLL_MS:-25000}"
max_memory_layers="${MABOX_MAX_MEMORY_LAYERS:-8}"
cpu_overcommit_ratio="${MABOX_CPU_OVERCOMMIT_RATIO:-1.0}"
memory_overcommit_ratio="${MABOX_MEMORY_OVERCOMMIT_RATIO:-1.0}"
memory_reserve_mib="${MABOX_MEMORY_RESERVE_MIB:-512}"
memory_max_util_pct="${MABOX_MEMORY_MAX_UTILIZATION_PCT:-85}"
balloon_reclaim_pct="${MABOX_BALLOON_RECLAIM_THRESHOLD_PCT:-75}"

if [[ "$xfs_loopback" == true ]]; then
    # GKE UBUNTU_CONTAINERD root disks default to ext4 (which lacks FICLONE).
    # Provision a 4 GiB sparse XFS (reflink=1,crc=1) loopback mount on every
    # KVM worker node at /var/lib/mabox-xfs so FICLONE CoW disk cloning runs on
    # real Linux XFS during E2E validation without needing 375 GiB Local SSDs.
    for node_name in "${node_ids[@]}"; do
        xfs_job="${release}-xfs-init-$(printf '%s' "$node_name" | tr -cd 'a-z0-9' | tail -c 12)"
        kubectl delete job "$xfs_job" --namespace "$namespace" --ignore-not-found >/dev/null 2>&1 || true
        kubectl apply --namespace "$namespace" -f - <<EOF
apiVersion: batch/v1
kind: Job
metadata:
  name: ${xfs_job}
  labels:
    app.kubernetes.io/instance: ${release}
spec:
  backoffLimit: 3
  template:
    spec:
      restartPolicy: Never
      nodeName: ${node_name}
      hostPID: true
      containers:
        - name: xfs-setup
          image: ubuntu:24.04
          securityContext:
            privileged: true
          command: ["/bin/bash", "-ec"]
          args:
            - |
              export DEBIAN_FRONTEND=noninteractive
              if ! command -v mkfs.xfs >/dev/null 2>&1; then
                apt-get update -qq && apt-get install -y -qq xfsprogs util-linux >/dev/null
              fi
              nsenter -t 1 -m -- mkdir -p /var/lib/mabox-xfs
              if ! nsenter -t 1 -m -- mountpoint -q /var/lib/mabox-xfs; then
                nsenter -t 1 -m -- truncate -s 4G /var/lib/mabox-xfs.img
                mkfs.xfs -f -m reflink=1,crc=1 /host/var/lib/mabox-xfs.img
                nsenter -t 1 -m -- mount -o loop /var/lib/mabox-xfs.img /var/lib/mabox-xfs
              fi
              nsenter -t 1 -m -- df -T /var/lib/mabox-xfs
          volumeMounts:
            - name: host-var-lib
              mountPath: /host/var/lib
      volumes:
        - name: host-var-lib
          hostPath:
            path: /var/lib
            type: Directory
EOF
        kubectl wait --for=condition=complete job/"$xfs_job" --namespace "$namespace" --timeout=3m
        kubectl logs job/"$xfs_job" --namespace "$namespace" >"$evidence_dir/xfs-setup-${node_name}.log" 2>&1 || true
    done
    helm_args+=(
        --set node.localStorage.enabled=true
        --set-string node.localStorage.hostPath=/var/lib/mabox-xfs
        --set-string node.localStorage.type=DirectoryOrCreate
    )
fi

control_env_json="$(python3 - "$scheduler_strategy" <<'PY'
import json, sys
print(json.dumps([
    {"name": "MABOX_HEARTBEAT_WRITE_INTERVAL_MS", "value": "15000"},
    {"name": "MABOX_REAPER_INTERVAL_MS", "value": "5000"},
    {"name": "MABOX_SCHEDULER_STRATEGY", "value": sys.argv[1]},
]))
PY
)"
helm_args+=(--set-json "control.env=${control_env_json}")

node_env_entries=(
    "MABOX_CHECKPOINT_TIMING=1"
    "MABOX_EVICT_ON_PAUSE=${evict_on_pause}"
    "MABOX_INCREMENTAL_SNAPSHOTS=${incremental_snapshots}"
    "MABOX_UFFD_LAZY_MEMORY=${uffd_lazy_memory}"
    "MABOX_CHUNKED_LAZY_MEMORY=${chunked_lazy_memory}"
    "MABOX_REMOTE_PREFETCH_CHUNKS=${remote_prefetch_chunks}"
    "MABOX_MAX_MEMORY_LAYERS=${max_memory_layers}"
    "MABOX_CPU_OVERCOMMIT_RATIO=${cpu_overcommit_ratio}"
    "MABOX_MEMORY_OVERCOMMIT_RATIO=${memory_overcommit_ratio}"
    "MABOX_MEMORY_RESERVE_MIB=${memory_reserve_mib}"
    "MABOX_MEMORY_MAX_UTILIZATION_PCT=${memory_max_util_pct}"
    "MABOX_BALLOON_RECLAIM_THRESHOLD_PCT=${balloon_reclaim_pct}"
    "MABOX_OBJECT_STORE_COMPRESSION_MIN_BYTES=${compression_min_bytes}"
    "MABOX_CONTROL_IDLE_POLL_MAX_MS=${idle_poll_max_ms}"
    "MABOX_CONTROL_LONG_POLL_MS=${long_poll_ms}"
)
if [[ "$precompress_import" == true ]]; then
    node_env_entries+=("MABOX_OBJECT_STORE_PRECOMPRESS_IMPORT=true")
fi
node_env_json="$(python3 - "${node_env_entries[@]}" <<'PY'
import json, sys
items = []
for entry in sys.argv[1:]:
    name, value = entry.split("=", 1)
    items.append({"name": name, "value": value})
print(json.dumps(items))
PY
)"
helm_args+=(--set-json "node.env=${node_env_json}")
if [[ "$object_store_provider" == gcs && -n "$gcs_service_account" ]]; then
    helm_args+=(--set-string "serviceAccount.annotations.iam\\.gke\\.io/gcp-service-account=$gcs_service_account")
fi
helm "${helm_args[@]}" \
    --wait --timeout 10m

python3 - "$evidence_dir/benchmark-config.json" <<PY
import json
from pathlib import Path

Path("$evidence_dir/benchmark-config.json").write_text(
    json.dumps(
        {
            "machine_type": "$machine_type",
            "disk_type": "$disk_type",
            "evict_on_pause": "$evict_on_pause" == "true",
            "incremental_snapshots": "$incremental_snapshots" == "true",
            "uffd_lazy_memory": "$uffd_lazy_memory" == "true",
            "chunked_lazy_memory": "$chunked_lazy_memory" == "true",
            "xfs_loopback": "$xfs_loopback" == "true",
            "scheduler_strategy": "$scheduler_strategy",
            "cpu_overcommit_ratio": float("$cpu_overcommit_ratio"),
            "memory_overcommit_ratio": float("$memory_overcommit_ratio"),
            "e2e_oracle": "$e2e_oracle" == "true",
            "golden_bench": "$golden_bench" == "true",
            "compression_min_bytes": int("$compression_min_bytes"),
            "long_poll_ms": int("$long_poll_ms"),
            "precompress_import": "$precompress_import" == "true",
            "checkpoint_repeats": int("$checkpoint_repeats"),
            "memory_mib": 256,
            "object_store_provider": "$object_store_provider",
            "in_cluster_object_store": "$use_in_cluster_object_store" == "true",
            "in_cluster_database": "$use_in_cluster_database" == "true",
            "database_ca_configured": bool("$database_ca_secret"),
        },
        indent=2,
        sort_keys=True,
    )
    + "\n",
    encoding="utf-8",
)
PY

if [[ "$use_in_cluster_object_store" == true && "$object_store_image_repository" != "adobe/s3mock" ]]; then
    # The chart provisions MinIO as a fixture, while this short-lived Job
    # creates the bucket so the E2E uses the same S3 contract as production.
    kubectl delete job "${release}-object-store-init" --namespace "$namespace" \
        --ignore-not-found >/dev/null 2>&1 || true
    kubectl apply --namespace "$namespace" -f - <<EOF
apiVersion: batch/v1
kind: Job
metadata:
  name: ${release}-object-store-init
  labels:
    app.kubernetes.io/instance: ${release}
spec:
  backoffLimit: 20
  template:
    metadata:
      labels:
        app.kubernetes.io/instance: ${release}
    spec:
      restartPolicy: OnFailure
      containers:
        - name: mc
          image: minio/mc:latest
          command: ["/bin/sh", "-ec"]
          args:
            - |
              until mc alias set local http://${release}-object-store:9000 "\$MINIO_ROOT_USER" "\$MINIO_ROOT_PASSWORD"; do sleep 2; done
              mc mb --ignore-existing "local/${object_store_bucket}"
          env:
            - name: MINIO_ROOT_USER
              valueFrom:
                secretKeyRef:
                  name: ${object_store_credentials_secret}
                  key: rootUser
            - name: MINIO_ROOT_PASSWORD
              valueFrom:
                secretKeyRef:
                  name: ${object_store_credentials_secret}
                  key: rootPassword
EOF
    kubectl wait --for=condition=complete job/"${release}-object-store-init" \
        --namespace "$namespace" --timeout=5m
fi

kubectl rollout status deployment/"$release-control" --namespace "$namespace" --timeout=5m
kubectl rollout status daemonset/"$release-node" --namespace "$namespace" --timeout=5m
kubectl wait --for=condition=Ready pod \
    -l "app.kubernetes.io/instance=$release,app.kubernetes.io/component=control" \
    --namespace "$namespace" --timeout=5m
kubectl wait --for=condition=Ready pod \
    -l "app.kubernetes.io/instance=$release,app.kubernetes.io/component=node" \
    --namespace "$namespace" --timeout=5m
kubectl get pods --namespace "$namespace" -o wide >"$evidence_dir/pods.txt"

kubectl port-forward --namespace "$namespace" service/"$release-control" 18080:8080 \
    >"$evidence_dir/port-forward.log" 2>&1 &
port_forward_pid=$!
for _ in {1..30}; do
    if curl --connect-timeout 5 --max-time 15 -fsS http://127.0.0.1:18080/healthz >"$evidence_dir/healthz.json"; then
        break
    fi
    sleep 2
done
curl --connect-timeout 5 --max-time 15 -fsS http://127.0.0.1:18080/healthz >"$evidence_dir/healthz.json"

post_json() {
    curl --connect-timeout 5 --max-time 30 -sS --fail-with-body "${api_headers[@]}" -H 'Content-Type: application/json' -d "$2" "http://127.0.0.1:18080$1"
}

state_record() {
    local sandbox=$1
    curl --connect-timeout 5 --max-time 30 -fsS "${api_headers[@]}" http://127.0.0.1:18080/v1/state | python3 -c \
        'import json,sys; s=sys.argv[1]; state=json.load(sys.stdin); print(json.dumps(next(x for x in state["sandboxes"] if x["sandbox"] == s)))' "$sandbox"
}

wait_observed() {
    local sandbox=$1
    local expected=$2
    for _ in {1..60}; do
        if record="$(state_record "$sandbox")"; then
            observed="$(printf '%s' "$record" | python3 -c 'import json,sys; print(json.load(sys.stdin)["observed"])')"
            if [[ "$observed" == "$expected" ]]; then
                printf '%s\n' "$record"
                return 0
            fi
            if [[ "$observed" == "Failed" && "$expected" != "Failed" ]]; then
                echo "sandbox $sandbox entered Failed while waiting for $expected" >&2
                printf '%s\n' "$record" >&2
                curl --connect-timeout 5 --max-time 15 -fsS "${api_headers[@]}" \
                    http://127.0.0.1:18080/v1/state >"$evidence_dir/state-on-failure.json" 2>/dev/null || true
                return 1
            fi
        fi
        sleep 2
    done
    echo "timed out waiting for $sandbox to become $expected" >&2
    state_record "$sandbox" >&2 || true
    return 1
}

wait_node_registered() {
    local node=$1
    for _ in {1..120}; do
        if state_json="$(curl --connect-timeout 5 --max-time 15 -fsS "${api_headers[@]}" \
            http://127.0.0.1:18080/v1/state 2>/dev/null)" && \
            python3 -c 'import json,sys; state=json.load(sys.stdin); node=sys.argv[1]; raise SystemExit(0 if any(item.get("id") == node for item in state.get("nodes", [])) else 1)' "$node" <<<"$state_json"
        then
            return 0
        fi
        sleep 2
    done
    echo "timed out waiting for node $node to register with the control plane" >&2
    curl --connect-timeout 5 --max-time 15 -fsS "${api_headers[@]}" \
        http://127.0.0.1:18080/v1/state >&2 || true
    return 1
}

# Kubernetes Ready only proves that the worker pod and init containers are
# healthy. Wait for each worker heartbeat before assigning lifecycle work so
# startup races with the control Service or Firecracker initialization are
# explicit and diagnosable.
wait_node_registered "$source_node"
if [[ "$target_node" != "$source_node" ]]; then
    wait_node_registered "$target_node"
fi

run_guest_exec() {
    local target_sandbox=$1
    local req_id=$2
    local idem_key=$3
    local shell_script=$4
    local out_file=$5
    local rev
    rev="$(state_record "$target_sandbox" | python3 -c 'import json,sys; print(json.load(sys.stdin)["revision"])')"
    local body
    body="$(python3 - "$tenant" "$target_sandbox" "$rev" "$idem_key" "$req_id" "$shell_script" <<'PY'
import json, sys
tenant, sandbox, rev, idem, req_id, cmd = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4], int(sys.argv[5]), sys.argv[6]
print(json.dumps({"tenant":tenant, "sandbox":sandbox, "expected_revision":rev,
    "idempotency_key":idem, "request_id":req_id,
    "program":"/bin/sh", "args":["-c", cmd]}))
PY
)"
    local op op_id completed status phase
    op="$(post_json /v1/exec "$body")"
    op_id="$(printf '%s' "$op" | python3 -c 'import json,sys; print(json.load(sys.stdin)["operation_id"])')"
    completed=false
    for _ in {1..15}; do
        status="$(curl --connect-timeout 5 --max-time 30 -fsS "${api_headers[@]}" "http://127.0.0.1:18080/v1/exec/$op_id?wait_ms=10000")"
        phase="$(printf '%s' "$status" | python3 -c 'import json,sys; print(json.load(sys.stdin)["phase"])')"
        if [[ "$phase" == Succeeded || "$phase" == Failed ]]; then
            printf '%s\n' "$status" >"$out_file"
            [[ "$phase" == Succeeded ]] || { echo "guest exec failed ($idem_key): $status" >&2; return 1; }
            printf '%s' "$status" | python3 -c 'import json,sys; s=json.load(sys.stdin); assert s["result"]["exit_code"] == 0, s; sys.stdout.write(bytes(s["result"]["stdout"]).decode("utf-8", "replace"))'
            completed=true
            break
        fi
    done
    [[ "$completed" == true ]] || { echo "timed out waiting for guest exec ($idem_key)" >&2; return 1; }
}

if [[ "$e2e_oracle" == true ]]; then
    curl --connect-timeout 5 --max-time 15 -fsS "${api_headers[@]}" \
        http://127.0.0.1:18080/v1/profiles >"$evidence_dir/profiles.json"
    python3 - "$evidence_dir/profiles.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
names = {p["name"] for p in data["profiles"]}
for required in ("default", "micro-tool", "coding-agent", "browser-agent", "data-sandbox"):
    assert required in names, f"missing profile {required} in {names}"
PY
    curl --connect-timeout 5 --max-time 15 -fsS "${api_headers[@]}" \
        http://127.0.0.1:18080/v1/nodes >"$evidence_dir/nodes.json"
    python3 - "$evidence_dir/nodes.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
assert len(data["nodes"]) >= 1, data
node = data["nodes"][0]
assert node["schedulable"] is True, node
assert node["capacity_cpu"] > 0 and node["capacity_memory_mib"] > 0, node
PY
fi

tenant="e2e"
sandbox="smoke-$(date +%s)"
now_ms="$(python3 -c 'import time; print(int(time.time() * 1000))')"
create_body="$(python3 - "$tenant" "$sandbox" "$now_ms" "$e2e_lease_ttl_ms" <<'PY'
import json, sys
tenant, sandbox, now = sys.argv[1], sys.argv[2], int(sys.argv[3])
print(json.dumps({"op":"create", "tenant":tenant, "sandbox":sandbox,
    "spec":{"image_ref":"/rootfs.ext4", "vcpu_count":1, "memory_mib":256,
            "hard_ttl_ms":3600000, "lease_ttl_ms":int(sys.argv[4]), "renewal_window_ms":30000},
    "policy":{"autopause":{"enabled":True, "idle_ttl_ms":600000, "grace_period_ms":30000},
              "network":{"default_ingress":"Deny", "default_egress":"Allow", "rules":[]},
              "vaults":[], "mounts":[]},
    "idempotency_key":"create-" + sandbox, "now_unix_ms":now}))
PY
)"
created="$(post_json /v1/command "$create_body")"
printf '%s\n' "$created" >"$evidence_dir/create.json"
revision="$(printf '%s' "$created" | python3 -c 'import json,sys; print(json.load(sys.stdin)["sandbox"]["revision"])')"

assign_body="$(python3 - "$tenant" "$sandbox" "$revision" "$node_id" <<'PY'
import json, sys
tenant, sandbox, revision, node_id = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
print(json.dumps({"op":"assign", "tenant":tenant, "sandbox":sandbox,
    "node_id":node_id, "expected_revision":revision,
    "idempotency_key":"assign-" + sandbox}))
PY
)"
post_json /v1/command "$assign_body" >"$evidence_dir/assign.json"
wait_observed "$sandbox" Running >"$evidence_dir/running.json"

revision="$(state_record "$sandbox" | python3 -c 'import json,sys; print(json.load(sys.stdin)["revision"])')"
exec_body="$(python3 - "$tenant" "$sandbox" "$revision" <<'PY'
import json, sys
tenant, sandbox, revision = sys.argv[1], sys.argv[2], int(sys.argv[3])
print(json.dumps({"tenant":tenant, "sandbox":sandbox, "expected_revision":revision,
    "idempotency_key":"exec-" + sandbox, "request_id":1,
    "program":"/bin/sh", "args":["-c", "printf mabox-e2e > /tmp/mabox-e2e-marker"]}))
PY
)"
exec_operation="$(post_json /v1/exec "$exec_body")"
printf '%s\n' "$exec_operation" >"$evidence_dir/exec.json"
operation_id="$(printf '%s' "$exec_operation" | python3 -c 'import json,sys; print(json.load(sys.stdin)["operation_id"])')"
exec_completed=false
for _ in {1..60}; do
    status="$(curl --connect-timeout 5 --max-time 30 -fsS "${api_headers[@]}" "http://127.0.0.1:18080/v1/exec/$operation_id")"
    phase="$(printf '%s' "$status" | python3 -c 'import json,sys; print(json.load(sys.stdin)["phase"])')"
    if [[ "$phase" == Succeeded || "$phase" == Failed ]]; then
        printf '%s\n' "$status" >"$evidence_dir/exec-result.json"
        [[ "$phase" == Succeeded ]] || { echo "guest exec failed: $status" >&2; exit 1; }
        exec_completed=true
        break
    fi
    sleep 1
done
if [[ "$exec_completed" != true ]]; then
    echo "timed out waiting for guest exec operation $operation_id" >&2
    exit 1
fi

oracle_req_id=100
oracle_mem_cksum=""
oracle_disk_cksum=""
if [[ "$e2e_oracle" == true ]]; then
    # Run kernel capability probe + seed 4 MiB RAM oracle + 1 MiB ext4 disk oracle.
    # shellcheck disable=SC2016
    oracle_seed_out="$(run_guest_exec "$sandbox" "$oracle_req_id" "oracle-seed-$sandbox" \
        'set -eu; uname -sr >/dev/null; dd if=/dev/urandom of=/tmp/mabox-mem-oracle.bin bs=65536 count=64 2>/dev/null; dd if=/dev/urandom of=/mabox-disk-oracle.bin bs=65536 count=16 2>/dev/null; sync; sleep 10 & p=$!; kill -TERM "$p" 2>/dev/null || true; wait "$p" 2>/dev/null || true; printf "%s\n%s\n" "$(cksum /tmp/mabox-mem-oracle.bin)" "$(cksum /mabox-disk-oracle.bin)"' \
        "$evidence_dir/oracle-seed.json")"
    oracle_req_id=$((oracle_req_id + 1))
    oracle_mem_cksum="$(printf '%s\n' "$oracle_seed_out" | sed -n '1p')"
    oracle_disk_cksum="$(printf '%s\n' "$oracle_seed_out" | sed -n '2p')"
    [[ -n "$oracle_mem_cksum" && -n "$oracle_disk_cksum" ]] || { echo "oracle seed returned empty checksum" >&2; exit 1; }
fi

revision="$(state_record "$sandbox" | python3 -c 'import json,sys; print(json.load(sys.stdin)["revision"])')"
renew_now_ms="$(python3 -c 'import time; print(int(time.time() * 1000))')"
renew_body="$(python3 - "$tenant" "$sandbox" "$revision" "$renew_now_ms" <<'PY'
import json, sys
tenant, sandbox, revision, now = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
print(json.dumps({"op":"renew_lease", "tenant":tenant, "sandbox":sandbox,
    "expected_revision":revision, "extension_ms":30000, "now_unix_ms":now}))
PY
)"
post_json /v1/command "$renew_body" >"$evidence_dir/renew.json"

revision="$(state_record "$sandbox" | python3 -c 'import json,sys; print(json.load(sys.stdin)["revision"])')"
checkpoint="checkpoint-$sandbox"
pause_body="$(python3 - "$tenant" "$sandbox" "$revision" "$checkpoint" <<'PY'
import json, sys
tenant, sandbox, revision, checkpoint = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
print(json.dumps({"op":"pause", "tenant":tenant, "sandbox":sandbox,
    "expected_revision":revision, "idempotency_key":"pause-" + sandbox,
    "checkpoint_id":checkpoint}))
PY
)"
post_json /v1/command "$pause_body" >"$evidence_dir/pause.json"
wait_observed "$sandbox" Paused >"$evidence_dir/paused.json"

if [[ "$target_node" != "$source_node" ]]; then
    source_pod="$(kubectl get pods --namespace "$namespace" \
        -l "app.kubernetes.io/instance=$release,app.kubernetes.io/component=node" \
        --field-selector "spec.nodeName=$source_node" \
        -o jsonpath='{.items[0].metadata.name}')"
    [[ -n "$source_pod" ]] || { echo "source node pod was not found" >&2; exit 1; }
    # This Pod's timing records disappear when it is replaced.
    kubectl logs "$source_pod" --namespace "$namespace" -c node --prefix --tail=-1 \
        >"$evidence_dir/source-node-before-restart.log" 2>&1 || true
    kubectl delete pod "$source_pod" --namespace "$namespace" --wait=false >/dev/null
    wait_observed "$sandbox" Failed >"$evidence_dir/cross-node-failed.json"
    revision="$(state_record "$sandbox" | python3 -c 'import json,sys; print(json.load(sys.stdin)["revision"])')"
    cross_assign_body="$(python3 - "$tenant" "$sandbox" "$revision" "$target_node" <<'PY'
import json, sys
tenant, sandbox, revision, node_id = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
print(json.dumps({"op":"assign", "tenant":tenant, "sandbox":sandbox,
    "node_id":node_id, "expected_revision":revision,
    "idempotency_key":"cross-node-assign-" + sandbox}))
PY
)"
    post_json /v1/command "$cross_assign_body" >"$evidence_dir/cross-node-assign.json"
    wait_observed "$sandbox" Running >"$evidence_dir/cross-node-running.json"
    revision="$(state_record "$sandbox" | python3 -c 'import json,sys; print(json.load(sys.stdin)["revision"])')"
    marker_exec_body="$(python3 - "$tenant" "$sandbox" "$revision" <<'PY'
import json, sys
tenant, sandbox, revision = sys.argv[1], sys.argv[2], int(sys.argv[3])
print(json.dumps({"tenant":tenant, "sandbox":sandbox, "expected_revision":revision,
    "idempotency_key":"cross-node-exec-" + sandbox, "request_id":2,
    "program":"/bin/cat", "args":["/tmp/mabox-e2e-marker"]}))
PY
)"
    marker_operation="$(post_json /v1/exec "$marker_exec_body")"
    printf '%s\n' "$marker_operation" >"$evidence_dir/cross-node-exec.json"
    marker_operation_id="$(printf '%s' "$marker_operation" | python3 -c 'import json,sys; print(json.load(sys.stdin)["operation_id"])')"
    marker_completed=false
    for _ in {1..60}; do
        marker_status="$(curl --connect-timeout 5 --max-time 30 -fsS "${api_headers[@]}" "http://127.0.0.1:18080/v1/exec/$marker_operation_id")"
        marker_phase="$(printf '%s' "$marker_status" | python3 -c 'import json,sys; print(json.load(sys.stdin)["phase"])')"
        if [[ "$marker_phase" == Succeeded || "$marker_phase" == Failed ]]; then
            printf '%s\n' "$marker_status" >"$evidence_dir/cross-node-exec-result.json"
            [[ "$marker_phase" == Succeeded ]] || { echo "cross-node guest exec failed: $marker_status" >&2; exit 1; }
            printf '%s' "$marker_status" | python3 -c 'import json,sys; s=json.load(sys.stdin); assert bytes(s["result"]["stdout"]) == b"mabox-e2e", s'
            marker_completed=true
            break
        fi
        sleep 1
    done
    [[ "$marker_completed" == true ]] || { echo "timed out waiting for cross-node guest exec" >&2; exit 1; }
else
    revision="$(state_record "$sandbox" | python3 -c 'import json,sys; print(json.load(sys.stdin)["revision"])')"
    resume_body="$(python3 - "$tenant" "$sandbox" "$revision" <<'PY'
import json, sys
tenant, sandbox, revision = sys.argv[1], sys.argv[2], int(sys.argv[3])
print(json.dumps({"op":"resume", "tenant":tenant, "sandbox":sandbox,
    "expected_revision":revision, "idempotency_key":"resume-" + sandbox}))
PY
)"
    post_json /v1/command "$resume_body" >"$evidence_dir/resume.json"
    wait_observed "$sandbox" Running >"$evidence_dir/resumed.json"
fi

# Optional performance sampling. Each iteration creates a fresh durable
# checkpoint and resumes the same guest before the next iteration. With
# incremental snapshots enabled, the first checkpoint is the full base and
# these checkpoints form the ordered diff chain used by the production path.
for ((repeat = 1; repeat <= 10#$checkpoint_repeats; repeat++)); do
    if [[ "$e2e_oracle" == true ]]; then
        # Mutate 64 KiB of RAM with random dirty bytes + 64 KiB explicit zeros AND
        # mutate 64 KiB of ext4 disk (/mabox-disk-oracle.bin) + sync to prove both
        # packed memory Diff+UFFD AND 4 KiB block-level incremental disk deltas!
        oracle_mut_cmd="set -eu; dd if=/dev/urandom of=/tmp/mabox-mem-oracle.bin bs=65536 count=1 seek=$((repeat * 4)) conv=notrunc 2>/dev/null; dd if=/dev/zero of=/tmp/mabox-mem-oracle.bin bs=65536 count=1 seek=$((repeat * 4 + 2)) conv=notrunc 2>/dev/null; dd if=/dev/urandom of=/mabox-disk-oracle.bin bs=65536 count=1 seek=$((repeat)) conv=notrunc 2>/dev/null; sync; printf '%s\n%s\n' \"\$(cksum /tmp/mabox-mem-oracle.bin)\" \"\$(cksum /mabox-disk-oracle.bin)\""
        oracle_mut_out="$(run_guest_exec "$sandbox" "$oracle_req_id" "oracle-mut-$repeat-$sandbox" "$oracle_mut_cmd" "$evidence_dir/oracle-mut-$repeat.json")"
        oracle_mem_cksum="$(printf '%s\n' "$oracle_mut_out" | sed -n '1p' | tr -d '\r\n')"
        oracle_disk_cksum="$(printf '%s\n' "$oracle_mut_out" | sed -n '2p' | tr -d '\r\n')"
        oracle_req_id=$((oracle_req_id + 1))
    fi
    revision="$(state_record "$sandbox" | python3 -c 'import json,sys; print(json.load(sys.stdin)["revision"])')"
    checkpoint="repeat-$sandbox-$repeat"
    repeat_pause_body="$(python3 - "$tenant" "$sandbox" "$revision" "$checkpoint" "$repeat" <<'PY'
import json, sys
tenant, sandbox, revision, checkpoint, repeat = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4], sys.argv[5]
print(json.dumps({"op":"pause", "tenant":tenant, "sandbox":sandbox,
    "expected_revision":revision, "idempotency_key":"pause-repeat-" + sandbox + "-" + repeat,
    "checkpoint_id":checkpoint}))
PY
)"
    post_json /v1/command "$repeat_pause_body" >"$evidence_dir/repeat-$repeat-pause.json"
    wait_observed "$sandbox" Paused >"$evidence_dir/repeat-$repeat-paused.json"

    revision="$(state_record "$sandbox" | python3 -c 'import json,sys; print(json.load(sys.stdin)["revision"])')"
    repeat_resume_body="$(python3 - "$tenant" "$sandbox" "$revision" "$repeat" <<'PY'
import json, sys
tenant, sandbox, revision, repeat = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
print(json.dumps({"op":"resume", "tenant":tenant, "sandbox":sandbox,
    "expected_revision":revision, "idempotency_key":"resume-repeat-" + sandbox + "-" + repeat}))
PY
)"
    post_json /v1/command "$repeat_resume_body" >"$evidence_dir/repeat-$repeat-resume.json"
    wait_observed "$sandbox" Running >"$evidence_dir/repeat-$repeat-running.json"
    if [[ "$e2e_oracle" == true ]]; then
        # shellcheck disable=SC2016
        actual_out="$(run_guest_exec "$sandbox" "$oracle_req_id" "oracle-verify-$repeat-$sandbox" \
            'printf "%s\n%s\n" "$(cksum /tmp/mabox-mem-oracle.bin)" "$(cksum /mabox-disk-oracle.bin)"' \
            "$evidence_dir/oracle-verify-$repeat.json")"
        actual_mem_cksum="$(printf '%s\n' "$actual_out" | sed -n '1p' | tr -d '\r\n')"
        actual_disk_cksum="$(printf '%s\n' "$actual_out" | sed -n '2p' | tr -d '\r\n')"
        oracle_req_id=$((oracle_req_id + 1))
        if [[ "$actual_mem_cksum" != "$oracle_mem_cksum" || "$actual_disk_cksum" != "$oracle_disk_cksum" ]]; then
            echo "MEMORY/DISK INTEGRITY ORACLE FAILED on repeat $repeat: expected ($oracle_mem_cksum / $oracle_disk_cksum), got ($actual_mem_cksum / $actual_disk_cksum)" >&2
            exit 1
        fi
    fi
done

# Exercise the controller-owned autopause path after the explicit renewal
# window. The operation is idempotent and still produces a normal checkpoint.
future_ms="$(python3 -c 'import time; print(int(time.time() * 1000) + 700000)')"
post_json /v1/autopause/due "$(python3 - "$future_ms" <<'PY'
import json, sys
print(json.dumps({"now_unix_ms":int(sys.argv[1])}))
PY
)" >"$evidence_dir/autopause-due.json"
post_json /v1/autopause/reconcile "$(python3 - "$future_ms" <<'PY'
import json, sys
print(json.dumps({"now_unix_ms":int(sys.argv[1])}))
PY
)" >"$evidence_dir/autopause-reconcile.json"
wait_observed "$sandbox" Paused >"$evidence_dir/autopause-paused.json"

revision="$(state_record "$sandbox" | python3 -c 'import json,sys; print(json.load(sys.stdin)["revision"])')"
resume_body="$(python3 - "$tenant" "$sandbox" "$revision" <<'PY'
import json, sys
tenant, sandbox, revision = sys.argv[1], sys.argv[2], int(sys.argv[3])
print(json.dumps({"op":"resume", "tenant":tenant, "sandbox":sandbox,
    "expected_revision":revision, "idempotency_key":"resume-autopause-" + sandbox}))
PY
)"
post_json /v1/command "$resume_body" >"$evidence_dir/autopause-resume.json"
wait_observed "$sandbox" Running >"$evidence_dir/autopause-resumed.json"

curl -fsS "${api_headers[@]}" http://127.0.0.1:18080/v1/audit >"$evidence_dir/audit.json"

forked="fork-$sandbox"
fork_now_ms="$(python3 -c 'import time; print(int(time.time() * 1000))')"
fork_body="$(python3 - "$tenant" "$sandbox" "$forked" "$fork_now_ms" <<'PY'
import json, sys
tenant, source, child, now = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
print(json.dumps({"op":"fork", "source_tenant":tenant, "source_sandbox":source,
    "child_tenant":tenant, "child_sandbox":child,
    "idempotency_key":"fork-" + child, "now_unix_ms":now}))
PY
)"
forked_response="$(post_json /v1/command "$fork_body")"
printf '%s\n' "$forked_response" >"$evidence_dir/fork.json"
child_revision="$(printf '%s' "$forked_response" | python3 -c 'import json,sys; print(json.load(sys.stdin)["sandbox"]["revision"])')"
child_assign="$(python3 - "$tenant" "$forked" "$child_revision" "$target_node" <<'PY'
import json, sys
tenant, sandbox, revision, node_id = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
print(json.dumps({"op":"assign", "tenant":tenant, "sandbox":sandbox,
    "node_id":node_id, "expected_revision":revision,
    "idempotency_key":"assign-" + sandbox}))
PY
)"
post_json /v1/command "$child_assign" >"$evidence_dir/fork-assign.json"
wait_observed "$forked" Running >"$evidence_dir/fork-running.json"

# Verify that a fork restored the guest memory layer, not only the Firecracker
# process. The marker was written before the incremental checkpoint.
child_revision="$(state_record "$forked" | python3 -c 'import json,sys; print(json.load(sys.stdin)["revision"])')"
child_marker_body="$(python3 - "$tenant" "$forked" "$child_revision" <<'PY'
import json, sys
tenant, sandbox, revision = sys.argv[1], sys.argv[2], int(sys.argv[3])
print(json.dumps({"tenant":tenant, "sandbox":sandbox, "expected_revision":revision,
    "idempotency_key":"fork-marker-" + sandbox, "request_id":3,
    "program":"/bin/cat", "args":["/tmp/mabox-e2e-marker"]}))
PY
)"
child_marker_operation="$(post_json /v1/exec "$child_marker_body")"
printf '%s\n' "$child_marker_operation" >"$evidence_dir/fork-marker-exec.json"
child_marker_operation_id="$(printf '%s' "$child_marker_operation" | python3 -c 'import json,sys; print(json.load(sys.stdin)["operation_id"])')"
child_marker_completed=false
for _ in {1..60}; do
    child_marker_status="$(curl --connect-timeout 5 --max-time 30 -fsS "${api_headers[@]}" "http://127.0.0.1:18080/v1/exec/$child_marker_operation_id")"
    child_marker_phase="$(printf '%s' "$child_marker_status" | python3 -c 'import json,sys; print(json.load(sys.stdin)["phase"])')"
    if [[ "$child_marker_phase" == Succeeded || "$child_marker_phase" == Failed ]]; then
        printf '%s\n' "$child_marker_status" >"$evidence_dir/fork-marker-exec-result.json"
        [[ "$child_marker_phase" == Succeeded ]] || { echo "fork child guest exec failed: $child_marker_status" >&2; exit 1; }
        printf '%s' "$child_marker_status" | python3 -c 'import json,sys; s=json.load(sys.stdin); assert bytes(s["result"]["stdout"]) == b"mabox-e2e", s'
        child_marker_completed=true
        break
    fi
    sleep 1
done
[[ "$child_marker_completed" == true ]] || { echo "timed out waiting for fork child guest exec" >&2; exit 1; }

if [[ "$e2e_oracle" == true ]]; then
    # Verify child inherited bit-identical 4 MiB RAM + 1 MiB disk payloads, then
    # mutate child and prove parent's RAM + disk + marker remain 100% isolated.
    # shellcheck disable=SC2016
    child_cksums="$(run_guest_exec "$forked" "$oracle_req_id" "oracle-child-verify-$forked" \
        'set -eu; printf "%s\n%s\n" "$(cksum /tmp/mabox-mem-oracle.bin)" "$(cksum /mabox-disk-oracle.bin)"; printf child-mutated > /tmp/mabox-e2e-marker; dd if=/dev/zero of=/tmp/mabox-mem-oracle.bin bs=65536 count=1 conv=notrunc 2>/dev/null; dd if=/dev/zero of=/mabox-disk-oracle.bin bs=65536 count=1 conv=notrunc 2>/dev/null; sync' \
        "$evidence_dir/oracle-child-verify.json")"
    oracle_req_id=$((oracle_req_id + 1))
    child_mem_cksum="$(printf '%s\n' "$child_cksums" | sed -n '1p' | tr -d '\r\n')"
    child_disk_cksum="$(printf '%s\n' "$child_cksums" | sed -n '2p' | tr -d '\r\n')"
    if [[ "$child_mem_cksum" != "$oracle_mem_cksum" || "$child_disk_cksum" != "$oracle_disk_cksum" ]]; then
        echo "FORK MEMORY/DISK ORACLE FAILED: expected ($oracle_mem_cksum / $oracle_disk_cksum), got ($child_mem_cksum / $child_disk_cksum)" >&2
        exit 1
    fi
    # Drop guest page cache on parent before verifying disk oracle so we prove
    # true block-device CoW isolation (not guest RAM page-cache coincidence!).
    # shellcheck disable=SC2016
    parent_after="$(run_guest_exec "$sandbox" "$oracle_req_id" "oracle-parent-isolation-$sandbox" \
        'set -eu; sync; echo 3 > /proc/sys/vm/drop_caches 2>/dev/null || true; printf "%s\n%s\n%s\n" "$(cat /tmp/mabox-e2e-marker)" "$(cksum /tmp/mabox-mem-oracle.bin)" "$(cksum /mabox-disk-oracle.bin)"' \
        "$evidence_dir/oracle-parent-isolation.json")"
    oracle_req_id=$((oracle_req_id + 1))
    parent_marker="$(printf '%s\n' "$parent_after" | sed -n '1p' | tr -d '\r\n')"
    parent_mem_cksum="$(printf '%s\n' "$parent_after" | sed -n '2p' | tr -d '\r\n')"
    parent_disk_cksum="$(printf '%s\n' "$parent_after" | sed -n '3p' | tr -d '\r\n')"
    if [[ "$parent_marker" != "mabox-e2e" || "$parent_mem_cksum" != "$oracle_mem_cksum" || "$parent_disk_cksum" != "$oracle_disk_cksum" ]]; then
        echo "COW FORK ISOLATION FAILED on parent: marker=$parent_marker mem=$parent_mem_cksum disk=$parent_disk_cksum" >&2
        exit 1
    fi
fi

for child in "$forked" "$sandbox"; do
    revision="$(state_record "$child" | python3 -c 'import json,sys; print(json.load(sys.stdin)["revision"])')"
    destroy_body="$(python3 - "$tenant" "$child" "$revision" <<'PY'
import json, sys
tenant, sandbox, revision = sys.argv[1], sys.argv[2], int(sys.argv[3])
print(json.dumps({"op":"destroy", "tenant":tenant, "sandbox":sandbox,
    "expected_revision":revision, "idempotency_key":"destroy-" + sandbox}))
PY
)"
    post_json /v1/command "$destroy_body" >"$evidence_dir/destroy-$child.json"
    wait_observed "$child" Stopped >"$evidence_dir/stopped-$child.json"
done

# Wave 6 Live Verification:
# 1) Verify per-second tenant metering (GET /v1/metering/usage) and defrag dry-run (POST /v1/nodes/defrag)
# 2) Run `mabox-node-agent bake-golden` live on the worker pod, upgrade profilesJson with the baked default
#    Golden Snapshot, and benchmark Golden-Snapshot UFFD + FICLONE launch vs cold-boot (plus cold-cache
#    remote GCS Range-GET lazy UFFD restore!).
if [[ "$e2e_oracle" == true ]]; then
    curl --connect-timeout 5 --max-time 15 -fsS "${api_headers[@]}" \
        "http://127.0.0.1:18080/v1/metering/usage?tenant=${tenant}" \
        >"$evidence_dir/metering-usage.json"
    python3 - "$evidence_dir/metering-usage.json" "$tenant" <<'PY'
import json, sys
report = json.load(open(sys.argv[1], encoding="utf-8"))
tenant = sys.argv[2]
assert report["total_active_vcpu_seconds"] > 0.0, report
assert report["total_active_memory_gib_seconds"] > 0.0, report
tenants = {t["tenant"]: t for t in report["tenants"]}
assert tenant in tenants and tenants[tenant]["sandbox_count"] >= 2, report
PY
    post_json /v1/nodes/defrag '{"dry_run":true}' >"$evidence_dir/defrag-dry-run.json"
    python3 - "$evidence_dir/defrag-dry-run.json" <<'PY'
import json, sys
report = json.load(open(sys.argv[1], encoding="utf-8"))
assert "planned" in report and "drained_nodes" in report, report
PY
fi

if [[ "$golden_bench" == true ]]; then
    worker_pod="$(kubectl get pods --namespace "$namespace" \
        -l "app.kubernetes.io/instance=$release,app.kubernetes.io/component=node" \
        --field-selector "spec.nodeName=$source_node" \
        -o jsonpath='{.items[0].metadata.name}')"
    [[ -n "$worker_pod" ]] || { echo "worker pod not found for golden bake" >&2; exit 1; }

    # Capture logs from Phase 1 before rolling node pods with the baked Golden Snapshot profile.
    kubectl logs "$worker_pod" --namespace "$namespace" -c node --prefix --tail=-1 \
        >"$evidence_dir/node-logs-phase1.txt" 2>&1 || true

    # Bake default Golden Snapshot live on KVM Firecracker and upload chunked memory to GCS/S3!
    kubectl exec --namespace "$namespace" "$worker_pod" -c node -- \
        mabox-node-agent bake-golden \
        --profile default \
        --vcpu 1 \
        --memory-mib 256 \
        --sandbox-id "golden-default-e2e" \
        --checkpoint-id "golden-v1-$(date +%s)" \
        --warmup-cmd "printf mabox-golden-baked > /tmp/mabox-golden-marker" \
        >"$evidence_dir/golden-bake.json"
    python3 - "$evidence_dir/golden-bake.json" "$evidence_dir/golden-profiles-values.yaml" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
assert data["cold_boot_ready_ms"] > 0, data
profiles_json = json.dumps(data["profiles_json"], separators=(",", ":"))
with open(sys.argv[2], "w", encoding="utf-8") as fh:
    fh.write(f"profilesJson: {json.dumps(profiles_json)}\n")
PY

    # Roll out baked default profile to control + node pods via a values file
    # (Helm `--set-string` splits unescaped commas inside JSON arrays).
    helm "${helm_args[@]}" \
        -f "$evidence_dir/golden-profiles-values.yaml" \
        --wait --timeout 10m
    kubectl rollout status deployment/"$release-control" --namespace "$namespace" --timeout=5m
    kubectl rollout status daemonset/"$release-node" --namespace "$namespace" --timeout=5m

    # Re-establish port-forward after control rollout.
    if [[ -n "$port_forward_pid" ]]; then
        kill "$port_forward_pid" 2>/dev/null || true
        wait "$port_forward_pid" 2>/dev/null || true
    fi
    kubectl port-forward --namespace "$namespace" service/"$release-control" 18080:8080 \
        >"$evidence_dir/port-forward.log" 2>&1 &
    port_forward_pid=$!
    for _ in {1..30}; do
        if curl --connect-timeout 5 --max-time 15 -fsS http://127.0.0.1:18080/healthz >/dev/null 2>&1; then
            break
        fi
        sleep 2
    done
    wait_node_registered "$source_node"

    # Benchmark 1: Warm-cache Golden Snapshot launches (3 samples) + Oracle verification of baked marker!
    for g_idx in 1 2 3; do
        gsb="golden-warm-${g_idx}-$(date +%s)"
        g_now_ms="$(python3 -c 'import time; print(int(time.time() * 1000))')"
        g_create="$(python3 - "$tenant" "$gsb" "$g_now_ms" <<'PY'
import json, sys
print(json.dumps({"op":"create", "tenant":sys.argv[1], "sandbox":sys.argv[2],
    "spec":{"image_ref":"/rootfs.ext4", "vcpu_count":1, "memory_mib":256,
            "hard_ttl_ms":3600000, "lease_ttl_ms":120000, "renewal_window_ms":30000},
    "idempotency_key":"create-" + sys.argv[2], "now_unix_ms":int(sys.argv[3])}))
PY
)"
        g_created="$(post_json /v1/command "$g_create")"
        g_rev="$(printf '%s' "$g_created" | python3 -c 'import json,sys; print(json.load(sys.stdin)["sandbox"]["revision"])')"
        g_assign="$(python3 - "$tenant" "$gsb" "$g_rev" <<'PY'
import json, sys
print(json.dumps({"op":"assign", "tenant":sys.argv[1], "sandbox":sys.argv[2],
    "node_id":"auto", "expected_revision":int(sys.argv[3]),
    "idempotency_key":"assign-" + sys.argv[2]}))
PY
)"
        post_json /v1/command "$g_assign" >"$evidence_dir/golden-warm-${g_idx}-assign.json"
        wait_observed "$gsb" Running >"$evidence_dir/golden-warm-${g_idx}-running.json"
        g_out="$(run_guest_exec "$gsb" "$oracle_req_id" "golden-verify-${g_idx}-${gsb}" \
            'cat /tmp/mabox-golden-marker' "$evidence_dir/golden-warm-${g_idx}-exec.json")"
        oracle_req_id=$((oracle_req_id + 1))
        [[ "$g_out" == "mabox-golden-baked" ]] || { echo "GOLDEN SNAPSHOT ORACLE FAILED: got '$g_out'" >&2; exit 1; }
        g_rev="$(state_record "$gsb" | python3 -c 'import json,sys; print(json.load(sys.stdin)["revision"])')"
        g_destroy="$(python3 - "$tenant" "$gsb" "$g_rev" <<'PY'
import json, sys
print(json.dumps({"op":"destroy", "tenant":sys.argv[1], "sandbox":sys.argv[2],
    "expected_revision":int(sys.argv[3]), "idempotency_key":"destroy-" + sys.argv[2]}))
PY
)"
        post_json /v1/command "$g_destroy" >"$evidence_dir/golden-warm-${g_idx}-destroy.json"
        wait_observed "$gsb" Stopped >"$evidence_dir/golden-warm-${g_idx}-stopped.json"
    done

    # Benchmark 2: Cold-node GCS HTTP Range-GET Lazy UFFD simulation!
    # Clear local CAS objects on the worker pod so the next Golden Snapshot launch MUST fetch
    # base memory lazily via GCS HTTP Range-GET (256 KiB chunks + SHA-256 verification).
    worker_pod2="$(kubectl get pods --namespace "$namespace" \
        -l "app.kubernetes.io/instance=$release,app.kubernetes.io/component=node" \
        --field-selector "spec.nodeName=$source_node" \
        -o jsonpath='{.items[0].metadata.name}')"
    kubectl exec --namespace "$namespace" "$worker_pod2" -c node -- \
        /bin/sh -ec 'rm -rf /var/lib/mabox/storage/objects/sha256/* /var/lib/mabox/storage/cache/hot/* /var/lib/mabox/storage/cache/warm/* /var/lib/mabox/storage/manifests/*'
    csb="golden-cold-range-$(date +%s)"
    c_now_ms="$(python3 -c 'import time; print(int(time.time() * 1000))')"
    c_create="$(python3 - "$tenant" "$csb" "$c_now_ms" <<'PY'
import json, sys
print(json.dumps({"op":"create", "tenant":sys.argv[1], "sandbox":sys.argv[2],
    "spec":{"image_ref":"/rootfs.ext4", "vcpu_count":1, "memory_mib":256,
            "hard_ttl_ms":3600000, "lease_ttl_ms":120000, "renewal_window_ms":30000},
    "idempotency_key":"create-" + sys.argv[2], "now_unix_ms":int(sys.argv[3])}))
PY
)"
    c_created="$(post_json /v1/command "$c_create")"
    c_rev="$(printf '%s' "$c_created" | python3 -c 'import json,sys; print(json.load(sys.stdin)["sandbox"]["revision"])')"
    c_assign="$(python3 - "$tenant" "$csb" "$c_rev" <<'PY'
import json, sys
print(json.dumps({"op":"assign", "tenant":sys.argv[1], "sandbox":sys.argv[2],
    "node_id":"auto", "expected_revision":int(sys.argv[3]),
    "idempotency_key":"assign-" + sys.argv[2]}))
PY
)"
    post_json /v1/command "$c_assign" >"$evidence_dir/golden-cold-assign.json"
    wait_observed "$csb" Running >"$evidence_dir/golden-cold-running.json"
    c_out="$(run_guest_exec "$csb" "$oracle_req_id" "golden-cold-verify-${csb}" \
        'cat /tmp/mabox-golden-marker' "$evidence_dir/golden-cold-exec.json")"
    oracle_req_id=$((oracle_req_id + 1))
    [[ "$c_out" == "mabox-golden-baked" ]] || { echo "COLD-NODE RANGE-GET GOLDEN ORACLE FAILED: got '$c_out'" >&2; exit 1; }
    c_rev="$(state_record "$csb" | python3 -c 'import json,sys; print(json.load(sys.stdin)["revision"])')"
    c_destroy="$(python3 - "$tenant" "$csb" "$c_rev" <<'PY'
import json, sys
print(json.dumps({"op":"destroy", "tenant":sys.argv[1], "sandbox":sys.argv[2],
    "expected_revision":int(sys.argv[3]), "idempotency_key":"destroy-" + sys.argv[2]}))
PY
)"
    post_json /v1/command "$c_destroy" >"$evidence_dir/golden-cold-destroy.json"
    wait_observed "$csb" Stopped >"$evidence_dir/golden-cold-stopped.json"
fi

kubectl logs --namespace "$namespace" \
    -l "app.kubernetes.io/instance=$release,app.kubernetes.io/component=control" \
    --all-containers --prefix --tail=-1 \
    >"$evidence_dir/control-logs.txt" 2>&1 || true
kubectl logs --namespace "$namespace" \
    -l "app.kubernetes.io/instance=$release,app.kubernetes.io/component=node" \
    --all-containers --prefix --tail=-1 \
    >"$evidence_dir/node-logs.txt" 2>&1 || true
if [[ -f "$evidence_dir/node-logs-phase1.txt" ]]; then
    cat "$evidence_dir/node-logs-phase1.txt" "$evidence_dir/node-logs.txt" >"$evidence_dir/node-logs-combined.txt"
    summarize_checkpoints "$evidence_dir/node-logs-combined.txt"
else
    summarize_checkpoints "$evidence_dir/node-logs.txt"
fi

echo "GKE E2E passed. Evidence: $evidence_dir"
