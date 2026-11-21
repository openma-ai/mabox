#!/usr/bin/env bash

# Long-running launchd worker. Keeping one process alive avoids launchd
# repeatedly starting a short-lived checker when a cloud CLI is slow.

set -u

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
interval_seconds="${MABOX_GKE_TTL_INTERVAL_SECONDS:-900}"
while true; do
    "$root_dir/scripts/gke-ttl-cleanup.sh" || true
    sleep "$interval_seconds"
done
