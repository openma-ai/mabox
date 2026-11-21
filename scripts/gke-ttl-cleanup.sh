#!/usr/bin/env bash

# Deletes only Mabox GKE clusters carrying the managed and expiry labels.
# This is a backstop for interrupted E2E shells. The normal E2E trap still
# cleans up immediately when the test exits.

set -euo pipefail

export PATH="${PATH:-/usr/bin:/bin}:/opt/homebrew/bin:/opt/homebrew/share/google-cloud-sdk/bin:/usr/bin:/bin:/usr/sbin:/sbin"

project="${MABOX_GCP_PROJECT:?set MABOX_GCP_PROJECT}"
now_unix="$(date +%s)"
if ! clusters_json="$(gcloud container clusters list \
    --project "$project" \
    --format=json 2>/dev/null)"; then
    echo "GKE cluster listing failed, leaving resources untouched" >&2
    exit 0
fi

printf '%s\n' "$clusters_json" | python3 -c '
import json
import sys

now = int(sys.argv[1])
for cluster in json.load(sys.stdin):
    labels = cluster.get("resourceLabels", {})
    if labels.get("mabox-managed") != "true":
        continue
    expiry = labels.get("mabox-ttl-unix", "")
    try:
        expired = int(expiry) <= now
    except ValueError:
        expired = False
    if expired:
        location = cluster.get("location", "")
        name = cluster.get("name", "")
        print(f"{name}\t{location}")
' "$now_unix" | while IFS=$'\t' read -r cluster location; do
    if [[ -z "$cluster" || -z "$location" ]]; then
        continue
    fi
    echo "deleting expired Mabox GKE cluster $cluster in $location" >&2
    gcloud container clusters delete "$cluster" \
        --project "$project" \
        --location "$location" \
        --quiet
done
