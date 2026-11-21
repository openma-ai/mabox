#!/usr/bin/env bash

# Installs a macOS launchd backstop for interrupted GKE E2E runs.

set -euo pipefail

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
project="${MABOX_GCP_PROJECT:-agentspit-494510}"
agent_label="com.mabox.gke-ttl-cleanup"
agent_path="$HOME/Library/LaunchAgents/${agent_label}.plist"
log_dir="$root_dir/target/evidence/gke-ttl-cleanup"
mkdir -p "$(dirname "$agent_path")" "$log_dir"

cat >"$agent_path" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>${agent_label}</string>
  <key>ProgramArguments</key>
  <array>
    <string>${root_dir}/scripts/gke-ttl-watch.sh</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>MABOX_GCP_PROJECT</key>
    <string>${project}</string>
    <key>PATH</key>
    <string>/opt/homebrew/bin:/opt/homebrew/share/google-cloud-sdk/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>
  </dict>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>${log_dir}/launchd.out.log</string>
  <key>StandardErrorPath</key>
  <string>${log_dir}/launchd.err.log</string>
</dict>
</plist>
EOF

launchctl bootout "gui/$(id -u)/${agent_label}" >/dev/null 2>&1 || true
launchctl bootstrap "gui/$(id -u)" "$agent_path"
echo "installed $agent_path, checking every 15 minutes"
