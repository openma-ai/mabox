#!/usr/bin/env bash
#
# Idempotent bootstrap for the GCP Always Free e2-micro Mabox anchor VM (Debian 12).
#
# Installs & configures within a ~440 MiB steady-state memory budget:
#   1. 1 GiB LZ4 zram swap + sysctl tuning
#   2. PostgreSQL 17 (PGDG) with VPC-only TLS, 1 GiB RAM tuning, and read-only
#      OTel SQL metrics helper functions
#   3. Hourly compressed pg_dump -> GCS backup timer (mabox-pg-backup.timer)
#   4. Caddy reverse proxy (:80 -> 127.0.0.1:8080; ready to switch to wildcard HTTPS)
#   5. OpenTelemetry Collector Contrib (GOMEMLIMIT=64MiB) exporting to GCP
#      Cloud Monitoring, Cloud Trace (Telemetry OTLP API), and Cloud Logging
#   6. Optional mabox-edge-proxy systemd unit (if CONTROL_ENDPOINT is provided),
#      loading Secret Manager tokens into tmpfs (/run/mabox) so no plaintext
#      secrets touch the persistent disk or daily snapshots.
#
# Usage (on anchor VM as root):
#   sudo PROJECT_ID=my-proj BUCKET=my-bucket ANCHOR_INTERNAL_IP=10.128.0.14 \
#        CONTROL_ENDPOINT=https://mabox-control-server-xxx.a.run.app \
#        ./e2-micro-anchor-bootstrap.sh

set -euo pipefail

PROJECT_ID="${PROJECT_ID:?PROJECT_ID is required}"
BUCKET="${BUCKET:?BUCKET is required}"
ANCHOR_INTERNAL_IP="${ANCHOR_INTERNAL_IP:?ANCHOR_INTERNAL_IP is required}"
OTEL_VERSION="${OTEL_VERSION:-0.166.0}"
ARTIFACT_PREFIX="${ARTIFACT_PREFIX:-gs://${BUCKET}/artifacts/v0.1.0}"
CONTROL_ENDPOINT="${CONTROL_ENDPOINT:-}"
PREVIEW_DOMAIN="${PREVIEW_DOMAIN:-mabox.local}"
SECURE_COOKIES="${SECURE_COOKIES:-false}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

export DEBIAN_FRONTEND=noninteractive

echo "=== [1/6] Base packages & 1 GiB LZ4 zram swap ==="
apt-get update -qq
apt-get install -y -qq --no-install-recommends \
  ca-certificates curl gnupg lsb-release jq zstd ssl-cert \
  systemd-zram-generator debian-keyring debian-archive-keyring apt-transport-https

cat >/etc/systemd/zram-generator.conf <<'EOF'
[zram0]
zram-size = 1024
compression-algorithm = lz4
swap-priority = 100
EOF

cat >/etc/sysctl.d/99-mabox-anchor.conf <<'EOF'
vm.swappiness = 60
vm.vfs_cache_pressure = 50
net.core.somaxconn = 4096
EOF
sysctl --system >/dev/null
systemctl daemon-reload
systemctl restart systemd-zram-setup@zram0.service || true

echo "=== [2/6] Install & tune PostgreSQL 17 (PGDG) ==="
install -d /usr/share/postgresql-common/pgdg
curl -fsSL --retry 3 https://www.postgresql.org/media/keys/ACCC4CF8.asc \
  -o /usr/share/postgresql-common/pgdg/apt.postgresql.org.asc
cat >/etc/apt/sources.list.d/pgdg.list <<EOF
deb [signed-by=/usr/share/postgresql-common/pgdg/apt.postgresql.org.asc] https://apt.postgresql.org/pub/repos/apt $(lsb_release -cs)-pgdg main
EOF
apt-get update -qq
apt-get install -y -qq postgresql-17 postgresql-client-17

make-ssl-cert generate-default-snakeoil --force-overwrite || true
usermod -aG ssl-cert postgres

cat >/etc/postgresql/17/main/conf.d/mabox.conf <<EOF
listen_addresses = 'localhost,${ANCHOR_INTERNAL_IP}'
port = 5432
max_connections = 40
shared_buffers = 128MB
effective_cache_size = 256MB
work_mem = 4MB
maintenance_work_mem = 32MB
wal_buffers = 4MB
min_wal_size = 64MB
max_wal_size = 256MB
checkpoint_completion_target = 0.9
default_toast_compression = lz4
wal_compression = lz4
ssl = on
ssl_cert_file = '/etc/ssl/certs/ssl-cert-snakeoil.pem'
ssl_key_file = '/etc/ssl/private/ssl-cert-snakeoil.key'
password_encryption = scram-sha-256
log_min_duration_statement = 1000
EOF

cat >/etc/postgresql/17/main/pg_hba.conf <<'EOF'
# TYPE  DATABASE        USER            ADDRESS                 METHOD
local   all             postgres                                peer
local   mabox           otelcol                                 peer
local   all             all                                     scram-sha-256
host    all             all             127.0.0.1/32            scram-sha-256
host    all             all             ::1/128                 scram-sha-256
# VPC-internal encrypted connections only (Cloud Run Direct VPC Egress + GCE workers)
hostssl mabox           mabox           10.128.0.0/9            scram-sha-256
hostssl mabox           mabox           10.0.0.0/8              scram-sha-256
EOF
chown postgres:postgres /etc/postgresql/17/main/pg_hba.conf /etc/postgresql/17/main/conf.d/mabox.conf
chmod 0640 /etc/postgresql/17/main/pg_hba.conf

systemctl enable --now postgresql
systemctl restart postgresql

PG_PASS="$(gcloud secrets versions access latest --secret=mabox-pg-password --project="${PROJECT_ID}" --quiet)"
su - postgres -c "psql -v ON_ERROR_STOP=1" >/dev/null <<'SQL'
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mabox') THEN
    CREATE ROLE mabox LOGIN;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'otelcol') THEN
    CREATE ROLE otelcol LOGIN;
  END IF;
END
$$;
SQL
printf "ALTER ROLE mabox WITH PASSWORD '%s';\n" "${PG_PASS}" | su - postgres -c "psql -v ON_ERROR_STOP=1" >/dev/null
unset PG_PASS

if ! su - postgres -c "psql -tAc \"SELECT 1 FROM pg_database WHERE datname='mabox'\"" | grep -q 1; then
  su - postgres -c "createdb -O mabox mabox"
fi

su - postgres -c "psql -d mabox -v ON_ERROR_STOP=1" >/dev/null <<'SQL'
CREATE OR REPLACE FUNCTION public.mabox_metrics_sandboxes_by_state()
RETURNS TABLE(state TEXT, count BIGINT)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  IF to_regclass('public.mabox_sandboxes') IS NULL THEN
    RETURN QUERY SELECT 'uninitialized'::TEXT, 0::BIGINT;
    RETURN;
  END IF;
  RETURN QUERY
    SELECT s.observed::TEXT AS state, COUNT(*)::BIGINT AS count
    FROM public.mabox_sandboxes s
    GROUP BY s.observed
    UNION ALL
    SELECT 'pending_assignment'::TEXT AS state,
           COUNT(*) FILTER (WHERE s.pending_assignment = TRUE)::BIGINT AS count
    FROM public.mabox_sandboxes s;
END;
$$;

CREATE OR REPLACE FUNCTION public.mabox_metrics_cluster_summary()
RETURNS TABLE(metric TEXT, value BIGINT)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_total_nodes BIGINT := 0;
  v_preempting_nodes BIGINT := 0;
  v_total_sandboxes BIGINT := 0;
  v_db_bytes BIGINT := 0;
BEGIN
  SELECT pg_database_size(current_database())::BIGINT INTO v_db_bytes;
  IF to_regclass('public.mabox_nodes') IS NOT NULL THEN
    SELECT COUNT(*)::BIGINT,
           COUNT(*) FILTER (WHERE preempting = TRUE)::BIGINT
      INTO v_total_nodes, v_preempting_nodes
      FROM public.mabox_nodes;
  END IF;
  IF to_regclass('public.mabox_sandboxes') IS NOT NULL THEN
    SELECT COUNT(*)::BIGINT INTO v_total_sandboxes FROM public.mabox_sandboxes;
  END IF;
  RETURN QUERY VALUES
    ('nodes_total'::TEXT, v_total_nodes),
    ('nodes_preempting'::TEXT, v_preempting_nodes),
    ('sandboxes_total'::TEXT, v_total_sandboxes),
    ('db_size_bytes'::TEXT, v_db_bytes);
END;
$$;

GRANT CONNECT ON DATABASE mabox TO otelcol;
GRANT USAGE ON SCHEMA public TO otelcol;
GRANT EXECUTE ON FUNCTION public.mabox_metrics_sandboxes_by_state() TO otelcol;
GRANT EXECUTE ON FUNCTION public.mabox_metrics_cluster_summary() TO otelcol;
SQL

echo "=== [3/6] Configure hourly pg_dump backup timer to GCS ==="
cat >/usr/local/bin/mabox-pg-backup.sh <<EOF
#!/usr/bin/env bash
set -euo pipefail
BUCKET="${BUCKET}"
TS="\$(date -u +%Y%m%dT%H%M%SZ)"
HOUR="\$(date -u +%H)"
DAY="\$(date -u +%Y%m%d)"
TMP_FILE="/tmp/mabox-\${TS}.dump.zst"
trap 'rm -f "\${TMP_FILE}"' EXIT

su - postgres -c "pg_dump -Fc --no-owner --no-privileges mabox" | zstd -q -3 -o "\${TMP_FILE}"
gcloud storage cp --quiet "\${TMP_FILE}" "gs://\${BUCKET}/backups/postgres/hourly/mabox-h\${HOUR}.dump.zst"
gcloud storage cp --quiet "\${TMP_FILE}" "gs://\${BUCKET}/backups/postgres/latest.dump.zst"
if [[ "\${HOUR}" == "00" ]]; then
  gcloud storage cp --quiet "\${TMP_FILE}" "gs://\${BUCKET}/backups/postgres/daily/mabox-\${DAY}.dump.zst"
fi
EOF
chmod 0755 /usr/local/bin/mabox-pg-backup.sh

cat >/etc/systemd/system/mabox-pg-backup.service <<'EOF'
[Unit]
Description=Mabox PostgreSQL 17 compressed backup to GCS
After=postgresql.service network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/mabox-pg-backup.sh
EOF

cat >/etc/systemd/system/mabox-pg-backup.timer <<'EOF'
[Unit]
Description=Hourly Mabox PostgreSQL backup timer

[Timer]
OnCalendar=hourly
RandomizedDelaySec=120
Persistent=true

[Install]
WantedBy=timers.target
EOF

systemctl daemon-reload
systemctl enable --now mabox-pg-backup.timer
/usr/local/bin/mabox-pg-backup.sh

echo "=== [4/6] Install & configure Caddy ==="
curl -1sLf --retry 3 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' \
  | gpg --dearmor --yes -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
curl -1sLf --retry 3 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' \
  >/etc/apt/sources.list.d/caddy-stable.list
apt-get update -qq
apt-get install -y -qq caddy

cat >/etc/caddy/Caddyfile <<'EOF'
{
    auto_https off
    admin off
}

# Bare-IP HTTP entrypoint. To upgrade to wildcard HTTPS (e.g. *.default.mabox.dev):
#   1. Remove `auto_https off`
#   2. Replace `:80` with `*.default.mabox.dev` + Cloudflare DNS-01 TLS block
#   3. Set MABOX_EDGE_SECURE_COOKIES=true in /etc/mabox/edge-proxy.conf
:80 {
    reverse_proxy 127.0.0.1:8080 {
        flush_interval -1
        transport http {
            read_timeout 0
            write_timeout 0
        }
    }
}
EOF
systemctl enable --now caddy
systemctl restart caddy

echo "=== [5/6] Install & start lightweight otelcol-contrib ==="
id -u mabox >/dev/null 2>&1 || useradd --system --home-dir /var/lib/mabox --create-home --shell /usr/sbin/nologin mabox
id -u otelcol >/dev/null 2>&1 || useradd --system --home-dir /var/lib/otelcol --create-home --shell /usr/sbin/nologin otelcol
usermod -aG mabox otelcol
install -d -o mabox -g mabox -m 0750 /etc/mabox /var/log/mabox
touch /var/log/mabox/edge-proxy.jsonl
chown mabox:mabox /var/log/mabox/edge-proxy.jsonl
chmod 0640 /var/log/mabox/edge-proxy.jsonl

cat >/etc/logrotate.d/mabox-edge-proxy <<'EOF'
/var/log/mabox/edge-proxy.jsonl {
    daily
    rotate 3
    maxsize 50M
    missingok
    notifempty
    copytruncate
    compress
}
EOF

OTEL_BIN="/usr/local/bin/otelcol-contrib"
if [[ ! -x "${OTEL_BIN}" ]] || ! "${OTEL_BIN}" --version 2>/dev/null | grep -q "${OTEL_VERSION}"; then
  TAR_URL="https://github.com/open-telemetry/opentelemetry-collector-releases/releases/download/v${OTEL_VERSION}/otelcol-contrib_${OTEL_VERSION}_linux_amd64.tar.gz"
  curl -fsSL --retry 3 "${TAR_URL}" -o /tmp/otelcol-contrib.tar.gz
  tar -xzf /tmp/otelcol-contrib.tar.gz -C /usr/local/bin otelcol-contrib
  rm -f /tmp/otelcol-contrib.tar.gz
  chmod 0755 "${OTEL_BIN}"
fi

install -d -o otelcol -g otelcol -m 0750 /etc/otelcol-contrib /var/lib/otelcol
if [[ -f "${SCRIPT_DIR}/otel-collector-gcp.yaml" ]]; then
  cp "${SCRIPT_DIR}/otel-collector-gcp.yaml" /etc/otelcol-contrib/config.yaml
else
  echo "ERROR: ${SCRIPT_DIR}/otel-collector-gcp.yaml not found alongside bootstrap script" >&2
  exit 1
fi
chown otelcol:otelcol /etc/otelcol-contrib/config.yaml
chmod 0640 /etc/otelcol-contrib/config.yaml

su -s /bin/sh otelcol -c "GCP_PROJECT_ID=${PROJECT_ID} /usr/local/bin/otelcol-contrib validate --config=/etc/otelcol-contrib/config.yaml"

cat >/etc/systemd/system/otelcol-contrib.service <<EOF
[Unit]
Description=OpenTelemetry Collector Contrib (Mabox GCP Observability)
After=network-online.target postgresql.service
Wants=network-online.target

[Service]
User=otelcol
Group=otelcol
Environment=GCP_PROJECT_ID=${PROJECT_ID}
Environment=GOMEMLIMIT=64MiB
Environment=GOGC=50
ExecStart=/usr/local/bin/otelcol-contrib --config=/etc/otelcol-contrib/config.yaml
Restart=always
RestartSec=5
MemoryMax=128M
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now otelcol-contrib
systemctl restart otelcol-contrib

echo "=== [6/6] Install mabox-edge-proxy (if CONTROL_ENDPOINT provided) ==="
if [[ -n "${CONTROL_ENDPOINT}" ]]; then
  gcloud storage cp --quiet "${ARTIFACT_PREFIX}/mabox-edge-proxy" /usr/local/bin/mabox-edge-proxy.new
  chmod 0755 /usr/local/bin/mabox-edge-proxy.new
  mv -f /usr/local/bin/mabox-edge-proxy.new /usr/local/bin/mabox-edge-proxy

  cat >/etc/mabox/edge-proxy.conf <<EOF
PROJECT_ID=${PROJECT_ID}
MABOX_EDGE_PUBLIC_ADDR=127.0.0.1:8080
MABOX_EDGE_TUNNEL_ADDR=0.0.0.0:9443
MABOX_EDGE_POOL=default
MABOX_EDGE_PREVIEW_DOMAIN=${PREVIEW_DOMAIN}
MABOX_CONTROL_ENDPOINT=${CONTROL_ENDPOINT}
MABOX_EDGE_SECURE_COOKIES=${SECURE_COOKIES}
MABOX_EDGE_AUTO_RESUME=true
MABOX_EDGE_AUTO_RESUME_TIMEOUT_SECS=15
MABOX_EDGE_ROUTE_CACHE_MS=2000
MABOX_LOG_FORMAT=json
MABOX_LOG=info
MABOX_EDGE_ADVERTISE_TUNNEL_ADDR=
EOF
  chown root:mabox /etc/mabox/edge-proxy.conf
  chmod 0640 /etc/mabox/edge-proxy.conf

  cat >/usr/local/bin/mabox-edge-refresh-env.sh <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
source /etc/mabox/edge-proxy.conf
install -d -o root -g mabox -m 0750 /run/mabox
TMP_ENV="/run/mabox/edge-proxy.env.tmp"
umask 077
{
  cat /etc/mabox/edge-proxy.conf
  printf 'MABOX_CONTROL_API_TOKEN=%s\n' "$(gcloud secrets versions access latest --secret=mabox-control-api-token --project="${PROJECT_ID}" --quiet)"
  printf 'MABOX_NODE_REGISTRATION_TOKEN=%s\n' "$(gcloud secrets versions access latest --secret=mabox-node-registration-token --project="${PROJECT_ID}" --quiet)"
  printf 'MABOX_EDGE_TUNNEL_SECRET=%s\n' "$(gcloud secrets versions access latest --secret=mabox-node-registration-token --project="${PROJECT_ID}" --quiet)"
  printf 'MABOX_PREVIEW_SIGNING_SECRET=%s\n' "$(gcloud secrets versions access latest --secret=mabox-preview-signing-secret --project="${PROJECT_ID}" --quiet)"
} >"${TMP_ENV}"
chown root:mabox "${TMP_ENV}"
chmod 0640 "${TMP_ENV}"
mv -f "${TMP_ENV}" /run/mabox/edge-proxy.env
EOF
  chmod 0750 /usr/local/bin/mabox-edge-refresh-env.sh

  cat >/etc/systemd/system/mabox-edge-proxy.service <<'EOF'
[Unit]
Description=Mabox Zero-Lock Edge Ingress Proxy
After=network-online.target otelcol-contrib.service
Wants=network-online.target

[Service]
Type=simple
User=mabox
Group=mabox
ExecStartPre=+/usr/local/bin/mabox-edge-refresh-env.sh
ExecStart=/bin/sh -c 'set -a; . /run/mabox/edge-proxy.env; set +a; exec /usr/local/bin/mabox-edge-proxy'
StandardOutput=append:/var/log/mabox/edge-proxy.jsonl
StandardError=append:/var/log/mabox/edge-proxy.jsonl
Restart=always
RestartSec=2
KillSignal=SIGTERM
TimeoutStopSec=30
LimitNOFILE=65536
MemoryMax=128M

[Install]
WantedBy=multi-user.target
EOF

  systemctl daemon-reload
  systemctl enable --now mabox-edge-proxy
  systemctl restart mabox-edge-proxy
fi

free -m
echo "=== ANCHOR BOOTSTRAP COMPLETE ==="
