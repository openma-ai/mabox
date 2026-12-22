#!/usr/bin/env bash
#
# Full-stack production installer for a Mabox Control Plane + Public TLS Edge host
# (Ubuntu 24.04 LTS, x86_64 or arm64).
#
# Installs and starts via systemd:
#   1. PostgreSQL 17 with TLS enabled (`ssl=on`) and `normalized` schema.
#   2. Internal CN-bound mTLS PKI under /etc/mabox/certs/ (CA, server, client, workers).
#   3. mabox-control-server.service (HTTPS mTLS :8443 internal + Bearer auth + metrics :9100).
#   4. mabox-edge-proxy.service (zero-DB data plane 127.0.0.1:8080 + MaboxMux :9443 + metrics :9101).
#   5. caddy.service (public HTTPS/TLS 1.3 :443 front-door for /v1/* and /_mabox/*).
#
# Required env vars:
#   MABOX_PRIVATE_IP                Private VPC IP of this control/edge host
#   MABOX_CONTROL_API_TOKEN         Bearer API token for external & SDK callers
#   MABOX_NODE_REGISTRATION_TOKEN   Shared secret for worker registration & Edge tunnels
#
# One of:
#   MABOX_PUBLIC_DOMAIN             Public DNS name (automatic Let's Encrypt ACME TLS :443)
#   MABOX_PUBLIC_IP                 Public IP (CA-signed TLS :443; distribute /etc/mabox/certs/ca.pem)
#
# Optional env vars:
#   MABOX_BIN_DIR                   Directory with mabox binaries (default: /opt/mabox/bin)
#   MABOX_WORKER_IDS                Comma-separated worker node IDs to mint CN certs for (default: node-l0-a,node-l0-b)
#   MABOX_PREVIEW_SIGNING_SECRET    HMAC secret for signed preview URLs (auto-generated if unset)
#   MABOX_EDGE_POOL                 Pool name served by this edge proxy (default: default)
#   MABOX_EDGE_PREVIEW_DOMAIN       Wildcard preview base domain (default: $MABOX_PUBLIC_DOMAIN or mabox.local)
#   MABOX_PG_PASSWORD               PostgreSQL role password (auto-generated if unset)
#   MABOX_CERT_DAYS                 Certificate validity in days (default: 365)

set -euo pipefail

log() {
    printf '[%s] [mabox-ctrl-setup] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"
}

die() {
    printf '[%s] [mabox-ctrl-setup] ERROR: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >&2
    exit 1
}

[[ "$(id -u)" -eq 0 ]] || die "must run as root"

MABOX_BIN_DIR="${MABOX_BIN_DIR:-/opt/mabox/bin}"
MABOX_PRIVATE_IP="${MABOX_PRIVATE_IP:-}"
MABOX_PUBLIC_DOMAIN="${MABOX_PUBLIC_DOMAIN:-}"
MABOX_PUBLIC_IP="${MABOX_PUBLIC_IP:-}"
MABOX_CONTROL_API_TOKEN="${MABOX_CONTROL_API_TOKEN:-}"
MABOX_NODE_REGISTRATION_TOKEN="${MABOX_NODE_REGISTRATION_TOKEN:-}"
MABOX_PREVIEW_SIGNING_SECRET="${MABOX_PREVIEW_SIGNING_SECRET:-$(openssl rand -hex 24)}"
MABOX_WORKER_IDS="${MABOX_WORKER_IDS:-node-l0-a,node-l0-b}"
MABOX_EDGE_POOL="${MABOX_EDGE_POOL:-default}"
MABOX_EDGE_PREVIEW_DOMAIN="${MABOX_EDGE_PREVIEW_DOMAIN:-${MABOX_PUBLIC_DOMAIN:-mabox.local}}"
MABOX_PG_PASSWORD="${MABOX_PG_PASSWORD:-$(openssl rand -hex 20)}"
MABOX_CERT_DAYS="${MABOX_CERT_DAYS:-365}"

[[ -n "$MABOX_PRIVATE_IP" ]] || die "MABOX_PRIVATE_IP is required"
[[ -n "$MABOX_CONTROL_API_TOKEN" ]] || die "MABOX_CONTROL_API_TOKEN is required"
[[ -n "$MABOX_NODE_REGISTRATION_TOKEN" ]] || die "MABOX_NODE_REGISTRATION_TOKEN is required"
if [[ -z "$MABOX_PUBLIC_DOMAIN" && -z "$MABOX_PUBLIC_IP" ]]; then
    die "set either MABOX_PUBLIC_DOMAIN (Let's Encrypt) or MABOX_PUBLIC_IP (CA-signed TLS :443)"
fi

for bin in mabox-control-server mabox-edge-proxy; do
    [[ -x "${MABOX_BIN_DIR}/${bin}" ]] || die "missing executable ${MABOX_BIN_DIR}/${bin}"
done

install_packages() {
    log "Installing PostgreSQL 17, Caddy, openssl, and jq..."
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends \
        ca-certificates curl gnupg lsb-release openssl jq apt-transport-https

    if ! dpkg -s postgresql-17 >/dev/null 2>&1; then
        install -d -m 0755 /usr/share/postgresql-common/pgdg
        curl -fsSL https://www.postgresql.org/media/keys/ACCC4CF8.asc \
            -o /usr/share/postgresql-common/pgdg/apt.postgresql.org.asc
        echo "deb [signed-by=/usr/share/postgresql-common/pgdg/apt.postgresql.org.asc] https://apt.postgresql.org/pub/repos/apt $(lsb_release -cs)-pgdg main" \
            > /etc/apt/sources.list.d/pgdg.list
        apt-get update -qq
        apt-get install -y -qq postgresql-17 postgresql-client-17
    fi

    if ! command -v caddy >/dev/null 2>&1; then
        curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' \
            | gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
        curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' \
            > /etc/apt/sources.list.d/caddy-stable.list
        apt-get update -qq
        apt-get install -y -qq caddy
    fi
}

generate_pki() {
    local cert_dir="/etc/mabox/certs"
    install -d -m 0750 "$cert_dir"

    if [[ ! -f "${cert_dir}/ca.pem" || ! -f "${cert_dir}/ca.key" ]]; then
        log "Generating internal mTLS root CA..."
        openssl req -x509 -newkey rsa:4096 -sha256 -nodes -days "$MABOX_CERT_DAYS" \
            -subj "/CN=mabox-prod-ca" \
            -keyout "${cert_dir}/ca.key" -out "${cert_dir}/ca.pem" 2>/dev/null
        chmod 0600 "${cert_dir}/ca.key"
        chmod 0644 "${cert_dir}/ca.pem"
    fi

    local server_san="IP:127.0.0.1,IP:${MABOX_PRIVATE_IP},DNS:localhost"
    if [[ -n "$MABOX_PUBLIC_IP" ]]; then
        server_san="${server_san},IP:${MABOX_PUBLIC_IP}"
    fi
    if [[ -n "$MABOX_PUBLIC_DOMAIN" ]]; then
        server_san="${server_san},DNS:${MABOX_PUBLIC_DOMAIN},DNS:*.${MABOX_PUBLIC_DOMAIN}"
    fi

    log "Minting control-plane server certificate (SAN: ${server_san})..."
    cat > "${cert_dir}/server.ext" <<EOF
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=${server_san}
EOF
    openssl req -newkey rsa:2048 -nodes \
        -subj "/CN=${MABOX_PUBLIC_DOMAIN:-$MABOX_PRIVATE_IP}" \
        -keyout "${cert_dir}/server.key" -out "${cert_dir}/server.csr" 2>/dev/null
    openssl x509 -req -in "${cert_dir}/server.csr" \
        -CA "${cert_dir}/ca.pem" -CAkey "${cert_dir}/ca.key" -CAcreateserial \
        -out "${cert_dir}/server.pem" -days "$MABOX_CERT_DAYS" -sha256 \
        -extfile "${cert_dir}/server.ext" 2>/dev/null
    rm -f "${cert_dir}/server.csr" "${cert_dir}/server.ext"
    chmod 0600 "${cert_dir}/server.key"

    mint_client_cert() {
        local cn="$1"
        local prefix="$2"
        cat > "${cert_dir}/${prefix}.ext" <<EOF
basicConstraints=CA:FALSE
keyUsage=digitalSignature
extendedKeyUsage=clientAuth
EOF
        openssl req -newkey rsa:2048 -nodes \
            -subj "/CN=${cn}" \
            -keyout "${cert_dir}/${prefix}.key" -out "${cert_dir}/${prefix}.csr" 2>/dev/null
        openssl x509 -req -in "${cert_dir}/${prefix}.csr" \
            -CA "${cert_dir}/ca.pem" -CAkey "${cert_dir}/ca.key" -CAcreateserial \
            -out "${cert_dir}/${prefix}.pem" -days "$MABOX_CERT_DAYS" -sha256 \
            -extfile "${cert_dir}/${prefix}.ext" 2>/dev/null
        rm -f "${cert_dir}/${prefix}.csr" "${cert_dir}/${prefix}.ext"
        chmod 0600 "${cert_dir}/${prefix}.key"
        chmod 0644 "${cert_dir}/${prefix}.pem"
    }

    log "Minting admin client & edge proxy mTLS certificates..."
    mint_client_cert "mabox-admin-client" "client"
    mint_client_cert "mabox-edge-proxy" "edge"

    local IFS=','
    for wid in $MABOX_WORKER_IDS; do
        wid="$(printf '%s' "$wid" | xargs)"
        [[ -n "$wid" ]] || continue
        log "Minting CN-bound worker mTLS certificate for ${wid}..."
        mint_client_cert "$wid" "$wid"
    done

    # Allow Caddy (runs as user caddy) to traverse /etc/mabox and read public server cert + internal client cert
    chmod 0755 /etc/mabox
    if id caddy >/dev/null 2>&1; then
        chgrp caddy "${cert_dir}" "${cert_dir}/server.pem" "${cert_dir}/server.key" \
            "${cert_dir}/client.pem" "${cert_dir}/client.key" "${cert_dir}/ca.pem"
        chmod 0750 "${cert_dir}"
        chmod 0640 "${cert_dir}/server.key" "${cert_dir}/client.key"
    fi
}

configure_postgres() {
    log "Configuring PostgreSQL 17 with TLS (ssl=on) and normalized mabox database..."
    local pg_conf="/etc/postgresql/17/main/postgresql.conf"
    local pg_hba="/etc/postgresql/17/main/pg_hba.conf"
    local pg_cert_dir="/etc/postgresql/17/main/certs"

    install -d -m 0750 -o postgres -g postgres "$pg_cert_dir"
    cp /etc/mabox/certs/server.pem "${pg_cert_dir}/server.crt"
    cp /etc/mabox/certs/server.key "${pg_cert_dir}/server.key"
    cp /etc/mabox/certs/ca.pem "${pg_cert_dir}/ca.crt"
    chown postgres:postgres "${pg_cert_dir}"/*
    chmod 0600 "${pg_cert_dir}/server.key"

    sed -i -E \
        -e "s|^#?ssl = .*|ssl = on|" \
        -e "s|^#?ssl_cert_file = .*|ssl_cert_file = '${pg_cert_dir}/server.crt'|" \
        -e "s|^#?ssl_key_file = .*|ssl_key_file = '${pg_cert_dir}/server.key'|" \
        -e "s|^#?ssl_ca_file = .*|ssl_ca_file = '${pg_cert_dir}/ca.crt'|" \
        -e "s|^#?max_connections = .*|max_connections = 300|" \
        -e "s|^#?shared_buffers = .*|shared_buffers = 1GB|" \
        "$pg_conf"

    if ! grep -Fq "hostssl mabox mabox 127.0.0.1/32 scram-sha-256" "$pg_hba"; then
        sed -i '1i hostssl mabox mabox 127.0.0.1/32 scram-sha-256' "$pg_hba"
    fi

    systemctl enable --now postgresql
    systemctl restart postgresql

    sudo -u postgres psql -v ON_ERROR_STOP=1 <<SQL
DO \$\$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'mabox') THEN
        CREATE ROLE mabox LOGIN PASSWORD '${MABOX_PG_PASSWORD}';
    ELSE
        ALTER ROLE mabox WITH PASSWORD '${MABOX_PG_PASSWORD}';
    END IF;
END
\$\$;
SQL
    if ! sudo -u postgres psql -tAc "SELECT 1 FROM pg_database WHERE datname='mabox'" | grep -q 1; then
        sudo -u postgres createdb -O mabox mabox
    fi
}

write_systemd_services() {
    log "Writing /etc/mabox/control-server.env and /etc/mabox/edge-proxy.env..."
    install -d -m 0755 /etc/mabox
    install -d -m 0750 /var/lib/mabox

    cat > /etc/mabox/control-server.env <<EOF
MABOX_CONTROL_ADDR="0.0.0.0:8443"
MABOX_PROFILE="cloud"
MABOX_REQUIRE_DATABASE="true"
MABOX_DATABASE_SCHEMA="normalized"
MABOX_DATABASE_DSN="postgres://mabox:${MABOX_PG_PASSWORD}@127.0.0.1:5432/mabox?sslmode=verify-ca"
MABOX_DATABASE_CA_FILE="/etc/mabox/certs/ca.pem"
MABOX_DATABASE_MAX_CONNECTIONS="64"
MABOX_ARTIFACT_ROOTFS="${MABOX_ARTIFACT_ROOTFS:-/mnt/mabox/artifacts/dev-rootfs.ext4}"
MABOX_ALLOWED_ROOTFS_DIRS="${MABOX_ALLOWED_ROOTFS_DIRS:-/mnt/mabox/artifacts}"
MABOX_CONTROL_API_TOKEN="${MABOX_CONTROL_API_TOKEN}"
MABOX_NODE_REGISTRATION_TOKEN="${MABOX_NODE_REGISTRATION_TOKEN}"
MABOX_NODE_REQUIRE_MTLS="true"
MABOX_PREVIEW_SIGNING_SECRET="${MABOX_PREVIEW_SIGNING_SECRET}"
MABOX_TLS_CERT_FILE="/etc/mabox/certs/server.pem"
MABOX_TLS_KEY_FILE="/etc/mabox/certs/server.key"
MABOX_TLS_CLIENT_CA_FILE="/etc/mabox/certs/ca.pem"
MABOX_LOG="info"
EOF
    chmod 0600 /etc/mabox/control-server.env

    cat > /etc/mabox/edge-proxy.env <<EOF
MABOX_EDGE_PUBLIC_ADDR="127.0.0.1:8080"
MABOX_EDGE_TUNNEL_ADDR="0.0.0.0:9443"
MABOX_EDGE_POOL="${MABOX_EDGE_POOL}"
MABOX_EDGE_PREVIEW_DOMAIN="${MABOX_EDGE_PREVIEW_DOMAIN}"
MABOX_EDGE_ID="edge-primary"
MABOX_EDGE_ADVERTISE_TUNNEL_ADDR="${MABOX_PRIVATE_IP}:9443"
MABOX_EDGE_ADVERTISE_PUBLIC_ADDR="https://${MABOX_PUBLIC_DOMAIN:-$MABOX_PUBLIC_IP}"
MABOX_CONTROL_ENDPOINT="https://127.0.0.1:8443"
MABOX_CONTROL_API_TOKEN="${MABOX_CONTROL_API_TOKEN}"
MABOX_EDGE_TUNNEL_SECRET="${MABOX_NODE_REGISTRATION_TOKEN}"
MABOX_PREVIEW_SIGNING_SECRET="${MABOX_PREVIEW_SIGNING_SECRET}"
MABOX_TLS_CA_FILE="/etc/mabox/certs/ca.pem"
MABOX_TLS_CLIENT_CERT_FILE="/etc/mabox/certs/edge.pem"
MABOX_TLS_CLIENT_KEY_FILE="/etc/mabox/certs/edge.key"
MABOX_EDGE_ROUTE_CACHE_MS="2000"
MABOX_EDGE_AUTO_RESUME="true"
MABOX_EDGE_AUTO_RESUME_TIMEOUT_SECS="15"
MABOX_EDGE_METRICS_ADDR="127.0.0.1:9101"
MABOX_LOG="info"
EOF
    chmod 0600 /etc/mabox/edge-proxy.env

    cat > /etc/systemd/system/mabox-control-server.service <<EOF
[Unit]
Description=Mabox Production Control Plane Server (PG17 TLS + CN-mTLS)
After=network-online.target postgresql.service
Requires=postgresql.service

[Service]
Type=simple
EnvironmentFile=/etc/mabox/control-server.env
ExecStart=${MABOX_BIN_DIR}/mabox-control-server
Restart=on-failure
RestartSec=2
LimitNOFILE=1048576
KillMode=mixed
TimeoutStopSec=30

[Install]
WantedBy=multi-user.target
EOF

    cat > /etc/systemd/system/mabox-edge-proxy.service <<EOF
[Unit]
Description=Mabox Zero-DB Edge Ingress Proxy
After=network-online.target mabox-control-server.service
Requires=mabox-control-server.service

[Service]
Type=simple
EnvironmentFile=/etc/mabox/edge-proxy.env
ExecStart=${MABOX_BIN_DIR}/mabox-edge-proxy
Restart=on-failure
RestartSec=2
LimitNOFILE=1048576
KillMode=mixed
TimeoutStopSec=30

[Install]
WantedBy=multi-user.target
EOF

    mkdir -p /etc/needrestart/conf.d
    cat > /etc/needrestart/conf.d/90-mabox.conf <<'EOF'
# Mabox defense-in-depth exclusion for Ubuntu needrestart (unattended-upgrades).
$nrconf{override_rc}{qr(^mabox-node-agent\.service$)} = 0;
$nrconf{override_rc}{qr(^mabox-control-server\.service$)} = 0;
$nrconf{override_rc}{qr(^mabox-edge-proxy\.service$)} = 0;
$nrconf{override_rc}{qr(^mabox-vm-shim)} = 0;
$nrconf{override_rc}{qr(^firecracker)} = 0;
EOF
}

configure_caddy_public_tls() {
    log "Configuring Caddy public HTTPS/TLS 1.3 front-door on :443..."
    local site_addr tls_directive
    if [[ -n "$MABOX_PUBLIC_DOMAIN" ]]; then
        site_addr="${MABOX_PUBLIC_DOMAIN}"
        tls_directive="# Automatic Let's Encrypt ACME TLS"
    else
        site_addr="https://${MABOX_PUBLIC_IP}"
        tls_directive="tls /etc/mabox/certs/server.pem /etc/mabox/certs/server.key"
    fi

    cat > /etc/caddy/Caddyfile <<EOF
{
	auto_https disable_redirects
	servers {
		protocols h1 h2
	}
}

${site_addr} {
	${tls_directive}

	# Zero-DB Edge Data Plane (exec, exec/stream, fs/*, archive, pty WebSocket)
	handle /_mabox/* {
		reverse_proxy 127.0.0.1:8080 {
			flush_interval -1
			header_up Host {http.request.host}
			header_up X-Forwarded-Proto {http.request.scheme}
			header_up X-Forwarded-For {http.request.remote.host}
		}
	}

	# Control Plane REST API (/v1/*, /healthz, /readyz) over internal mTLS
	handle /v1/* {
		reverse_proxy https://127.0.0.1:8443 {
			flush_interval -1
			transport http {
				tls_trusted_ca_certs /etc/mabox/certs/ca.pem
				tls_client_auth /etc/mabox/certs/client.pem /etc/mabox/certs/client.key
				tls_server_name localhost
			}
		}
	}

	handle /healthz {
		reverse_proxy https://127.0.0.1:8443 {
			transport http {
				tls_trusted_ca_certs /etc/mabox/certs/ca.pem
				tls_client_auth /etc/mabox/certs/client.pem /etc/mabox/certs/client.key
				tls_server_name localhost
			}
		}
	}

	handle /readyz {
		reverse_proxy https://127.0.0.1:8443 {
			transport http {
				tls_trusted_ca_certs /etc/mabox/certs/ca.pem
				tls_client_auth /etc/mabox/certs/client.pem /etc/mabox/certs/client.key
				tls_server_name localhost
			}
		}
	}

	# Default fallback: preview / service ingress on Edge Proxy
	handle {
		reverse_proxy 127.0.0.1:8080 {
			flush_interval -1
			header_up Host {http.request.host}
			header_up X-Forwarded-Proto {http.request.scheme}
			header_up X-Forwarded-For {http.request.remote.host}
		}
	}
}
EOF
    caddy validate --config /etc/caddy/Caddyfile
}

configure_network_sysctl() {
    log "Applying production TCP edge sysctls (slow-start-after-idle=0, 32 MiB buffers, best-effort BBR)..."
    cat > /etc/sysctl.d/90-mabox-net.conf <<'EOF'
# Mabox Control/Edge TCP throughput and keep-alive latency tuning (Issue #310)
net.ipv4.tcp_slow_start_after_idle = 0
net.core.rmem_max = 33554432
net.core.wmem_max = 33554432
net.ipv4.tcp_rmem = 4096 131072 33554432
net.ipv4.tcp_wmem = 4096 65536 33554432
EOF
    rm -f /etc/sysctl.d/90-mabox-edge.conf
    sysctl --system >/dev/null 2>&1 || true

    # Enable fq + BBR when supported by the host kernel (best-effort, non-fatal).
    modprobe tcp_bbr >/dev/null 2>&1 || true
    if sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null | grep -qw bbr; then
        cat >> /etc/sysctl.d/90-mabox-net.conf <<'EOF'
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
EOF
        sysctl -w net.core.default_qdisc=fq >/dev/null 2>&1 || true
        sysctl -w net.ipv4.tcp_congestion_control=bbr >/dev/null 2>&1 || true
    fi
}

start_and_verify() {
    log "Starting systemd services (mabox-control-server, mabox-edge-proxy, caddy)..."
    systemctl daemon-reload
    systemctl enable --now mabox-control-server.service
    for _ in $(seq 1 30); do
        if curl -fsS --cacert /etc/mabox/certs/ca.pem \
            --cert /etc/mabox/certs/client.pem --key /etc/mabox/certs/client.key \
            https://127.0.0.1:8443/readyz >/dev/null 2>&1; then
            break
        fi
        sleep 0.5
    done
    systemctl enable --now mabox-edge-proxy.service
    systemctl enable --now caddy.service
    systemctl restart caddy.service
    sleep 2

    local pub_host="${MABOX_PUBLIC_DOMAIN:-$MABOX_PUBLIC_IP}"
    local curl_ca_flag=()
    if [[ -z "$MABOX_PUBLIC_DOMAIN" ]]; then
        curl_ca_flag=(--cacert /etc/mabox/certs/ca.pem)
    fi
    curl -fsS "${curl_ca_flag[@]}" "https://${pub_host}/readyz" >/dev/null \
        || die "public HTTPS health check failed on https://${pub_host}/readyz"

    local pg_tables
    pg_tables="$(sudo -u postgres psql -d mabox -tAc "SELECT count(*) FROM information_schema.tables WHERE table_schema='public' AND table_name LIKE 'mabox_%'" | tr -d '[:space:]')"
    if [[ ! "${pg_tables:-0}" =~ ^[0-9]+$ ]] || (( pg_tables < 8 )); then
        die "PostgreSQL 17 normalized schema tables missing in database 'mabox' (found ${pg_tables:-0}); refusing silent fallback"
    fi
    log "Verified PostgreSQL 17 normalized schema active (${pg_tables} mabox_* tables in database 'mabox')"

    log "SUCCESS: Control Plane + Public TLS Edge ready at https://${pub_host}"
    log "Internal worker endpoint: https://${MABOX_PRIVATE_IP}:8443 (CN-mTLS)"
    log "Internal edge tunnel:     ${MABOX_PRIVATE_IP}:9443 (MaboxMux)"
}

install_packages
generate_pki
configure_postgres
write_systemd_services
configure_caddy_public_tls
configure_network_sysctl
start_and_verify
