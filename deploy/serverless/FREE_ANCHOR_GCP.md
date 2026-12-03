# Zero-Idle-Cost GCP Deployment (Always Free `e2-micro` Anchor + Cloud Run + GCP Observability)

This directory contains a battle-tested, `$0`-idle-compute GCP deployment topology that eliminates Cloud SQL (`~$10/mo`) and NAT gateway fixed costs while preserving full production durability and GCP-native observability.

## Architecture

```
Internet (CLI / SDK / Preview HTTP/WS)
   │
   ├──► Cloud Run: mabox-control-server (minScale: 0, --cpu-throttling)
   │      ├── Direct VPC Egress ──► Anchor 10.128.0.x:5432 (PG17, TLS)
   │      ├── Direct VPC Egress ──► Anchor 10.128.0.x:4318 (OTel OTLP/HTTP)
   │      ├── GCE REST Autoscaler ─► Spot KVM Workers (0 -> N -> 0)
   │      └── stdout JSON logs ───► Cloud Logging
   │
   └──► Always Free e2-micro Anchor (us-central1-a, 30 GB pd-standard, ~440 MiB RAM)
          ├── Caddy (:80 / :443) ──► 127.0.0.1:8080 (mabox-edge-proxy)
          ├── mabox-edge-proxy   ──► :9443 VPC reverse tunnel from Spot workers
          ├── PostgreSQL 17      ──► Daily GCP Disk Snapshot + Hourly pg_dump -> GCS
          └── otelcol-contrib    ──► Cloud Monitoring (mabox_* only)
                                 ──► Cloud Trace (https://telemetry.googleapis.com)
                                 ──► Cloud Logging (mabox-anchor Edge JSON logs)
```

## Files

- [`setup-free-anchor-gcp.sh`](./setup-free-anchor-gcp.sh): One-shot idempotent GCP provisioning (APIs, 4 least-privilege SAs, firewall `80,443`, Secret Manager secrets, static internal VPC IP, daily disk snapshot schedule, `e2-micro` VM, Cloud Run `minScale: 0`, and Cloud Scheduler).
- [`e2-micro-anchor-bootstrap.sh`](./e2-micro-anchor-bootstrap.sh): Bootstraps the Debian 12 `e2-micro` anchor with 1 GiB LZ4 `zram`, tuned PostgreSQL 17, read-only OTel SQL metrics functions, hourly `pg_dump | zstd` backups to GCS, Caddy, `otelcol-contrib`, and `mabox-edge-proxy` (fetching secrets into `tmpfs` `/run/mabox` so plaintext tokens never touch disk or snapshots).
- [`otel-collector-gcp.yaml`](./otel-collector-gcp.yaml): Lightweight (`GOMEMLIMIT=64MiB`) collector config targeting GCP's free observability tiers (50 GiB logs, 2.5M spans, 150 MiB custom metrics/mo).

## Critical Cost & Operations Guardrails

1. **Always keep `--cpu-throttling` (request-based billing) on Cloud Run when using Cloud Scheduler**:
   With `--no-cpu-throttling`, a 1-minute Cloud Scheduler tick prevents the container from ever going idle (~$46/mo). With `--cpu-throttling`, a 1-minute tick consumes ~4,320 vCPU-s/mo (< 2.5% of Cloud Run's 180,000 vCPU-s free tier = `$0.00/mo`).
2. **Never scrape Cloud Run `/metrics` from OTel Collector**:
   Leave `MABOX_EDGE_ADVERTISE_TUNNEL_ADDR` unset on the single free anchor (workers dial `MABOX_GCE_EDGE_TUNNEL_ADDRS=<ANCHOR_INTERNAL_IP>:9443` directly), and collect cluster state gauges from local PG17 via `sqlquery` so Cloud Run scales cleanly to `0`.
3. **Cloud Run reserves `/healthz` at Google Frontend (GFE)**:
   Externally probe `GET /readyz` and `GET /v1/version` on the `.run.app` URL (GFE intercepts `/healthz` with HTTP 404). On the Edge proxy (`http://<ANCHOR_EXT_IP>`), `/healthz` and `/_mabox/metrics` are served directly.
4. **Always Free disk & zone constraints**:
   Keep the anchor VM as `e2-micro` in `us-central1` / `us-west1` / `us-east1` with a `30 GB` `pd-standard` boot disk (non-Spot). Changing to `pd-balanced` or `pd-ssd` exits the free tier.
5. **Upgrading to Wildcard HTTPS later**:
   1. Promote the anchor external IP to a static regional address and point `*.default.<domain>` to it.
   2. Update `/etc/caddy/Caddyfile` to enable Cloudflare DNS-01 TLS and remove `auto_https off`.
   3. Set `MABOX_EDGE_PREVIEW_DOMAIN=<domain>` and `MABOX_EDGE_SECURE_COOKIES=true` in `/etc/mabox/edge-proxy.conf`, update `MABOX_PREVIEW_DOMAIN` on Cloud Run, and restart `caddy` + `mabox-edge-proxy`.
