# Mabox Self-Bootstrapped HA PostgreSQL over `mabox-dcs`

Strictly acyclic, zero-`etcd`, zero-external-RDS HA PostgreSQL architecture for both the **control-plane metadata database** (`NormalizedPostgresStore`) and **tenant-facing Managed PostgreSQL** (Issue #90, built on [`mabox-dcs`](../../crates/mabox-dcs/src/lib.rs)).

## Strictly Acyclic Dependency Graph

```text
  [OSS / S3 / R2 Bucket] (single external dependency, 11-12 nines cross-3-AZ)
           │
           ▼
  [Layer 1: mabox-dcs (2-AZ Active-Standby SlateDB on OSS)]
           │
           ├───────────────────────────────────────────────────────────┐
           ▼ (Patroni + failsafe_mode + Watchdog)                      ▼ (Patroni + failsafe_mode + Watchdog)
  [Layer 2: Control-Plane PG (3-AZ local NVMe, host systemd)]   [Tenant Managed PG (cross-AZ anti-affinity)]
           │                                                     + WAL-G (PITR) + standby.signal Compactor
           ▼ (2-5 ms strong RPO=0, NormalizedPostgresStore)      + Instant CoW Fork + 5-step Linearizable Promotion
  [Layer 3: Multi-Active Stateless mabox-control]
           │
           ▼
  [Layer 4: mabox Sandboxes & Services]
```

Control-plane PostgreSQL runs as **independent standalone host processes** (`systemd` or host Compose) strictly *below* `mabox-control` and *outside* `mabox` sandbox scheduling—eliminating any circular bootstrap dependency.

## Core HA & Split-Brain Safety Properties

| Property | Mechanism |
| :--- | :--- |
| **Static Stability during DCS / OSS hiccups** | Patroni `failsafe_mode: true` probes peer `/failsafe` REST endpoints directly; as long as all cluster members remain mutually reachable, the Primary stays online with **zero demotions and zero failed writes** during a 15–30 s `mabox-dcs` failover. |
| **Hard Split-Brain Immunity** | Linux `/dev/watchdog` (`mode: required`, `safety_margin: 5`) resets any partitioned or frozen Primary strictly before `ttl: 30` expires; tenant DB sandboxes additionally enforce host egress fencing. |
| **Strict `RPO = 0` without 1-AZ Write Stall** | `synchronous_mode: true` (`synchronous_commit: "on"`, `maximum_lag_on_failover: 0`) across 3 AZs: **1 Primary + 2 Standbys**, or cost-optimized **1 Primary + 1 Standby + 1 `pg_receivewal --synchronous` witness** ([`mabox-control-pg-wal-receiver.service`](systemd/mabox-control-pg-wal-receiver.service)). |
| **OSS / R2 Free-Tier Friendly Heartbeats** | `loop_wait: 10` and `ttl: 30` minimize steady-state DCS writes while [`patroni_mabox_dcs.py`](patroni_mabox_dcs.py) maintains sub-second failover wakeup via `mabox-dcs` durable `/watch` long-polling and automatic `503` + `X-Mabox-Dcs-Leader` failover. |
| **Automatic Divergence Recovery** | `use_pg_rewind: true` + `wal_log_hints: "on"` allow fenced former primaries to rejoin seamlessly. |
| **Continuous PITR Archiving** | `WAL-G` (`archive_command: "envdir /etc/mabox/walg.d wal-g wal-push %p"`) continuously archives WAL to OSS with zero primary base-backup pauses. |

## 1. Bootstrapping Standalone Control-Plane PostgreSQL

### Layer 1: Deploy Active-Standby `mabox-dcs` (2 AZs)

On two hosts in distinct AZs (`dcs-az-a`, `dcs-az-b`):

```bash
sudo \
  MABOX_DCS_NODE_ID=dcs-az-a \
  MABOX_DCS_ADVERTISE_URL=http://10.0.1.10:2379 \
  MABOX_DCS_ENDPOINT=https://s3.us-east-1.amazonaws.com \
  MABOX_DCS_BUCKET=mabox-dcs-state \
  deploy/postgres/bootstrap-control-pg.sh --role dcs
```

### Layer 2: Deploy 3-AZ Control-Plane PG (`systemd`)

On three hosts in distinct AZs (`pg-az-a`, `pg-az-b`, `pg-az-c`), using [`patroni.yml.tmpl`](patroni.yml.tmpl) and [`mabox-control-pg.service`](systemd/mabox-control-pg.service):

```bash
sudo \
  PATRONI_SCOPE=mabox-control-pg \
  PATRONI_NAME=pg-az-a \
  MABOX_AVAILABILITY_ZONE=us-east-1a \
  MABOX_DCS_ENDPOINTS="http://10.0.1.10:2379,http://10.0.2.10:2379" \
  PATRONI_RESTAPI_CONNECT_ADDRESS=10.0.1.21:8008 \
  PATRONI_RESTAPI_PASSWORD="<secret>" \
  PG_CONNECT_ADDRESS=10.0.1.21:5432 \
  PG_SUPERUSER_PASSWORD="<secret>" \
  PG_REPLICATION_PASSWORD="<secret>" \
  PG_REWIND_PASSWORD="<secret>" \
  WALG_S3_PREFIX="s3://mabox-control-pg-wal/prod" \
  WATCHDOG_MODE=required \
  deploy/postgres/bootstrap-control-pg.sh --role pg
```

To verify rendered manifests without root or `systemd`, run with `--render-only --output-dir /tmp/pg-check`. Pass `--install-walg` in live mode to automatically install pinned `wal-g` and `daemontools` (`envdir`).

For a 2-PG + 1-witness topology, run `--role wal-receiver` on the 3rd AZ host with `PG_WAL_RECEIVER_CONNINFO`.

### Periodic WAL-G Base Backups & Cold PITR Recovery (#196)

Continuous WAL archiving (`wal-g wal-push`) requires periodic base backups to form a complete PITR recovery chain. `bootstrap-control-pg.sh --role pg` provisions `/etc/mabox/walg.d` (supporting both S3/R2 `WALG_S3_PREFIX` and GCS `WALG_GS_PREFIX`), `/etc/mabox/walg-backup.env`, and enables [`mabox-pg-walg-backup.timer`](systemd/mabox-pg-walg-backup.timer) -> [`mabox-pg-walg-backup.service`](systemd/mabox-pg-walg-backup.service):

- **Primary-only execution**: [`walg-backup-primary.sh`](walg-backup-primary.sh) checks `SELECT pg_is_in_recovery();` on every timer fire so standbys exit `0` cleanly while only the current primary runs `wal-g backup-push` + `wal-g delete retain FULL <N> --confirm`.
- **Cold PITR rebuild**: [`restore-control-pg-pitr.sh`](restore-control-pg-pitr.sh) rebuilds PostgreSQL from scratch after total cluster loss in either `--mode standalone` (`wal-g backup-fetch` + `recovery.signal` + `wal-g wal-fetch`) or `--mode patroni` (renders a Patroni `bootstrap.method: walg` cold-bootstrap YAML).
- **Post-PITR worker consistency**: After a PITR rollback, workers periodically send bounded live-sandbox inventories on `/v1/node/poll`; `mabox-control` verifies them through `OrphanVmReconcileFsm` (`INV-S39` / `INV-L26`) past a safety grace window (never harming in-flight creates) and issues generation-fenced `DestroyOrphan` directives to cleanly reclaim orphan VMs.

```bash
# Dry-run periodic primary base backup check
deploy/postgres/walg-backup-primary.sh --env-dir /tmp/pg-check/walg.d --dry-run

# Render cold PITR standalone or Patroni `bootstrap.method: walg` recovery config
deploy/postgres/restore-control-pg-pitr.sh \
  --mode patroni \
  --env-dir /tmp/pg-check/walg.d \
  --patroni-config /tmp/pg-check/patroni.yml \
  --target-time "2026-12-24 09:30:00+00" \
  --output-dir /tmp/pg-pitr-check \
  --render-only
```

### Local / Staging 3-AZ Compose Reference

See [`docker-compose.control-pg.yml`](docker-compose.control-pg.yml) for a full 2-DCS + 3-PG acyclic container topology.

### Layer 3: Connect Multi-Active `mabox-control`

Point stateless `mabox-control-server` replicas (`MABOX_DATABASE_SCHEMA=normalized`) at the Patroni primary endpoint (or PgBouncer / HAProxy tracking `GET :8008/primary`) with `sslmode=verify-full`.

## 2. Tenant Managed PostgreSQL Lifecycle

Built declaratively in [`crates/mabox-control/src/postgres_ha.rs`](../../crates/mabox-control/src/postgres_ha.rs) over `mabox`'s DB-agnostic sandbox kernel and verified pure FSMs in [`crates/mabox-core/src/fsm/postgres_ha.rs`](../../crates/mabox-core/src/fsm/postgres_ha.rs):

1. **Cross-Node & Cross-AZ Anti-Affinity (`AntiAffinityPolicy`)**: Durable 3-AZ replicas attach `AntiAffinityPolicy::hard_az("pg-cluster:<id>")` on `SandboxPolicy`, strictly spreading 1-per-AZ and 1-per-node across all control-plane backends (failing closed when hard constraints cannot be met and excluding `CacheOnly` Tier-2 cache nodes).
2. **Rolling `standby.signal` Compactor (`PgCompactorOrchestrator`)**: Periodically boots an ephemeral archive-standby sandbox (`standby.signal`, no promote, stays on primary timeline) from `Base_{N-1}`, replays recent `WAL-G` segments, cleanly flushes a restartpoint, publishes compact `Base_N` into CAS, and scales back to zero with **zero primary I/O impact**.
3. **Instant CoW Fork & PITR Time Machine (`build_cow_fork_sandbox_plan`)**: Boots preview/agent/PITR branches in seconds lazily mounting `Base_N` + tail `WAL-G` replay (`Latest`, `TimestampIso8601`, or `TargetLsn`) with warm base cache affinity and automatic idle `autopause`.
4. **Linearizable 5-Step Branch-to-Production Promotion (`PgPromotionOrchestrator` / `PgPromotionFsm`)**:
   1. Pause/queue new client traffic at proxy (`ProxyPaused`);
   2. Cleanly stop & host-egress-fence old primary, capturing `final_lsn` (`OldPrimaryFenced`);
   3. Verify target durable replica replayed `replayed_lsn >= final_lsn` (`ReplicaCaughtUp`);
   4. Promote target replica (`pg_promote(wait => true)`) and atomically bump `route_generation` (`Promoted`);
   5. Resume proxy traffic strictly to the new durable primary (`Resumed`), with fail-closed rollback permitted strictly prior to Step 4 commit.

## 3. Running Python Driver & Chaos Tests

```bash
python3 -m py_compile deploy/postgres/*.py
python3 -m unittest discover -s deploy/postgres -v
bash -n deploy/postgres/bootstrap-control-pg.sh
shellcheck deploy/postgres/bootstrap-control-pg.sh
```
