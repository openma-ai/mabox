# Native control server

`mabox-control-server` is the control-only executable for cloud deployments.
It owns durable sandbox intent, idempotency, node assignment, generations, and
node-event fencing through a backend-neutral `ControlPlane`. It does not start
Firecracker. Guest commands are persisted as operations and executed by the
assigned node agent.

```bash
export MABOX_CONTROL_ADDR=0.0.0.0:8080
# Cloud mode requires PostgreSQL. Keep the DSN in a Secret in deployments.
export MABOX_PROFILE=cloud
export MABOX_DATABASE_DSN='postgresql://mabox:REPLACE_ME@db.example/mabox?sslmode=require'
export MABOX_NODE_REGISTRATION_TOKEN='replace-with-a-random-bootstrap-token'
export MABOX_CONTROL_API_TOKEN='replace-with-a-random-control-api-token'
cargo run -p mabox-control --bin mabox-control-server
```

The server runs on an asynchronous lock-free `tokio` + `hyper` 1.x HTTP/1.1
keep-alive transport with zero `Mutex`/`RwLock` guards on the request path. It
selects a PostgreSQL backend whenever `MABOX_DATABASE_DSN` is set:
`PostgresStore` by default (`MABOX_DATABASE_SCHEMA=jsonb`) or the lock-free
pooled `NormalizedPostgresStore` when `MABOX_DATABASE_SCHEMA=normalized` is
configured (in Helm, `storage.databaseSchema: normalized`; see
[ADR-009](adr/ADR-009-control-plane-schema-experiment.md); pool size tunable via
`MABOX_DATABASE_MAX_CONNECTIONS`, default `32`). For single-node or local
durable deployments without PostgreSQL, set `MABOX_DATABASE_SCHEMA=lsm` (or the
alias `rocksdb`) to use the lock-free embedded LSM-tree store (`LsmStore`,
backed by `fjall` v3 + `papaya`, directory configured by `MABOX_LSM_DIR` or
derived as `<MABOX_CONTROL_STATE>.lsm`, durability tunable via
`MABOX_LSM_DURABILITY=buffered|sync-data|sync-all`). Setting
`MABOX_DATABASE_SCHEMA=normalized` without `MABOX_DATABASE_DSN`, combining
`MABOX_DATABASE_SCHEMA=lsm` with `MABOX_DATABASE_DSN`, or supplying
an unsupported schema name, fails startup explicitly. In
cloud mode (`MABOX_PROFILE=cloud` or `MABOX_REQUIRE_DATABASE=true`) startup
fails when the DSN, `MABOX_NODE_REGISTRATION_TOKEN`, or
`MABOX_CONTROL_API_TOKEN` is missing, or when the
DSN omits an explicit `sslmode`. Use `require`, `verify-ca`, or `verify-full`
for an external database. The in-cluster chart-generated DSN uses
`sslmode=disable` only for the explicitly trusted private PostgreSQL service.
Set `MABOX_DATABASE_CA_FILE` when a private CA is required by `verify-ca` or
`verify-full` (in Helm, mount a CA Secret via `storage.databaseCaSecret`). Except for `/healthz` and `/readyz`, cloud HTTP routes require
`Authorization: Bearer <MABOX_CONTROL_API_TOKEN>`. `FileStore` is available
through the explicit single-node/test path and is not safe for multiple
control replicas.

The initial HTTP surface has the following routes.

- `GET /healthz` for process liveness
- `GET /readyz` for durable metadata backend readiness
- `GET /v1/profiles` to list active workload trimming profiles (`default`,
  `micro-tool`, `coding-agent`, `browser-agent`, `data-sandbox`, `ci-runner`,
  `rl`, plus any custom overlay from `MABOX_PROFILES_JSON`)
- `GET /v1/state`
- `GET /v1/nodes` for oversubscription-aware node capacity views (`capacity_cpu`,
  `capacity_memory_mib`, `allocated_*`, `available_*`, `active_sandboxes`, and
  `schedulable`, reflecting host `MABOX_CPU_OVERCOMMIT_RATIO` /
  `MABOX_MEMORY_OVERCOMMIT_RATIO` and physical RAM pressure soft-cordoning)
- `GET /v1/audit` for the durable audit event stream
- `POST /v1/audit` to append an audit event from a gateway, node, or guest
- `POST /v1/autopause/due` with `{ "now_unix_ms": ... }` to list running
  sandboxes whose policy idle deadline has elapsed.
- `POST /v1/autopause/reconcile` with `{ "now_unix_ms": ... }` to turn
  candidates whose grace period has elapsed into normal idempotent pause
  operations.
- `POST /v1/leases/reconcile` with `{ "now_unix_ms": ... }` to reclaim
  sandboxes whose hard lease deadline has elapsed (emitting `Destroy` commands
  for assigned sandboxes and stopping unassigned sandboxes immediately).
- `POST /v1/maintenance/prune` with `{ "audit_before_unix_ms": ..., "ops_before_unix_ms": ..., "max_rows": ... }`
  to prune aged audit events and terminal operations/exec records in bounded
  batches without locks.
- `POST /v1/command` with `create`, `heartbeat`, `assign`, `pause`, `snapshot`,
  `restore`, `resume`, `destroy`, `renew_lease`, `fork`, `get`, or `exec`
- `POST /v1/exec` with tenant, sandbox, expected revision, idempotency key,
  request id, program, arguments, optional working directory, optional `env`
  overrides, optional `timeout_ms`, and optional `wait_ms` (`0..=30000`) to wait
  lock-free for fast completion before returning
- `GET /v1/exec/{operation_id}` (with optional `?wait_ms=0..=30000`) for the
  durable phase and result
- `GET /v1/exec/{operation_id}/stream` (with optional `?wait_ms=0..=30000`) for
  real-time HTTP/1.1 `Transfer-Encoding: chunked` NDJSON streaming events
  (`accepted`, `stdout`, `stderr`, `finished`, `error`) emitted as guest output
  chunks arrive without requiring `mabox-edge-proxy`
- `POST /v1/exec/{operation_id}/signal` (plus convenience aliases `/cancel` for
  `SIGTERM` and `/kill` for `SIGKILL`) to deliver POSIX signals (`SIGINT`,
  `SIGTERM`, `SIGKILL`, `SIGHUP`, `SIGQUIT`, `SIGUSR1`, `SIGUSR2`) to the active
  guest process group
- `GET /v1/sandboxes/{sandbox}/fs`, `PUT /v1/sandboxes/{sandbox}/fs`,
  `GET /v1/sandboxes/{sandbox}/fs/stat`, and `GET /v1/sandboxes/{sandbox}/fs/list`
  for direct binary control-plane filesystem operations without spawning `/bin/sh`
- `PUT /v1/sandboxes/{sandbox}/archive` and `GET /v1/sandboxes/{sandbox}/archive`
  for streaming tar archive uploads and HTTP chunked tar downloads
- `GET /v1/operation/{operation_id}` (with optional `?wait_ms=0..=30000`) for
  any durable operation and its optional execution result
- `POST /v1/event` with a tenant, sandbox, and native `NodeEvent`
- `POST /v1/exec/chunk`, `POST /v1/exec/event`, `POST /v1/exec/signal/event`,
  and `/v1/node/data-rpc/{rpc_id}/{body,chunk,complete}` for authenticated worker
  live output chunks, terminal fenced `NodeExecResult` reports, signal delivery
  confirmations, and binary FS/archive streaming relay
- `POST /v1/node/poll` for node heartbeat plus durable command polling (accepts
  optional `wait_ms` up to `30000` for lock-free HTTP long-polling via per-node
  `tokio::sync::Notify` wakeups)

### Background reaper, heartbeat throttling, and cost guardrails

`mabox-control-server` runs a lock-free background Tokio task (interval
`MABOX_REAPER_INTERVAL_MS`, default `5000`, `0` disables) that automatically
reconciles autopause candidates, reclaims hard-TTL expired leases, and prunes
aged audit/operation history (`MABOX_RETENTION_AUDIT_MS`, default 30 days;
`MABOX_RETENTION_OPS_MS`, default 7 days). Heartbeat writes from
`/v1/node/poll` are throttled in a lock-free `papaya` cache
(`MABOX_HEARTBEAT_WRITE_INTERVAL_MS`, default `15000`, `0` writes every poll)
while capacity changes and node restarts persist immediately. Optional admission
guardrails enforce spec ceilings, default lease/autopause TTLs, and active
per-tenant quotas (`MABOX_MAX_VCPU`, `MABOX_MAX_MEMORY_MIB`,
`MABOX_MAX_HARD_TTL_MS`, `MABOX_DEFAULT_HARD_TTL_MS`,
`MABOX_DEFAULT_AUTOPAUSE_IDLE_TTL_MS`, `MABOX_MAX_SANDBOXES_PER_TENANT`).

`restore` requires a persisted checkpoint and a target node. `assign` remains
the scheduler-facing form and automatically emits `start` for a fresh sandbox
or `restore` when its checkpoint reference is present.

`fork` completes its metadata operation when the child reference is durably
committed. The child restore is reported by the subsequent `assign` operation,
so both phases are independently observable through `/v1/operation/{operation_id}`.
In the cloud profile, `create` accepts only the configured artifact rootfs
path and rejects arbitrary host absolute paths.

`create` accepts a `policy` object with `profile`, `ephemeral`,
`checkpoint_durability` (`remote` default vs `local_only`), `disruption`
(`migrate_when_idle`, `wait_until_expiry`, `immediate_checkpoint`,
`destroy_on_shutdown`), `autopause`, `network`
(including L7 `allowed_hosts`, `blocked_hosts`, `allow_private_ips`, and raw
CIDR `rules`), `secrets` (placeholder bindings with host-side `secret_ref` and
per-secret `allowed_hosts`), `vaults`, and `mounts` (with `kind` / `write_mode`
/ `hide_paths`), or a top-level `profile` field as shorthand. Named profiles from `ProfileCatalog` (`MABOX_PROFILES_JSON` overlay over the 7
built-in presets, including `ci-runner` for ephemeral CI workloads and `rl` for
ephemeral RL rollouts / MCTS / GRPO branching with `default_ephemeral = true`,
`checkpoint_durability = local_only`, autopause disabled, dirty-page tracking
enabled, and zero remote checkpoint PUTs) apply
per-workload CPU/memory/disk ceilings and defaults, default TTL/autopause/egress
rules, allowlisted `rootfs_ref` overrides, and node-side VMM trimming
(`kernel_ref`, `boot_args`, `track_dirty_pages`, `evict_on_pause`,
`prefer_uffd`, `balloon_mib`, `free_page_reporting`, optional `smt`,
`drive_io_engine` (`sync`/`async` via `io_uring` with host fallback),
`rootfs_cache_type` (`writeback`/`unsafe` for disposable rootfs & ephemeral shadow
drives while non-ephemeral `ReadWrite` drives stay `writeback`), `huge_pages`
(`none`/`2m`), `disk_bandwidth_mib_s`/`disk_iops_limit`, `pin_physical_cores` (Linux
`sched_setaffinity` pinning of each guest vCPU onto a distinct physical host CPU
core `tpc=1` with `smt=false`, or globally via `MABOX_PIN_PHYSICAL_CORES`), and
optional `golden_snapshot` fast-clone). The same policy is returned by `get` and by
lifecycle operation responses (containing only deterministic `mabox_secret_*`
placeholders, never plaintext secrets). Policy metadata is persisted with the
sandbox and is carried in the node apply request. When `network.allowed_hosts`,
`network.blocked_hosts`, or `secrets` are configured (without raw CIDR `rules`),
`FirecrackerRuntime` enforces them directly via the built-in zero-lock
`mabox-proxy` on `<sandbox_dir>/guest.vsock_1025`, injecting only placeholders
into guest `exec` environments and resolving `env://` / `file://` secret
references exclusively in host memory. Raw L3 `network.rules`, `vaults`, and
`mounts` continue to fail closed via `MABOX_NETWORK_HOOK`, `MABOX_VAULT_HOOK`,
and `MABOX_MOUNT_HOOK`. `autopause` is a controller decision. The
runtime only receives the resulting pause command.

The cloud node path polls `/v1/node/poll`, applies returned lifecycle commands
and guest commands, and posts the resulting event to `/v1/event`. Native `rustls`
TLS 1.2/1.3 and mutual-TLS (mTLS) are built directly into `mabox-control-server`,
`mabox-node-agent` (`serve-control` and `serve-tcp`), and the `mabox` CLI via
`MABOX_TLS_*` environment variables (see below). The chart's cloud profile keeps
node execution and control metadata as separate workloads. The first successful
poll after a node-agent restart asks the control plane to fail closed for
runtimes that have no reattach protocol.

When `MABOX_NODE_REGISTRATION_TOKEN` is configured, node poll and event
requests without a verified mTLS client certificate must include the same token
(compared in constant time). For zero-trust worker identity, configure
`MABOX_TLS_CLIENT_CA_FILE`, `MABOX_NODE_REQUIRE_MTLS=true`, and
`MABOX_NODE_BIND_CERT_CN=true`.

`PostgresStore` (`MABOX_DATABASE_SCHEMA=jsonb`) persists the
complete control state as one JSONB document with an optimistic BIGINT
revision. `NormalizedPostgresStore` (`MABOX_DATABASE_SCHEMA=normalized`, the
Helm default) implements the same `ControlStore` boundary over eight relational
tables (`mabox_control_meta`, `mabox_sandboxes`, `mabox_operations`,
`mabox_idempotency_keys`, `mabox_nodes`, `mabox_exec_requests`,
`mabox_exec_results`, and `mabox_audit_events`) plus three lock-free sequences
(`mabox_control_seq`, `mabox_order_seq`, `mabox_revision_seq`), executing hot
mutations as single-round-trip (1-RTT) atomic `PostgreSQL` data-modifying CTEs
over `deadpool-postgres` prepared statements with row-level optimistic SQL CAS
(no `BEGIN`/`COMMIT` overhead on the fast path, no `FOR UPDATE` or advisory
locks), `UNLOGGED` heartbeats (`mabox_nodes`, `fillfactor=50`), HOT-friendly
`mabox_sandboxes` (`fillfactor=70`), LZ4 TOAST compression on wide JSONB/text
columns, bounded lock-free CTE history pruning, and indexed SQL queries for
`get`, `autopause_due`, `expired_leases_due`, `pending_node_commands`,
`pending_node_execs`, `get_operation`, `audit_events`, and `/readyz`.
`LsmStore` (`MABOX_DATABASE_SCHEMA=lsm|rocksdb`) provides a
single-node embedded RocksDB-class LSM-tree alternative backed by `fjall` v3
keyspaces (compact `MessagePack` encoding with backward-compatible JSON decode,
deferred metadata snapshots, bounded RAM+disk history pruning, and lock-free
group commit for `SyncData` / `SyncAll`) and `papaya` lock-free concurrent
indexes. HTTP JSON responses are serialized directly from borrowed view structs
without intermediate `serde_json::Value` allocations. The single-node
`mabox-daemon` binary also supports `MABOX_DAEMON_STORE=lsm|rocksdb|file`
(defaulting to `lsm` for new state directories while preserving `FileStore` for
existing `control-state.json` upgrades). The Helm chart's in-cluster PostgreSQL
is intended for an inexpensive validation cluster. Production deployments should
point `MABOX_DATABASE_DSN` at a managed PostgreSQL service or an independently
operated HA database.

## Dynamic OCI Templates (`/v1/templates`)

See [ADR-011](adr/ADR-011-oci-template-builder.md). The control plane persists
per-tenant dynamic templates across all `ControlRepository` backends and exposes:

- `POST /v1/templates[?wait_ms=...]` to enqueue a pure-Rust OCI template build
  (or register a pre-built `cas://<sha256>` / Golden Snapshot template).
- `GET /v1/templates[?tenant=...]` and `GET /v1/templates/{id_or_alias}[?tenant=...&wait_ms=...]`.
- `DELETE /v1/templates/{id_or_alias}[?tenant=...]`.
- `POST /v1/templates/event` for authenticated worker build state updates.

Worker nodes claim queued builds via `/v1/node/poll`, pull and convert OCI
images to CAS `ext4` rootfs blobs with `/sbin/mabox-init` injected (zero Docker
/ BuildKit), run declarative build steps inside an isolated build microVM using
only `build_network_allowed_hosts`, and optionally bake a Golden Snapshot.
`POST /v1/command` (`op: "create"`) accepts `"template": "<id_or_alias>"` to
launch directly from `cas://<rootfs_digest>` and the template's Golden Snapshot
while keeping runtime `policy` strictly decoupled, and `op: "fork"` accepts
optional `policy_override`.

## Snapshot & Checkpoint Management (`/v1/checkpoints`)

Every successful `pause` / `snapshot` transition records a durable
`CheckpointRecord` per `(tenant, sandbox, checkpoint_id)` across all
`ControlRepository` backends (PostgreSQL, SQLite, LSM, and File/Memory),
retaining full checkpoint history even after newer checkpoints are created:

- `GET /v1/checkpoints[?tenant=...&sandbox=...]` lists checkpoints across a
  tenant (or filtered to one sandbox).
- `GET /v1/sandboxes/{sandbox}/checkpoints[?tenant=...]` lists all checkpoints
  belonging to one sandbox, newest first.
- `GET /v1/sandboxes/{sandbox}/checkpoints/{checkpoint_id}[?tenant=...&wait_ms=...]`
  inspects one checkpoint (optionally long-polling when `status == "deleting"`).
- `DELETE /v1/sandboxes/{sandbox}/checkpoints/{checkpoint_id}[?tenant=...&wait_ms=...]`
  fails closed with `409 Conflict` if the checkpoint is still pinned by any
  active template's `golden_snapshot`, any non-`Stopped` sandbox, or any
  in-flight `Restore` operation. Otherwise it transitions the record to
  `deleting`, dispatches `checkpoint_deletes` to workers on `/v1/node/poll`,
  and returns `200 OK` (`deleted: true`) once reclaimed within `wait_ms` (or
  `202 Accepted` while deletion completes asynchronously).
- `POST /v1/checkpoints/event` receives authenticated worker deletion + GC
  reports, removes the `deleting` catalog entry, appends a `checkpoint.deleted`
  audit event, and wakes `?wait_ms=` waiters.

Both `POST /v1/command` `op: "restore"` and `op: "fork"` accept an optional
`"checkpoint_id"` field to roll back in place or branch from any retained
historical `active` checkpoint (rather than only the sandbox's latest pointer).

## Native Cloud Mounts & Per-Sandbox Disk Sizing

The control plane enforces per-sandbox rootfs sizing and aggregate tenant disk
quotas alongside native Firecracker mount and secret preparation:

- `POST /v1/command` (`op: "create"`) accepts `spec.disk_size_mib` (in
  `64..=1_048_576`, inheriting from template, profile `default_disk_size_mib`,
  or `MABOX_DEFAULT_DISK_SIZE_MIB`, bounded by profile `max_disk_size_mib`,
  `MABOX_MAX_DISK_SIZE_MIB`, and `MABOX_MAX_TENANT_DISK_MIB`).
- On cloud Firecracker workers, `MountKind::Memory` (tmpfs), `MountKind::Shadow`
  (CoW `.ext4` or directory packed with `hide_paths` stripped + guest overlayfs),
  host-managed VFS mounts (`MountKind::ObjectStore`, `MountKind::OciImage`,
  `MountKind::VirtualFs` over `FUSE-over-vsock`), built-in `env://`/`file://`
  `VaultRef` secrets (read-only secret drive), and `disk_size_mib` expansion
  (offline `resize2fs` or online PID 1 `mabox.grow_root=1`) run natively via
  `mabox-guest-agent` PID 1 without requiring external `MABOX_MOUNT_HOOK` or
  `MABOX_VAULT_HOOK` scripts (`MountKind::HostPath` and external vault URIs such
  as `vault://` continue to fail closed unless their respective hooks are
  configured).

## Multi-Tenant Auth, RBAC, Quotas & Native TLS/mTLS (`/v1/keys`, `/v1/quotas`)

`mabox-control-server` supports multi-tenant scoped API keys, stateless HS256
JWT authentication, fail-closed RBAC roles, lock-free per-tenant rate limiting,
multi-resource tenant quotas, and native `rustls` TLS/mTLS:

- **API keys (`/v1/keys`, admin-only)**:
  - `POST /v1/keys` mints a CSPRNG token (`mbx_<key_id>.<secret>`) and stores
    only its SHA-256 hash across all `ControlRepository` backends (PostgreSQL
    `mabox_api_keys`, SQLite `mabox_api_keys`, LSM `api_keys`, File/Memory).
  - `GET /v1/keys[?tenant=...]` lists non-secret key metadata (never exposing
    `key_hash` or plaintext tokens).
  - `DELETE /v1/keys/{key_id}` revokes a key immediately and appends an
    `api_key.revoked` audit event.
  - `MABOX_API_KEYS_JSON` optionally bootstraps static/GitOps keys on startup.
- **Stateless HS256 JWTs**: configure `MABOX_JWT_SECRET` (plus optional
  `MABOX_JWT_ISSUER` and `MABOX_JWT_AUDIENCE`). Verification enforces
  `alg == "HS256"`, constant-time HMAC validation, `exp`/`nbf`, and a mandatory
  non-empty `tenant` claim for every non-`admin` role.
- **RBAC roles & strict server-side tenant binding**:
  - `admin`: full cluster, node, edge, autoscaler, and `/v1/keys` access.
  - `tenant`: sandbox, template, checkpoint, metering, audit, and quota
    operations strictly bound to the credential's tenant (`403 Forbidden` on
    cross-tenant requests or foreign operation/route lookups).
  - `builder`: template CRUD (`/v1/templates*`) plus `/v1/profiles` and
    `/v1/quotas` within its bound tenant.
  - `read_only`: read-only `GET` endpoints and `POST /v1/command` (`op: "get"`)
    within its bound tenant.
- **Per-tenant rate limiting & multi-resource quotas (`GET /v1/quotas`)**:
  - `MABOX_TENANT_RATE_LIMIT_RPS` / `MABOX_TENANT_RATE_LIMIT_BURST`: lock-free
    per-tenant token-bucket rate limiter returning `429 Too Many Requests` with
    `Retry-After`.
  - `MABOX_MAX_CONCURRENT_BUILDS_PER_TENANT`: caps concurrent `Pending` +
    `Building` template builds per tenant (`429`).
  - `MABOX_MAX_STORAGE_BYTES_PER_TENANT`: caps aggregate checkpoint storage
    bytes per tenant (`429`).
  - `MABOX_MAX_EGRESS_BYTES_PER_TENANT` & `MABOX_EGRESS_QUOTA_WINDOW_MS`
    (default 24h): caps rolling proxy egress bytes per tenant (`429`).
  - `GET /v1/quotas[?tenant=...]` returns configured ceilings alongside live
    per-tenant resource consumption.
- **Native `rustls` TLS / mTLS**:
  - Server (`mabox-control-server`, `mabox-node-agent serve-tcp`):
    `MABOX_TLS_CERT_FILE`, `MABOX_TLS_KEY_FILE`, optional
    `MABOX_TLS_CLIENT_CA_FILE` (strict mTLS by default, or mixed mode with
    `MABOX_TLS_ALLOW_OPTIONAL_CLIENT_CERT=true`), `MABOX_NODE_REQUIRE_MTLS=true`,
    and `MABOX_NODE_BIND_CERT_CN=true` (binds worker `node_id` / `edge_id` to
    verified client cert CN/DNS SAN).
  - Clients (`mabox-node-agent serve-control`, `mabox` CLI):
    `MABOX_TLS_CA_FILE`, `MABOX_TLS_CLIENT_CERT_FILE`, and
    `MABOX_TLS_CLIENT_KEY_FILE`.

## Native Release Management, Live Upgrades & Expand-Contract Migrations

See [ADR-012](adr/ADR-012-native-release-and-sla-architecture.md). `mabox-control-server`
embeds native release coordination, node draining, compatibility-aware scheduling,
and zero-downtime Expand-Contract schema migrations across all four persistence
backends (PostgreSQL 17, SQLite, Fjall LSM, and File/Memory):

- **Expand-Contract Schema Migrations (`mabox-control-server migrate`)**:
  Run `mabox-control-server migrate --check` or `mabox-control-server migrate --apply`
  before deploying a new control-plane revision. Migrations are tracked in
  `mabox_schema_migrations` with SHA-256 verification and PostgreSQL advisory
  locking so `N` and `N+1` replicas coexist safely during rolling/canary upgrades.
  Set `MABOX_AUTO_MIGRATE=false` in production when a dedicated migration Job runs
  ahead of rollout.
- **Version Discovery & Two-Phase Graceful Drain**:
  `GET /v1/version` reports `release_id`, supported schema & protocol ranges, and
  `draining` status; all HTTP responses emit `X-Mabox-Release` and
  `X-Mabox-Protocol` headers. On `SIGTERM`/`SIGINT`, `mabox-control-server` flips
  `/readyz` to `503` (keeping `/healthz` `200`), releases its autoscaler CAS lease
  immediately, wakes all `/v1/node/poll` long-polls with `X-Mabox-Draining: 1`
  and `Connection: close`, honors `MABOX_CONTROL_DRAIN_PRE_STOP_MS` (default `5000`,
  set `1500` on Cloud Run), and drains in-flight requests within
  `MABOX_CONTROL_DRAIN_TIMEOUT_MS` (default `25000`, set `7000` on Cloud Run).
- **Node Lifecycle FSM, Compatibility Scheduling & Emergency Preemption Checkpointing**:
  - `POST /v1/nodes/{node_id}/cordon`, `/uncordon`, and `/drain` drive
    `Active -> Cordoned -> Draining -> Drained -> Retired`, respecting per-sandbox
    `policy.disruption` (`migrate_when_idle` default, `wait_until_expiry`, or
    `immediate_checkpoint`) and protecting active `Exec` / ingress streams until
    drain deadline.
  - `POST /v1/node/emergency-checkpoint` commits fenced Spot-preemption
    checkpoints (`(generation, fence_token)` verified) durably during node shutdown,
    or triggers eager zero-OSS peer handoff (`local_only_peer_handoff: true`) onto a
    healthy same-pool peer when `MABOX_DRAIN_STRATEGY=peer`.
  - `POST /v1/node/handoff-status` (authenticated with the worker registration token)
    lets a draining source worker verify that a target peer has materialized all blobs
    and reached `Running` before tearing down its Peer CAS server and local pins.
  - `POST /v1/nodes/rebalance` and `POST /v1/nodes/defrag` accept optional
    `migration_transport` (`auto` | `peer` | `remote`, defaulting to
    `MABOX_MIGRATION_TRANSPORT=auto`) for zero-OSS peer live migration with automatic
    fenced rollback on target restore failure.
  - `POST /v1/nodes/prewarm` asynchronously pre-stages batch items (`template_id`,
    `image_ref` as `cas://<sha256>` or allowlisted POSIX `.ext4` path, and/or
    `affinity_key`) onto deterministic CHBL Home nodes before RL rollout batches
    start, enforcing `MABOX_ALLOWED_ROOTFS_DIRS` against path traversal/escapes.
  - `SandboxPolicy.affinity_key` (and allowlisted POSIX `.ext4` `image_ref` paths)
    participate in bounded-load consistent hashing (CHBL) across `POST /v1/schedule`
    and `assign` (`node_id: "auto"`) so repeated/concurrent rollouts converge onto
    warm nodes while spilling smoothly when capacity bounds are reached.
  - `POST /v1/node/poll` supports `reattach_mode: "verified_shims"` for Track A
    `mabox-vm-shim` zero-pause agent handover, preserving live sandboxes with exact
    `(generation, fence_token)` while failing closed on any unverified sandbox.
  - `POST /v1/schedule` and `assign` enforce `required_compat_class` matching
    against each worker's `supported_compat_classes` multi-slot inventory.
- **Native Releases & Progressive Rollouts**:
  - `POST /v1/releases`, `GET /v1/releases`, `GET /v1/releases/{release_id}`
    persist immutable, SHA-256 validated `ReleaseManifest` bundles.
  - `POST /v1/rollouts`, `GET /v1/rollouts[?pool=...]`, `GET /v1/rollouts/{id}`,
    and `POST /v1/rollouts/{id}/promote|pause|resume|rollback` execute the strict
    multi-plane DAG (`schema_expand -> control_plane -> edge_plane -> canary_worker -> worker_waves -> finalize`),
    automatically selecting Track A (`in_place_reattach`) vs Track B
    (`surge_and_drain`), gating Canary exit on multi-compat Golden Snapshot re-bake
    (`golden_snapshots_by_compat`), and auto-rolling back in `<10s` on cohort SLO
    guardrail breaches (`max_start_restore_error_bps`, `max_unexpected_restarts`).

## Built-In `virtio-net`/TAP Networking & Native L3 CIDR Firewalling

By default, cloud `FirecrackerRuntime` microVMs run in **air-gapped zero-NIC
mode** (`network.mode = "airgapped"`, empty `network.rules`), routing HTTP/HTTPS
egress exclusively through `mabox-proxy` over `virtio-vsock`.

For workloads that require raw TCP/UDP protocols (`git` over SSH, database
drivers, custom runtimes) or explicit L3 CIDR rules (`network.rules`):

- Enable built-in host TAP + `nftables` networking on Linux workers via
  `MABOX_TAP_NETWORKING=true` (optional overrides: `MABOX_TAP_SUBNET` default
  `172.16.0.0/16`, `MABOX_TAP_DNS` default `1.1.1.1,8.8.8.8`,
  `MABOX_TAP_UPSTREAM_IFACE`, `MABOX_TAP_MTU` default `1500`, `MABOX_TAP_NAT`
  default `true`, `MABOX_TAP_RX_RATE_MIB_S`, `MABOX_TAP_TX_RATE_MIB_S`).
- Each TAP-enabled sandbox receives a disjoint `/30` point-to-point subnet,
  deterministic locally-administered MAC, Firecracker `PUT /network-interfaces/eth0`
  (with optional token-bucket rate limiters), guest PID 1 `mabox.net=...`
  autoconfiguration (`eth0`, default route, `/etc/resolv.conf`), and an atomic
  per-sandbox `nftables` table (`mbx_fw_<slot>`) enforcing:
  - source-IP anti-spoofing (`ip saddr != <guest_ip> drop`),
  - host input isolation (`iifname "<tap>" drop`),
  - anti-SSRF & sibling-sandbox private/metadata IP blocking (RFC1918,
    `169.254.0.0/16` cloud IMDS, loopback, CGNAT, multicast, IPv6 ULA/link-local)
    whenever `allow_private_ips == false` (default),
  - ordered L3 CIDR/protocol/port `Allow`/`Deny` rules for both `Egress` and
    `Ingress`, plus default verdicts and NAT masquerade.
- L7 `mabox-proxy` TLS MITM secret injection (`policy.secrets`, `allowed_hosts`,
  `blocked_hosts`) runs concurrently alongside `virtio-net`/TAP whenever
  configured, keeping real credentials strictly in host memory.
- Air-gapped sandboxes (`mode = "airgapped"`, empty `rules`) continue to attach
  zero guest NICs even when `MABOX_TAP_NETWORKING=true` is enabled on the node.

## Live Streaming Exec, Process Signals & Streaming Tar File Transfer

`mabox-control-server` (and `mabox dev`) exposes live streaming execution,
process-group cancellation/signaling, direct binary filesystem RPCs, and
streaming tar transfer directly on the control plane without requiring
`mabox-edge-proxy` (while keeping full parity on `mabox-edge-proxy` via
`/_mabox/agent/{sandbox}/exec/signal`, `/exec/processes`, and `GET/PUT /archive`):

- **Real-time HTTP/1.1 chunked NDJSON streaming (`GET /v1/exec/{id}/stream`)**:
  - Submit with `POST /v1/exec` (`wait_ms: 0`) and immediately attach to
    `GET /v1/exec/{operation_id}/stream?wait_ms=15000`.
  - Worker nodes stream `mabox-guest-agent` stdout/stderr chunks incrementally
    through `POST /v1/exec/chunk` (or zero-JSON `DirectControlTransport` in
    `mabox dev`) into `LiveExecStreamHub`, flushing each NDJSON event
    (`accepted`, `stdout`, `stderr`, `finished`, `error`) immediately with
    `Cache-Control: no-cache` and `X-Accel-Buffering: no`.
  - Late subscribers receive buffered chunks followed by live chunks, and
    already-completed operations replay cleanly from durable storage.
- **Exec cancel / kill / signal API (`POST /v1/exec/{id}/{signal,cancel,kill}`)**:
  - `mabox-guest-agent` spawns each command in its own process group
    (`CommandExt::process_group(0)`), tracks active `(exec_id, request_id) -> pid`,
    and delivers signals to the entire process group via safe `killpg` (`SIGINT`,
    `SIGTERM`, `SIGKILL`, `SIGHUP`, `SIGQUIT`, `SIGUSR1`, `SIGUSR2`) with POSIX
    `128 + signo` exit status reporting.
  - Signal dispatches bypass per-node exec concurrency semaphores so hung
    processes can always be interrupted immediately even at full exec saturation.
- **Direct control-plane binary FS (`GET/PUT /v1/sandboxes/{id}/fs`, `/fs/stat`, `/fs/list`)**:
  - Reads and writes arbitrary binary bytes (`application/octet-stream`) directly
    over `vsock:1024` via `DataRpcHub` without spawning `/bin/sh` or base64
    encoding. All routes enforce RBAC and tenant ownership.
  - Runtime backends without direct guest-agent FS RPCs return `501 Not Implemented`
    so CLI (`mabox cp`) and `@mabox/sdk` (`sb.fs.*`) fall back transparently.
- **Streaming tar archives (`PUT/GET /v1/sandboxes/{id}/archive`)**:
  - `PUT /v1/sandboxes/{id}/archive?tenant=...&path=/workspace&create_parents=true`
    streams an `application/x-tar` archive into `mabox-guest-agent` in 64 KiB
    protocol chunks and enforces strict Zip-Slip and symlink-escape protection
    (rejecting `..`, absolute entry paths, symlinks/hardlinks escaping `dest_dir`,
    and device nodes).
  - `GET /v1/sandboxes/{id}/archive?tenant=...&path=/workspace` streams tar
    chunks from the guest directly to the HTTP client via `Transfer-Encoding: chunked`,
    detecting pre-stream path errors before committing HTTP `200 OK`.

## Paginated List APIs & Sandbox Metadata Labels

- **Sandbox metadata labels (`policy.labels` / top-level `labels`)**:
  - `POST /v1/command` (`op: "create"`) accepts up to 32 validated key-value
    metadata labels (`1..=63` char keys `[a-zA-Z0-9._/-]`, `<=256` char values).
- **Keyset-paginated sandboxes (`GET /v1/sandboxes`)**:
  - Query parameters: `tenant`, `status` (`running`, `paused`, `failed`, etc.),
    `node`, repeatable `label=key=value` (AND semantics), `limit` (default `50`,
    max `500`), and opaque `cursor`.
  - Returns `{"sandboxes": [...], "next_cursor": "..."}` across all control-plane
    stores (`NormalizedPostgresStore`, `LsmStore`, `SqliteStore`, `FileStore`).
  - Strict RBAC tenant scoping: non-admin tokens can only list their own tenant;
    admin tokens can list fleet-wide or filter by `?tenant=`.
- **Keyset-paginated operations (`GET /v1/operations`)**:
  - Query parameters: `tenant`, `sandbox`, `kind`, `phase`, `limit` (`1..=500`),
    and `cursor`. Returns `{"operations": [...], "next_cursor": "..."}`.

## Zero-Downtime Worker Runtime Reattach (Rolling Upgrades)

`mabox-node-agent` (and `mabox-daemon`) supports rolling worker restarts without
interrupting live non-UFFD Firecracker microVMs (`MABOX_REATTACH_ON_RESTART`,
default `true`):

- On `start`, `restore`, `pause`, and `resume`, `FirecrackerRuntime` atomically
  persists `<state_dir>/sandboxes/<id>/reattach.json` recording PID, Firecracker
  API socket, vsock path, rootfs layer digest, TAP slot/IP allocation, policy,
  checkpoint ref, and whether UFFD lazy memory is active.
- During graceful `SIGTERM` upgrades (when the host is not undergoing spot
  preemption), `prepare_for_upgrade()` closes local vsock egress proxy listeners
  cleanly and detaches live non-UFFD Firecracker processes without killing them.
- On startup, `reattach_sandboxes()` probes each surviving VMM (`GET /` on the
  Firecracker API socket + optional `vsock:1024` guest-agent status check),
  reserves its TAP slot in `TapSlotAllocator`, rebinds its `mabox-proxy` vsock
  listener, and re-registers ingress routes. Sandboxes with active UFFD memory
  servers (whose kernel userfaultfd file descriptors cannot survive process
  restart) or unresponsive/dead PIDs fail closed and are cleaned up deterministically.
- The worker's initial `restarted: true` poll carries `reattached_sandboxes`, and
  the control plane selectively preserves those `Running`/`Paused` sandboxes
  (emitting `node.reattached` audit events) while failing closed any unreachable
  sandboxes previously assigned to that node.

## Observability: Prometheus `/metrics`, Structured JSON Logs & OTLP Traces

- **Structured `tracing` logs**:
  - Enabled across `mabox-control-server`, `mabox-node-agent`, `mabox-edge-proxy`,
    and `mabox-daemon`.
  - Configure level filters via `MABOX_LOG` (fallback `RUST_LOG`, default `info`,
    e.g. `info,mabox_control=debug`) and output format via `MABOX_LOG_FORMAT`
    (`compact` default, or `json` for single-line NDJSON with `ts`, `level`,
    `service`, `target`, `span`, `trace_id`, `span_id`, `message`, and fields).
- **Prometheus `/metrics` exposition (`text/plain; version=0.0.4; charset=utf-8`)**:
  - **`mabox-control-server`**: `GET /metrics` exposes lock-free HTTP request
    counters (`mabox_control_http_requests_total`), normalized-route latency
    histograms (`mabox_control_http_request_duration_seconds`), live fleet gauges
    (`mabox_control_sandboxes`, `mabox_control_nodes`, `mabox_control_operations`),
    reattach counters (`mabox_control_reattached_sandboxes_total`,
    `mabox_control_node_restart_failed_sandboxes_total`), live exec/data-RPC
    counters, and OTLP export counters. Unauthenticated by default for VPC
    scraping; set `MABOX_METRICS_REQUIRE_AUTH=true` to require an Admin token.
  - **`mabox-node-agent`**: set `MABOX_NODE_METRICS_ADDR` (e.g. `127.0.0.1:9102`)
    to expose `GET /metrics` (`mabox_node_polls_total`, `mabox_node_commands_total`,
    `mabox_node_execs_total`, `mabox_node_exec_duration_seconds`,
    `mabox_node_reattached_sandboxes_total`, `mabox_node_active_sandboxes`,
    `mabox_node_host_memory_used_percent`) and `GET /healthz`.
  - **`mabox-edge-proxy`**: `GET /metrics` and `GET /_mabox/metrics` expose
    `mabox_edge_requests_total`, `mabox_edge_websocket_upgrades_total`,
    `mabox_edge_connect_tunnels_total`, `mabox_edge_auto_resume_triggers_total`,
    `mabox_edge_agent_{exec,fs,pty}_total`, and `mabox_edge_connected_workers`.
- **Optional OTLP/HTTP JSON trace export**:
  - Set `OTEL_EXPORTER_OTLP_ENDPOINT` (e.g. `http://127.0.0.1:4318`) or
    `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` (with optional `OTEL_EXPORTER_OTLP_HEADERS`
    and `OTEL_SERVICE_NAME`) to ship batched OTLP/HTTP JSON traces (`POST /v1/traces`)
    over a non-blocking bounded queue.
  - Incoming W3C `traceparent` HTTP headers are parsed and propagated into spans
    and structured JSON logs (`trace_id`, `parent_span_id`).
- **`mabox`-Native Zero-Daemon OTLP Disk Spool, `:4318` Receiver & OSS Shipper**:
  - Set `MABOX_TELEMETRY_SPOOL_DIR` (optional; defaults to `<state_dir>/telemetry-spool`
    when `MABOX_OTLP_LISTEN_ADDR` is set) on `mabox-node-agent` to periodically
    flush lock-free node, template-cache, GDSF ghost-hit, BuildKit, and storage/GC/OverlayBD
    metrics as standard OTLP JSONL into bounded per-signal directories
    (`metrics/`, `traces/`, `logs/`), sealing active segments at `4 MiB`
    (`MABOX_TELEMETRY_SEGMENT_BYTES`) or `60 s` (`MABOX_TELEMETRY_SEAL_INTERVAL_SECS`)
    and capping local disk retention (`64` segments/signal).
  - When `MABOX_STORAGE_BACKEND=object` is configured, `mabox-node-agent`
    automatically reuses its native `ObjectStore::put_raw_if_absent` adapter
    (S3 / Cloudflare R2 / Aliyun OSS / GCS / `file://`) to ship sealed
    `.otlp.jsonl` segments immutably under `<MABOX_TELEMETRY_REMOTE_PREFIX>/<signal>/<service>/<host>/`
    (default prefix `telemetry/otlp`) and deletes local sealed segments only
    after durable upload — requiring **zero external collector daemons** on
    production compute hosts.
  - Set `MABOX_OTLP_LISTEN_ADDR` (e.g. `127.0.0.1:4318`) to accept standard
    OTLP/HTTP **`application/x-protobuf`** (primary universal default for Python,
    Go, Java, Rust, and Node.js OTel SDKs) and `application/json`
    (`POST /v1/{traces,metrics,logs}`, supporting `identity`, `gzip`, and `zstd`
    bodies with a `2 MiB` cap and fail-closed per-sandbox token attribution
    stripping spoofed `mabox.tenant_id`/`mabox.sandbox_id` labels) into the same
    local spool. Set `MABOX_SANDBOX_OTLP_ENDPOINT` to auto-inject standard
    zero-code `OTEL_EXPORTER_OTLP_*` (`http/protobuf`) defaults into launched
    sandboxes.
  - Query and analyze shipped homogeneous `.otlp.jsonl` prefixes out of band
    from an isolated `mabox` sandbox (`mabox duck` `read_json_auto(...)` or
    Quickwit) with zero interference on production workers.

## ADR-008 Shared-Memory `ublk` Provider Daemon (`mabox-ublk-daemon`)

See [ADR-008](adr/ADR-008-shared-template-lazy-memory-fast-path.md). When many
microVMs restore from the same golden template or snapshot memory graph on a
single worker host, `mabox-ublk-daemon` serves a single shared read-only memory
backing image per deduplicated memory graph digest instead of duplicating page
cache per VM:

- **Socket contract (`MABOX_LAZY_MEMORY_SOCKET`)**: speaks the newline-delimited
  JSON v1 protocol expected by `mabox_node::UnixLazyMemoryProvider` (`acquire`,
  `release`, `status`, `list_leases`), keeping reference-counted per-graph
  leases and pinning/unpinning `LayerStore` blobs under `ublk:<graph_digest>`.
- **Backends (`MABOX_UBLK_BACKEND=auto|ublk|shared-file`)**:
  - `ublk`: native Linux 6.0+ `/dev/ublk-control` + `io_uring` read-only block
    device (`/dev/ublkb<id>`) backed by a bounded LRU `SharedPageCache` over
    CAS `MemorySnapshotView`.
  - `shared-file`: portable deduplicated read-only (`0o444`) page-cache file
    backing for hosts without `/dev/ublk-control` or non-Linux dev/CI runs.
  - `auto` (default): prefers native `ublk` on Linux when `/dev/ublk-control`
    is accessible and transparently falls back to `shared-file`.
- **Observability & CLI**:
  - `mabox-ublk-daemon serve` runs the Unix socket server and optional
    Prometheus endpoint (`MABOX_UBLK_METRICS_ADDR`, exposing
    `mabox_ublk_active_leases`, `mabox_ublk_active_graphs`,
    `mabox_ublk_cache_hits_total`, `mabox_ublk_cache_misses_total`,
    `mabox_ublk_dedup_bytes_saved`, and acquire/read counters).
  - `mabox-ublk-daemon status --socket <path>` queries live daemon status and
    active graph leases.
  - `mabox-ublk-daemon bench --vms 32 --memory-mib 8 --working-set-pct 50 --dirty-pct 10`
    runs a reproducible RAM-density benchmark comparing per-VM private UFFD
    restore vs shared-memory `ublk` restore.
- **Helm deployment**: enable `node.lazyMemory.enabled=true` and
  `node.lazyMemory.deployDaemon=true` in `deploy/helm/mabox/values.yaml` to
  deploy `mabox-ublk-daemon` as a privileged sidecar on `mabox-node-agent`
  DaemonSet pods.







