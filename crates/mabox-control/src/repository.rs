//! Dependency-inverted persistence boundary hiding PostgreSQL, SQLite, LSM,
//! and legacy stores behind one async [`ControlRepository`] contract.
//!
//! High-level components ([`crate::http_server::ControlServer`], HTTP routes,
//! background lease/autopause reapers, long-polling notifiers, and local dev
//! servers) depend **only** on [`ControlRepository`]. Concrete database
//! engines sit below this trait and are interchangeable without altering a
//! single line of control-plane or HTTP state-machine logic:
//!
//! - [`NormalizedPostgresStore`]: cloud PostgreSQL 17 (1-RTT atomic CTEs via
//!   `deadpool-postgres`).
//! - [`SqliteStore`]: local single-file SQLite (WAL + 8 normalized tables +
//!   wait-free `papaya` reads + lock-free group commit).
//! - [`LsmStore`]: local embedded `fjall` v3 LSM-tree + `papaya`.
//! - [`ControlStoreRepository`]: bounded MPSC actor adapter for any synchronous
//!   [`ControlStore`] (`FileStore`, JSONB `PostgresStore`, `MemoryStore`).

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::thread;

use serde_json::Value;
use tokio::sync::{mpsc, oneshot};

use crate::{
    ApiKeyRecord, AuditEvent, CheckpointDeleteEvent, CheckpointRecord, ControlError, ControlPlane,
    ControlState, ControlStore, CreateRequest, CreateTemplateBuildInput, DefragConfig,
    DefragExecutionReport, DesiredState, ExecOperationRef, ExecRecord, ExecRequest, IdempotencyKey,
    LsmDurability, LsmStore, NodeCheckpointDeleteDispatch, NodeCommand, NodeCommandKind,
    NodeDispatch, NodeEvent, NodeExecDispatch, NodeExecResult, NodeHeartbeatMetrics, NodeId,
    NodeRestartReconcileReport, NodeTemplateBuildDispatch, NormalizedPostgresStore, OperationKind,
    OperationListFilter, OperationListPage, OperationRef, PersistedEdge, PersistedExecResult,
    PersistedOperation, PersistedSandbox, PruneStats, RebalanceConfig, RebalanceExecutionReport,
    SandboxKey, SandboxListFilter, SandboxListPage, SandboxPolicy, SandboxRecord,
    SchedulerStrategy, SqliteStore, StoreError, TemplateBuildEvent, TemplateBuildRecord,
    TemplateRecord,
};

const LEGACY_REPO_CHANNEL_CAPACITY: usize = 1024;

/// Boxed `Send` future returned by object-safe [`ControlRepository`] methods.
pub type RepoFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Result type for operation + optional exec result lookups.
pub type OperationLookup = Option<(PersistedOperation, Option<PersistedExecResult>)>;

/// Pending node dispatches returned to a polling worker.
pub type PendingNodeDispatches = (Vec<NodeDispatch>, Vec<NodeExecDispatch>);

/// Dependency-inverted asynchronous repository abstraction for the mabox
/// control plane.
///
/// Every database engine (cloud PostgreSQL, embedded SQLite, embedded LSM, or
/// custom `ControlStore`) implements this trait so upper layers remain
/// completely agnostic of SQL dialects, connection pooling, or file layouts.
pub trait ControlRepository: Send + Sync + fmt::Debug {
    /// Short identifier of the concrete persistence engine (e.g. `"sqlite"`,
    /// `"postgres-normalized"`, `"lsm"`).
    fn backend_name(&self) -> &'static str;

    /// Returns `(dsn, replica_origin)` when this repository supports the
    /// PostgreSQL `LISTEN/NOTIFY` cross-replica wakeup bus (`NormalizedPostgresStore`).
    fn postgres_notify_config(&self) -> Option<(String, String)> {
        None
    }

    /// Verifies that the backing database is reachable and healthy.
    fn check_ready(&self) -> RepoFuture<'_, Result<(), StoreError>>;

    /// Loads a full consistent snapshot of control-plane state.
    fn load_state(&self) -> RepoFuture<'_, Result<ControlState, StoreError>>;

    /// Looks up one public sandbox record by tenant-scoped key.
    fn get_public_sandbox<'a>(
        &'a self,
        key: &'a SandboxKey,
    ) -> RepoFuture<'a, Result<SandboxRecord, ControlError>>;

    /// Looks up one operation and its optional exec result.
    fn get_operation<'a>(
        &'a self,
        op_id: &'a str,
    ) -> RepoFuture<'a, Result<OperationLookup, ControlError>>;

    /// Loads durable audit events in append order.
    fn audit_events(&self) -> RepoFuture<'_, Result<Vec<AuditEvent>, StoreError>>;

    /// Attaches (or clears) an external [`crate::AuditStore`] sink so audit
    /// events are routed out of the control-plane store after commit.
    fn set_audit_sink(&self, _sink: Option<std::sync::Arc<dyn crate::AuditStore>>) {}

    /// Looks up the sandbox ID already bound to `(tenant, idempotency_key)`,
    /// enabling exact idempotent retries when `sandbox` is omitted and generated
    /// server-side.
    fn lookup_idempotency_sandbox<'a>(
        &'a self,
        tenant: &'a str,
        idempotency_key: &'a str,
    ) -> RepoFuture<'a, Result<Option<String>, StoreError>>;

    /// Lists running sandboxes eligible for autopause at `now_unix_ms`.
    fn autopause_due_records(
        &self,
        now_unix_ms: u64,
    ) -> RepoFuture<'_, Result<Vec<SandboxRecord>, ControlError>>;

    /// Counts active (non-terminal) sandboxes owned by `tenant`.
    fn active_sandbox_count<'a>(
        &'a self,
        tenant: &'a str,
    ) -> RepoFuture<'a, Result<u64, StoreError>>;

    /// Returns all pending lifecycle commands and guest exec dispatches for `node`.
    fn pending_dispatches<'a>(
        &'a self,
        node: &'a NodeId,
    ) -> RepoFuture<'a, Result<PendingNodeDispatches, ControlError>>;

    /// Creates a sandbox with an explicit policy under an idempotency key.
    fn create_with_policy<'a>(
        &'a self,
        request: &'a CreateRequest,
        policy: &'a SandboxPolicy,
    ) -> RepoFuture<'a, Result<OperationRef, ControlError>>;

    /// Persists a node heartbeat and capacity update.
    fn heartbeat<'a>(
        &'a self,
        node: &'a NodeId,
        capacity_cpu: u32,
        capacity_memory_mib: u64,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<(), ControlError>>;

    /// Assigns a sandbox to `node` and returns the fenced launch/restore command.
    fn assign_node<'a>(
        &'a self,
        key: &'a SandboxKey,
        node: &'a NodeId,
        expected_revision: u64,
        idempotency_key: &'a IdempotencyKey,
    ) -> RepoFuture<'a, Result<NodeCommand, ControlError>>;

    /// Schedules a restore of a checkpointed sandbox onto `node`.
    fn restore<'a>(
        &'a self,
        key: &'a SandboxKey,
        node: &'a NodeId,
        expected_revision: u64,
        idempotency_key: &'a IdempotencyKey,
    ) -> RepoFuture<'a, Result<NodeCommand, ControlError>>;

    /// Queues a fenced lifecycle command (`pause`/`snapshot`/`resume`/`destroy`).
    #[allow(clippy::too_many_arguments)]
    fn request_node_command<'a>(
        &'a self,
        key: &'a SandboxKey,
        expected_revision: u64,
        idempotency_key: &'a IdempotencyKey,
        kind: OperationKind,
        desired: DesiredState,
        command_kind: &'a NodeCommandKind,
    ) -> RepoFuture<'a, Result<OperationRef, ControlError>>;

    /// Applies a fenced node lifecycle observation event.
    fn apply_node_event<'a>(
        &'a self,
        key: &'a SandboxKey,
        event: &'a NodeEvent,
    ) -> RepoFuture<'a, Result<SandboxRecord, ControlError>>;

    /// Durably enqueues a fenced guest command execution request.
    fn exec<'a>(
        &'a self,
        key: &'a SandboxKey,
        expected_revision: u64,
        idempotency_key: &'a IdempotencyKey,
        request: &'a ExecRequest,
    ) -> RepoFuture<'a, Result<ExecOperationRef, ControlError>>;

    /// Applies a fenced guest execution result reported by the node agent.
    fn apply_node_exec_result<'a>(
        &'a self,
        key: &'a SandboxKey,
        result: &'a NodeExecResult,
    ) -> RepoFuture<'a, Result<ExecRecord, ControlError>>;

    /// Forks a new child sandbox from `source`'s latest durable checkpoint.
    fn fork<'a>(
        &'a self,
        source: &'a SandboxKey,
        child: &'a SandboxKey,
        idempotency_key: &'a IdempotencyKey,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<OperationRef, ControlError>>;

    /// Forks a new child sandbox from `source`'s latest durable checkpoint,
    /// optionally applying a clean runtime [`SandboxPolicy`] override.
    fn fork_with_policy<'a>(
        &'a self,
        source: &'a SandboxKey,
        child: &'a SandboxKey,
        idempotency_key: &'a IdempotencyKey,
        now_unix_ms: u64,
        policy_override: Option<&'a SandboxPolicy>,
    ) -> RepoFuture<'a, Result<OperationRef, ControlError>> {
        let _ = policy_override;
        self.fork(source, child, idempotency_key, now_unix_ms)
    }

    /// Renews a sandbox's lease window.
    fn renew_lease<'a>(
        &'a self,
        key: &'a SandboxKey,
        expected_revision: u64,
        extension_ms: u64,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<SandboxRecord, ControlError>>;

    /// Durably updates a non-terminal sandbox's [`crate::NetworkPolicy`]
    /// (including host-side upstream proxy configuration / session rotation).
    fn update_sandbox_network_policy<'a>(
        &'a self,
        key: &'a SandboxKey,
        network: &'a crate::NetworkPolicy,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<SandboxRecord, ControlError>>;

    /// Appends one durable audit event.
    #[allow(clippy::too_many_arguments)]
    fn record_audit<'a>(
        &'a self,
        tenant: &'a str,
        sandbox: &'a str,
        action: &'a str,
        actor: &'a str,
        at_unix_ms: u64,
        operation_id: Option<&'a str>,
        details: &'a Value,
    ) -> RepoFuture<'a, Result<AuditEvent, ControlError>>;

    /// Fails closed all non-terminal sandboxes and operations previously held by
    /// a restarted node.
    fn reconcile_node_restart<'a>(
        &'a self,
        node: &'a NodeId,
    ) -> RepoFuture<'a, Result<u64, ControlError>>;

    /// Selectively reconciles a Track A zero-pause worker restart (ADR-012):
    /// preserves verified live shims and fails closed unverified sandboxes.
    fn reconcile_node_reattach<'a>(
        &'a self,
        node: &'a NodeId,
        reattached: &'a [crate::ReattachedSandbox],
        at_unix_ms: u64,
    ) -> RepoFuture<'a, Result<crate::ReattachReconciliationReport, ControlError>>;

    /// Selectively reconciles a restarted node while preserving live sandboxes
    /// listed in `preserved_sandboxes`.
    fn reconcile_node_restart_preserving<'a>(
        &'a self,
        node: &'a NodeId,
        preserved_sandboxes: &'a HashSet<String>,
    ) -> RepoFuture<'a, Result<NodeRestartReconcileReport, ControlError>>;

    /// Paginated, filtered sandbox listing (`GET /v1/sandboxes`).
    fn list_sandboxes_page<'a>(
        &'a self,
        filter: &'a SandboxListFilter,
    ) -> RepoFuture<'a, Result<SandboxListPage, ControlError>>;

    /// Paginated newest-first operation listing (`GET /v1/operations`).
    fn list_operations_page<'a>(
        &'a self,
        filter: &'a OperationListFilter,
    ) -> RepoFuture<'a, Result<OperationListPage, ControlError>>;

    /// Reconciles idle sandboxes eligible for autopause.
    fn reconcile_autopause(
        &self,
        now_unix_ms: u64,
    ) -> RepoFuture<'_, Result<Vec<OperationRef>, ControlError>>;

    /// Reconciles sandboxes whose hard lease deadline has elapsed.
    fn reconcile_expired_leases(
        &self,
        now_unix_ms: u64,
    ) -> RepoFuture<'_, Result<Vec<OperationRef>, ControlError>>;

    /// Runs one defragmentation planning/migration step.
    fn execute_defrag_step<'a>(
        &'a self,
        config: &'a DefragConfig,
        dry_run: bool,
    ) -> RepoFuture<'a, Result<DefragExecutionReport, ControlError>>;

    /// Prunes aged terminal operations and audit records.
    fn prune_history(
        &self,
        audit_before_unix_ms: Option<u64>,
        ops_before_unix_ms: Option<u64>,
        max_rows: u64,
    ) -> RepoFuture<'_, Result<PruneStats, StoreError>>;

    /// Persists a Wave 7/8 node heartbeat including pool, physical headroom,
    /// preemption status, and active ingress sandboxes.
    fn heartbeat_with_metrics<'a>(
        &'a self,
        node: &'a NodeId,
        metrics: NodeHeartbeatMetrics,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<(), ControlError>>;

    /// Runs one Wave 7 idle-first smooth rebalance planning/migration step.
    fn execute_rebalance_step<'a>(
        &'a self,
        config: &'a RebalanceConfig,
        dry_run: bool,
    ) -> RepoFuture<'a, Result<RebalanceExecutionReport, ControlError>>;

    /// Durably queues an unassigned `Creating` sandbox for auto-claim when the
    /// fleet is scaling from zero.
    fn queue_pending_assignment<'a>(
        &'a self,
        key: &'a SandboxKey,
        expected_revision: u64,
    ) -> RepoFuture<'a, Result<u64, ControlError>>;

    /// Auto-claims queued unassigned `Creating` sandboxes onto available nodes.
    fn claim_pending_assignments(
        &self,
        strategy: SchedulerStrategy,
        now_unix_ms: u64,
        max_heartbeat_age_ms: u64,
    ) -> RepoFuture<'_, Result<Vec<(NodeId, NodeCommand)>, ControlError>>;

    /// Atomically acquires or renews the distributed embedded autoscaler lease.
    fn try_acquire_autoscaler_lease<'a>(
        &'a self,
        holder: &'a str,
        now_unix_ms: u64,
        lease_ttl_ms: u64,
    ) -> RepoFuture<'a, Result<Option<BTreeMap<String, u64>>, ControlError>>;

    /// Commits updated autoscaler idle timestamps and optionally releases the lease.
    fn commit_autoscaler_state<'a>(
        &'a self,
        holder: &'a str,
        idle_since_ms: &'a BTreeMap<String, u64>,
        release_lease: bool,
    ) -> RepoFuture<'a, Result<(), ControlError>>;

    /// Looks up a persisted sandbox by globally unique `sandbox_id` (ingress routing).
    fn find_sandbox_by_id<'a>(
        &'a self,
        sandbox_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<PersistedSandbox>, StoreError>>;

    /// Narrow read projection returning oversubscription-aware node capacity
    /// views without loading unrelated tables (operations, audits, templates, etc.).
    fn node_capacities(&self) -> RepoFuture<'_, Result<Vec<crate::NodeCapacityView>, StoreError>> {
        Box::pin(async move { Ok(self.load_state().await?.node_capacities()) })
    }

    /// Narrow read projection returning all registered nodes in insertion order.
    fn list_nodes(&self) -> RepoFuture<'_, Result<Vec<crate::PersistedNode>, StoreError>> {
        Box::pin(async move { Ok(self.load_state().await?.nodes) })
    }

    /// Narrow O(1) lookup of a single registered node by `node_id`.
    fn get_node<'a>(
        &'a self,
        node_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<crate::PersistedNode>, StoreError>> {
        Box::pin(async move {
            Ok(self
                .load_state()
                .await?
                .nodes
                .into_iter()
                .find(|n| n.id == node_id))
        })
    }

    /// Narrow read projection summing non-`Stopped` allocated disk MiB for `tenant`.
    fn tenant_allocated_disk_mib<'a>(
        &'a self,
        tenant: &'a str,
    ) -> RepoFuture<'a, Result<u64, StoreError>> {
        Box::pin(async move {
            let state = self.load_state().await?;
            Ok(crate::tenant_allocated_disk_mib(&state, tenant))
        })
    }

    /// Narrow read projection returning active anti-affinity peers in
    /// `(tenant, anti_affinity_key)` without materializing full [`ControlState`].
    fn active_anti_affinity_peers<'a>(
        &'a self,
        tenant: &'a str,
        anti_affinity_key: &'a str,
        exclude_sandbox: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<mabox_core::fsm::postgres_ha::PlacedPeer>, StoreError>> {
        Box::pin(async move {
            let state = self.load_state().await?;
            Ok(state.active_anti_affinity_peers(tenant, anti_affinity_key, exclude_sandbox))
        })
    }

    /// Persists or updates a dynamic edge-proxy heartbeat when backed by a
    /// shared multi-replica database (PostgreSQL).
    fn upsert_edge<'a>(
        &'a self,
        _edge: &'a PersistedEdge,
    ) -> RepoFuture<'a, Result<(), StoreError>> {
        Box::pin(std::future::ready(Ok(())))
    }

    /// Removes a dynamic edge-proxy record by `edge_id` when durably persisted.
    fn delete_edge<'a>(&'a self, _edge_id: &'a str) -> RepoFuture<'a, Result<bool, StoreError>> {
        Box::pin(std::future::ready(Ok(false)))
    }

    /// Lists healthy dynamic edge-proxy records from a shared durable store, or
    /// returns `Ok(None)` when the backend delegates to in-process `ServerRuntime`.
    fn list_healthy_edges<'a>(
        &'a self,
        _pool: Option<&'a str>,
        _min_heartbeat_unix_ms: u64,
    ) -> RepoFuture<'a, Result<Option<Vec<PersistedEdge>>, StoreError>> {
        Box::pin(std::future::ready(Ok(None)))
    }

    /// Persists or updates a dynamic template record.
    fn upsert_template<'a>(
        &'a self,
        record: &'a TemplateRecord,
    ) -> RepoFuture<'a, Result<TemplateRecord, ControlError>>;

    /// Looks up a template by `(tenant, template_id_or_alias)`.
    fn get_template<'a>(
        &'a self,
        tenant: &'a str,
        id_or_alias: &'a str,
    ) -> RepoFuture<'a, Result<Option<TemplateRecord>, ControlError>>;

    /// Lists durable templates, optionally filtered by `tenant`.
    fn list_templates<'a>(
        &'a self,
        tenant: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<TemplateRecord>, ControlError>>;

    /// Deletes a template by `(tenant, template_id_or_alias)` and returns the
    /// removed record when present.
    fn delete_template<'a>(
        &'a self,
        tenant: &'a str,
        id_or_alias: &'a str,
    ) -> RepoFuture<'a, Result<Option<TemplateRecord>, ControlError>>;

    /// Atomically claims up to `max_claims` `Pending` template builds in `pool`
    /// for builder worker `node_id`.
    fn claim_pending_template_builds<'a>(
        &'a self,
        node_id: &'a str,
        pool: &'a str,
        max_claims: usize,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<Vec<NodeTemplateBuildDispatch>, ControlError>>;

    /// Applies a worker [`TemplateBuildEvent`] onto the matching durable template.
    fn apply_template_build_event<'a>(
        &'a self,
        event: &'a TemplateBuildEvent,
    ) -> RepoFuture<'a, Result<TemplateRecord, ControlError>>;

    /// Allocates a two-phase [`TemplateBuildRecord`] (`Waiting` or `Queued` when
    /// `input.auto_start == true`) without touching an existing live `Ready`
    /// template version (`INV-S23`, ADR-024).
    fn create_template_build<'a>(
        &'a self,
        input: &'a CreateTemplateBuildInput,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<(TemplateRecord, TemplateBuildRecord), ControlError>>;

    /// Phase 2 (`start`): enqueues an allocated `Waiting`/`Uploading` build and
    /// acquires parent/step-cache GC pins (`INV-S23`, ADR-024).
    fn start_template_build<'a>(
        &'a self,
        tenant: &'a str,
        template_id: &'a str,
        build_id: &'a str,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<(TemplateRecord, TemplateBuildRecord), ControlError>>;

    /// Explicitly cancels a build prior to `Publishing` (`INV-S23`, ADR-024).
    fn cancel_template_build<'a>(
        &'a self,
        tenant: &'a str,
        template_id: &'a str,
        build_id: &'a str,
        reason: Option<&'a str>,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<(TemplateRecord, TemplateBuildRecord), ControlError>>;

    /// Reaps expired orphan allocations and expired worker leases (`INV-L10`, ADR-024).
    fn reap_expired_template_builds(
        &self,
        now_unix_ms: u64,
    ) -> RepoFuture<'_, Result<Vec<TemplateBuildRecord>, ControlError>>;

    /// Restores a sandbox from either its latest checkpoint (`None`) or a
    /// specific historical `checkpoint_id` (`Some(...)`).
    fn restore_checkpoint<'a>(
        &'a self,
        key: &'a SandboxKey,
        node: &'a NodeId,
        expected_revision: u64,
        idempotency_key: &'a IdempotencyKey,
        checkpoint_id: Option<&'a str>,
    ) -> RepoFuture<'a, Result<NodeCommand, ControlError>>;

    /// Restores a checkpoint with optional [`crate::RestoreOptions`] (`restore_mode`
    /// and VM shape resize).
    fn restore_checkpoint_with_options<'a>(
        &'a self,
        key: &'a SandboxKey,
        node: &'a NodeId,
        expected_revision: u64,
        idempotency_key: &'a IdempotencyKey,
        checkpoint_id: Option<&'a str>,
        options: &'a crate::RestoreOptions,
    ) -> RepoFuture<'a, Result<NodeCommand, ControlError>> {
        let _ = options;
        self.restore_checkpoint(key, node, expected_revision, idempotency_key, checkpoint_id)
    }

    /// Forks a child sandbox from either the latest checkpoint (`None`) or a
    /// specific historical `checkpoint_id` (`Some(...)`), with optional policy override.
    fn fork_from_checkpoint<'a>(
        &'a self,
        source: &'a SandboxKey,
        child: &'a SandboxKey,
        idempotency_key: &'a IdempotencyKey,
        now_unix_ms: u64,
        policy_override: Option<&'a SandboxPolicy>,
        checkpoint_id: Option<&'a str>,
    ) -> RepoFuture<'a, Result<OperationRef, ControlError>>;

    /// Forks a child sandbox with optional [`crate::RestoreOptions`] (`restore_mode`
    /// and VM shape resize).
    #[allow(clippy::too_many_arguments)]
    fn fork_from_checkpoint_with_options<'a>(
        &'a self,
        source: &'a SandboxKey,
        child: &'a SandboxKey,
        idempotency_key: &'a IdempotencyKey,
        now_unix_ms: u64,
        policy_override: Option<&'a SandboxPolicy>,
        checkpoint_id: Option<&'a str>,
        options: &'a crate::RestoreOptions,
    ) -> RepoFuture<'a, Result<OperationRef, ControlError>> {
        let _ = options;
        self.fork_from_checkpoint(
            source,
            child,
            idempotency_key,
            now_unix_ms,
            policy_override,
            checkpoint_id,
        )
    }

    /// Persists or updates a durable checkpoint metadata record.
    fn upsert_checkpoint<'a>(
        &'a self,
        record: &'a CheckpointRecord,
    ) -> RepoFuture<'a, Result<CheckpointRecord, ControlError>>;

    /// Fetches a single tracked checkpoint by `(tenant, sandbox, checkpoint_id)`.
    fn get_checkpoint<'a>(
        &'a self,
        tenant: &'a str,
        sandbox: &'a str,
        checkpoint_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<CheckpointRecord>, ControlError>>;

    /// Lists tracked checkpoints filtered by optional `tenant` and `sandbox`.
    fn list_checkpoints<'a>(
        &'a self,
        tenant: Option<&'a str>,
        sandbox: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<CheckpointRecord>, ControlError>>;

    /// Marks a checkpoint `Deleting` after fail-closed pin safety checks.
    fn request_delete_checkpoint<'a>(
        &'a self,
        tenant: &'a str,
        sandbox: &'a str,
        checkpoint_id: &'a str,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<CheckpointRecord, ControlError>>;

    /// Returns up to `max_items` pending `Deleting` checkpoints for `pool`.
    fn pending_checkpoint_deletes<'a>(
        &'a self,
        pool: &'a str,
        max_items: usize,
    ) -> RepoFuture<'a, Result<Vec<NodeCheckpointDeleteDispatch>, ControlError>>;

    /// Commits a worker [`CheckpointDeleteEvent`].
    fn apply_checkpoint_delete_event<'a>(
        &'a self,
        event: &'a CheckpointDeleteEvent,
    ) -> RepoFuture<'a, Result<Option<CheckpointRecord>, ControlError>>;

    /// Updates a checkpoint's [`crate::CheckpointRemoteState`] (`Uploading` -> `Durable`/`Failed`).
    fn apply_checkpoint_durability_event<'a>(
        &'a self,
        event: &'a crate::CheckpointDurabilityEvent,
    ) -> RepoFuture<'a, Result<Option<CheckpointRecord>, ControlError>>;

    /// Persists a new scoped API key record (hash-only).
    fn create_api_key<'a>(
        &'a self,
        record: &'a ApiKeyRecord,
    ) -> RepoFuture<'a, Result<ApiKeyRecord, ControlError>>;

    /// Looks up one API key record by `key_id`.
    fn get_api_key<'a>(
        &'a self,
        key_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<ApiKeyRecord>, ControlError>>;

    /// Lists persisted API key records, optionally filtered by `tenant`.
    fn list_api_keys<'a>(
        &'a self,
        tenant: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<ApiKeyRecord>, ControlError>>;

    /// Revokes and removes a persisted API key record by `key_id`.
    fn revoke_api_key<'a>(
        &'a self,
        key_id: &'a str,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<Option<ApiKeyRecord>, ControlError>>;

    /// Transitions a worker node's native release/maintenance lifecycle state
    /// (`Active -> Cordoned -> Draining -> Drained -> Retired`) (ADR-012).
    fn set_node_lifecycle_state<'a>(
        &'a self,
        node: &'a NodeId,
        state: crate::NodeLifecycleState,
        reason: Option<String>,
        deadline_unix_ms: Option<u64>,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<crate::NodeCapacityView, ControlError>>;

    /// Commits a fenced emergency preemption checkpoint uploaded by a shutting-down
    /// worker during unplanned `SIGTERM` / Spot preemption (ADR-012).
    fn apply_emergency_checkpoint<'a>(
        &'a self,
        report: &'a crate::EmergencyCheckpointReport,
    ) -> RepoFuture<'a, Result<SandboxRecord, ControlError>>;

    /// Registers an immutable release manifest (ADR-012).
    fn register_release<'a>(
        &'a self,
        manifest: &'a crate::ReleaseManifest,
    ) -> RepoFuture<'a, Result<crate::ReleaseManifest, ControlError>>;

    /// Fetches one registered release manifest by `release_id`.
    fn get_release<'a>(
        &'a self,
        release_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<crate::ReleaseManifest>, ControlError>>;

    /// Lists all registered release manifests newest first.
    fn list_releases(&self) -> RepoFuture<'_, Result<Vec<crate::ReleaseManifest>, ControlError>>;

    /// Creates a new native rollout record (ADR-012).
    fn create_rollout<'a>(
        &'a self,
        rollout: &'a crate::RolloutRecord,
    ) -> RepoFuture<'a, Result<crate::RolloutRecord, ControlError>>;

    /// Fetches one rollout record by `rollout_id`.
    fn get_rollout<'a>(
        &'a self,
        rollout_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<crate::RolloutRecord>, ControlError>>;

    /// Lists rollout records, optionally filtered by `pool`.
    fn list_rollouts<'a>(
        &'a self,
        pool: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<crate::RolloutRecord>, ControlError>>;

    /// Updates an existing rollout record (phase/wave/status/SLO/rollback).
    fn update_rollout<'a>(
        &'a self,
        rollout: &'a crate::RolloutRecord,
    ) -> RepoFuture<'a, Result<crate::RolloutRecord, ControlError>>;

    /// Creates (or idempotently replays) a tenant-scoped artifact exchange (Issue #84).
    fn create_exchange<'a>(
        &'a self,
        request: &'a crate::CreateExchangeRequest,
    ) -> RepoFuture<'a, Result<crate::ExchangeRecord, ControlError>>;

    /// Looks up one exchange record by `(tenant, exchange_id)`.
    fn get_exchange<'a>(
        &'a self,
        tenant: &'a str,
        exchange_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<crate::ExchangeRecord>, ControlError>>;

    /// Lists exchanges, optionally filtered by `tenant`.
    fn list_exchanges<'a>(
        &'a self,
        tenant: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<crate::ExchangeRecord>, ControlError>>;

    /// Registers one sealed CAS Pack Blob on an exchange with idempotency and fence checks.
    fn seal_exchange_pack<'a>(
        &'a self,
        request: &'a crate::SealPackRequest,
    ) -> RepoFuture<'a, Result<crate::ExchangeRecord, ControlError>>;

    /// Commits a fenced exchange barrier (optionally sealing a final pack).
    fn commit_exchange_barrier<'a>(
        &'a self,
        request: &'a crate::CommitBarrierRequest,
    ) -> RepoFuture<'a, Result<crate::ExchangeRecord, ControlError>>;

    /// Lists filtered pack item and partition ranges annotated with live `peer_hints`.
    fn list_exchange_ranges<'a>(
        &'a self,
        query: &'a crate::ExchangeRangeQuery,
    ) -> RepoFuture<'a, Result<crate::ExchangeRangesResponse, ControlError>>;

    /// Drops an exchange by `(tenant, exchange_id)`.
    fn drop_exchange<'a>(
        &'a self,
        tenant: &'a str,
        exchange_id: &'a str,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<Option<crate::ExchangeRecord>, ControlError>>;

    fn create_private_network<'a>(
        &'a self,
        request: &'a crate::CreatePrivateNetworkRequest,
    ) -> RepoFuture<'a, Result<crate::PrivateNetworkRecord, ControlError>>;

    /// Looks up one `PrivateNetwork` by `(tenant, network_id)`.
    fn get_private_network<'a>(
        &'a self,
        tenant: &'a str,
        network_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<crate::PrivateNetworkRecord>, ControlError>>;

    /// Lists `PrivateNetwork`s, optionally filtered by `tenant`.
    fn list_private_networks<'a>(
        &'a self,
        tenant: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<crate::PrivateNetworkRecord>, ControlError>>;

    /// Deletes a `PrivateNetwork` by `(tenant, network_id)` when no active members remain.
    fn delete_private_network<'a>(
        &'a self,
        tenant: &'a str,
        network_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<crate::PrivateNetworkRecord>, ControlError>>;

    /// Clones a `PrivateNetwork` into a fresh isolated `target_network_id`.
    fn clone_private_network<'a>(
        &'a self,
        request: &'a crate::ClonePrivateNetworkRequest,
    ) -> RepoFuture<'a, Result<crate::PrivateNetworkRecord, ControlError>>;

    /// Lists live internal DNS and private IP endpoints for `(tenant, network_id)`.
    fn list_private_network_endpoints<'a>(
        &'a self,
        tenant: &'a str,
        network_id: &'a str,
    ) -> RepoFuture<'a, Result<Vec<crate::PrivateNetworkEndpoint>, ControlError>>;

    /// Returns scoped [`crate::NodePrivateNetworkSync`] snapshots strictly for
    /// networks active on `node_id`.
    fn node_private_network_syncs<'a>(
        &'a self,
        node_id: &'a str,
    ) -> RepoFuture<'a, Result<Vec<crate::NodePrivateNetworkSync>, ControlError>>;

    /// Creates (or idempotently returns) a tenant-scoped persistent volume.
    fn create_volume<'a>(
        &'a self,
        request: &'a crate::CreateVolumeRequest,
    ) -> RepoFuture<'a, Result<crate::VolumeRecord, ControlError>>;

    /// Fetches one persistent volume by `(tenant, volume_id)`.
    fn get_volume<'a>(
        &'a self,
        tenant: &'a str,
        volume_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<crate::VolumeRecord>, ControlError>>;

    /// Lists persistent volumes, optionally filtered by `tenant`.
    fn list_volumes<'a>(
        &'a self,
        tenant: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<crate::VolumeRecord>, ControlError>>;

    /// Deletes a tenant-scoped persistent volume when unattached.
    fn delete_volume<'a>(
        &'a self,
        tenant: &'a str,
        volume_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<crate::VolumeRecord>, ControlError>>;

    /// Attaches a sandbox to a persistent volume, advancing `epoch`.
    fn attach_volume<'a>(
        &'a self,
        request: &'a crate::AttachVolumeRequest,
    ) -> RepoFuture<'a, Result<crate::VolumeRecord, ControlError>>;

    /// Detaches a sandbox from a persistent volume, advancing `epoch`.
    fn detach_volume<'a>(
        &'a self,
        request: &'a crate::DetachVolumeRequest,
    ) -> RepoFuture<'a, Result<crate::VolumeRecord, ControlError>>;

    /// Fences the previous owner host of a co-located `SharedPosix` workspace,
    /// advancing `epoch` and rebinding `owner_node` (`INV-S45`, `INV-L33`).
    fn fence_volume<'a>(
        &'a self,
        request: &'a crate::FenceVolumeRequest,
    ) -> RepoFuture<'a, Result<crate::VolumeRecord, ControlError>>;

    /// Creates a live `#88` `CoW` branch from an existing co-located `SharedPosix`
    /// workspace without interrupting active writers (`INV-S45`).
    fn fork_volume<'a>(
        &'a self,
        request: &'a crate::ForkVolumeRequest,
    ) -> RepoFuture<'a, Result<crate::VolumeRecord, ControlError>>;

    /// Detaches all volumes held by `sandbox_id` on terminal transition.
    fn detach_sandbox_volumes<'a>(
        &'a self,
        tenant: &'a str,
        sandbox_id: &'a str,
        node_id: Option<&'a str>,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<usize, ControlError>>;

    /// Returns healthy same-pool, same-AZ Tier-2 `CacheOnly` nodes for worker
    /// heartbeat discovery (Issue #85 Phase 2).
    fn list_healthy_cache_nodes<'a>(
        &'a self,
        pool: &'a str,
        requester_az: Option<&'a str>,
        exclude_node_id: Option<&'a str>,
        now_unix_ms: u64,
        max_heartbeat_age_ms: u64,
    ) -> RepoFuture<'a, Result<Vec<crate::CacheNodeInfo>, StoreError>>;

    /// Returns `true` when this repository stores Serverless Services
    /// authoritatively in a shared database (PostgreSQL) rather than relying on
    /// process-local `runtime.services` (Issue #195).
    fn has_durable_service_store(&self) -> bool {
        false
    }

    /// Loads authoritative Serverless Services, Revisions, and Replicas from
    /// the shared durable store.
    fn load_service_store_state(
        &self,
    ) -> RepoFuture<'_, Result<crate::ServiceStoreState, StoreError>> {
        Box::pin(std::future::ready(Ok(crate::ServiceStoreState::default())))
    }

    /// Allocates a cluster-unique monotonic sequence number for provisioning a
    /// new service replica sandbox ID.
    fn next_service_replica_seq(&self) -> RepoFuture<'_, Result<u64, StoreError>> {
        Box::pin(std::future::ready(Ok(0)))
    }

    /// Creates or updates a Serverless Service (and optional initial revision).
    fn upsert_service<'a>(
        &'a self,
        _service: &'a crate::ServiceRecord,
        _initial_revision: Option<&'a crate::ServiceRevision>,
        _now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<(crate::ServiceRecord, Option<crate::ServiceRevision>), ControlError>>
    {
        Box::pin(std::future::ready(Err(ControlError::Store(
            StoreError::Backend("durable service store not supported by this backend".into()),
        ))))
    }

    /// Fetches one Serverless Service by `(tenant, service_id)`.
    fn get_service<'a>(
        &'a self,
        _tenant: &'a str,
        _service_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<crate::ServiceRecord>, ControlError>> {
        Box::pin(std::future::ready(Ok(None)))
    }

    /// Lists Serverless Services, optionally filtered by `tenant`.
    fn list_services<'a>(
        &'a self,
        _tenant: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<crate::ServiceRecord>, ControlError>> {
        Box::pin(std::future::ready(Ok(Vec::new())))
    }

    /// Lists immutable revisions belonging to `(tenant, service_id)`.
    fn list_service_revisions<'a>(
        &'a self,
        _tenant: &'a str,
        _service_id: &'a str,
    ) -> RepoFuture<'a, Result<Vec<crate::ServiceRevision>, ControlError>> {
        Box::pin(std::future::ready(Ok(Vec::new())))
    }

    /// Lists managed replicas belonging to `(tenant, service_id)`.
    fn list_service_replicas<'a>(
        &'a self,
        _tenant: &'a str,
        _service_id: &'a str,
    ) -> RepoFuture<'a, Result<Vec<crate::ServiceReplica>, ControlError>> {
        Box::pin(std::future::ready(Ok(Vec::new())))
    }

    /// Deletes a Serverless Service together with its domains, revisions, and replicas.
    fn delete_service<'a>(
        &'a self,
        _tenant: &'a str,
        _service_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<crate::ServiceRecord>, ControlError>> {
        Box::pin(std::future::ready(Ok(None)))
    }

    /// Publishes an immutable revision to an existing Serverless Service.
    fn publish_service_revision<'a>(
        &'a self,
        _revision: &'a crate::ServiceRevision,
        _now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<crate::ServiceRevision, ControlError>> {
        Box::pin(std::future::ready(Err(ControlError::Store(
            StoreError::Backend("durable service store not supported by this backend".into()),
        ))))
    }

    /// Atomically updates traffic weights across revisions of a service.
    fn set_service_traffic<'a>(
        &'a self,
        _tenant: &'a str,
        _service_id: &'a str,
        _targets: &'a [crate::TrafficTarget],
        _now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<crate::ServiceRecord, ControlError>> {
        Box::pin(std::future::ready(Err(ControlError::Store(
            StoreError::Backend("durable service store not supported by this backend".into()),
        ))))
    }

    /// Atomically promotes a new immutable revision with weighted/canary traffic cutover.
    #[allow(clippy::too_many_arguments)]
    fn promote_service_revision_with_traffic<'a>(
        &'a self,
        _caller_tenant: &'a mabox_core::fsm::TenantScope,
        _service_defaults: &'a crate::ServiceRecord,
        _revision: &'a crate::ServiceRevision,
        _canary_percent: Option<u8>,
        _replace_domains: bool,
        _now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<(crate::ServiceRecord, crate::ServiceRevision), ControlError>> {
        Box::pin(std::future::ready(Err(ControlError::Store(
            StoreError::Backend("durable service store not supported by this backend".into()),
        ))))
    }

    /// Pre-flight validates that every requested domain is available for `(tenant, service_id)`.
    fn validate_service_domains_available<'a>(
        &'a self,
        _tenant: &'a str,
        _service_id: &'a str,
        _domains: &'a [String],
    ) -> RepoFuture<'a, Result<(), ControlError>> {
        Box::pin(std::future::ready(Ok(())))
    }

    /// Upserts one managed service replica and bumps the service's `route_version`.
    fn upsert_service_replica<'a>(
        &'a self,
        _replica: &'a crate::ServiceReplica,
        _now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<crate::ServiceReplica, ControlError>> {
        Box::pin(std::future::ready(Err(ControlError::Store(
            StoreError::Backend("durable service store not supported by this backend".into()),
        ))))
    }

    /// Updates one replica's health/node/isolation in the durable service store.
    #[allow(clippy::too_many_arguments)]
    fn update_service_replica_health<'a>(
        &'a self,
        _tenant: &'a str,
        _sandbox_id: &'a str,
        _health_state: crate::ReplicaHealthState,
        _node_id: Option<&'a str>,
        _isolation_class: Option<crate::IsolationClass>,
        _now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<Option<crate::ServiceReplica>, ControlError>> {
        Box::pin(std::future::ready(Ok(None)))
    }

    /// Records live (non-parked) activity for a managed replica.
    fn record_service_replica_activity<'a>(
        &'a self,
        _tenant: &'a str,
        _sandbox_id: &'a str,
        _active_non_parked: u64,
        _waking: u64,
        _now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<bool, ControlError>> {
        Box::pin(std::future::ready(Ok(false)))
    }

    /// Removes one managed replica and bumps its service's `route_version`.
    fn remove_service_replica<'a>(
        &'a self,
        _tenant: &'a str,
        _sandbox_id: &'a str,
        _now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<Option<crate::ServiceReplica>, ControlError>> {
        Box::pin(std::future::ready(Ok(None)))
    }

    /// Resolves a public `Host` header into a versioned [`crate::ServiceRouteSnapshot`].
    fn resolve_service_route<'a>(
        &'a self,
        _raw_host: &'a str,
    ) -> RepoFuture<'a, Result<Option<crate::ServiceRouteSnapshot>, ControlError>> {
        Box::pin(std::future::ready(Ok(None)))
    }
}

// ---------------------------------------------------------------------------
// 1. Cloud PostgreSQL implementation (`NormalizedPostgresStore`)
// ---------------------------------------------------------------------------

impl ControlRepository for NormalizedPostgresStore {
    fn backend_name(&self) -> &'static str {
        "postgres-normalized"
    }

    fn postgres_notify_config(&self) -> Option<(String, String)> {
        Some((self.dsn().to_owned(), self.replica_origin().to_owned()))
    }

    fn check_ready(&self) -> RepoFuture<'_, Result<(), StoreError>> {
        Box::pin(self.check_ready_async())
    }

    fn load_state(&self) -> RepoFuture<'_, Result<ControlState, StoreError>> {
        Box::pin(self.load_async())
    }

    fn get_public_sandbox<'a>(
        &'a self,
        key: &'a SandboxKey,
    ) -> RepoFuture<'a, Result<SandboxRecord, ControlError>> {
        Box::pin(self.get_public_sandbox_async(key))
    }

    fn get_operation<'a>(
        &'a self,
        op_id: &'a str,
    ) -> RepoFuture<'a, Result<OperationLookup, ControlError>> {
        Box::pin(async move {
            self.get_operation_async(op_id)
                .await
                .map_err(ControlError::Store)
        })
    }

    fn audit_events(&self) -> RepoFuture<'_, Result<Vec<AuditEvent>, StoreError>> {
        Box::pin(self.audit_events_async())
    }

    fn set_audit_sink(&self, sink: Option<std::sync::Arc<dyn crate::AuditStore>>) {
        Self::set_audit_sink(self, sink);
    }

    fn lookup_idempotency_sandbox<'a>(
        &'a self,
        tenant: &'a str,
        idempotency_key: &'a str,
    ) -> RepoFuture<'a, Result<Option<String>, StoreError>> {
        Box::pin(self.lookup_idempotency_sandbox_async(tenant, idempotency_key))
    }

    fn autopause_due_records(
        &self,
        now_unix_ms: u64,
    ) -> RepoFuture<'_, Result<Vec<SandboxRecord>, ControlError>> {
        Box::pin(self.autopause_due_records_async(now_unix_ms))
    }

    fn active_sandbox_count<'a>(
        &'a self,
        tenant: &'a str,
    ) -> RepoFuture<'a, Result<u64, StoreError>> {
        Box::pin(self.active_sandbox_count_async(tenant))
    }

    fn pending_dispatches<'a>(
        &'a self,
        node: &'a NodeId,
    ) -> RepoFuture<'a, Result<PendingNodeDispatches, ControlError>> {
        Box::pin(self.pending_dispatches_async(node))
    }

    fn create_with_policy<'a>(
        &'a self,
        request: &'a CreateRequest,
        policy: &'a SandboxPolicy,
    ) -> RepoFuture<'a, Result<OperationRef, ControlError>> {
        Box::pin(self.create_with_policy_async(request, policy))
    }

    fn heartbeat<'a>(
        &'a self,
        node: &'a NodeId,
        capacity_cpu: u32,
        capacity_memory_mib: u64,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<(), ControlError>> {
        Box::pin(self.heartbeat_async(node, capacity_cpu, capacity_memory_mib, now_unix_ms))
    }

    fn assign_node<'a>(
        &'a self,
        key: &'a SandboxKey,
        node: &'a NodeId,
        expected_revision: u64,
        idempotency_key: &'a IdempotencyKey,
    ) -> RepoFuture<'a, Result<NodeCommand, ControlError>> {
        Box::pin(self.assign_node_async(key, node, expected_revision, idempotency_key))
    }

    fn restore<'a>(
        &'a self,
        key: &'a SandboxKey,
        node: &'a NodeId,
        expected_revision: u64,
        idempotency_key: &'a IdempotencyKey,
    ) -> RepoFuture<'a, Result<NodeCommand, ControlError>> {
        Box::pin(self.restore_async(key, node, expected_revision, idempotency_key))
    }

    fn request_node_command<'a>(
        &'a self,
        key: &'a SandboxKey,
        expected_revision: u64,
        idempotency_key: &'a IdempotencyKey,
        kind: OperationKind,
        desired: DesiredState,
        command_kind: &'a NodeCommandKind,
    ) -> RepoFuture<'a, Result<OperationRef, ControlError>> {
        Box::pin(self.request_node_command_async(
            key,
            expected_revision,
            idempotency_key,
            kind,
            desired,
            command_kind,
        ))
    }

    fn apply_node_event<'a>(
        &'a self,
        key: &'a SandboxKey,
        event: &'a NodeEvent,
    ) -> RepoFuture<'a, Result<SandboxRecord, ControlError>> {
        Box::pin(self.apply_node_event_async(key, event))
    }

    fn exec<'a>(
        &'a self,
        key: &'a SandboxKey,
        expected_revision: u64,
        idempotency_key: &'a IdempotencyKey,
        request: &'a ExecRequest,
    ) -> RepoFuture<'a, Result<ExecOperationRef, ControlError>> {
        Box::pin(self.exec_async(key, expected_revision, idempotency_key, request))
    }

    fn apply_node_exec_result<'a>(
        &'a self,
        key: &'a SandboxKey,
        result: &'a NodeExecResult,
    ) -> RepoFuture<'a, Result<ExecRecord, ControlError>> {
        Box::pin(self.apply_node_exec_result_async(key, result))
    }

    fn fork<'a>(
        &'a self,
        source: &'a SandboxKey,
        child: &'a SandboxKey,
        idempotency_key: &'a IdempotencyKey,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<OperationRef, ControlError>> {
        Box::pin(self.fork_async(source, child, idempotency_key, now_unix_ms))
    }

    fn renew_lease<'a>(
        &'a self,
        key: &'a SandboxKey,
        expected_revision: u64,
        extension_ms: u64,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<SandboxRecord, ControlError>> {
        Box::pin(self.renew_lease_async(key, expected_revision, extension_ms, now_unix_ms))
    }

    fn update_sandbox_network_policy<'a>(
        &'a self,
        key: &'a SandboxKey,
        network: &'a crate::NetworkPolicy,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<SandboxRecord, ControlError>> {
        Box::pin(self.update_sandbox_network_policy_async(key, network, now_unix_ms))
    }

    fn record_audit<'a>(
        &'a self,
        tenant: &'a str,
        sandbox: &'a str,
        action: &'a str,
        actor: &'a str,
        at_unix_ms: u64,
        operation_id: Option<&'a str>,
        details: &'a Value,
    ) -> RepoFuture<'a, Result<AuditEvent, ControlError>> {
        Box::pin(self.record_audit_async(
            tenant,
            sandbox,
            action,
            actor,
            at_unix_ms,
            operation_id,
            details,
        ))
    }

    fn reconcile_node_restart<'a>(
        &'a self,
        node: &'a NodeId,
    ) -> RepoFuture<'a, Result<u64, ControlError>> {
        Box::pin(self.reconcile_node_restart_async(node))
    }

    fn reconcile_node_reattach<'a>(
        &'a self,
        node: &'a NodeId,
        reattached: &'a [crate::ReattachedSandbox],
        at_unix_ms: u64,
    ) -> RepoFuture<'a, Result<crate::ReattachReconciliationReport, ControlError>> {
        Box::pin(self.reconcile_node_reattach_async(node, reattached, at_unix_ms))
    }

    fn reconcile_node_restart_preserving<'a>(
        &'a self,
        node: &'a NodeId,
        preserved_sandboxes: &'a HashSet<String>,
    ) -> RepoFuture<'a, Result<NodeRestartReconcileReport, ControlError>> {
        Box::pin(self.reconcile_node_restart_preserving_async(node, preserved_sandboxes))
    }

    fn list_sandboxes_page<'a>(
        &'a self,
        filter: &'a SandboxListFilter,
    ) -> RepoFuture<'a, Result<SandboxListPage, ControlError>> {
        Box::pin(self.list_sandboxes_page_async(filter))
    }

    fn list_operations_page<'a>(
        &'a self,
        filter: &'a OperationListFilter,
    ) -> RepoFuture<'a, Result<OperationListPage, ControlError>> {
        Box::pin(self.list_operations_page_async(filter))
    }

    fn reconcile_autopause(
        &self,
        now_unix_ms: u64,
    ) -> RepoFuture<'_, Result<Vec<OperationRef>, ControlError>> {
        Box::pin(self.reconcile_autopause_async(now_unix_ms))
    }

    fn reconcile_expired_leases(
        &self,
        now_unix_ms: u64,
    ) -> RepoFuture<'_, Result<Vec<OperationRef>, ControlError>> {
        Box::pin(self.reconcile_expired_leases_async(now_unix_ms))
    }

    fn execute_defrag_step<'a>(
        &'a self,
        config: &'a DefragConfig,
        dry_run: bool,
    ) -> RepoFuture<'a, Result<DefragExecutionReport, ControlError>> {
        Box::pin(self.execute_defrag_step_async(config, dry_run))
    }

    fn prune_history(
        &self,
        audit_before_unix_ms: Option<u64>,
        ops_before_unix_ms: Option<u64>,
        max_rows: u64,
    ) -> RepoFuture<'_, Result<PruneStats, StoreError>> {
        Box::pin(self.prune_history_async(audit_before_unix_ms, ops_before_unix_ms, max_rows))
    }

    fn heartbeat_with_metrics<'a>(
        &'a self,
        node: &'a NodeId,
        metrics: NodeHeartbeatMetrics,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<(), ControlError>> {
        Box::pin(self.heartbeat_with_metrics_async(node, metrics, now_unix_ms))
    }

    fn execute_rebalance_step<'a>(
        &'a self,
        config: &'a RebalanceConfig,
        dry_run: bool,
    ) -> RepoFuture<'a, Result<RebalanceExecutionReport, ControlError>> {
        Box::pin(self.execute_rebalance_step_async(config, dry_run))
    }

    fn queue_pending_assignment<'a>(
        &'a self,
        key: &'a SandboxKey,
        expected_revision: u64,
    ) -> RepoFuture<'a, Result<u64, ControlError>> {
        Box::pin(self.queue_pending_assignment_async(key, expected_revision))
    }

    fn claim_pending_assignments(
        &self,
        strategy: SchedulerStrategy,
        now_unix_ms: u64,
        max_heartbeat_age_ms: u64,
    ) -> RepoFuture<'_, Result<Vec<(NodeId, NodeCommand)>, ControlError>> {
        Box::pin(self.claim_pending_assignments_async(strategy, now_unix_ms, max_heartbeat_age_ms))
    }

    fn try_acquire_autoscaler_lease<'a>(
        &'a self,
        holder: &'a str,
        now_unix_ms: u64,
        lease_ttl_ms: u64,
    ) -> RepoFuture<'a, Result<Option<BTreeMap<String, u64>>, ControlError>> {
        Box::pin(self.try_acquire_autoscaler_lease_async(holder, now_unix_ms, lease_ttl_ms))
    }

    fn commit_autoscaler_state<'a>(
        &'a self,
        holder: &'a str,
        idle_since_ms: &'a BTreeMap<String, u64>,
        release_lease: bool,
    ) -> RepoFuture<'a, Result<(), ControlError>> {
        Box::pin(self.commit_autoscaler_state_async(holder, idle_since_ms, release_lease))
    }

    fn find_sandbox_by_id<'a>(
        &'a self,
        sandbox_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<PersistedSandbox>, StoreError>> {
        Box::pin(self.find_sandbox_by_id_async(sandbox_id))
    }

    fn node_capacities(&self) -> RepoFuture<'_, Result<Vec<crate::NodeCapacityView>, StoreError>> {
        Box::pin(self.node_capacities_async())
    }

    fn list_nodes(&self) -> RepoFuture<'_, Result<Vec<crate::PersistedNode>, StoreError>> {
        Box::pin(self.list_nodes_async())
    }

    fn get_node<'a>(
        &'a self,
        node_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<crate::PersistedNode>, StoreError>> {
        Box::pin(self.get_node_async(node_id))
    }

    fn tenant_allocated_disk_mib<'a>(
        &'a self,
        tenant: &'a str,
    ) -> RepoFuture<'a, Result<u64, StoreError>> {
        Box::pin(self.tenant_allocated_disk_mib_async(tenant))
    }

    fn active_anti_affinity_peers<'a>(
        &'a self,
        tenant: &'a str,
        anti_affinity_key: &'a str,
        exclude_sandbox: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<mabox_core::fsm::postgres_ha::PlacedPeer>, StoreError>> {
        Box::pin(self.active_anti_affinity_peers_async(tenant, anti_affinity_key, exclude_sandbox))
    }

    fn upsert_edge<'a>(
        &'a self,
        edge: &'a PersistedEdge,
    ) -> RepoFuture<'a, Result<(), StoreError>> {
        Box::pin(self.upsert_edge_async(edge))
    }

    fn delete_edge<'a>(&'a self, edge_id: &'a str) -> RepoFuture<'a, Result<bool, StoreError>> {
        Box::pin(self.delete_edge_async(edge_id))
    }

    fn list_healthy_edges<'a>(
        &'a self,
        pool: Option<&'a str>,
        min_heartbeat_unix_ms: u64,
    ) -> RepoFuture<'a, Result<Option<Vec<PersistedEdge>>, StoreError>> {
        Box::pin(async move {
            self.list_healthy_edges_async(pool, min_heartbeat_unix_ms)
                .await
                .map(Some)
        })
    }

    fn fork_with_policy<'a>(
        &'a self,
        source: &'a SandboxKey,
        child: &'a SandboxKey,
        idempotency_key: &'a IdempotencyKey,
        now_unix_ms: u64,
        policy_override: Option<&'a SandboxPolicy>,
    ) -> RepoFuture<'a, Result<OperationRef, ControlError>> {
        Box::pin(self.fork_with_policy_async(
            source,
            child,
            idempotency_key,
            now_unix_ms,
            policy_override,
        ))
    }

    fn upsert_template<'a>(
        &'a self,
        record: &'a TemplateRecord,
    ) -> RepoFuture<'a, Result<TemplateRecord, ControlError>> {
        Box::pin(self.upsert_template_async(record))
    }

    fn get_template<'a>(
        &'a self,
        tenant: &'a str,
        id_or_alias: &'a str,
    ) -> RepoFuture<'a, Result<Option<TemplateRecord>, ControlError>> {
        Box::pin(self.get_template_async(tenant, id_or_alias))
    }

    fn list_templates<'a>(
        &'a self,
        tenant: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<TemplateRecord>, ControlError>> {
        Box::pin(self.list_templates_async(tenant))
    }

    fn delete_template<'a>(
        &'a self,
        tenant: &'a str,
        id_or_alias: &'a str,
    ) -> RepoFuture<'a, Result<Option<TemplateRecord>, ControlError>> {
        Box::pin(self.delete_template_async(tenant, id_or_alias))
    }

    fn claim_pending_template_builds<'a>(
        &'a self,
        node_id: &'a str,
        pool: &'a str,
        max_claims: usize,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<Vec<NodeTemplateBuildDispatch>, ControlError>> {
        Box::pin(self.claim_pending_template_builds_async(node_id, pool, max_claims, now_unix_ms))
    }

    fn apply_template_build_event<'a>(
        &'a self,
        event: &'a TemplateBuildEvent,
    ) -> RepoFuture<'a, Result<TemplateRecord, ControlError>> {
        Box::pin(self.apply_template_build_event_async(event))
    }

    fn create_template_build<'a>(
        &'a self,
        input: &'a CreateTemplateBuildInput,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<(TemplateRecord, TemplateBuildRecord), ControlError>> {
        Box::pin(self.create_template_build_async(input, now_unix_ms))
    }

    fn start_template_build<'a>(
        &'a self,
        tenant: &'a str,
        template_id: &'a str,
        build_id: &'a str,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<(TemplateRecord, TemplateBuildRecord), ControlError>> {
        Box::pin(self.start_template_build_async(tenant, template_id, build_id, now_unix_ms))
    }

    fn cancel_template_build<'a>(
        &'a self,
        tenant: &'a str,
        template_id: &'a str,
        build_id: &'a str,
        reason: Option<&'a str>,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<(TemplateRecord, TemplateBuildRecord), ControlError>> {
        Box::pin(self.cancel_template_build_async(
            tenant,
            template_id,
            build_id,
            reason,
            now_unix_ms,
        ))
    }

    fn reap_expired_template_builds(
        &self,
        now_unix_ms: u64,
    ) -> RepoFuture<'_, Result<Vec<TemplateBuildRecord>, ControlError>> {
        Box::pin(self.reap_expired_template_builds_async(now_unix_ms))
    }

    fn restore_checkpoint<'a>(
        &'a self,
        key: &'a SandboxKey,
        node: &'a NodeId,
        expected_revision: u64,
        idempotency_key: &'a IdempotencyKey,
        checkpoint_id: Option<&'a str>,
    ) -> RepoFuture<'a, Result<NodeCommand, ControlError>> {
        Box::pin(self.restore_checkpoint_async(
            key,
            node,
            expected_revision,
            idempotency_key,
            checkpoint_id,
        ))
    }

    fn restore_checkpoint_with_options<'a>(
        &'a self,
        key: &'a SandboxKey,
        node: &'a NodeId,
        expected_revision: u64,
        idempotency_key: &'a IdempotencyKey,
        checkpoint_id: Option<&'a str>,
        options: &'a crate::RestoreOptions,
    ) -> RepoFuture<'a, Result<NodeCommand, ControlError>> {
        Box::pin(self.restore_checkpoint_with_options_async(
            key,
            node,
            expected_revision,
            idempotency_key,
            checkpoint_id,
            options,
        ))
    }

    fn fork_from_checkpoint<'a>(
        &'a self,
        source: &'a SandboxKey,
        child: &'a SandboxKey,
        idempotency_key: &'a IdempotencyKey,
        now_unix_ms: u64,
        policy_override: Option<&'a SandboxPolicy>,
        checkpoint_id: Option<&'a str>,
    ) -> RepoFuture<'a, Result<OperationRef, ControlError>> {
        Box::pin(self.fork_from_checkpoint_async(
            source,
            child,
            idempotency_key,
            now_unix_ms,
            policy_override,
            checkpoint_id,
        ))
    }

    fn fork_from_checkpoint_with_options<'a>(
        &'a self,
        source: &'a SandboxKey,
        child: &'a SandboxKey,
        idempotency_key: &'a IdempotencyKey,
        now_unix_ms: u64,
        policy_override: Option<&'a SandboxPolicy>,
        checkpoint_id: Option<&'a str>,
        options: &'a crate::RestoreOptions,
    ) -> RepoFuture<'a, Result<OperationRef, ControlError>> {
        Box::pin(self.fork_from_checkpoint_with_options_async(
            source,
            child,
            idempotency_key,
            now_unix_ms,
            policy_override,
            checkpoint_id,
            options,
        ))
    }

    fn upsert_checkpoint<'a>(
        &'a self,
        record: &'a CheckpointRecord,
    ) -> RepoFuture<'a, Result<CheckpointRecord, ControlError>> {
        Box::pin(self.upsert_checkpoint_async(record))
    }

    fn get_checkpoint<'a>(
        &'a self,
        tenant: &'a str,
        sandbox: &'a str,
        checkpoint_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<CheckpointRecord>, ControlError>> {
        Box::pin(self.get_checkpoint_async(tenant, sandbox, checkpoint_id))
    }

    fn list_checkpoints<'a>(
        &'a self,
        tenant: Option<&'a str>,
        sandbox: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<CheckpointRecord>, ControlError>> {
        Box::pin(self.list_checkpoints_async(tenant, sandbox))
    }

    fn request_delete_checkpoint<'a>(
        &'a self,
        tenant: &'a str,
        sandbox: &'a str,
        checkpoint_id: &'a str,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<CheckpointRecord, ControlError>> {
        Box::pin(self.request_delete_checkpoint_async(tenant, sandbox, checkpoint_id, now_unix_ms))
    }

    fn pending_checkpoint_deletes<'a>(
        &'a self,
        pool: &'a str,
        max_items: usize,
    ) -> RepoFuture<'a, Result<Vec<NodeCheckpointDeleteDispatch>, ControlError>> {
        Box::pin(self.pending_checkpoint_deletes_async(pool, max_items))
    }

    fn apply_checkpoint_delete_event<'a>(
        &'a self,
        event: &'a CheckpointDeleteEvent,
    ) -> RepoFuture<'a, Result<Option<CheckpointRecord>, ControlError>> {
        Box::pin(self.apply_checkpoint_delete_event_async(event))
    }

    fn apply_checkpoint_durability_event<'a>(
        &'a self,
        event: &'a crate::CheckpointDurabilityEvent,
    ) -> RepoFuture<'a, Result<Option<CheckpointRecord>, ControlError>> {
        Box::pin(self.apply_checkpoint_durability_event_async(event))
    }

    fn create_api_key<'a>(
        &'a self,
        record: &'a ApiKeyRecord,
    ) -> RepoFuture<'a, Result<ApiKeyRecord, ControlError>> {
        Box::pin(self.create_api_key_async(record))
    }

    fn get_api_key<'a>(
        &'a self,
        key_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<ApiKeyRecord>, ControlError>> {
        Box::pin(self.get_api_key_async(key_id))
    }

    fn list_api_keys<'a>(
        &'a self,
        tenant: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<ApiKeyRecord>, ControlError>> {
        Box::pin(self.list_api_keys_async(tenant))
    }

    fn revoke_api_key<'a>(
        &'a self,
        key_id: &'a str,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<Option<ApiKeyRecord>, ControlError>> {
        Box::pin(self.revoke_api_key_async(key_id, now_unix_ms))
    }

    fn set_node_lifecycle_state<'a>(
        &'a self,
        node: &'a NodeId,
        state: crate::NodeLifecycleState,
        reason: Option<String>,
        deadline_unix_ms: Option<u64>,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<crate::NodeCapacityView, ControlError>> {
        Box::pin(self.set_node_lifecycle_state_async(
            node,
            state,
            reason,
            deadline_unix_ms,
            now_unix_ms,
        ))
    }

    fn apply_emergency_checkpoint<'a>(
        &'a self,
        report: &'a crate::EmergencyCheckpointReport,
    ) -> RepoFuture<'a, Result<SandboxRecord, ControlError>> {
        Box::pin(self.apply_emergency_checkpoint_async(report))
    }

    fn register_release<'a>(
        &'a self,
        manifest: &'a crate::ReleaseManifest,
    ) -> RepoFuture<'a, Result<crate::ReleaseManifest, ControlError>> {
        Box::pin(self.register_release_async(manifest))
    }

    fn get_release<'a>(
        &'a self,
        release_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<crate::ReleaseManifest>, ControlError>> {
        Box::pin(self.get_release_async(release_id))
    }

    fn list_releases(&self) -> RepoFuture<'_, Result<Vec<crate::ReleaseManifest>, ControlError>> {
        Box::pin(self.list_releases_async())
    }

    fn create_rollout<'a>(
        &'a self,
        rollout: &'a crate::RolloutRecord,
    ) -> RepoFuture<'a, Result<crate::RolloutRecord, ControlError>> {
        Box::pin(self.create_rollout_async(rollout))
    }

    fn get_rollout<'a>(
        &'a self,
        rollout_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<crate::RolloutRecord>, ControlError>> {
        Box::pin(self.get_rollout_async(rollout_id))
    }

    fn list_rollouts<'a>(
        &'a self,
        pool: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<crate::RolloutRecord>, ControlError>> {
        Box::pin(self.list_rollouts_async(pool))
    }

    fn update_rollout<'a>(
        &'a self,
        rollout: &'a crate::RolloutRecord,
    ) -> RepoFuture<'a, Result<crate::RolloutRecord, ControlError>> {
        Box::pin(self.update_rollout_async(rollout))
    }

    fn create_exchange<'a>(
        &'a self,
        request: &'a crate::CreateExchangeRequest,
    ) -> RepoFuture<'a, Result<crate::ExchangeRecord, ControlError>> {
        Box::pin(self.create_exchange_async(request))
    }

    fn get_exchange<'a>(
        &'a self,
        tenant: &'a str,
        exchange_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<crate::ExchangeRecord>, ControlError>> {
        Box::pin(self.get_exchange_async(tenant, exchange_id))
    }

    fn list_exchanges<'a>(
        &'a self,
        tenant: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<crate::ExchangeRecord>, ControlError>> {
        Box::pin(self.list_exchanges_async(tenant))
    }

    fn seal_exchange_pack<'a>(
        &'a self,
        request: &'a crate::SealPackRequest,
    ) -> RepoFuture<'a, Result<crate::ExchangeRecord, ControlError>> {
        Box::pin(self.seal_exchange_pack_async(request))
    }

    fn commit_exchange_barrier<'a>(
        &'a self,
        request: &'a crate::CommitBarrierRequest,
    ) -> RepoFuture<'a, Result<crate::ExchangeRecord, ControlError>> {
        Box::pin(self.commit_exchange_barrier_async(request))
    }

    fn list_exchange_ranges<'a>(
        &'a self,
        query: &'a crate::ExchangeRangeQuery,
    ) -> RepoFuture<'a, Result<crate::ExchangeRangesResponse, ControlError>> {
        Box::pin(self.list_exchange_ranges_async(query))
    }

    fn drop_exchange<'a>(
        &'a self,
        tenant: &'a str,
        exchange_id: &'a str,
        _now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<Option<crate::ExchangeRecord>, ControlError>> {
        Box::pin(self.drop_exchange_async(tenant, exchange_id))
    }

    fn create_private_network<'a>(
        &'a self,
        request: &'a crate::CreatePrivateNetworkRequest,
    ) -> RepoFuture<'a, Result<crate::PrivateNetworkRecord, ControlError>> {
        Box::pin(self.create_private_network_async(request))
    }

    fn get_private_network<'a>(
        &'a self,
        tenant: &'a str,
        network_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<crate::PrivateNetworkRecord>, ControlError>> {
        Box::pin(self.get_private_network_async(tenant, network_id))
    }

    fn list_private_networks<'a>(
        &'a self,
        tenant: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<crate::PrivateNetworkRecord>, ControlError>> {
        Box::pin(self.list_private_networks_async(tenant))
    }

    fn delete_private_network<'a>(
        &'a self,
        tenant: &'a str,
        network_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<crate::PrivateNetworkRecord>, ControlError>> {
        Box::pin(self.delete_private_network_async(tenant, network_id))
    }

    fn clone_private_network<'a>(
        &'a self,
        request: &'a crate::ClonePrivateNetworkRequest,
    ) -> RepoFuture<'a, Result<crate::PrivateNetworkRecord, ControlError>> {
        Box::pin(self.clone_private_network_async(request))
    }

    fn list_private_network_endpoints<'a>(
        &'a self,
        tenant: &'a str,
        network_id: &'a str,
    ) -> RepoFuture<'a, Result<Vec<crate::PrivateNetworkEndpoint>, ControlError>> {
        Box::pin(self.list_private_network_endpoints_async(tenant, network_id))
    }

    fn node_private_network_syncs<'a>(
        &'a self,
        node_id: &'a str,
    ) -> RepoFuture<'a, Result<Vec<crate::NodePrivateNetworkSync>, ControlError>> {
        Box::pin(self.node_private_network_syncs_async(node_id))
    }

    fn create_volume<'a>(
        &'a self,
        request: &'a crate::CreateVolumeRequest,
    ) -> RepoFuture<'a, Result<crate::VolumeRecord, ControlError>> {
        Box::pin(self.create_volume_async(request))
    }

    fn get_volume<'a>(
        &'a self,
        tenant: &'a str,
        volume_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<crate::VolumeRecord>, ControlError>> {
        Box::pin(self.get_volume_async(tenant, volume_id))
    }

    fn list_volumes<'a>(
        &'a self,
        tenant: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<crate::VolumeRecord>, ControlError>> {
        Box::pin(self.list_volumes_async(tenant))
    }

    fn delete_volume<'a>(
        &'a self,
        tenant: &'a str,
        volume_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<crate::VolumeRecord>, ControlError>> {
        Box::pin(self.delete_volume_async(tenant, volume_id))
    }

    fn attach_volume<'a>(
        &'a self,
        request: &'a crate::AttachVolumeRequest,
    ) -> RepoFuture<'a, Result<crate::VolumeRecord, ControlError>> {
        Box::pin(self.attach_volume_async(request))
    }

    fn detach_volume<'a>(
        &'a self,
        request: &'a crate::DetachVolumeRequest,
    ) -> RepoFuture<'a, Result<crate::VolumeRecord, ControlError>> {
        Box::pin(self.detach_volume_async(request))
    }

    fn fence_volume<'a>(
        &'a self,
        request: &'a crate::FenceVolumeRequest,
    ) -> RepoFuture<'a, Result<crate::VolumeRecord, ControlError>> {
        Box::pin(self.fence_volume_async(request))
    }

    fn fork_volume<'a>(
        &'a self,
        request: &'a crate::ForkVolumeRequest,
    ) -> RepoFuture<'a, Result<crate::VolumeRecord, ControlError>> {
        Box::pin(self.fork_volume_async(request))
    }

    fn detach_sandbox_volumes<'a>(
        &'a self,
        tenant: &'a str,
        sandbox_id: &'a str,
        node_id: Option<&'a str>,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<usize, ControlError>> {
        Box::pin(self.detach_sandbox_volumes_async(tenant, sandbox_id, node_id, now_unix_ms))
    }

    fn list_healthy_cache_nodes<'a>(
        &'a self,
        pool: &'a str,
        requester_az: Option<&'a str>,
        exclude_node_id: Option<&'a str>,
        now_unix_ms: u64,
        max_heartbeat_age_ms: u64,
    ) -> RepoFuture<'a, Result<Vec<crate::CacheNodeInfo>, StoreError>> {
        Box::pin(self.list_healthy_cache_nodes_async(
            pool,
            requester_az,
            exclude_node_id,
            now_unix_ms,
            max_heartbeat_age_ms,
        ))
    }

    fn has_durable_service_store(&self) -> bool {
        true
    }

    fn load_service_store_state(
        &self,
    ) -> RepoFuture<'_, Result<crate::ServiceStoreState, StoreError>> {
        Box::pin(self.load_service_store_state_async())
    }

    fn next_service_replica_seq(&self) -> RepoFuture<'_, Result<u64, StoreError>> {
        Box::pin(self.next_service_replica_seq_async())
    }

    fn upsert_service<'a>(
        &'a self,
        service: &'a crate::ServiceRecord,
        initial_revision: Option<&'a crate::ServiceRevision>,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<(crate::ServiceRecord, Option<crate::ServiceRevision>), ControlError>>
    {
        Box::pin(self.upsert_service_async(service, initial_revision, now_unix_ms))
    }

    fn get_service<'a>(
        &'a self,
        tenant: &'a str,
        service_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<crate::ServiceRecord>, ControlError>> {
        Box::pin(self.get_service_async(tenant, service_id))
    }

    fn list_services<'a>(
        &'a self,
        tenant: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<crate::ServiceRecord>, ControlError>> {
        Box::pin(self.list_services_async(tenant))
    }

    fn list_service_revisions<'a>(
        &'a self,
        tenant: &'a str,
        service_id: &'a str,
    ) -> RepoFuture<'a, Result<Vec<crate::ServiceRevision>, ControlError>> {
        Box::pin(self.list_service_revisions_async(tenant, service_id))
    }

    fn list_service_replicas<'a>(
        &'a self,
        tenant: &'a str,
        service_id: &'a str,
    ) -> RepoFuture<'a, Result<Vec<crate::ServiceReplica>, ControlError>> {
        Box::pin(self.list_service_replicas_async(tenant, service_id))
    }

    fn delete_service<'a>(
        &'a self,
        tenant: &'a str,
        service_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<crate::ServiceRecord>, ControlError>> {
        Box::pin(self.delete_service_async(tenant, service_id))
    }

    fn publish_service_revision<'a>(
        &'a self,
        revision: &'a crate::ServiceRevision,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<crate::ServiceRevision, ControlError>> {
        Box::pin(self.publish_service_revision_async(revision, now_unix_ms))
    }

    fn set_service_traffic<'a>(
        &'a self,
        tenant: &'a str,
        service_id: &'a str,
        targets: &'a [crate::TrafficTarget],
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<crate::ServiceRecord, ControlError>> {
        Box::pin(self.set_service_traffic_async(tenant, service_id, targets, now_unix_ms))
    }

    fn promote_service_revision_with_traffic<'a>(
        &'a self,
        caller_tenant: &'a mabox_core::fsm::TenantScope,
        service_defaults: &'a crate::ServiceRecord,
        revision: &'a crate::ServiceRevision,
        canary_percent: Option<u8>,
        replace_domains: bool,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<(crate::ServiceRecord, crate::ServiceRevision), ControlError>> {
        Box::pin(self.promote_service_revision_with_traffic_async(
            caller_tenant,
            service_defaults,
            revision,
            canary_percent,
            replace_domains,
            now_unix_ms,
        ))
    }

    fn validate_service_domains_available<'a>(
        &'a self,
        tenant: &'a str,
        service_id: &'a str,
        domains: &'a [String],
    ) -> RepoFuture<'a, Result<(), ControlError>> {
        Box::pin(self.validate_service_domains_available_async(tenant, service_id, domains))
    }

    fn upsert_service_replica<'a>(
        &'a self,
        replica: &'a crate::ServiceReplica,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<crate::ServiceReplica, ControlError>> {
        Box::pin(self.upsert_service_replica_async(replica, now_unix_ms))
    }

    fn update_service_replica_health<'a>(
        &'a self,
        tenant: &'a str,
        sandbox_id: &'a str,
        health_state: crate::ReplicaHealthState,
        node_id: Option<&'a str>,
        isolation_class: Option<crate::IsolationClass>,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<Option<crate::ServiceReplica>, ControlError>> {
        Box::pin(self.update_service_replica_health_async(
            tenant,
            sandbox_id,
            health_state,
            node_id,
            isolation_class,
            now_unix_ms,
        ))
    }

    fn record_service_replica_activity<'a>(
        &'a self,
        tenant: &'a str,
        sandbox_id: &'a str,
        active_non_parked: u64,
        waking: u64,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<bool, ControlError>> {
        Box::pin(self.record_service_replica_activity_async(
            tenant,
            sandbox_id,
            active_non_parked,
            waking,
            now_unix_ms,
        ))
    }

    fn remove_service_replica<'a>(
        &'a self,
        tenant: &'a str,
        sandbox_id: &'a str,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<Option<crate::ServiceReplica>, ControlError>> {
        Box::pin(self.remove_service_replica_async(tenant, sandbox_id, now_unix_ms))
    }

    fn resolve_service_route<'a>(
        &'a self,
        raw_host: &'a str,
    ) -> RepoFuture<'a, Result<Option<crate::ServiceRouteSnapshot>, ControlError>> {
        Box::pin(self.resolve_service_route_async(raw_host))
    }
}

// ---------------------------------------------------------------------------
// 2. Embedded lock-free helpers shared by `LsmStore` and `SqliteStore`
// ---------------------------------------------------------------------------

async fn run_embedded_write<T, F>(buffered: bool, op: F) -> Result<T, ControlError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, ControlError> + Send + 'static,
{
    if buffered || tokio::runtime::Handle::try_current().is_err() {
        op()
    } else {
        tokio::task::spawn_blocking(op).await.map_err(|error| {
            ControlError::Store(StoreError::Backend(format!(
                "embedded store write task failed: {error}"
            )))
        })?
    }
}

async fn run_embedded_store_write<T, F>(buffered: bool, op: F) -> Result<T, StoreError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, StoreError> + Send + 'static,
{
    if buffered || tokio::runtime::Handle::try_current().is_err() {
        op()
    } else {
        tokio::task::spawn_blocking(op).await.map_err(|error| {
            StoreError::Backend(format!("embedded store write task failed: {error}"))
        })?
    }
}

impl ControlRepository for LsmStore {
    fn backend_name(&self) -> &'static str {
        "lsm"
    }

    fn check_ready(&self) -> RepoFuture<'_, Result<(), StoreError>> {
        let result = ControlStore::check_ready(self);
        Box::pin(std::future::ready(result))
    }

    fn load_state(&self) -> RepoFuture<'_, Result<ControlState, StoreError>> {
        let result = self.load_state();
        Box::pin(std::future::ready(result))
    }

    fn get_public_sandbox<'a>(
        &'a self,
        key: &'a SandboxKey,
    ) -> RepoFuture<'a, Result<SandboxRecord, ControlError>> {
        let result = self.get_public_sandbox(key);
        Box::pin(std::future::ready(result))
    }

    fn get_operation<'a>(
        &'a self,
        op_id: &'a str,
    ) -> RepoFuture<'a, Result<OperationLookup, ControlError>> {
        let result = Ok(self.get_operation_ref(op_id));
        Box::pin(std::future::ready(result))
    }

    fn audit_events(&self) -> RepoFuture<'_, Result<Vec<AuditEvent>, StoreError>> {
        let result = Ok(self.audit_events_list());
        Box::pin(std::future::ready(result))
    }

    fn set_audit_sink(&self, sink: Option<std::sync::Arc<dyn crate::AuditStore>>) {
        Self::set_audit_sink(self, sink);
    }

    fn lookup_idempotency_sandbox<'a>(
        &'a self,
        tenant: &'a str,
        idempotency_key: &'a str,
    ) -> RepoFuture<'a, Result<Option<String>, StoreError>> {
        let result = Ok(Self::lookup_idempotency_sandbox(
            self,
            tenant,
            idempotency_key,
        ));
        Box::pin(std::future::ready(result))
    }

    fn autopause_due_records(
        &self,
        now_unix_ms: u64,
    ) -> RepoFuture<'_, Result<Vec<SandboxRecord>, ControlError>> {
        let result = self.autopause_due_records(now_unix_ms);
        Box::pin(std::future::ready(result))
    }

    fn active_sandbox_count<'a>(
        &'a self,
        tenant: &'a str,
    ) -> RepoFuture<'a, Result<u64, StoreError>> {
        let result = Ok(self.active_sandbox_count(tenant));
        Box::pin(std::future::ready(result))
    }

    fn pending_dispatches<'a>(
        &'a self,
        node: &'a NodeId,
    ) -> RepoFuture<'a, Result<PendingNodeDispatches, ControlError>> {
        let result = self.pending_dispatches(node);
        Box::pin(std::future::ready(result))
    }

    fn create_with_policy<'a>(
        &'a self,
        request: &'a CreateRequest,
        policy: &'a SandboxPolicy,
    ) -> RepoFuture<'a, Result<OperationRef, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            let result = self.create_with_policy(request, policy);
            return Box::pin(std::future::ready(result));
        }
        let store = self.clone();
        let request = request.clone();
        let policy = policy.clone();
        Box::pin(run_embedded_write(false, move || {
            store.create_with_policy(&request, &policy)
        }))
    }

    fn heartbeat<'a>(
        &'a self,
        node: &'a NodeId,
        capacity_cpu: u32,
        capacity_memory_mib: u64,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<(), ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            let result = self.heartbeat(node, capacity_cpu, capacity_memory_mib, now_unix_ms);
            return Box::pin(std::future::ready(result));
        }
        let store = self.clone();
        let node = node.clone();
        Box::pin(run_embedded_write(false, move || {
            store.heartbeat(&node, capacity_cpu, capacity_memory_mib, now_unix_ms)
        }))
    }

    fn assign_node<'a>(
        &'a self,
        key: &'a SandboxKey,
        node: &'a NodeId,
        expected_revision: u64,
        idempotency_key: &'a IdempotencyKey,
    ) -> RepoFuture<'a, Result<NodeCommand, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            let result = self.assign_node(key, node, expected_revision, idempotency_key);
            return Box::pin(std::future::ready(result));
        }
        let store = self.clone();
        let key = key.clone();
        let node = node.clone();
        let idem = idempotency_key.clone();
        Box::pin(run_embedded_write(false, move || {
            store.assign_node(&key, &node, expected_revision, &idem)
        }))
    }

    fn restore<'a>(
        &'a self,
        key: &'a SandboxKey,
        node: &'a NodeId,
        expected_revision: u64,
        idempotency_key: &'a IdempotencyKey,
    ) -> RepoFuture<'a, Result<NodeCommand, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            let result = self.restore(key, node, expected_revision, idempotency_key);
            return Box::pin(std::future::ready(result));
        }
        let store = self.clone();
        let key = key.clone();
        let node = node.clone();
        let idem = idempotency_key.clone();
        Box::pin(run_embedded_write(false, move || {
            store.restore(&key, &node, expected_revision, &idem)
        }))
    }

    fn request_node_command<'a>(
        &'a self,
        key: &'a SandboxKey,
        expected_revision: u64,
        idempotency_key: &'a IdempotencyKey,
        kind: OperationKind,
        desired: DesiredState,
        command_kind: &'a NodeCommandKind,
    ) -> RepoFuture<'a, Result<OperationRef, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            let result = self.request_node_command(
                key,
                expected_revision,
                idempotency_key,
                kind,
                desired,
                command_kind,
            );
            return Box::pin(std::future::ready(result));
        }
        let store = self.clone();
        let key = key.clone();
        let idem = idempotency_key.clone();
        let command_kind = command_kind.clone();
        Box::pin(run_embedded_write(false, move || {
            store.request_node_command(&key, expected_revision, &idem, kind, desired, &command_kind)
        }))
    }

    fn apply_node_event<'a>(
        &'a self,
        key: &'a SandboxKey,
        event: &'a NodeEvent,
    ) -> RepoFuture<'a, Result<SandboxRecord, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            let result = self.apply_node_event(key, event);
            return Box::pin(std::future::ready(result));
        }
        let store = self.clone();
        let key = key.clone();
        let event = event.clone();
        Box::pin(run_embedded_write(false, move || {
            store.apply_node_event(&key, &event)
        }))
    }

    fn exec<'a>(
        &'a self,
        key: &'a SandboxKey,
        expected_revision: u64,
        idempotency_key: &'a IdempotencyKey,
        request: &'a ExecRequest,
    ) -> RepoFuture<'a, Result<ExecOperationRef, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            let result = self.exec(key, expected_revision, idempotency_key, request);
            return Box::pin(std::future::ready(result));
        }
        let store = self.clone();
        let key = key.clone();
        let idem = idempotency_key.clone();
        let request = request.clone();
        Box::pin(run_embedded_write(false, move || {
            store.exec(&key, expected_revision, &idem, &request)
        }))
    }

    fn apply_node_exec_result<'a>(
        &'a self,
        key: &'a SandboxKey,
        result: &'a NodeExecResult,
    ) -> RepoFuture<'a, Result<ExecRecord, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            let res = self.apply_node_exec_result(key, result);
            return Box::pin(std::future::ready(res));
        }
        let store = self.clone();
        let key = key.clone();
        let result = result.clone();
        Box::pin(run_embedded_write(false, move || {
            store.apply_node_exec_result(&key, &result)
        }))
    }

    fn fork<'a>(
        &'a self,
        source: &'a SandboxKey,
        child: &'a SandboxKey,
        idempotency_key: &'a IdempotencyKey,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<OperationRef, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            let result = self.fork(source, child, idempotency_key, now_unix_ms);
            return Box::pin(std::future::ready(result));
        }
        let store = self.clone();
        let source = source.clone();
        let child = child.clone();
        let idem = idempotency_key.clone();
        Box::pin(run_embedded_write(false, move || {
            store.fork(&source, &child, &idem, now_unix_ms)
        }))
    }

    fn renew_lease<'a>(
        &'a self,
        key: &'a SandboxKey,
        expected_revision: u64,
        extension_ms: u64,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<SandboxRecord, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            let result = self.renew_lease(key, expected_revision, extension_ms, now_unix_ms);
            return Box::pin(std::future::ready(result));
        }
        let store = self.clone();
        let key = key.clone();
        Box::pin(run_embedded_write(false, move || {
            store.renew_lease(&key, expected_revision, extension_ms, now_unix_ms)
        }))
    }

    fn update_sandbox_network_policy<'a>(
        &'a self,
        key: &'a SandboxKey,
        network: &'a crate::NetworkPolicy,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<SandboxRecord, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            let result = self.update_sandbox_network_policy(key, network, now_unix_ms);
            return Box::pin(std::future::ready(result));
        }
        let store = self.clone();
        let key = key.clone();
        let network = network.clone();
        Box::pin(run_embedded_write(false, move || {
            store.update_sandbox_network_policy(&key, &network, now_unix_ms)
        }))
    }

    fn record_audit<'a>(
        &'a self,
        tenant: &'a str,
        sandbox: &'a str,
        action: &'a str,
        actor: &'a str,
        at_unix_ms: u64,
        operation_id: Option<&'a str>,
        details: &'a Value,
    ) -> RepoFuture<'a, Result<AuditEvent, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            let result = self.record_audit(
                tenant,
                sandbox,
                action,
                actor,
                at_unix_ms,
                operation_id,
                details,
            );
            return Box::pin(std::future::ready(result));
        }
        let store = self.clone();
        let tenant = tenant.to_owned();
        let sandbox = sandbox.to_owned();
        let action = action.to_owned();
        let actor = actor.to_owned();
        let operation_id = operation_id.map(str::to_owned);
        let details = details.clone();
        Box::pin(run_embedded_write(false, move || {
            store.record_audit(
                &tenant,
                &sandbox,
                &action,
                &actor,
                at_unix_ms,
                operation_id.as_deref(),
                &details,
            )
        }))
    }

    fn reconcile_node_restart<'a>(
        &'a self,
        node: &'a NodeId,
    ) -> RepoFuture<'a, Result<u64, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            let result = self.reconcile_node_restart(node);
            return Box::pin(std::future::ready(result));
        }
        let store = self.clone();
        let node = node.clone();
        Box::pin(run_embedded_write(false, move || {
            store.reconcile_node_restart(&node)
        }))
    }

    fn reconcile_node_reattach<'a>(
        &'a self,
        node: &'a NodeId,
        reattached: &'a [crate::ReattachedSandbox],
        at_unix_ms: u64,
    ) -> RepoFuture<'a, Result<crate::ReattachReconciliationReport, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            let result = self.reconcile_node_reattach(node, reattached, at_unix_ms);
            return Box::pin(std::future::ready(result));
        }
        let store = self.clone();
        let node = node.clone();
        let reattached = reattached.to_vec();
        Box::pin(run_embedded_write(false, move || {
            store.reconcile_node_reattach(&node, &reattached, at_unix_ms)
        }))
    }

    fn reconcile_node_restart_preserving<'a>(
        &'a self,
        node: &'a NodeId,
        preserved_sandboxes: &'a HashSet<String>,
    ) -> RepoFuture<'a, Result<NodeRestartReconcileReport, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            let result = self.reconcile_node_restart_preserving(node, preserved_sandboxes);
            return Box::pin(std::future::ready(result));
        }
        let store = self.clone();
        let node = node.clone();
        let preserved = preserved_sandboxes.clone();
        Box::pin(run_embedded_write(false, move || {
            store.reconcile_node_restart_preserving(&node, &preserved)
        }))
    }

    fn list_sandboxes_page<'a>(
        &'a self,
        filter: &'a SandboxListFilter,
    ) -> RepoFuture<'a, Result<SandboxListPage, ControlError>> {
        Box::pin(std::future::ready(self.list_sandboxes_page(filter)))
    }

    fn list_operations_page<'a>(
        &'a self,
        filter: &'a OperationListFilter,
    ) -> RepoFuture<'a, Result<OperationListPage, ControlError>> {
        Box::pin(std::future::ready(self.list_operations_page(filter)))
    }
    fn reconcile_autopause(
        &self,
        now_unix_ms: u64,
    ) -> RepoFuture<'_, Result<Vec<OperationRef>, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            let result = self.reconcile_autopause(now_unix_ms);
            return Box::pin(std::future::ready(result));
        }
        let store = self.clone();
        Box::pin(run_embedded_write(false, move || {
            store.reconcile_autopause(now_unix_ms)
        }))
    }

    fn reconcile_expired_leases(
        &self,
        now_unix_ms: u64,
    ) -> RepoFuture<'_, Result<Vec<OperationRef>, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            let result = self.reconcile_expired_leases(now_unix_ms);
            return Box::pin(std::future::ready(result));
        }
        let store = self.clone();
        Box::pin(run_embedded_write(false, move || {
            store.reconcile_expired_leases(now_unix_ms)
        }))
    }

    fn execute_defrag_step<'a>(
        &'a self,
        config: &'a DefragConfig,
        dry_run: bool,
    ) -> RepoFuture<'a, Result<DefragExecutionReport, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            let result = self.execute_defrag_step(config, dry_run);
            return Box::pin(std::future::ready(result));
        }
        let store = self.clone();
        let config = *config;
        Box::pin(run_embedded_write(false, move || {
            store.execute_defrag_step(&config, dry_run)
        }))
    }

    fn prune_history(
        &self,
        audit_before_unix_ms: Option<u64>,
        ops_before_unix_ms: Option<u64>,
        max_rows: u64,
    ) -> RepoFuture<'_, Result<PruneStats, StoreError>> {
        let max_rows = usize::try_from(max_rows).unwrap_or(1_000);
        if self.durability() == LsmDurability::Buffered {
            let result = self.prune_history(audit_before_unix_ms, ops_before_unix_ms, max_rows);
            return Box::pin(std::future::ready(result));
        }
        let store = self.clone();
        Box::pin(run_embedded_store_write(false, move || {
            store.prune_history(audit_before_unix_ms, ops_before_unix_ms, max_rows)
        }))
    }

    fn heartbeat_with_metrics<'a>(
        &'a self,
        node: &'a NodeId,
        metrics: NodeHeartbeatMetrics,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<(), ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            let result = self.heartbeat_with_metrics(node, metrics, now_unix_ms);
            return Box::pin(std::future::ready(result));
        }
        let store = self.clone();
        let node = node.clone();
        Box::pin(run_embedded_write(false, move || {
            store.heartbeat_with_metrics(&node, metrics, now_unix_ms)
        }))
    }

    fn execute_rebalance_step<'a>(
        &'a self,
        config: &'a RebalanceConfig,
        dry_run: bool,
    ) -> RepoFuture<'a, Result<RebalanceExecutionReport, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            let result = self.execute_rebalance_step(config, dry_run);
            return Box::pin(std::future::ready(result));
        }
        let store = self.clone();
        let config = *config;
        Box::pin(run_embedded_write(false, move || {
            store.execute_rebalance_step(&config, dry_run)
        }))
    }

    fn queue_pending_assignment<'a>(
        &'a self,
        key: &'a SandboxKey,
        expected_revision: u64,
    ) -> RepoFuture<'a, Result<u64, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            let result = self.queue_pending_assignment(key, expected_revision);
            return Box::pin(std::future::ready(result));
        }
        let store = self.clone();
        let key = key.clone();
        Box::pin(run_embedded_write(false, move || {
            store.queue_pending_assignment(&key, expected_revision)
        }))
    }

    fn claim_pending_assignments(
        &self,
        strategy: SchedulerStrategy,
        now_unix_ms: u64,
        max_heartbeat_age_ms: u64,
    ) -> RepoFuture<'_, Result<Vec<(NodeId, NodeCommand)>, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            let result =
                self.claim_pending_assignments(strategy, now_unix_ms, max_heartbeat_age_ms);
            return Box::pin(std::future::ready(result));
        }
        let store = self.clone();
        Box::pin(run_embedded_write(false, move || {
            store.claim_pending_assignments(strategy, now_unix_ms, max_heartbeat_age_ms)
        }))
    }

    fn try_acquire_autoscaler_lease<'a>(
        &'a self,
        holder: &'a str,
        now_unix_ms: u64,
        lease_ttl_ms: u64,
    ) -> RepoFuture<'a, Result<Option<BTreeMap<String, u64>>, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            let result = self.try_acquire_autoscaler_lease(holder, now_unix_ms, lease_ttl_ms);
            return Box::pin(std::future::ready(result));
        }
        let store = self.clone();
        let holder = holder.to_owned();
        Box::pin(run_embedded_write(false, move || {
            store.try_acquire_autoscaler_lease(&holder, now_unix_ms, lease_ttl_ms)
        }))
    }

    fn commit_autoscaler_state<'a>(
        &'a self,
        holder: &'a str,
        idle_since_ms: &'a BTreeMap<String, u64>,
        release_lease: bool,
    ) -> RepoFuture<'a, Result<(), ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            let result = self.commit_autoscaler_state(holder, idle_since_ms, release_lease);
            return Box::pin(std::future::ready(result));
        }
        let store = self.clone();
        let holder = holder.to_owned();
        let idle = idle_since_ms.clone();
        Box::pin(run_embedded_write(false, move || {
            store.commit_autoscaler_state(&holder, &idle, release_lease)
        }))
    }

    fn find_sandbox_by_id<'a>(
        &'a self,
        sandbox_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<PersistedSandbox>, StoreError>> {
        Box::pin(std::future::ready(Ok(self.find_sandbox_by_id(sandbox_id))))
    }

    fn node_capacities(&self) -> RepoFuture<'_, Result<Vec<crate::NodeCapacityView>, StoreError>> {
        Box::pin(std::future::ready(Ok(self.node_capacities())))
    }

    fn list_nodes(&self) -> RepoFuture<'_, Result<Vec<crate::PersistedNode>, StoreError>> {
        Box::pin(std::future::ready(Ok(self.list_nodes())))
    }

    fn get_node<'a>(
        &'a self,
        node_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<crate::PersistedNode>, StoreError>> {
        Box::pin(std::future::ready(Ok(self.get_node(node_id))))
    }

    fn tenant_allocated_disk_mib<'a>(
        &'a self,
        tenant: &'a str,
    ) -> RepoFuture<'a, Result<u64, StoreError>> {
        Box::pin(std::future::ready(Ok(
            self.tenant_allocated_disk_mib(tenant)
        )))
    }

    fn active_anti_affinity_peers<'a>(
        &'a self,
        tenant: &'a str,
        anti_affinity_key: &'a str,
        exclude_sandbox: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<mabox_core::fsm::postgres_ha::PlacedPeer>, StoreError>> {
        Box::pin(std::future::ready(Ok(self.active_anti_affinity_peers(
            tenant,
            anti_affinity_key,
            exclude_sandbox,
        ))))
    }

    fn fork_with_policy<'a>(
        &'a self,
        source: &'a SandboxKey,
        child: &'a SandboxKey,
        idempotency_key: &'a IdempotencyKey,
        now_unix_ms: u64,
        policy_override: Option<&'a SandboxPolicy>,
    ) -> RepoFuture<'a, Result<OperationRef, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            let result =
                self.fork_with_policy(source, child, idempotency_key, now_unix_ms, policy_override);
            return Box::pin(std::future::ready(result));
        }
        let store = self.clone();
        let source = source.clone();
        let child = child.clone();
        let idempotency_key = idempotency_key.clone();
        let policy_override = policy_override.cloned();
        Box::pin(run_embedded_write(false, move || {
            store.fork_with_policy(
                &source,
                &child,
                &idempotency_key,
                now_unix_ms,
                policy_override.as_ref(),
            )
        }))
    }

    fn upsert_template<'a>(
        &'a self,
        record: &'a TemplateRecord,
    ) -> RepoFuture<'a, Result<TemplateRecord, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            return Box::pin(std::future::ready(self.upsert_template(record)));
        }
        let store = self.clone();
        let record = record.clone();
        Box::pin(run_embedded_write(false, move || {
            store.upsert_template(&record)
        }))
    }

    fn get_template<'a>(
        &'a self,
        tenant: &'a str,
        id_or_alias: &'a str,
    ) -> RepoFuture<'a, Result<Option<TemplateRecord>, ControlError>> {
        Box::pin(std::future::ready(Ok(
            self.get_template(tenant, id_or_alias)
        )))
    }

    fn list_templates<'a>(
        &'a self,
        tenant: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<TemplateRecord>, ControlError>> {
        Box::pin(std::future::ready(Ok(self.list_templates(tenant))))
    }

    fn delete_template<'a>(
        &'a self,
        tenant: &'a str,
        id_or_alias: &'a str,
    ) -> RepoFuture<'a, Result<Option<TemplateRecord>, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            return Box::pin(std::future::ready(
                self.delete_template(tenant, id_or_alias),
            ));
        }
        let store = self.clone();
        let tenant = tenant.to_owned();
        let id_or_alias = id_or_alias.to_owned();
        Box::pin(run_embedded_write(false, move || {
            store.delete_template(&tenant, &id_or_alias)
        }))
    }

    fn claim_pending_template_builds<'a>(
        &'a self,
        node_id: &'a str,
        pool: &'a str,
        max_claims: usize,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<Vec<NodeTemplateBuildDispatch>, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            return Box::pin(std::future::ready(self.claim_pending_template_builds(
                node_id,
                pool,
                max_claims,
                now_unix_ms,
            )));
        }
        let store = self.clone();
        let node_id = node_id.to_owned();
        let pool = pool.to_owned();
        Box::pin(run_embedded_write(false, move || {
            store.claim_pending_template_builds(&node_id, &pool, max_claims, now_unix_ms)
        }))
    }

    fn apply_template_build_event<'a>(
        &'a self,
        event: &'a TemplateBuildEvent,
    ) -> RepoFuture<'a, Result<TemplateRecord, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            return Box::pin(std::future::ready(self.apply_template_build_event(event)));
        }
        let store = self.clone();
        let event = event.clone();
        Box::pin(run_embedded_write(false, move || {
            store.apply_template_build_event(&event)
        }))
    }

    fn create_template_build<'a>(
        &'a self,
        input: &'a CreateTemplateBuildInput,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<(TemplateRecord, TemplateBuildRecord), ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            return Box::pin(std::future::ready(
                self.create_template_build(input, now_unix_ms),
            ));
        }
        let store = self.clone();
        let input = input.clone();
        Box::pin(run_embedded_write(false, move || {
            store.create_template_build(&input, now_unix_ms)
        }))
    }

    fn start_template_build<'a>(
        &'a self,
        tenant: &'a str,
        template_id: &'a str,
        build_id: &'a str,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<(TemplateRecord, TemplateBuildRecord), ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            return Box::pin(std::future::ready(self.start_template_build(
                tenant,
                template_id,
                build_id,
                now_unix_ms,
            )));
        }
        let store = self.clone();
        let tenant = tenant.to_owned();
        let template_id = template_id.to_owned();
        let build_id = build_id.to_owned();
        Box::pin(run_embedded_write(false, move || {
            store.start_template_build(&tenant, &template_id, &build_id, now_unix_ms)
        }))
    }

    fn cancel_template_build<'a>(
        &'a self,
        tenant: &'a str,
        template_id: &'a str,
        build_id: &'a str,
        reason: Option<&'a str>,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<(TemplateRecord, TemplateBuildRecord), ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            return Box::pin(std::future::ready(self.cancel_template_build(
                tenant,
                template_id,
                build_id,
                reason,
                now_unix_ms,
            )));
        }
        let store = self.clone();
        let tenant = tenant.to_owned();
        let template_id = template_id.to_owned();
        let build_id = build_id.to_owned();
        let reason = reason.map(str::to_owned);
        Box::pin(run_embedded_write(false, move || {
            store.cancel_template_build(
                &tenant,
                &template_id,
                &build_id,
                reason.as_deref(),
                now_unix_ms,
            )
        }))
    }

    fn reap_expired_template_builds(
        &self,
        now_unix_ms: u64,
    ) -> RepoFuture<'_, Result<Vec<TemplateBuildRecord>, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            return Box::pin(std::future::ready(
                self.reap_expired_template_builds(now_unix_ms),
            ));
        }
        let store = self.clone();
        Box::pin(run_embedded_write(false, move || {
            store.reap_expired_template_builds(now_unix_ms)
        }))
    }

    fn restore_checkpoint<'a>(
        &'a self,
        key: &'a SandboxKey,
        node: &'a NodeId,
        expected_revision: u64,
        idempotency_key: &'a IdempotencyKey,
        checkpoint_id: Option<&'a str>,
    ) -> RepoFuture<'a, Result<NodeCommand, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            return Box::pin(std::future::ready(self.restore_checkpoint(
                key,
                node,
                expected_revision,
                idempotency_key,
                checkpoint_id,
            )));
        }
        let store = self.clone();
        let key = key.clone();
        let node = node.clone();
        let idempotency_key = idempotency_key.clone();
        let checkpoint_id = checkpoint_id.map(ToOwned::to_owned);
        Box::pin(run_embedded_write(false, move || {
            store.restore_checkpoint(
                &key,
                &node,
                expected_revision,
                &idempotency_key,
                checkpoint_id.as_deref(),
            )
        }))
    }

    fn restore_checkpoint_with_options<'a>(
        &'a self,
        key: &'a SandboxKey,
        node: &'a NodeId,
        expected_revision: u64,
        idempotency_key: &'a IdempotencyKey,
        checkpoint_id: Option<&'a str>,
        options: &'a crate::RestoreOptions,
    ) -> RepoFuture<'a, Result<NodeCommand, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            return Box::pin(std::future::ready(self.restore_checkpoint_with_options(
                key,
                node,
                expected_revision,
                idempotency_key,
                checkpoint_id,
                options,
            )));
        }
        let store = self.clone();
        let key = key.clone();
        let node = node.clone();
        let idempotency_key = idempotency_key.clone();
        let checkpoint_id = checkpoint_id.map(ToOwned::to_owned);
        let options = options.clone();
        Box::pin(run_embedded_write(false, move || {
            store.restore_checkpoint_with_options(
                &key,
                &node,
                expected_revision,
                &idempotency_key,
                checkpoint_id.as_deref(),
                &options,
            )
        }))
    }

    fn fork_from_checkpoint<'a>(
        &'a self,
        source: &'a SandboxKey,
        child: &'a SandboxKey,
        idempotency_key: &'a IdempotencyKey,
        now_unix_ms: u64,
        policy_override: Option<&'a SandboxPolicy>,
        checkpoint_id: Option<&'a str>,
    ) -> RepoFuture<'a, Result<OperationRef, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            return Box::pin(std::future::ready(self.fork_from_checkpoint(
                source,
                child,
                idempotency_key,
                now_unix_ms,
                policy_override,
                checkpoint_id,
            )));
        }
        let store = self.clone();
        let source = source.clone();
        let child = child.clone();
        let idempotency_key = idempotency_key.clone();
        let policy_override = policy_override.cloned();
        let checkpoint_id = checkpoint_id.map(ToOwned::to_owned);
        Box::pin(run_embedded_write(false, move || {
            store.fork_from_checkpoint(
                &source,
                &child,
                &idempotency_key,
                now_unix_ms,
                policy_override.as_ref(),
                checkpoint_id.as_deref(),
            )
        }))
    }

    fn fork_from_checkpoint_with_options<'a>(
        &'a self,
        source: &'a SandboxKey,
        child: &'a SandboxKey,
        idempotency_key: &'a IdempotencyKey,
        now_unix_ms: u64,
        policy_override: Option<&'a SandboxPolicy>,
        checkpoint_id: Option<&'a str>,
        options: &'a crate::RestoreOptions,
    ) -> RepoFuture<'a, Result<OperationRef, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            return Box::pin(std::future::ready(self.fork_from_checkpoint_with_options(
                source,
                child,
                idempotency_key,
                now_unix_ms,
                policy_override,
                checkpoint_id,
                options,
            )));
        }
        let store = self.clone();
        let source = source.clone();
        let child = child.clone();
        let idempotency_key = idempotency_key.clone();
        let policy_override = policy_override.cloned();
        let checkpoint_id = checkpoint_id.map(ToOwned::to_owned);
        let options = options.clone();
        Box::pin(run_embedded_write(false, move || {
            store.fork_from_checkpoint_with_options(
                &source,
                &child,
                &idempotency_key,
                now_unix_ms,
                policy_override.as_ref(),
                checkpoint_id.as_deref(),
                &options,
            )
        }))
    }

    fn upsert_checkpoint<'a>(
        &'a self,
        record: &'a CheckpointRecord,
    ) -> RepoFuture<'a, Result<CheckpointRecord, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            return Box::pin(std::future::ready(self.upsert_checkpoint(record)));
        }
        let store = self.clone();
        let record = record.clone();
        Box::pin(run_embedded_write(false, move || {
            store.upsert_checkpoint(&record)
        }))
    }

    fn get_checkpoint<'a>(
        &'a self,
        tenant: &'a str,
        sandbox: &'a str,
        checkpoint_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<CheckpointRecord>, ControlError>> {
        Box::pin(std::future::ready(Ok(self.get_checkpoint(
            tenant,
            sandbox,
            checkpoint_id,
        ))))
    }

    fn list_checkpoints<'a>(
        &'a self,
        tenant: Option<&'a str>,
        sandbox: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<CheckpointRecord>, ControlError>> {
        Box::pin(std::future::ready(Ok(
            self.list_checkpoints(tenant, sandbox)
        )))
    }

    fn request_delete_checkpoint<'a>(
        &'a self,
        tenant: &'a str,
        sandbox: &'a str,
        checkpoint_id: &'a str,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<CheckpointRecord, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            return Box::pin(std::future::ready(self.request_delete_checkpoint(
                tenant,
                sandbox,
                checkpoint_id,
                now_unix_ms,
            )));
        }
        let store = self.clone();
        let tenant = tenant.to_owned();
        let sandbox = sandbox.to_owned();
        let checkpoint_id = checkpoint_id.to_owned();
        Box::pin(run_embedded_write(false, move || {
            store.request_delete_checkpoint(&tenant, &sandbox, &checkpoint_id, now_unix_ms)
        }))
    }

    fn pending_checkpoint_deletes<'a>(
        &'a self,
        pool: &'a str,
        max_items: usize,
    ) -> RepoFuture<'a, Result<Vec<NodeCheckpointDeleteDispatch>, ControlError>> {
        Box::pin(std::future::ready(Ok(
            self.pending_checkpoint_deletes(pool, max_items)
        )))
    }

    fn apply_checkpoint_delete_event<'a>(
        &'a self,
        event: &'a CheckpointDeleteEvent,
    ) -> RepoFuture<'a, Result<Option<CheckpointRecord>, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            return Box::pin(std::future::ready(
                self.apply_checkpoint_delete_event(event),
            ));
        }
        let store = self.clone();
        let event = event.clone();
        Box::pin(run_embedded_write(false, move || {
            store.apply_checkpoint_delete_event(&event)
        }))
    }

    fn apply_checkpoint_durability_event<'a>(
        &'a self,
        event: &'a crate::CheckpointDurabilityEvent,
    ) -> RepoFuture<'a, Result<Option<CheckpointRecord>, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            return Box::pin(std::future::ready(
                self.apply_checkpoint_durability_event(event),
            ));
        }
        let store = self.clone();
        let event = event.clone();
        Box::pin(run_embedded_write(false, move || {
            store.apply_checkpoint_durability_event(&event)
        }))
    }

    fn create_api_key<'a>(
        &'a self,
        record: &'a ApiKeyRecord,
    ) -> RepoFuture<'a, Result<ApiKeyRecord, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            return Box::pin(std::future::ready(self.create_api_key(record)));
        }
        let store = self.clone();
        let record = record.clone();
        Box::pin(run_embedded_write(false, move || {
            store.create_api_key(&record)
        }))
    }

    fn get_api_key<'a>(
        &'a self,
        key_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<ApiKeyRecord>, ControlError>> {
        Box::pin(std::future::ready(Ok(self.get_api_key(key_id))))
    }

    fn list_api_keys<'a>(
        &'a self,
        tenant: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<ApiKeyRecord>, ControlError>> {
        Box::pin(std::future::ready(Ok(self.list_api_keys(tenant))))
    }

    fn revoke_api_key<'a>(
        &'a self,
        key_id: &'a str,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<Option<ApiKeyRecord>, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            return Box::pin(std::future::ready(self.revoke_api_key(key_id, now_unix_ms)));
        }
        let store = self.clone();
        let key_id = key_id.to_owned();
        Box::pin(run_embedded_write(false, move || {
            store.revoke_api_key(&key_id, now_unix_ms)
        }))
    }

    fn set_node_lifecycle_state<'a>(
        &'a self,
        node: &'a NodeId,
        state: crate::NodeLifecycleState,
        reason: Option<String>,
        deadline_unix_ms: Option<u64>,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<crate::NodeCapacityView, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            return Box::pin(std::future::ready(self.set_node_lifecycle_state(
                node,
                state,
                reason,
                deadline_unix_ms,
                now_unix_ms,
            )));
        }
        let store = self.clone();
        let node = node.clone();
        Box::pin(run_embedded_write(false, move || {
            store.set_node_lifecycle_state(&node, state, reason, deadline_unix_ms, now_unix_ms)
        }))
    }

    fn apply_emergency_checkpoint<'a>(
        &'a self,
        report: &'a crate::EmergencyCheckpointReport,
    ) -> RepoFuture<'a, Result<SandboxRecord, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            return Box::pin(std::future::ready(self.apply_emergency_checkpoint(report)));
        }
        let store = self.clone();
        let report = report.clone();
        Box::pin(run_embedded_write(false, move || {
            store.apply_emergency_checkpoint(&report)
        }))
    }

    fn register_release<'a>(
        &'a self,
        manifest: &'a crate::ReleaseManifest,
    ) -> RepoFuture<'a, Result<crate::ReleaseManifest, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            return Box::pin(std::future::ready(self.register_release(manifest)));
        }
        let store = self.clone();
        let manifest = manifest.clone();
        Box::pin(run_embedded_write(false, move || {
            store.register_release(&manifest)
        }))
    }

    fn get_release<'a>(
        &'a self,
        release_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<crate::ReleaseManifest>, ControlError>> {
        Box::pin(std::future::ready(Ok(self.get_release(release_id))))
    }

    fn list_releases(&self) -> RepoFuture<'_, Result<Vec<crate::ReleaseManifest>, ControlError>> {
        Box::pin(std::future::ready(Ok(self.list_releases())))
    }

    fn create_rollout<'a>(
        &'a self,
        rollout: &'a crate::RolloutRecord,
    ) -> RepoFuture<'a, Result<crate::RolloutRecord, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            return Box::pin(std::future::ready(self.create_rollout(rollout)));
        }
        let store = self.clone();
        let rollout = rollout.clone();
        Box::pin(run_embedded_write(false, move || {
            store.create_rollout(&rollout)
        }))
    }

    fn get_rollout<'a>(
        &'a self,
        rollout_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<crate::RolloutRecord>, ControlError>> {
        Box::pin(std::future::ready(Ok(self.get_rollout(rollout_id))))
    }

    fn list_rollouts<'a>(
        &'a self,
        pool: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<crate::RolloutRecord>, ControlError>> {
        Box::pin(std::future::ready(Ok(self.list_rollouts(pool))))
    }

    fn update_rollout<'a>(
        &'a self,
        rollout: &'a crate::RolloutRecord,
    ) -> RepoFuture<'a, Result<crate::RolloutRecord, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            return Box::pin(std::future::ready(self.update_rollout(rollout)));
        }
        let store = self.clone();
        let rollout = rollout.clone();
        Box::pin(run_embedded_write(false, move || {
            store.update_rollout(&rollout)
        }))
    }

    fn create_exchange<'a>(
        &'a self,
        request: &'a crate::CreateExchangeRequest,
    ) -> RepoFuture<'a, Result<crate::ExchangeRecord, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            return Box::pin(std::future::ready(self.create_exchange(request)));
        }
        let store = self.clone();
        let request = request.clone();
        Box::pin(run_embedded_write(false, move || {
            store.create_exchange(&request)
        }))
    }

    fn get_exchange<'a>(
        &'a self,
        tenant: &'a str,
        exchange_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<crate::ExchangeRecord>, ControlError>> {
        Box::pin(std::future::ready(Ok(
            self.get_exchange(tenant, exchange_id)
        )))
    }

    fn list_exchanges<'a>(
        &'a self,
        tenant: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<crate::ExchangeRecord>, ControlError>> {
        Box::pin(std::future::ready(Ok(self.list_exchanges(tenant))))
    }

    fn seal_exchange_pack<'a>(
        &'a self,
        request: &'a crate::SealPackRequest,
    ) -> RepoFuture<'a, Result<crate::ExchangeRecord, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            return Box::pin(std::future::ready(self.seal_exchange_pack(request)));
        }
        let store = self.clone();
        let request = request.clone();
        Box::pin(run_embedded_write(false, move || {
            store.seal_exchange_pack(&request)
        }))
    }

    fn commit_exchange_barrier<'a>(
        &'a self,
        request: &'a crate::CommitBarrierRequest,
    ) -> RepoFuture<'a, Result<crate::ExchangeRecord, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            return Box::pin(std::future::ready(self.commit_exchange_barrier(request)));
        }
        let store = self.clone();
        let request = request.clone();
        Box::pin(run_embedded_write(false, move || {
            store.commit_exchange_barrier(&request)
        }))
    }

    fn list_exchange_ranges<'a>(
        &'a self,
        query: &'a crate::ExchangeRangeQuery,
    ) -> RepoFuture<'a, Result<crate::ExchangeRangesResponse, ControlError>> {
        Box::pin(std::future::ready(self.list_exchange_ranges(query)))
    }

    fn drop_exchange<'a>(
        &'a self,
        tenant: &'a str,
        exchange_id: &'a str,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<Option<crate::ExchangeRecord>, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            return Box::pin(std::future::ready(self.drop_exchange(
                tenant,
                exchange_id,
                now_unix_ms,
            )));
        }
        let store = self.clone();
        let tenant = tenant.to_owned();
        let exchange_id = exchange_id.to_owned();
        Box::pin(run_embedded_write(false, move || {
            store.drop_exchange(&tenant, &exchange_id, now_unix_ms)
        }))
    }

    fn create_private_network<'a>(
        &'a self,
        request: &'a crate::CreatePrivateNetworkRequest,
    ) -> RepoFuture<'a, Result<crate::PrivateNetworkRecord, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            return Box::pin(std::future::ready(self.create_private_network(request)));
        }
        let store = self.clone();
        let request = request.clone();
        Box::pin(run_embedded_write(false, move || {
            store.create_private_network(&request)
        }))
    }

    fn get_private_network<'a>(
        &'a self,
        tenant: &'a str,
        network_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<crate::PrivateNetworkRecord>, ControlError>> {
        Box::pin(std::future::ready(Ok(
            self.get_private_network(tenant, network_id)
        )))
    }

    fn list_private_networks<'a>(
        &'a self,
        tenant: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<crate::PrivateNetworkRecord>, ControlError>> {
        Box::pin(std::future::ready(Ok(self.list_private_networks(tenant))))
    }

    fn delete_private_network<'a>(
        &'a self,
        tenant: &'a str,
        network_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<crate::PrivateNetworkRecord>, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            return Box::pin(std::future::ready(
                self.delete_private_network(tenant, network_id),
            ));
        }
        let store = self.clone();
        let tenant = tenant.to_owned();
        let network_id = network_id.to_owned();
        Box::pin(run_embedded_write(false, move || {
            store.delete_private_network(&tenant, &network_id)
        }))
    }

    fn clone_private_network<'a>(
        &'a self,
        request: &'a crate::ClonePrivateNetworkRequest,
    ) -> RepoFuture<'a, Result<crate::PrivateNetworkRecord, ControlError>> {
        if self.durability() == LsmDurability::Buffered {
            return Box::pin(std::future::ready(self.clone_private_network(request)));
        }
        let store = self.clone();
        let request = request.clone();
        Box::pin(run_embedded_write(false, move || {
            store.clone_private_network(&request)
        }))
    }

    fn list_private_network_endpoints<'a>(
        &'a self,
        tenant: &'a str,
        network_id: &'a str,
    ) -> RepoFuture<'a, Result<Vec<crate::PrivateNetworkEndpoint>, ControlError>> {
        Box::pin(std::future::ready(
            self.list_private_network_endpoints(tenant, network_id),
        ))
    }

    fn node_private_network_syncs<'a>(
        &'a self,
        node_id: &'a str,
    ) -> RepoFuture<'a, Result<Vec<crate::NodePrivateNetworkSync>, ControlError>> {
        Box::pin(std::future::ready(Ok(
            self.node_private_network_syncs(node_id)
        )))
    }

    fn create_volume<'a>(
        &'a self,
        request: &'a crate::CreateVolumeRequest,
    ) -> RepoFuture<'a, Result<crate::VolumeRecord, ControlError>> {
        let store = self.clone();
        let request = request.clone();
        Box::pin(run_embedded_write(false, move || {
            store.create_volume(&request)
        }))
    }

    fn get_volume<'a>(
        &'a self,
        tenant: &'a str,
        volume_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<crate::VolumeRecord>, ControlError>> {
        Box::pin(std::future::ready(Ok(self.get_volume(tenant, volume_id))))
    }

    fn list_volumes<'a>(
        &'a self,
        tenant: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<crate::VolumeRecord>, ControlError>> {
        Box::pin(std::future::ready(Ok(self.list_volumes(tenant))))
    }

    fn delete_volume<'a>(
        &'a self,
        tenant: &'a str,
        volume_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<crate::VolumeRecord>, ControlError>> {
        let store = self.clone();
        let tenant = tenant.to_owned();
        let volume_id = volume_id.to_owned();
        Box::pin(run_embedded_write(false, move || {
            store.delete_volume(&tenant, &volume_id)
        }))
    }

    fn attach_volume<'a>(
        &'a self,
        request: &'a crate::AttachVolumeRequest,
    ) -> RepoFuture<'a, Result<crate::VolumeRecord, ControlError>> {
        let store = self.clone();
        let request = request.clone();
        Box::pin(run_embedded_write(false, move || {
            store.attach_volume(&request)
        }))
    }

    fn detach_volume<'a>(
        &'a self,
        request: &'a crate::DetachVolumeRequest,
    ) -> RepoFuture<'a, Result<crate::VolumeRecord, ControlError>> {
        let store = self.clone();
        let request = request.clone();
        Box::pin(run_embedded_write(false, move || {
            store.detach_volume(&request)
        }))
    }

    fn fence_volume<'a>(
        &'a self,
        request: &'a crate::FenceVolumeRequest,
    ) -> RepoFuture<'a, Result<crate::VolumeRecord, ControlError>> {
        let store = self.clone();
        let request = request.clone();
        Box::pin(run_embedded_write(false, move || {
            store.fence_volume(&request)
        }))
    }

    fn fork_volume<'a>(
        &'a self,
        request: &'a crate::ForkVolumeRequest,
    ) -> RepoFuture<'a, Result<crate::VolumeRecord, ControlError>> {
        let store = self.clone();
        let request = request.clone();
        Box::pin(run_embedded_write(false, move || {
            store.fork_volume(&request)
        }))
    }

    fn detach_sandbox_volumes<'a>(
        &'a self,
        tenant: &'a str,
        sandbox_id: &'a str,
        node_id: Option<&'a str>,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<usize, ControlError>> {
        let store = self.clone();
        let tenant = tenant.to_owned();
        let sandbox_id = sandbox_id.to_owned();
        let node_id = node_id.map(ToOwned::to_owned);
        Box::pin(run_embedded_write(false, move || {
            store.detach_sandbox_volumes(&tenant, &sandbox_id, node_id.as_deref(), now_unix_ms)
        }))
    }

    fn list_healthy_cache_nodes<'a>(
        &'a self,
        pool: &'a str,
        requester_az: Option<&'a str>,
        exclude_node_id: Option<&'a str>,
        now_unix_ms: u64,
        max_heartbeat_age_ms: u64,
    ) -> RepoFuture<'a, Result<Vec<crate::CacheNodeInfo>, StoreError>> {
        Box::pin(std::future::ready(Ok(self.list_healthy_cache_nodes(
            pool,
            requester_az,
            exclude_node_id,
            now_unix_ms,
            max_heartbeat_age_ms,
        ))))
    }
}

// ---------------------------------------------------------------------------
// 3. Embedded SQLite implementation (`SqliteStore`)
// ---------------------------------------------------------------------------

impl ControlRepository for SqliteStore {
    fn backend_name(&self) -> &'static str {
        "sqlite"
    }

    fn check_ready(&self) -> RepoFuture<'_, Result<(), StoreError>> {
        let result = ControlStore::check_ready(self);
        Box::pin(std::future::ready(result))
    }

    fn load_state(&self) -> RepoFuture<'_, Result<ControlState, StoreError>> {
        let result = self.load_state();
        Box::pin(std::future::ready(result))
    }

    fn get_public_sandbox<'a>(
        &'a self,
        key: &'a SandboxKey,
    ) -> RepoFuture<'a, Result<SandboxRecord, ControlError>> {
        let result = self.as_embedded().get_public_sandbox(key);
        Box::pin(std::future::ready(result))
    }

    fn get_operation<'a>(
        &'a self,
        op_id: &'a str,
    ) -> RepoFuture<'a, Result<OperationLookup, ControlError>> {
        let result = Ok(self.get_operation_ref(op_id));
        Box::pin(std::future::ready(result))
    }

    fn audit_events(&self) -> RepoFuture<'_, Result<Vec<AuditEvent>, StoreError>> {
        let result = Ok(self.as_embedded().audit_events_list());
        Box::pin(std::future::ready(result))
    }

    fn set_audit_sink(&self, sink: Option<std::sync::Arc<dyn crate::AuditStore>>) {
        Self::set_audit_sink(self, sink);
    }

    fn lookup_idempotency_sandbox<'a>(
        &'a self,
        tenant: &'a str,
        idempotency_key: &'a str,
    ) -> RepoFuture<'a, Result<Option<String>, StoreError>> {
        let result = Ok(Self::lookup_idempotency_sandbox(
            self,
            tenant,
            idempotency_key,
        ));
        Box::pin(std::future::ready(result))
    }

    fn autopause_due_records(
        &self,
        now_unix_ms: u64,
    ) -> RepoFuture<'_, Result<Vec<SandboxRecord>, ControlError>> {
        let result = self.as_embedded().autopause_due_records(now_unix_ms);
        Box::pin(std::future::ready(result))
    }

    fn active_sandbox_count<'a>(
        &'a self,
        tenant: &'a str,
    ) -> RepoFuture<'a, Result<u64, StoreError>> {
        let result = Ok(self.active_sandbox_count(tenant));
        Box::pin(std::future::ready(result))
    }

    fn pending_dispatches<'a>(
        &'a self,
        node: &'a NodeId,
    ) -> RepoFuture<'a, Result<PendingNodeDispatches, ControlError>> {
        let result = self.as_embedded().pending_dispatches(node);
        Box::pin(std::future::ready(result))
    }

    fn create_with_policy<'a>(
        &'a self,
        request: &'a CreateRequest,
        policy: &'a SandboxPolicy,
    ) -> RepoFuture<'a, Result<OperationRef, ControlError>> {
        let store = self.clone();
        let request = request.clone();
        let policy = policy.clone();
        Box::pin(run_embedded_write(false, move || {
            store.create_with_policy(&request, &policy)
        }))
    }

    fn heartbeat<'a>(
        &'a self,
        node: &'a NodeId,
        capacity_cpu: u32,
        capacity_memory_mib: u64,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<(), ControlError>> {
        let store = self.clone();
        let node = node.clone();
        Box::pin(run_embedded_write(false, move || {
            store.heartbeat(&node, capacity_cpu, capacity_memory_mib, now_unix_ms)
        }))
    }

    fn assign_node<'a>(
        &'a self,
        key: &'a SandboxKey,
        node: &'a NodeId,
        expected_revision: u64,
        idempotency_key: &'a IdempotencyKey,
    ) -> RepoFuture<'a, Result<NodeCommand, ControlError>> {
        let store = self.clone();
        let key = key.clone();
        let node = node.clone();
        let idem = idempotency_key.clone();
        Box::pin(run_embedded_write(false, move || {
            store.assign_node(&key, &node, expected_revision, &idem)
        }))
    }

    fn restore<'a>(
        &'a self,
        key: &'a SandboxKey,
        node: &'a NodeId,
        expected_revision: u64,
        idempotency_key: &'a IdempotencyKey,
    ) -> RepoFuture<'a, Result<NodeCommand, ControlError>> {
        let store = self.as_embedded().clone();
        let key = key.clone();
        let node = node.clone();
        let idem = idempotency_key.clone();
        Box::pin(run_embedded_write(false, move || {
            store.restore(&key, &node, expected_revision, &idem)
        }))
    }

    fn request_node_command<'a>(
        &'a self,
        key: &'a SandboxKey,
        expected_revision: u64,
        idempotency_key: &'a IdempotencyKey,
        kind: OperationKind,
        desired: DesiredState,
        command_kind: &'a NodeCommandKind,
    ) -> RepoFuture<'a, Result<OperationRef, ControlError>> {
        let store = self.clone();
        let key = key.clone();
        let idem = idempotency_key.clone();
        let command_kind = command_kind.clone();
        Box::pin(run_embedded_write(false, move || {
            store.request_node_command(&key, expected_revision, &idem, kind, desired, &command_kind)
        }))
    }

    fn apply_node_event<'a>(
        &'a self,
        key: &'a SandboxKey,
        event: &'a NodeEvent,
    ) -> RepoFuture<'a, Result<SandboxRecord, ControlError>> {
        let store = self.clone();
        let key = key.clone();
        let event = event.clone();
        Box::pin(run_embedded_write(false, move || {
            store.apply_node_event(&key, &event)
        }))
    }

    fn exec<'a>(
        &'a self,
        key: &'a SandboxKey,
        expected_revision: u64,
        idempotency_key: &'a IdempotencyKey,
        request: &'a ExecRequest,
    ) -> RepoFuture<'a, Result<ExecOperationRef, ControlError>> {
        let store = self.clone();
        let key = key.clone();
        let idem = idempotency_key.clone();
        let request = request.clone();
        Box::pin(run_embedded_write(false, move || {
            store.exec(&key, expected_revision, &idem, &request)
        }))
    }

    fn apply_node_exec_result<'a>(
        &'a self,
        key: &'a SandboxKey,
        result: &'a NodeExecResult,
    ) -> RepoFuture<'a, Result<ExecRecord, ControlError>> {
        let store = self.clone();
        let key = key.clone();
        let result = result.clone();
        Box::pin(run_embedded_write(false, move || {
            store.apply_node_exec_result(&key, &result)
        }))
    }

    fn fork<'a>(
        &'a self,
        source: &'a SandboxKey,
        child: &'a SandboxKey,
        idempotency_key: &'a IdempotencyKey,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<OperationRef, ControlError>> {
        let store = self.clone();
        let source = source.clone();
        let child = child.clone();
        let idem = idempotency_key.clone();
        Box::pin(run_embedded_write(false, move || {
            store.fork(&source, &child, &idem, now_unix_ms)
        }))
    }

    fn renew_lease<'a>(
        &'a self,
        key: &'a SandboxKey,
        expected_revision: u64,
        extension_ms: u64,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<SandboxRecord, ControlError>> {
        let store = self.clone();
        let key = key.clone();
        Box::pin(run_embedded_write(false, move || {
            store.renew_lease(&key, expected_revision, extension_ms, now_unix_ms)
        }))
    }

    fn update_sandbox_network_policy<'a>(
        &'a self,
        key: &'a SandboxKey,
        network: &'a crate::NetworkPolicy,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<SandboxRecord, ControlError>> {
        let store = self.clone();
        let key = key.clone();
        let network = network.clone();
        Box::pin(run_embedded_write(false, move || {
            store.update_sandbox_network_policy(&key, &network, now_unix_ms)
        }))
    }

    fn record_audit<'a>(
        &'a self,
        tenant: &'a str,
        sandbox: &'a str,
        action: &'a str,
        actor: &'a str,
        at_unix_ms: u64,
        operation_id: Option<&'a str>,
        details: &'a Value,
    ) -> RepoFuture<'a, Result<AuditEvent, ControlError>> {
        let store = self.clone();
        let tenant = tenant.to_owned();
        let sandbox = sandbox.to_owned();
        let action = action.to_owned();
        let actor = actor.to_owned();
        let operation_id = operation_id.map(str::to_owned);
        let details = details.clone();
        Box::pin(run_embedded_write(false, move || {
            store.record_audit(
                &tenant,
                &sandbox,
                &action,
                &actor,
                at_unix_ms,
                operation_id.as_deref(),
                &details,
            )
        }))
    }

    fn reconcile_node_restart<'a>(
        &'a self,
        node: &'a NodeId,
    ) -> RepoFuture<'a, Result<u64, ControlError>> {
        let store = self.clone();
        let node = node.clone();
        Box::pin(run_embedded_write(false, move || {
            store.reconcile_node_restart(&node)
        }))
    }

    fn reconcile_node_reattach<'a>(
        &'a self,
        node: &'a NodeId,
        reattached: &'a [crate::ReattachedSandbox],
        at_unix_ms: u64,
    ) -> RepoFuture<'a, Result<crate::ReattachReconciliationReport, ControlError>> {
        let store = self.clone();
        let node = node.clone();
        let reattached = reattached.to_vec();
        Box::pin(run_embedded_write(false, move || {
            store.reconcile_node_reattach(&node, &reattached, at_unix_ms)
        }))
    }

    fn reconcile_node_restart_preserving<'a>(
        &'a self,
        node: &'a NodeId,
        preserved_sandboxes: &'a HashSet<String>,
    ) -> RepoFuture<'a, Result<NodeRestartReconcileReport, ControlError>> {
        let store = self.clone();
        let node = node.clone();
        let preserved = preserved_sandboxes.clone();
        Box::pin(run_embedded_write(false, move || {
            store.reconcile_node_restart_preserving(&node, &preserved)
        }))
    }

    fn list_sandboxes_page<'a>(
        &'a self,
        filter: &'a SandboxListFilter,
    ) -> RepoFuture<'a, Result<SandboxListPage, ControlError>> {
        Box::pin(std::future::ready(self.list_sandboxes_page(filter)))
    }

    fn list_operations_page<'a>(
        &'a self,
        filter: &'a OperationListFilter,
    ) -> RepoFuture<'a, Result<OperationListPage, ControlError>> {
        Box::pin(std::future::ready(self.list_operations_page(filter)))
    }
    fn reconcile_autopause(
        &self,
        now_unix_ms: u64,
    ) -> RepoFuture<'_, Result<Vec<OperationRef>, ControlError>> {
        let store = self.as_embedded().clone();
        Box::pin(run_embedded_write(false, move || {
            store.reconcile_autopause(now_unix_ms)
        }))
    }

    fn reconcile_expired_leases(
        &self,
        now_unix_ms: u64,
    ) -> RepoFuture<'_, Result<Vec<OperationRef>, ControlError>> {
        let store = self.as_embedded().clone();
        Box::pin(run_embedded_write(false, move || {
            store.reconcile_expired_leases(now_unix_ms)
        }))
    }

    fn execute_defrag_step<'a>(
        &'a self,
        config: &'a DefragConfig,
        dry_run: bool,
    ) -> RepoFuture<'a, Result<DefragExecutionReport, ControlError>> {
        let store = self.clone();
        let config = *config;
        Box::pin(run_embedded_write(false, move || {
            store.execute_defrag_step(&config, dry_run)
        }))
    }

    fn prune_history(
        &self,
        audit_before_unix_ms: Option<u64>,
        ops_before_unix_ms: Option<u64>,
        max_rows: u64,
    ) -> RepoFuture<'_, Result<PruneStats, StoreError>> {
        let max_rows = usize::try_from(max_rows).unwrap_or(1_000);
        let store = self.clone();
        Box::pin(run_embedded_store_write(false, move || {
            store.prune_history(audit_before_unix_ms, ops_before_unix_ms, max_rows)
        }))
    }

    fn heartbeat_with_metrics<'a>(
        &'a self,
        node: &'a NodeId,
        metrics: NodeHeartbeatMetrics,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<(), ControlError>> {
        let store = self.clone();
        let node = node.clone();
        Box::pin(run_embedded_write(false, move || {
            store.heartbeat_with_metrics(&node, metrics, now_unix_ms)
        }))
    }

    fn execute_rebalance_step<'a>(
        &'a self,
        config: &'a RebalanceConfig,
        dry_run: bool,
    ) -> RepoFuture<'a, Result<RebalanceExecutionReport, ControlError>> {
        let store = self.clone();
        let config = *config;
        Box::pin(run_embedded_write(false, move || {
            store.execute_rebalance_step(&config, dry_run)
        }))
    }

    fn queue_pending_assignment<'a>(
        &'a self,
        key: &'a SandboxKey,
        expected_revision: u64,
    ) -> RepoFuture<'a, Result<u64, ControlError>> {
        let store = self.clone();
        let key = key.clone();
        Box::pin(run_embedded_write(false, move || {
            store.queue_pending_assignment(&key, expected_revision)
        }))
    }

    fn claim_pending_assignments(
        &self,
        strategy: SchedulerStrategy,
        now_unix_ms: u64,
        max_heartbeat_age_ms: u64,
    ) -> RepoFuture<'_, Result<Vec<(NodeId, NodeCommand)>, ControlError>> {
        let store = self.clone();
        Box::pin(run_embedded_write(false, move || {
            store.claim_pending_assignments(strategy, now_unix_ms, max_heartbeat_age_ms)
        }))
    }

    fn try_acquire_autoscaler_lease<'a>(
        &'a self,
        holder: &'a str,
        now_unix_ms: u64,
        lease_ttl_ms: u64,
    ) -> RepoFuture<'a, Result<Option<BTreeMap<String, u64>>, ControlError>> {
        let store = self.clone();
        let holder = holder.to_owned();
        Box::pin(run_embedded_write(false, move || {
            store.try_acquire_autoscaler_lease(&holder, now_unix_ms, lease_ttl_ms)
        }))
    }

    fn commit_autoscaler_state<'a>(
        &'a self,
        holder: &'a str,
        idle_since_ms: &'a BTreeMap<String, u64>,
        release_lease: bool,
    ) -> RepoFuture<'a, Result<(), ControlError>> {
        let store = self.clone();
        let holder = holder.to_owned();
        let idle = idle_since_ms.clone();
        Box::pin(run_embedded_write(false, move || {
            store.commit_autoscaler_state(&holder, &idle, release_lease)
        }))
    }

    fn find_sandbox_by_id<'a>(
        &'a self,
        sandbox_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<PersistedSandbox>, StoreError>> {
        Box::pin(std::future::ready(Ok(self.find_sandbox_by_id(sandbox_id))))
    }

    fn node_capacities(&self) -> RepoFuture<'_, Result<Vec<crate::NodeCapacityView>, StoreError>> {
        Box::pin(std::future::ready(Ok(self.node_capacities())))
    }

    fn list_nodes(&self) -> RepoFuture<'_, Result<Vec<crate::PersistedNode>, StoreError>> {
        Box::pin(std::future::ready(Ok(self.list_nodes())))
    }

    fn get_node<'a>(
        &'a self,
        node_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<crate::PersistedNode>, StoreError>> {
        Box::pin(std::future::ready(Ok(self.get_node(node_id))))
    }

    fn tenant_allocated_disk_mib<'a>(
        &'a self,
        tenant: &'a str,
    ) -> RepoFuture<'a, Result<u64, StoreError>> {
        Box::pin(std::future::ready(Ok(
            self.tenant_allocated_disk_mib(tenant)
        )))
    }

    fn active_anti_affinity_peers<'a>(
        &'a self,
        tenant: &'a str,
        anti_affinity_key: &'a str,
        exclude_sandbox: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<mabox_core::fsm::postgres_ha::PlacedPeer>, StoreError>> {
        Box::pin(std::future::ready(Ok(self.active_anti_affinity_peers(
            tenant,
            anti_affinity_key,
            exclude_sandbox,
        ))))
    }

    fn fork_with_policy<'a>(
        &'a self,
        source: &'a SandboxKey,
        child: &'a SandboxKey,
        idempotency_key: &'a IdempotencyKey,
        now_unix_ms: u64,
        policy_override: Option<&'a SandboxPolicy>,
    ) -> RepoFuture<'a, Result<OperationRef, ControlError>> {
        let store = self.clone();
        let source = source.clone();
        let child = child.clone();
        let idempotency_key = idempotency_key.clone();
        let policy_override = policy_override.cloned();
        Box::pin(run_embedded_write(false, move || {
            store.fork_with_policy(
                &source,
                &child,
                &idempotency_key,
                now_unix_ms,
                policy_override.as_ref(),
            )
        }))
    }

    fn upsert_template<'a>(
        &'a self,
        record: &'a TemplateRecord,
    ) -> RepoFuture<'a, Result<TemplateRecord, ControlError>> {
        let store = self.clone();
        let record = record.clone();
        Box::pin(run_embedded_write(false, move || {
            store.upsert_template(&record)
        }))
    }

    fn get_template<'a>(
        &'a self,
        tenant: &'a str,
        id_or_alias: &'a str,
    ) -> RepoFuture<'a, Result<Option<TemplateRecord>, ControlError>> {
        Box::pin(std::future::ready(Ok(
            self.get_template(tenant, id_or_alias)
        )))
    }

    fn list_templates<'a>(
        &'a self,
        tenant: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<TemplateRecord>, ControlError>> {
        Box::pin(std::future::ready(Ok(self.list_templates(tenant))))
    }

    fn delete_template<'a>(
        &'a self,
        tenant: &'a str,
        id_or_alias: &'a str,
    ) -> RepoFuture<'a, Result<Option<TemplateRecord>, ControlError>> {
        let store = self.clone();
        let tenant = tenant.to_owned();
        let id_or_alias = id_or_alias.to_owned();
        Box::pin(run_embedded_write(false, move || {
            store.delete_template(&tenant, &id_or_alias)
        }))
    }

    fn claim_pending_template_builds<'a>(
        &'a self,
        node_id: &'a str,
        pool: &'a str,
        max_claims: usize,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<Vec<NodeTemplateBuildDispatch>, ControlError>> {
        let store = self.clone();
        let node_id = node_id.to_owned();
        let pool = pool.to_owned();
        Box::pin(run_embedded_write(false, move || {
            store.claim_pending_template_builds(&node_id, &pool, max_claims, now_unix_ms)
        }))
    }

    fn apply_template_build_event<'a>(
        &'a self,
        event: &'a TemplateBuildEvent,
    ) -> RepoFuture<'a, Result<TemplateRecord, ControlError>> {
        let store = self.clone();
        let event = event.clone();
        Box::pin(run_embedded_write(false, move || {
            store.apply_template_build_event(&event)
        }))
    }

    fn create_template_build<'a>(
        &'a self,
        input: &'a CreateTemplateBuildInput,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<(TemplateRecord, TemplateBuildRecord), ControlError>> {
        let store = self.clone();
        let input = input.clone();
        Box::pin(run_embedded_write(false, move || {
            store.create_template_build(&input, now_unix_ms)
        }))
    }

    fn start_template_build<'a>(
        &'a self,
        tenant: &'a str,
        template_id: &'a str,
        build_id: &'a str,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<(TemplateRecord, TemplateBuildRecord), ControlError>> {
        let store = self.clone();
        let tenant = tenant.to_owned();
        let template_id = template_id.to_owned();
        let build_id = build_id.to_owned();
        Box::pin(run_embedded_write(false, move || {
            store.start_template_build(&tenant, &template_id, &build_id, now_unix_ms)
        }))
    }

    fn cancel_template_build<'a>(
        &'a self,
        tenant: &'a str,
        template_id: &'a str,
        build_id: &'a str,
        reason: Option<&'a str>,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<(TemplateRecord, TemplateBuildRecord), ControlError>> {
        let store = self.clone();
        let tenant = tenant.to_owned();
        let template_id = template_id.to_owned();
        let build_id = build_id.to_owned();
        let reason = reason.map(str::to_owned);
        Box::pin(run_embedded_write(false, move || {
            store.cancel_template_build(
                &tenant,
                &template_id,
                &build_id,
                reason.as_deref(),
                now_unix_ms,
            )
        }))
    }

    fn reap_expired_template_builds(
        &self,
        now_unix_ms: u64,
    ) -> RepoFuture<'_, Result<Vec<TemplateBuildRecord>, ControlError>> {
        let store = self.clone();
        Box::pin(run_embedded_write(false, move || {
            store.reap_expired_template_builds(now_unix_ms)
        }))
    }

    fn restore_checkpoint<'a>(
        &'a self,
        key: &'a SandboxKey,
        node: &'a NodeId,
        expected_revision: u64,
        idempotency_key: &'a IdempotencyKey,
        checkpoint_id: Option<&'a str>,
    ) -> RepoFuture<'a, Result<NodeCommand, ControlError>> {
        let store = self.clone();
        let key = key.clone();
        let node = node.clone();
        let idempotency_key = idempotency_key.clone();
        let checkpoint_id = checkpoint_id.map(ToOwned::to_owned);
        Box::pin(run_embedded_write(false, move || {
            store.restore_checkpoint(
                &key,
                &node,
                expected_revision,
                &idempotency_key,
                checkpoint_id.as_deref(),
            )
        }))
    }

    fn restore_checkpoint_with_options<'a>(
        &'a self,
        key: &'a SandboxKey,
        node: &'a NodeId,
        expected_revision: u64,
        idempotency_key: &'a IdempotencyKey,
        checkpoint_id: Option<&'a str>,
        options: &'a crate::RestoreOptions,
    ) -> RepoFuture<'a, Result<NodeCommand, ControlError>> {
        let store = self.clone();
        let key = key.clone();
        let node = node.clone();
        let idempotency_key = idempotency_key.clone();
        let checkpoint_id = checkpoint_id.map(ToOwned::to_owned);
        let options = options.clone();
        Box::pin(run_embedded_write(false, move || {
            store.restore_checkpoint_with_options(
                &key,
                &node,
                expected_revision,
                &idempotency_key,
                checkpoint_id.as_deref(),
                &options,
            )
        }))
    }

    fn fork_from_checkpoint<'a>(
        &'a self,
        source: &'a SandboxKey,
        child: &'a SandboxKey,
        idempotency_key: &'a IdempotencyKey,
        now_unix_ms: u64,
        policy_override: Option<&'a SandboxPolicy>,
        checkpoint_id: Option<&'a str>,
    ) -> RepoFuture<'a, Result<OperationRef, ControlError>> {
        let store = self.clone();
        let source = source.clone();
        let child = child.clone();
        let idempotency_key = idempotency_key.clone();
        let policy_override = policy_override.cloned();
        let checkpoint_id = checkpoint_id.map(ToOwned::to_owned);
        Box::pin(run_embedded_write(false, move || {
            store.fork_from_checkpoint(
                &source,
                &child,
                &idempotency_key,
                now_unix_ms,
                policy_override.as_ref(),
                checkpoint_id.as_deref(),
            )
        }))
    }

    fn fork_from_checkpoint_with_options<'a>(
        &'a self,
        source: &'a SandboxKey,
        child: &'a SandboxKey,
        idempotency_key: &'a IdempotencyKey,
        now_unix_ms: u64,
        policy_override: Option<&'a SandboxPolicy>,
        checkpoint_id: Option<&'a str>,
        options: &'a crate::RestoreOptions,
    ) -> RepoFuture<'a, Result<OperationRef, ControlError>> {
        let store = self.clone();
        let source = source.clone();
        let child = child.clone();
        let idempotency_key = idempotency_key.clone();
        let policy_override = policy_override.cloned();
        let checkpoint_id = checkpoint_id.map(ToOwned::to_owned);
        let options = options.clone();
        Box::pin(run_embedded_write(false, move || {
            store.fork_from_checkpoint_with_options(
                &source,
                &child,
                &idempotency_key,
                now_unix_ms,
                policy_override.as_ref(),
                checkpoint_id.as_deref(),
                &options,
            )
        }))
    }

    fn upsert_checkpoint<'a>(
        &'a self,
        record: &'a CheckpointRecord,
    ) -> RepoFuture<'a, Result<CheckpointRecord, ControlError>> {
        let store = self.clone();
        let record = record.clone();
        Box::pin(run_embedded_write(false, move || {
            store.upsert_checkpoint(&record)
        }))
    }

    fn get_checkpoint<'a>(
        &'a self,
        tenant: &'a str,
        sandbox: &'a str,
        checkpoint_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<CheckpointRecord>, ControlError>> {
        Box::pin(std::future::ready(Ok(self.get_checkpoint(
            tenant,
            sandbox,
            checkpoint_id,
        ))))
    }

    fn list_checkpoints<'a>(
        &'a self,
        tenant: Option<&'a str>,
        sandbox: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<CheckpointRecord>, ControlError>> {
        Box::pin(std::future::ready(Ok(
            self.list_checkpoints(tenant, sandbox)
        )))
    }

    fn request_delete_checkpoint<'a>(
        &'a self,
        tenant: &'a str,
        sandbox: &'a str,
        checkpoint_id: &'a str,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<CheckpointRecord, ControlError>> {
        let store = self.clone();
        let tenant = tenant.to_owned();
        let sandbox = sandbox.to_owned();
        let checkpoint_id = checkpoint_id.to_owned();
        Box::pin(run_embedded_write(false, move || {
            store.request_delete_checkpoint(&tenant, &sandbox, &checkpoint_id, now_unix_ms)
        }))
    }

    fn pending_checkpoint_deletes<'a>(
        &'a self,
        pool: &'a str,
        max_items: usize,
    ) -> RepoFuture<'a, Result<Vec<NodeCheckpointDeleteDispatch>, ControlError>> {
        Box::pin(std::future::ready(Ok(
            self.pending_checkpoint_deletes(pool, max_items)
        )))
    }

    fn apply_checkpoint_delete_event<'a>(
        &'a self,
        event: &'a CheckpointDeleteEvent,
    ) -> RepoFuture<'a, Result<Option<CheckpointRecord>, ControlError>> {
        let store = self.clone();
        let event = event.clone();
        Box::pin(run_embedded_write(false, move || {
            store.apply_checkpoint_delete_event(&event)
        }))
    }

    fn apply_checkpoint_durability_event<'a>(
        &'a self,
        event: &'a crate::CheckpointDurabilityEvent,
    ) -> RepoFuture<'a, Result<Option<CheckpointRecord>, ControlError>> {
        let store = self.clone();
        let event = event.clone();
        Box::pin(run_embedded_write(false, move || {
            store.apply_checkpoint_durability_event(&event)
        }))
    }

    fn create_api_key<'a>(
        &'a self,
        record: &'a ApiKeyRecord,
    ) -> RepoFuture<'a, Result<ApiKeyRecord, ControlError>> {
        let store = self.clone();
        let record = record.clone();
        Box::pin(run_embedded_write(false, move || {
            store.create_api_key(&record)
        }))
    }

    fn get_api_key<'a>(
        &'a self,
        key_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<ApiKeyRecord>, ControlError>> {
        Box::pin(std::future::ready(Ok(self.get_api_key(key_id))))
    }

    fn list_api_keys<'a>(
        &'a self,
        tenant: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<ApiKeyRecord>, ControlError>> {
        Box::pin(std::future::ready(Ok(self.list_api_keys(tenant))))
    }

    fn revoke_api_key<'a>(
        &'a self,
        key_id: &'a str,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<Option<ApiKeyRecord>, ControlError>> {
        let store = self.clone();
        let key_id = key_id.to_owned();
        Box::pin(run_embedded_write(false, move || {
            store.revoke_api_key(&key_id, now_unix_ms)
        }))
    }

    fn set_node_lifecycle_state<'a>(
        &'a self,
        node: &'a NodeId,
        state: crate::NodeLifecycleState,
        reason: Option<String>,
        deadline_unix_ms: Option<u64>,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<crate::NodeCapacityView, ControlError>> {
        let store = self.clone();
        let node = node.clone();
        Box::pin(run_embedded_write(false, move || {
            store.set_node_lifecycle_state(&node, state, reason, deadline_unix_ms, now_unix_ms)
        }))
    }

    fn apply_emergency_checkpoint<'a>(
        &'a self,
        report: &'a crate::EmergencyCheckpointReport,
    ) -> RepoFuture<'a, Result<SandboxRecord, ControlError>> {
        let store = self.clone();
        let report = report.clone();
        Box::pin(run_embedded_write(false, move || {
            store.apply_emergency_checkpoint(&report)
        }))
    }

    fn register_release<'a>(
        &'a self,
        manifest: &'a crate::ReleaseManifest,
    ) -> RepoFuture<'a, Result<crate::ReleaseManifest, ControlError>> {
        let store = self.clone();
        let manifest = manifest.clone();
        Box::pin(run_embedded_write(false, move || {
            store.register_release(&manifest)
        }))
    }

    fn get_release<'a>(
        &'a self,
        release_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<crate::ReleaseManifest>, ControlError>> {
        Box::pin(std::future::ready(Ok(self.get_release(release_id))))
    }

    fn list_releases(&self) -> RepoFuture<'_, Result<Vec<crate::ReleaseManifest>, ControlError>> {
        Box::pin(std::future::ready(Ok(self.list_releases())))
    }

    fn create_rollout<'a>(
        &'a self,
        rollout: &'a crate::RolloutRecord,
    ) -> RepoFuture<'a, Result<crate::RolloutRecord, ControlError>> {
        let store = self.clone();
        let rollout = rollout.clone();
        Box::pin(run_embedded_write(false, move || {
            store.create_rollout(&rollout)
        }))
    }

    fn get_rollout<'a>(
        &'a self,
        rollout_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<crate::RolloutRecord>, ControlError>> {
        Box::pin(std::future::ready(Ok(self.get_rollout(rollout_id))))
    }

    fn list_rollouts<'a>(
        &'a self,
        pool: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<crate::RolloutRecord>, ControlError>> {
        Box::pin(std::future::ready(Ok(self.list_rollouts(pool))))
    }

    fn update_rollout<'a>(
        &'a self,
        rollout: &'a crate::RolloutRecord,
    ) -> RepoFuture<'a, Result<crate::RolloutRecord, ControlError>> {
        let store = self.clone();
        let rollout = rollout.clone();
        Box::pin(run_embedded_write(false, move || {
            store.update_rollout(&rollout)
        }))
    }

    fn create_exchange<'a>(
        &'a self,
        request: &'a crate::CreateExchangeRequest,
    ) -> RepoFuture<'a, Result<crate::ExchangeRecord, ControlError>> {
        let store = self.clone();
        let request = request.clone();
        Box::pin(run_embedded_write(false, move || {
            store.create_exchange(&request)
        }))
    }

    fn get_exchange<'a>(
        &'a self,
        tenant: &'a str,
        exchange_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<crate::ExchangeRecord>, ControlError>> {
        Box::pin(std::future::ready(Ok(
            self.get_exchange(tenant, exchange_id)
        )))
    }

    fn list_exchanges<'a>(
        &'a self,
        tenant: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<crate::ExchangeRecord>, ControlError>> {
        Box::pin(std::future::ready(Ok(self.list_exchanges(tenant))))
    }

    fn seal_exchange_pack<'a>(
        &'a self,
        request: &'a crate::SealPackRequest,
    ) -> RepoFuture<'a, Result<crate::ExchangeRecord, ControlError>> {
        let store = self.clone();
        let request = request.clone();
        Box::pin(run_embedded_write(false, move || {
            store.seal_exchange_pack(&request)
        }))
    }

    fn commit_exchange_barrier<'a>(
        &'a self,
        request: &'a crate::CommitBarrierRequest,
    ) -> RepoFuture<'a, Result<crate::ExchangeRecord, ControlError>> {
        let store = self.clone();
        let request = request.clone();
        Box::pin(run_embedded_write(false, move || {
            store.commit_exchange_barrier(&request)
        }))
    }

    fn list_exchange_ranges<'a>(
        &'a self,
        query: &'a crate::ExchangeRangeQuery,
    ) -> RepoFuture<'a, Result<crate::ExchangeRangesResponse, ControlError>> {
        Box::pin(std::future::ready(self.list_exchange_ranges(query)))
    }

    fn drop_exchange<'a>(
        &'a self,
        tenant: &'a str,
        exchange_id: &'a str,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<Option<crate::ExchangeRecord>, ControlError>> {
        let store = self.clone();
        let tenant = tenant.to_owned();
        let exchange_id = exchange_id.to_owned();
        Box::pin(run_embedded_write(false, move || {
            store.drop_exchange(&tenant, &exchange_id, now_unix_ms)
        }))
    }

    fn create_private_network<'a>(
        &'a self,
        request: &'a crate::CreatePrivateNetworkRequest,
    ) -> RepoFuture<'a, Result<crate::PrivateNetworkRecord, ControlError>> {
        let store = self.clone();
        let request = request.clone();
        Box::pin(run_embedded_write(false, move || {
            store.create_private_network(&request)
        }))
    }

    fn get_private_network<'a>(
        &'a self,
        tenant: &'a str,
        network_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<crate::PrivateNetworkRecord>, ControlError>> {
        Box::pin(std::future::ready(Ok(
            self.get_private_network(tenant, network_id)
        )))
    }

    fn list_private_networks<'a>(
        &'a self,
        tenant: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<crate::PrivateNetworkRecord>, ControlError>> {
        Box::pin(std::future::ready(Ok(self.list_private_networks(tenant))))
    }

    fn delete_private_network<'a>(
        &'a self,
        tenant: &'a str,
        network_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<crate::PrivateNetworkRecord>, ControlError>> {
        let store = self.clone();
        let tenant = tenant.to_owned();
        let network_id = network_id.to_owned();
        Box::pin(run_embedded_write(false, move || {
            store.delete_private_network(&tenant, &network_id)
        }))
    }

    fn clone_private_network<'a>(
        &'a self,
        request: &'a crate::ClonePrivateNetworkRequest,
    ) -> RepoFuture<'a, Result<crate::PrivateNetworkRecord, ControlError>> {
        let store = self.clone();
        let request = request.clone();
        Box::pin(run_embedded_write(false, move || {
            store.clone_private_network(&request)
        }))
    }

    fn list_private_network_endpoints<'a>(
        &'a self,
        tenant: &'a str,
        network_id: &'a str,
    ) -> RepoFuture<'a, Result<Vec<crate::PrivateNetworkEndpoint>, ControlError>> {
        Box::pin(std::future::ready(
            self.list_private_network_endpoints(tenant, network_id),
        ))
    }

    fn node_private_network_syncs<'a>(
        &'a self,
        node_id: &'a str,
    ) -> RepoFuture<'a, Result<Vec<crate::NodePrivateNetworkSync>, ControlError>> {
        Box::pin(std::future::ready(Ok(
            self.node_private_network_syncs(node_id)
        )))
    }

    fn create_volume<'a>(
        &'a self,
        request: &'a crate::CreateVolumeRequest,
    ) -> RepoFuture<'a, Result<crate::VolumeRecord, ControlError>> {
        let store = self.clone();
        let request = request.clone();
        Box::pin(run_embedded_write(false, move || {
            store.create_volume(&request)
        }))
    }

    fn get_volume<'a>(
        &'a self,
        tenant: &'a str,
        volume_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<crate::VolumeRecord>, ControlError>> {
        Box::pin(std::future::ready(Ok(self.get_volume(tenant, volume_id))))
    }

    fn list_volumes<'a>(
        &'a self,
        tenant: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<crate::VolumeRecord>, ControlError>> {
        Box::pin(std::future::ready(Ok(self.list_volumes(tenant))))
    }

    fn delete_volume<'a>(
        &'a self,
        tenant: &'a str,
        volume_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<crate::VolumeRecord>, ControlError>> {
        let store = self.clone();
        let tenant = tenant.to_owned();
        let volume_id = volume_id.to_owned();
        Box::pin(run_embedded_write(false, move || {
            store.delete_volume(&tenant, &volume_id)
        }))
    }

    fn attach_volume<'a>(
        &'a self,
        request: &'a crate::AttachVolumeRequest,
    ) -> RepoFuture<'a, Result<crate::VolumeRecord, ControlError>> {
        let store = self.clone();
        let request = request.clone();
        Box::pin(run_embedded_write(false, move || {
            store.attach_volume(&request)
        }))
    }

    fn detach_volume<'a>(
        &'a self,
        request: &'a crate::DetachVolumeRequest,
    ) -> RepoFuture<'a, Result<crate::VolumeRecord, ControlError>> {
        let store = self.clone();
        let request = request.clone();
        Box::pin(run_embedded_write(false, move || {
            store.detach_volume(&request)
        }))
    }

    fn fence_volume<'a>(
        &'a self,
        request: &'a crate::FenceVolumeRequest,
    ) -> RepoFuture<'a, Result<crate::VolumeRecord, ControlError>> {
        let store = self.clone();
        let request = request.clone();
        Box::pin(run_embedded_write(false, move || {
            store.fence_volume(&request)
        }))
    }

    fn fork_volume<'a>(
        &'a self,
        request: &'a crate::ForkVolumeRequest,
    ) -> RepoFuture<'a, Result<crate::VolumeRecord, ControlError>> {
        let store = self.clone();
        let request = request.clone();
        Box::pin(run_embedded_write(false, move || {
            store.fork_volume(&request)
        }))
    }

    fn detach_sandbox_volumes<'a>(
        &'a self,
        tenant: &'a str,
        sandbox_id: &'a str,
        node_id: Option<&'a str>,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<usize, ControlError>> {
        let store = self.clone();
        let tenant = tenant.to_owned();
        let sandbox_id = sandbox_id.to_owned();
        let node_id = node_id.map(ToOwned::to_owned);
        Box::pin(run_embedded_write(false, move || {
            store.detach_sandbox_volumes(&tenant, &sandbox_id, node_id.as_deref(), now_unix_ms)
        }))
    }

    fn list_healthy_cache_nodes<'a>(
        &'a self,
        pool: &'a str,
        requester_az: Option<&'a str>,
        exclude_node_id: Option<&'a str>,
        now_unix_ms: u64,
        max_heartbeat_age_ms: u64,
    ) -> RepoFuture<'a, Result<Vec<crate::CacheNodeInfo>, StoreError>> {
        Box::pin(std::future::ready(Ok(self.list_healthy_cache_nodes(
            pool,
            requester_az,
            exclude_node_id,
            now_unix_ms,
            max_heartbeat_age_ms,
        ))))
    }
}

// ---------------------------------------------------------------------------
// 4. Generic actor adapter for any synchronous `ControlStore` (FileStore,
//    JSONB PostgresStore, MemoryStore, or custom store).
// ---------------------------------------------------------------------------

enum ActorRequest {
    CheckReady(oneshot::Sender<Result<(), StoreError>>),
    LoadState(oneshot::Sender<Result<ControlState, StoreError>>),
    GetPublicSandbox(
        SandboxKey,
        oneshot::Sender<Result<SandboxRecord, ControlError>>,
    ),
    GetOperation(
        String,
        oneshot::Sender<Result<OperationLookup, ControlError>>,
    ),
    AuditEvents(oneshot::Sender<Result<Vec<AuditEvent>, StoreError>>),
    AutopauseDue(
        u64,
        oneshot::Sender<Result<Vec<SandboxRecord>, ControlError>>,
    ),
    ActiveCount(String, oneshot::Sender<Result<u64, StoreError>>),
    PendingDispatches(
        NodeId,
        oneshot::Sender<Result<PendingNodeDispatches, ControlError>>,
    ),
    CreateWithPolicy(
        Box<CreateRequest>,
        Box<SandboxPolicy>,
        oneshot::Sender<Result<OperationRef, ControlError>>,
    ),
    Heartbeat(
        NodeId,
        u32,
        u64,
        u64,
        oneshot::Sender<Result<(), ControlError>>,
    ),
    AssignNode(
        SandboxKey,
        NodeId,
        u64,
        IdempotencyKey,
        oneshot::Sender<Result<NodeCommand, ControlError>>,
    ),
    Restore(
        SandboxKey,
        NodeId,
        u64,
        IdempotencyKey,
        oneshot::Sender<Result<NodeCommand, ControlError>>,
    ),
    RequestNodeCommand {
        key: SandboxKey,
        expected_revision: u64,
        idempotency_key: IdempotencyKey,
        kind: OperationKind,
        desired: DesiredState,
        command_kind: NodeCommandKind,
        reply: oneshot::Sender<Result<OperationRef, ControlError>>,
    },
    ApplyNodeEvent(
        SandboxKey,
        NodeEvent,
        oneshot::Sender<Result<SandboxRecord, ControlError>>,
    ),
    Exec(
        SandboxKey,
        u64,
        IdempotencyKey,
        ExecRequest,
        oneshot::Sender<Result<ExecOperationRef, ControlError>>,
    ),
    ApplyNodeExecResult(
        SandboxKey,
        NodeExecResult,
        oneshot::Sender<Result<ExecRecord, ControlError>>,
    ),
    Fork(
        SandboxKey,
        SandboxKey,
        IdempotencyKey,
        u64,
        oneshot::Sender<Result<OperationRef, ControlError>>,
    ),
    RenewLease(
        SandboxKey,
        u64,
        u64,
        u64,
        oneshot::Sender<Result<SandboxRecord, ControlError>>,
    ),
    UpdateSandboxNetworkPolicy(
        SandboxKey,
        Box<crate::NetworkPolicy>,
        u64,
        oneshot::Sender<Result<SandboxRecord, ControlError>>,
    ),
    RecordAudit {
        tenant: String,
        sandbox: String,
        action: String,
        actor: String,
        at_unix_ms: u64,
        operation_id: Option<String>,
        details: Value,
        reply: oneshot::Sender<Result<AuditEvent, ControlError>>,
    },
    SetAuditSink(Option<std::sync::Arc<dyn crate::AuditStore>>),
    LookupIdempotencySandbox {
        tenant: String,
        idempotency_key: String,
        reply: oneshot::Sender<Result<Option<String>, StoreError>>,
    },
    ReconcileNodeRestart(NodeId, oneshot::Sender<Result<u64, ControlError>>),
    ReconcileNodeReattach(
        NodeId,
        Vec<crate::ReattachedSandbox>,
        u64,
        oneshot::Sender<Result<crate::ReattachReconciliationReport, ControlError>>,
    ),
    ReconcileNodeRestartPreserving(
        NodeId,
        HashSet<String>,
        oneshot::Sender<Result<NodeRestartReconcileReport, ControlError>>,
    ),
    ListSandboxesPage(
        Box<SandboxListFilter>,
        oneshot::Sender<Result<SandboxListPage, ControlError>>,
    ),
    ListOperationsPage(
        Box<OperationListFilter>,
        oneshot::Sender<Result<OperationListPage, ControlError>>,
    ),
    ReconcileAutopause(
        u64,
        oneshot::Sender<Result<Vec<OperationRef>, ControlError>>,
    ),
    ReconcileExpiredLeases(
        u64,
        oneshot::Sender<Result<Vec<OperationRef>, ControlError>>,
    ),
    ExecuteDefragStep(
        DefragConfig,
        bool,
        oneshot::Sender<Result<DefragExecutionReport, ControlError>>,
    ),
    PruneHistory(
        Option<u64>,
        Option<u64>,
        u64,
        oneshot::Sender<Result<PruneStats, StoreError>>,
    ),
    HeartbeatWithMetrics(
        NodeId,
        Box<NodeHeartbeatMetrics>,
        u64,
        oneshot::Sender<Result<(), ControlError>>,
    ),
    ExecuteRebalanceStep(
        RebalanceConfig,
        bool,
        oneshot::Sender<Result<RebalanceExecutionReport, ControlError>>,
    ),
    QueuePendingAssignment(SandboxKey, u64, oneshot::Sender<Result<u64, ControlError>>),
    ClaimPendingAssignments(
        SchedulerStrategy,
        u64,
        u64,
        oneshot::Sender<Result<Vec<(NodeId, NodeCommand)>, ControlError>>,
    ),
    TryAcquireAutoscalerLease(
        String,
        u64,
        u64,
        oneshot::Sender<Result<Option<BTreeMap<String, u64>>, ControlError>>,
    ),
    CommitAutoscalerState(
        String,
        BTreeMap<String, u64>,
        bool,
        oneshot::Sender<Result<(), ControlError>>,
    ),
    FindSandboxById(
        String,
        oneshot::Sender<Result<Option<PersistedSandbox>, StoreError>>,
    ),
    ForkWithPolicy(
        SandboxKey,
        SandboxKey,
        IdempotencyKey,
        u64,
        Option<Box<SandboxPolicy>>,
        oneshot::Sender<Result<OperationRef, ControlError>>,
    ),
    UpsertTemplate(
        Box<TemplateRecord>,
        oneshot::Sender<Result<TemplateRecord, ControlError>>,
    ),
    GetTemplate(
        String,
        String,
        oneshot::Sender<Result<Option<TemplateRecord>, ControlError>>,
    ),
    ListTemplates(
        Option<String>,
        oneshot::Sender<Result<Vec<TemplateRecord>, ControlError>>,
    ),
    DeleteTemplate(
        String,
        String,
        oneshot::Sender<Result<Option<TemplateRecord>, ControlError>>,
    ),
    ClaimPendingTemplateBuilds(
        String,
        String,
        usize,
        u64,
        oneshot::Sender<Result<Vec<NodeTemplateBuildDispatch>, ControlError>>,
    ),
    ApplyTemplateBuildEvent(
        Box<TemplateBuildEvent>,
        oneshot::Sender<Result<TemplateRecord, ControlError>>,
    ),
    CreateTemplateBuild(
        Box<CreateTemplateBuildInput>,
        u64,
        oneshot::Sender<Result<(TemplateRecord, TemplateBuildRecord), ControlError>>,
    ),
    StartTemplateBuild(
        String,
        String,
        String,
        u64,
        oneshot::Sender<Result<(TemplateRecord, TemplateBuildRecord), ControlError>>,
    ),
    CancelTemplateBuild(
        String,
        String,
        String,
        Option<String>,
        u64,
        oneshot::Sender<Result<(TemplateRecord, TemplateBuildRecord), ControlError>>,
    ),
    ReapExpiredTemplateBuilds(
        u64,
        oneshot::Sender<Result<Vec<TemplateBuildRecord>, ControlError>>,
    ),
    RestoreCheckpoint(
        SandboxKey,
        NodeId,
        u64,
        IdempotencyKey,
        Option<String>,
        Box<crate::RestoreOptions>,
        oneshot::Sender<Result<NodeCommand, ControlError>>,
    ),
    ForkFromCheckpoint(
        SandboxKey,
        SandboxKey,
        IdempotencyKey,
        u64,
        Option<Box<SandboxPolicy>>,
        Option<String>,
        Box<crate::RestoreOptions>,
        oneshot::Sender<Result<OperationRef, ControlError>>,
    ),
    UpsertCheckpoint(
        Box<CheckpointRecord>,
        oneshot::Sender<Result<CheckpointRecord, ControlError>>,
    ),
    GetCheckpoint(
        String,
        String,
        String,
        oneshot::Sender<Result<Option<CheckpointRecord>, ControlError>>,
    ),
    ListCheckpoints(
        Option<String>,
        Option<String>,
        oneshot::Sender<Result<Vec<CheckpointRecord>, ControlError>>,
    ),
    RequestDeleteCheckpoint(
        String,
        String,
        String,
        u64,
        oneshot::Sender<Result<CheckpointRecord, ControlError>>,
    ),
    PendingCheckpointDeletes(
        String,
        usize,
        oneshot::Sender<Result<Vec<NodeCheckpointDeleteDispatch>, ControlError>>,
    ),
    ApplyCheckpointDeleteEvent(
        Box<CheckpointDeleteEvent>,
        oneshot::Sender<Result<Option<CheckpointRecord>, ControlError>>,
    ),
    ApplyCheckpointDurabilityEvent(
        Box<crate::CheckpointDurabilityEvent>,
        oneshot::Sender<Result<Option<CheckpointRecord>, ControlError>>,
    ),
    CreateApiKey(
        Box<ApiKeyRecord>,
        oneshot::Sender<Result<ApiKeyRecord, ControlError>>,
    ),
    GetApiKey(
        String,
        oneshot::Sender<Result<Option<ApiKeyRecord>, ControlError>>,
    ),
    ListApiKeys(
        Option<String>,
        oneshot::Sender<Result<Vec<ApiKeyRecord>, ControlError>>,
    ),
    RevokeApiKey(
        String,
        u64,
        oneshot::Sender<Result<Option<ApiKeyRecord>, ControlError>>,
    ),
    SetNodeLifecycleState(
        NodeId,
        crate::NodeLifecycleState,
        Option<String>,
        Option<u64>,
        u64,
        oneshot::Sender<Result<crate::NodeCapacityView, ControlError>>,
    ),
    ApplyEmergencyCheckpoint(
        Box<crate::EmergencyCheckpointReport>,
        oneshot::Sender<Result<SandboxRecord, ControlError>>,
    ),
    RegisterRelease(
        Box<crate::ReleaseManifest>,
        oneshot::Sender<Result<crate::ReleaseManifest, ControlError>>,
    ),
    GetRelease(
        String,
        oneshot::Sender<Result<Option<crate::ReleaseManifest>, ControlError>>,
    ),
    ListReleases(oneshot::Sender<Result<Vec<crate::ReleaseManifest>, ControlError>>),
    CreateRollout(
        Box<crate::RolloutRecord>,
        oneshot::Sender<Result<crate::RolloutRecord, ControlError>>,
    ),
    GetRollout(
        String,
        oneshot::Sender<Result<Option<crate::RolloutRecord>, ControlError>>,
    ),
    ListRollouts(
        Option<String>,
        oneshot::Sender<Result<Vec<crate::RolloutRecord>, ControlError>>,
    ),
    UpdateRollout(
        Box<crate::RolloutRecord>,
        oneshot::Sender<Result<crate::RolloutRecord, ControlError>>,
    ),
    CreateExchange(
        Box<crate::CreateExchangeRequest>,
        oneshot::Sender<Result<crate::ExchangeRecord, ControlError>>,
    ),
    GetExchange(
        String,
        String,
        oneshot::Sender<Result<Option<crate::ExchangeRecord>, ControlError>>,
    ),
    ListExchanges(
        Option<String>,
        oneshot::Sender<Result<Vec<crate::ExchangeRecord>, ControlError>>,
    ),
    SealExchangePack(
        Box<crate::SealPackRequest>,
        oneshot::Sender<Result<crate::ExchangeRecord, ControlError>>,
    ),
    CommitExchangeBarrier(
        Box<crate::CommitBarrierRequest>,
        oneshot::Sender<Result<crate::ExchangeRecord, ControlError>>,
    ),
    ListExchangeRanges(
        Box<crate::ExchangeRangeQuery>,
        oneshot::Sender<Result<crate::ExchangeRangesResponse, ControlError>>,
    ),
    DropExchange(
        String,
        String,
        u64,
        oneshot::Sender<Result<Option<crate::ExchangeRecord>, ControlError>>,
    ),
    CreatePrivateNetwork(
        Box<crate::CreatePrivateNetworkRequest>,
        oneshot::Sender<Result<crate::PrivateNetworkRecord, ControlError>>,
    ),
    GetPrivateNetwork(
        String,
        String,
        oneshot::Sender<Result<Option<crate::PrivateNetworkRecord>, ControlError>>,
    ),
    ListPrivateNetworks(
        Option<String>,
        oneshot::Sender<Result<Vec<crate::PrivateNetworkRecord>, ControlError>>,
    ),
    DeletePrivateNetwork(
        String,
        String,
        oneshot::Sender<Result<Option<crate::PrivateNetworkRecord>, ControlError>>,
    ),
    ClonePrivateNetwork(
        Box<crate::ClonePrivateNetworkRequest>,
        oneshot::Sender<Result<crate::PrivateNetworkRecord, ControlError>>,
    ),
    ListPrivateNetworkEndpoints(
        String,
        String,
        oneshot::Sender<Result<Vec<crate::PrivateNetworkEndpoint>, ControlError>>,
    ),
    NodePrivateNetworkSyncs(
        String,
        oneshot::Sender<Result<Vec<crate::NodePrivateNetworkSync>, ControlError>>,
    ),
    CreateVolume(
        Box<crate::CreateVolumeRequest>,
        oneshot::Sender<Result<crate::VolumeRecord, ControlError>>,
    ),
    GetVolume(
        String,
        String,
        oneshot::Sender<Result<Option<crate::VolumeRecord>, ControlError>>,
    ),
    ListVolumes(
        Option<String>,
        oneshot::Sender<Result<Vec<crate::VolumeRecord>, ControlError>>,
    ),
    DeleteVolume(
        String,
        String,
        oneshot::Sender<Result<Option<crate::VolumeRecord>, ControlError>>,
    ),
    AttachVolume(
        Box<crate::AttachVolumeRequest>,
        oneshot::Sender<Result<crate::VolumeRecord, ControlError>>,
    ),
    DetachVolume(
        Box<crate::DetachVolumeRequest>,
        oneshot::Sender<Result<crate::VolumeRecord, ControlError>>,
    ),
    FenceVolume(
        Box<crate::FenceVolumeRequest>,
        oneshot::Sender<Result<crate::VolumeRecord, ControlError>>,
    ),
    ForkVolume(
        Box<crate::ForkVolumeRequest>,
        oneshot::Sender<Result<crate::VolumeRecord, ControlError>>,
    ),
    DetachSandboxVolumes {
        tenant: String,
        sandbox_id: String,
        node_id: Option<String>,
        now_unix_ms: u64,
        reply: oneshot::Sender<Result<usize, ControlError>>,
    },
    ListHealthyCacheNodes {
        pool: String,
        requester_az: Option<String>,
        exclude_node_id: Option<String>,
        now_unix_ms: u64,
        max_heartbeat_age_ms: u64,
        reply: oneshot::Sender<Result<Vec<crate::CacheNodeInfo>, StoreError>>,
    },
}

/// Lock-free MPSC actor adapter exposing any synchronous [`ControlStore`]
/// (`FileStore`, JSONB `PostgresStore`, `MemoryStore`, or custom store) as an
/// asynchronous [`ControlRepository`].
#[derive(Clone)]
pub struct ControlStoreRepository {
    name: &'static str,
    tx: mpsc::Sender<ActorRequest>,
}

impl fmt::Debug for ControlStoreRepository {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ControlStoreRepository")
            .field("backend", &self.name)
            .finish_non_exhaustive()
    }
}

impl ControlStoreRepository {
    /// Spawns a dedicated worker thread owning `ControlPlane<S>` behind a
    /// bounded lock-free MPSC channel.
    ///
    /// # Errors
    ///
    /// Returns an error string if the worker thread cannot be spawned.
    pub fn spawn<S>(name: &'static str, store: S) -> Result<Self, String>
    where
        S: ControlStore + Send + 'static,
    {
        let (tx, mut rx) = mpsc::channel::<ActorRequest>(LEGACY_REPO_CHANNEL_CAPACITY);
        thread::Builder::new()
            .name(format!("mabox-repo-{name}"))
            .spawn(move || {
                let mut plane = ControlPlane::new(store);
                while let Some(req) = rx.blocking_recv() {
                    dispatch_actor_request(&mut plane, req);
                }
            })
            .map_err(|error| format!("failed to spawn repository worker ({name}): {error}"))?;
        Ok(Self { name, tx })
    }

    async fn call_ctrl<T>(
        &self,
        build: impl FnOnce(oneshot::Sender<Result<T, ControlError>>) -> ActorRequest,
    ) -> Result<T, ControlError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx.send(build(reply_tx)).await.map_err(|_| {
            ControlError::Store(StoreError::Backend("repository worker unavailable".into()))
        })?;
        reply_rx.await.map_err(|_| {
            ControlError::Store(StoreError::Backend("repository worker terminated".into()))
        })?
    }

    async fn call_store<T>(
        &self,
        build: impl FnOnce(oneshot::Sender<Result<T, StoreError>>) -> ActorRequest,
    ) -> Result<T, StoreError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(build(reply_tx))
            .await
            .map_err(|_| StoreError::Backend("repository worker unavailable".into()))?;
        reply_rx
            .await
            .map_err(|_| StoreError::Backend("repository worker terminated".into()))?
    }
}

#[allow(clippy::too_many_lines)]
fn dispatch_actor_request<S: ControlStore>(plane: &mut ControlPlane<S>, req: ActorRequest) {
    match req {
        ActorRequest::CheckReady(reply) => {
            let _ = reply.send(plane.store.check_ready());
        }
        ActorRequest::LoadState(reply) => {
            let _ = reply.send(plane.store.load().map(ControlState::normalized));
        }
        ActorRequest::GetPublicSandbox(key, reply) => {
            let _ = reply.send(plane.get(&key));
        }
        ActorRequest::GetOperation(op_id, reply) => {
            let _ = reply.send(plane.get_operation(&op_id));
        }
        ActorRequest::AuditEvents(reply) => {
            let _ = reply.send(plane.store.audit_events());
        }
        ActorRequest::SetAuditSink(sink) => {
            plane.set_audit_sink(sink);
        }
        ActorRequest::LookupIdempotencySandbox {
            tenant,
            idempotency_key,
            reply,
        } => {
            let res = plane.store.load().map(|state| {
                let entry = state
                    .idempotency
                    .iter()
                    .find(|e| e.tenant == tenant && e.key == idempotency_key)?;
                state
                    .operations
                    .iter()
                    .find(|op| op.id == entry.operation_id)
                    .map(|op| op.sandbox.clone())
            });
            let _ = reply.send(res);
        }
        ActorRequest::AutopauseDue(now_unix_ms, reply) => {
            let _ = reply.send(plane.autopause_due(now_unix_ms));
        }
        ActorRequest::ActiveCount(tenant, reply) => {
            let res = plane.store.load().map(|state| {
                state
                    .sandboxes
                    .iter()
                    .filter(|sb| {
                        sb.tenant == tenant
                            && !matches!(
                                sb.observed,
                                crate::SandboxStateWire::Stopped | crate::SandboxStateWire::Failed
                            )
                    })
                    .count() as u64
            });
            let _ = reply.send(res);
        }
        ActorRequest::PendingDispatches(node, reply) => {
            let res = (|| {
                let commands = plane.pending_node_commands(&node)?;
                let execs = plane.pending_node_execs(&node)?;
                Ok((commands, execs))
            })();
            let _ = reply.send(res);
        }
        ActorRequest::CreateWithPolicy(request, policy, reply) => {
            let _ = reply.send(plane.create_with_policy(*request, *policy));
        }
        ActorRequest::Heartbeat(node, cpu, mem, now, reply) => {
            let _ = reply.send(plane.heartbeat(node, cpu, mem, now));
        }
        ActorRequest::AssignNode(key, node, rev, idem, reply) => {
            let _ = reply.send(plane.assign_node(&key, &node, rev, idem));
        }
        ActorRequest::Restore(key, node, rev, idem, reply) => {
            let _ = reply.send(plane.restore(&key, &node, rev, idem));
        }
        ActorRequest::RequestNodeCommand {
            key,
            expected_revision,
            idempotency_key,
            kind,
            desired,
            command_kind,
            reply,
        } => {
            let res = match (kind, desired, command_kind) {
                (
                    OperationKind::Snapshot | OperationKind::Pause,
                    DesiredState::Paused,
                    NodeCommandKind::Snapshot { checkpoint_id },
                ) => plane.pause(&key, expected_revision, idempotency_key, checkpoint_id),
                (
                    OperationKind::LiveDiskSnapshot,
                    DesiredState::Running,
                    NodeCommandKind::LiveDiskSnapshot {
                        checkpoint_id,
                        metadata,
                    },
                ) => plane.live_disk_snapshot(
                    &key,
                    expected_revision,
                    idempotency_key,
                    checkpoint_id,
                    metadata,
                ),
                (OperationKind::Resume, DesiredState::Running, NodeCommandKind::Resume) => {
                    plane.resume(&key, expected_revision, idempotency_key)
                }
                (OperationKind::Destroy, DesiredState::Stopped, NodeCommandKind::Destroy) => {
                    plane.destroy(&key, expected_revision, idempotency_key)
                }
                _ => Err(ControlError::InvalidNodeState(
                    "unsupported lifecycle command for generic ControlStore".into(),
                )),
            };
            let _ = reply.send(res);
        }
        ActorRequest::ApplyNodeEvent(key, event, reply) => {
            let _ = reply.send(plane.apply_node_event(&key, event));
        }
        ActorRequest::Exec(key, rev, idem, request, reply) => {
            let _ = reply.send(plane.exec(&key, rev, idem, request));
        }
        ActorRequest::ApplyNodeExecResult(key, result, reply) => {
            let _ = reply.send(plane.apply_node_exec_result(&key, result));
        }
        ActorRequest::Fork(source, child, idem, now, reply) => {
            let _ = reply.send(plane.fork(&source, child, idem, now));
        }
        ActorRequest::RenewLease(key, rev, ext, now, reply) => {
            let _ = reply.send(plane.renew_lease(&key, rev, ext, now));
        }
        ActorRequest::UpdateSandboxNetworkPolicy(key, network, now, reply) => {
            let _ = reply.send(plane.update_sandbox_network_policy(&key, &network, now));
        }
        ActorRequest::RecordAudit {
            tenant,
            sandbox,
            action,
            actor,
            at_unix_ms,
            operation_id,
            details,
            reply,
        } => {
            let _ = reply.send(plane.record_audit(
                &tenant,
                &sandbox,
                &action,
                &actor,
                at_unix_ms,
                operation_id,
                details,
            ));
        }
        ActorRequest::ReconcileNodeRestart(node, reply) => {
            let _ = reply.send(plane.reconcile_node_restart(&node));
        }
        ActorRequest::ReconcileNodeReattach(node, reattached, at_unix_ms, reply) => {
            let _ = reply.send(plane.reconcile_node_reattach(&node, &reattached, at_unix_ms));
        }
        ActorRequest::ReconcileNodeRestartPreserving(node, preserved, reply) => {
            let _ = reply.send(plane.reconcile_node_restart_preserving(&node, &preserved));
        }
        ActorRequest::ListSandboxesPage(filter, reply) => {
            let _ = reply.send(plane.list_sandboxes_page(&filter));
        }
        ActorRequest::ListOperationsPage(filter, reply) => {
            let _ = reply.send(plane.list_operations_page(&filter));
        }
        ActorRequest::ReconcileAutopause(now, reply) => {
            let _ = reply.send(plane.reconcile_autopause(now));
        }
        ActorRequest::ReconcileExpiredLeases(now, reply) => {
            let _ = reply.send(plane.reconcile_expired_leases(now));
        }
        ActorRequest::ExecuteDefragStep(config, dry_run, reply) => {
            let _ = reply.send(plane.execute_defrag_step(&config, dry_run));
        }
        ActorRequest::PruneHistory(audit_before, ops_before, max_rows, reply) => {
            let limit = usize::try_from(max_rows).unwrap_or(1_000);
            let _ = reply.send(plane.prune_history(audit_before, ops_before, limit));
        }
        ActorRequest::HeartbeatWithMetrics(node, metrics, now_unix_ms, reply) => {
            let _ = reply.send(plane.heartbeat_with_metrics(node, *metrics, now_unix_ms));
        }
        ActorRequest::ExecuteRebalanceStep(config, dry_run, reply) => {
            let _ = reply.send(plane.execute_rebalance_step(&config, dry_run));
        }
        ActorRequest::QueuePendingAssignment(key, expected_revision, reply) => {
            let _ = reply.send(plane.queue_pending_assignment(&key, expected_revision));
        }
        ActorRequest::ClaimPendingAssignments(strategy, now_unix_ms, max_age_ms, reply) => {
            let _ = reply.send(plane.claim_pending_assignments(strategy, now_unix_ms, max_age_ms));
        }
        ActorRequest::TryAcquireAutoscalerLease(holder, now_unix_ms, lease_ttl_ms, reply) => {
            let _ =
                reply.send(plane.try_acquire_autoscaler_lease(&holder, now_unix_ms, lease_ttl_ms));
        }
        ActorRequest::CommitAutoscalerState(holder, idle_since_ms, release_lease, reply) => {
            let _ =
                reply.send(plane.commit_autoscaler_state(&holder, &idle_since_ms, release_lease));
        }
        ActorRequest::FindSandboxById(sandbox_id, reply) => {
            let res = plane.store.load().map(|state| {
                state
                    .normalized()
                    .sandboxes
                    .into_iter()
                    .find(|sb| sb.sandbox == sandbox_id)
            });
            let _ = reply.send(res);
        }
        ActorRequest::ForkWithPolicy(
            source,
            child,
            idempotency_key,
            now_unix_ms,
            policy_override,
            reply,
        ) => {
            let _ = reply.send(plane.fork_with_policy(
                &source,
                child,
                idempotency_key,
                now_unix_ms,
                policy_override.map(|p| *p),
            ));
        }
        ActorRequest::UpsertTemplate(record, reply) => {
            let _ = reply.send(plane.upsert_template(&record));
        }
        ActorRequest::GetTemplate(tenant, id_or_alias, reply) => {
            let _ = reply.send(plane.get_template(&tenant, &id_or_alias));
        }
        ActorRequest::ListTemplates(tenant, reply) => {
            let _ = reply.send(plane.list_templates(tenant.as_deref()));
        }
        ActorRequest::DeleteTemplate(tenant, id_or_alias, reply) => {
            let _ = reply.send(plane.delete_template(&tenant, &id_or_alias));
        }
        ActorRequest::ClaimPendingTemplateBuilds(node_id, pool, max_claims, now_unix_ms, reply) => {
            let _ = reply.send(plane.claim_pending_template_builds(
                &node_id,
                &pool,
                max_claims,
                now_unix_ms,
            ));
        }
        ActorRequest::ApplyTemplateBuildEvent(event, reply) => {
            let _ = reply.send(plane.apply_template_build_event(&event));
        }
        ActorRequest::CreateTemplateBuild(input, now_unix_ms, reply) => {
            let _ = reply.send(plane.create_template_build(&input, now_unix_ms));
        }
        ActorRequest::StartTemplateBuild(tenant, template_id, build_id, now_unix_ms, reply) => {
            let _ = reply.send(plane.start_template_build(
                &tenant,
                &template_id,
                &build_id,
                now_unix_ms,
            ));
        }
        ActorRequest::CancelTemplateBuild(
            tenant,
            template_id,
            build_id,
            reason,
            now_unix_ms,
            reply,
        ) => {
            let _ = reply.send(plane.cancel_template_build(
                &tenant,
                &template_id,
                &build_id,
                reason.as_deref(),
                now_unix_ms,
            ));
        }
        ActorRequest::ReapExpiredTemplateBuilds(now_unix_ms, reply) => {
            let _ = reply.send(plane.reap_expired_template_builds(now_unix_ms));
        }
        ActorRequest::RestoreCheckpoint(
            key,
            node,
            expected_revision,
            idempotency_key,
            checkpoint_id,
            options,
            reply,
        ) => {
            let _ = reply.send(plane.restore_checkpoint_with_options(
                &key,
                &node,
                expected_revision,
                idempotency_key,
                checkpoint_id.as_deref(),
                &options,
            ));
        }
        ActorRequest::ForkFromCheckpoint(
            source,
            child,
            idempotency_key,
            now_unix_ms,
            policy_override,
            checkpoint_id,
            options,
            reply,
        ) => {
            let _ = reply.send(plane.fork_from_checkpoint_with_options(
                &source,
                child,
                idempotency_key,
                now_unix_ms,
                policy_override.map(|p| *p),
                checkpoint_id.as_deref(),
                &options,
            ));
        }
        ActorRequest::UpsertCheckpoint(record, reply) => {
            let _ = reply.send(plane.upsert_checkpoint(&record));
        }
        ActorRequest::GetCheckpoint(tenant, sandbox, checkpoint_id, reply) => {
            let _ = reply.send(plane.get_checkpoint(&tenant, &sandbox, &checkpoint_id));
        }
        ActorRequest::ListCheckpoints(tenant, sandbox, reply) => {
            let _ = reply.send(plane.list_checkpoints(tenant.as_deref(), sandbox.as_deref()));
        }
        ActorRequest::RequestDeleteCheckpoint(
            tenant,
            sandbox,
            checkpoint_id,
            now_unix_ms,
            reply,
        ) => {
            let _ = reply.send(plane.request_delete_checkpoint(
                &tenant,
                &sandbox,
                &checkpoint_id,
                now_unix_ms,
            ));
        }
        ActorRequest::PendingCheckpointDeletes(pool, max_items, reply) => {
            let _ = reply.send(plane.pending_checkpoint_deletes(&pool, max_items));
        }
        ActorRequest::ApplyCheckpointDeleteEvent(event, reply) => {
            let _ = reply.send(plane.apply_checkpoint_delete_event(&event));
        }
        ActorRequest::ApplyCheckpointDurabilityEvent(event, reply) => {
            let _ = reply.send(plane.apply_checkpoint_durability_event(&event));
        }
        ActorRequest::CreateApiKey(record, reply) => {
            let _ = reply.send(plane.create_api_key(*record));
        }
        ActorRequest::GetApiKey(key_id, reply) => {
            let _ = reply.send(plane.get_api_key(&key_id));
        }
        ActorRequest::ListApiKeys(tenant, reply) => {
            let _ = reply.send(plane.list_api_keys(tenant.as_deref()));
        }
        ActorRequest::RevokeApiKey(key_id, now_unix_ms, reply) => {
            let _ = reply.send(plane.revoke_api_key(&key_id, now_unix_ms));
        }
        ActorRequest::SetNodeLifecycleState(node, state, reason, deadline, now_ms, reply) => {
            let _ =
                reply.send(plane.set_node_lifecycle_state(&node, state, reason, deadline, now_ms));
        }
        ActorRequest::ApplyEmergencyCheckpoint(report, reply) => {
            let _ = reply.send(plane.apply_emergency_checkpoint(&report));
        }
        ActorRequest::RegisterRelease(manifest, reply) => {
            let _ = reply.send(plane.register_release(&manifest));
        }
        ActorRequest::GetRelease(release_id, reply) => {
            let _ = reply.send(plane.get_release(&release_id));
        }
        ActorRequest::ListReleases(reply) => {
            let _ = reply.send(plane.list_releases());
        }
        ActorRequest::CreateRollout(rollout, reply) => {
            let _ = reply.send(plane.create_rollout(&rollout));
        }
        ActorRequest::GetRollout(rollout_id, reply) => {
            let _ = reply.send(plane.get_rollout(&rollout_id));
        }
        ActorRequest::ListRollouts(pool, reply) => {
            let _ = reply.send(plane.list_rollouts(pool.as_deref()));
        }
        ActorRequest::UpdateRollout(rollout, reply) => {
            let _ = reply.send(plane.update_rollout(&rollout));
        }
        ActorRequest::CreateExchange(request, reply) => {
            let _ = reply.send(plane.create_exchange(&request));
        }
        ActorRequest::GetExchange(tenant, exchange_id, reply) => {
            let _ = reply.send(plane.get_exchange(&tenant, &exchange_id));
        }
        ActorRequest::ListExchanges(tenant, reply) => {
            let _ = reply.send(plane.list_exchanges(tenant.as_deref()));
        }
        ActorRequest::SealExchangePack(request, reply) => {
            let _ = reply.send(plane.seal_exchange_pack(&request));
        }
        ActorRequest::CommitExchangeBarrier(request, reply) => {
            let _ = reply.send(plane.commit_exchange_barrier(&request));
        }
        ActorRequest::ListExchangeRanges(query, reply) => {
            let _ = reply.send(plane.list_exchange_ranges(&query));
        }
        ActorRequest::DropExchange(tenant, exchange_id, now_unix_ms, reply) => {
            let _ = reply.send(plane.drop_exchange(&tenant, &exchange_id, now_unix_ms));
        }
        ActorRequest::CreatePrivateNetwork(request, reply) => {
            let _ = reply.send(plane.create_private_network(&request));
        }
        ActorRequest::GetPrivateNetwork(tenant, network_id, reply) => {
            let _ = reply.send(plane.get_private_network(&tenant, &network_id));
        }
        ActorRequest::ListPrivateNetworks(tenant, reply) => {
            let _ = reply.send(plane.list_private_networks(tenant.as_deref()));
        }
        ActorRequest::DeletePrivateNetwork(tenant, network_id, reply) => {
            let _ = reply.send(plane.delete_private_network(&tenant, &network_id));
        }
        ActorRequest::ClonePrivateNetwork(request, reply) => {
            let _ = reply.send(plane.clone_private_network(&request));
        }
        ActorRequest::ListPrivateNetworkEndpoints(tenant, network_id, reply) => {
            let _ = reply.send(plane.list_private_network_endpoints(&tenant, &network_id));
        }
        ActorRequest::NodePrivateNetworkSyncs(node_id, reply) => {
            let _ = reply.send(plane.node_private_network_syncs(&node_id));
        }
        ActorRequest::CreateVolume(request, reply) => {
            let _ = reply.send(plane.create_volume(&request));
        }
        ActorRequest::GetVolume(tenant, volume_id, reply) => {
            let _ = reply.send(plane.get_volume(&tenant, &volume_id));
        }
        ActorRequest::ListVolumes(tenant, reply) => {
            let _ = reply.send(plane.list_volumes(tenant.as_deref()));
        }
        ActorRequest::DeleteVolume(tenant, volume_id, reply) => {
            let _ = reply.send(plane.delete_volume(&tenant, &volume_id));
        }
        ActorRequest::AttachVolume(request, reply) => {
            let _ = reply.send(plane.attach_volume(&request));
        }
        ActorRequest::DetachVolume(request, reply) => {
            let _ = reply.send(plane.detach_volume(&request));
        }
        ActorRequest::FenceVolume(request, reply) => {
            let _ = reply.send(plane.fence_volume(&request));
        }
        ActorRequest::ForkVolume(request, reply) => {
            let _ = reply.send(plane.fork_volume(&request));
        }
        ActorRequest::DetachSandboxVolumes {
            tenant,
            sandbox_id,
            node_id,
            now_unix_ms,
            reply,
        } => {
            let _ = reply.send(plane.detach_sandbox_volumes(
                &tenant,
                &sandbox_id,
                node_id.as_deref(),
                now_unix_ms,
            ));
        }
        ActorRequest::ListHealthyCacheNodes {
            pool,
            requester_az,
            exclude_node_id,
            now_unix_ms,
            max_heartbeat_age_ms,
            reply,
        } => {
            let _ = reply.send(plane.list_healthy_cache_nodes(
                &pool,
                requester_az.as_deref(),
                exclude_node_id.as_deref(),
                now_unix_ms,
                max_heartbeat_age_ms,
            ));
        }
    }
}

impl ControlRepository for ControlStoreRepository {
    fn backend_name(&self) -> &'static str {
        self.name
    }

    fn check_ready(&self) -> RepoFuture<'_, Result<(), StoreError>> {
        Box::pin(self.call_store(ActorRequest::CheckReady))
    }

    fn load_state(&self) -> RepoFuture<'_, Result<ControlState, StoreError>> {
        Box::pin(self.call_store(ActorRequest::LoadState))
    }

    fn get_public_sandbox<'a>(
        &'a self,
        key: &'a SandboxKey,
    ) -> RepoFuture<'a, Result<SandboxRecord, ControlError>> {
        let key = key.clone();
        Box::pin(self.call_ctrl(move |reply| ActorRequest::GetPublicSandbox(key, reply)))
    }

    fn get_operation<'a>(
        &'a self,
        op_id: &'a str,
    ) -> RepoFuture<'a, Result<OperationLookup, ControlError>> {
        let op_id = op_id.to_owned();
        Box::pin(self.call_ctrl(move |reply| ActorRequest::GetOperation(op_id, reply)))
    }

    fn audit_events(&self) -> RepoFuture<'_, Result<Vec<AuditEvent>, StoreError>> {
        Box::pin(self.call_store(ActorRequest::AuditEvents))
    }

    fn set_audit_sink(&self, sink: Option<std::sync::Arc<dyn crate::AuditStore>>) {
        let _ = self.tx.try_send(ActorRequest::SetAuditSink(sink));
    }

    fn lookup_idempotency_sandbox<'a>(
        &'a self,
        tenant: &'a str,
        idempotency_key: &'a str,
    ) -> RepoFuture<'a, Result<Option<String>, StoreError>> {
        let tenant = tenant.to_owned();
        let idempotency_key = idempotency_key.to_owned();
        Box::pin(
            self.call_store(move |reply| ActorRequest::LookupIdempotencySandbox {
                tenant,
                idempotency_key,
                reply,
            }),
        )
    }

    fn autopause_due_records(
        &self,
        now_unix_ms: u64,
    ) -> RepoFuture<'_, Result<Vec<SandboxRecord>, ControlError>> {
        Box::pin(self.call_ctrl(move |reply| ActorRequest::AutopauseDue(now_unix_ms, reply)))
    }

    fn active_sandbox_count<'a>(
        &'a self,
        tenant: &'a str,
    ) -> RepoFuture<'a, Result<u64, StoreError>> {
        let tenant = tenant.to_owned();
        Box::pin(self.call_store(move |reply| ActorRequest::ActiveCount(tenant, reply)))
    }

    fn pending_dispatches<'a>(
        &'a self,
        node: &'a NodeId,
    ) -> RepoFuture<'a, Result<PendingNodeDispatches, ControlError>> {
        let node = node.clone();
        Box::pin(self.call_ctrl(move |reply| ActorRequest::PendingDispatches(node, reply)))
    }

    fn create_with_policy<'a>(
        &'a self,
        request: &'a CreateRequest,
        policy: &'a SandboxPolicy,
    ) -> RepoFuture<'a, Result<OperationRef, ControlError>> {
        let request = Box::new(request.clone());
        let policy = Box::new(policy.clone());
        Box::pin(
            self.call_ctrl(move |reply| ActorRequest::CreateWithPolicy(request, policy, reply)),
        )
    }

    fn heartbeat<'a>(
        &'a self,
        node: &'a NodeId,
        capacity_cpu: u32,
        capacity_memory_mib: u64,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<(), ControlError>> {
        let node = node.clone();
        Box::pin(self.call_ctrl(move |reply| {
            ActorRequest::Heartbeat(node, capacity_cpu, capacity_memory_mib, now_unix_ms, reply)
        }))
    }

    fn assign_node<'a>(
        &'a self,
        key: &'a SandboxKey,
        node: &'a NodeId,
        expected_revision: u64,
        idempotency_key: &'a IdempotencyKey,
    ) -> RepoFuture<'a, Result<NodeCommand, ControlError>> {
        let key = key.clone();
        let node = node.clone();
        let idem = idempotency_key.clone();
        Box::pin(self.call_ctrl(move |reply| {
            ActorRequest::AssignNode(key, node, expected_revision, idem, reply)
        }))
    }

    fn restore<'a>(
        &'a self,
        key: &'a SandboxKey,
        node: &'a NodeId,
        expected_revision: u64,
        idempotency_key: &'a IdempotencyKey,
    ) -> RepoFuture<'a, Result<NodeCommand, ControlError>> {
        let key = key.clone();
        let node = node.clone();
        let idem = idempotency_key.clone();
        Box::pin(self.call_ctrl(move |reply| {
            ActorRequest::Restore(key, node, expected_revision, idem, reply)
        }))
    }

    fn request_node_command<'a>(
        &'a self,
        key: &'a SandboxKey,
        expected_revision: u64,
        idempotency_key: &'a IdempotencyKey,
        kind: OperationKind,
        desired: DesiredState,
        command_kind: &'a NodeCommandKind,
    ) -> RepoFuture<'a, Result<OperationRef, ControlError>> {
        let key = key.clone();
        let idem = idempotency_key.clone();
        let command_kind = command_kind.clone();
        Box::pin(
            self.call_ctrl(move |reply| ActorRequest::RequestNodeCommand {
                key,
                expected_revision,
                idempotency_key: idem,
                kind,
                desired,
                command_kind,
                reply,
            }),
        )
    }

    fn apply_node_event<'a>(
        &'a self,
        key: &'a SandboxKey,
        event: &'a NodeEvent,
    ) -> RepoFuture<'a, Result<SandboxRecord, ControlError>> {
        let key = key.clone();
        let event = event.clone();
        Box::pin(self.call_ctrl(move |reply| ActorRequest::ApplyNodeEvent(key, event, reply)))
    }

    fn exec<'a>(
        &'a self,
        key: &'a SandboxKey,
        expected_revision: u64,
        idempotency_key: &'a IdempotencyKey,
        request: &'a ExecRequest,
    ) -> RepoFuture<'a, Result<ExecOperationRef, ControlError>> {
        let key = key.clone();
        let idem = idempotency_key.clone();
        let request = request.clone();
        Box::pin(self.call_ctrl(move |reply| {
            ActorRequest::Exec(key, expected_revision, idem, request, reply)
        }))
    }

    fn apply_node_exec_result<'a>(
        &'a self,
        key: &'a SandboxKey,
        result: &'a NodeExecResult,
    ) -> RepoFuture<'a, Result<ExecRecord, ControlError>> {
        let key = key.clone();
        let result = result.clone();
        Box::pin(self.call_ctrl(move |reply| ActorRequest::ApplyNodeExecResult(key, result, reply)))
    }

    fn fork<'a>(
        &'a self,
        source: &'a SandboxKey,
        child: &'a SandboxKey,
        idempotency_key: &'a IdempotencyKey,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<OperationRef, ControlError>> {
        let source = source.clone();
        let child = child.clone();
        let idem = idempotency_key.clone();
        Box::pin(
            self.call_ctrl(move |reply| {
                ActorRequest::Fork(source, child, idem, now_unix_ms, reply)
            }),
        )
    }

    fn renew_lease<'a>(
        &'a self,
        key: &'a SandboxKey,
        expected_revision: u64,
        extension_ms: u64,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<SandboxRecord, ControlError>> {
        let key = key.clone();
        Box::pin(self.call_ctrl(move |reply| {
            ActorRequest::RenewLease(key, expected_revision, extension_ms, now_unix_ms, reply)
        }))
    }

    fn update_sandbox_network_policy<'a>(
        &'a self,
        key: &'a SandboxKey,
        network: &'a crate::NetworkPolicy,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<SandboxRecord, ControlError>> {
        let key = key.clone();
        let network = Box::new(network.clone());
        Box::pin(self.call_ctrl(move |reply| {
            ActorRequest::UpdateSandboxNetworkPolicy(key, network, now_unix_ms, reply)
        }))
    }

    fn record_audit<'a>(
        &'a self,
        tenant: &'a str,
        sandbox: &'a str,
        action: &'a str,
        actor: &'a str,
        at_unix_ms: u64,
        operation_id: Option<&'a str>,
        details: &'a Value,
    ) -> RepoFuture<'a, Result<AuditEvent, ControlError>> {
        let tenant = tenant.to_owned();
        let sandbox = sandbox.to_owned();
        let action = action.to_owned();
        let actor = actor.to_owned();
        let operation_id = operation_id.map(str::to_owned);
        let details = details.clone();
        Box::pin(self.call_ctrl(move |reply| ActorRequest::RecordAudit {
            tenant,
            sandbox,
            action,
            actor,
            at_unix_ms,
            operation_id,
            details,
            reply,
        }))
    }

    fn reconcile_node_restart<'a>(
        &'a self,
        node: &'a NodeId,
    ) -> RepoFuture<'a, Result<u64, ControlError>> {
        let node = node.clone();
        Box::pin(self.call_ctrl(move |reply| ActorRequest::ReconcileNodeRestart(node, reply)))
    }

    fn reconcile_node_reattach<'a>(
        &'a self,
        node: &'a NodeId,
        reattached: &'a [crate::ReattachedSandbox],
        at_unix_ms: u64,
    ) -> RepoFuture<'a, Result<crate::ReattachReconciliationReport, ControlError>> {
        let node = node.clone();
        let reattached = reattached.to_vec();
        Box::pin(self.call_ctrl(move |reply| {
            ActorRequest::ReconcileNodeReattach(node, reattached, at_unix_ms, reply)
        }))
    }

    fn reconcile_node_restart_preserving<'a>(
        &'a self,
        node: &'a NodeId,
        preserved_sandboxes: &'a HashSet<String>,
    ) -> RepoFuture<'a, Result<NodeRestartReconcileReport, ControlError>> {
        let node = node.clone();
        let preserved = preserved_sandboxes.clone();
        Box::pin(self.call_ctrl(move |reply| {
            ActorRequest::ReconcileNodeRestartPreserving(node, preserved, reply)
        }))
    }

    fn list_sandboxes_page<'a>(
        &'a self,
        filter: &'a SandboxListFilter,
    ) -> RepoFuture<'a, Result<SandboxListPage, ControlError>> {
        let filter = Box::new(filter.clone());
        Box::pin(self.call_ctrl(move |reply| ActorRequest::ListSandboxesPage(filter, reply)))
    }

    fn list_operations_page<'a>(
        &'a self,
        filter: &'a OperationListFilter,
    ) -> RepoFuture<'a, Result<OperationListPage, ControlError>> {
        let filter = Box::new(filter.clone());
        Box::pin(self.call_ctrl(move |reply| ActorRequest::ListOperationsPage(filter, reply)))
    }
    fn reconcile_autopause(
        &self,
        now_unix_ms: u64,
    ) -> RepoFuture<'_, Result<Vec<OperationRef>, ControlError>> {
        Box::pin(self.call_ctrl(move |reply| ActorRequest::ReconcileAutopause(now_unix_ms, reply)))
    }

    fn reconcile_expired_leases(
        &self,
        now_unix_ms: u64,
    ) -> RepoFuture<'_, Result<Vec<OperationRef>, ControlError>> {
        Box::pin(
            self.call_ctrl(move |reply| ActorRequest::ReconcileExpiredLeases(now_unix_ms, reply)),
        )
    }

    fn execute_defrag_step<'a>(
        &'a self,
        config: &'a DefragConfig,
        dry_run: bool,
    ) -> RepoFuture<'a, Result<DefragExecutionReport, ControlError>> {
        let config = *config;
        Box::pin(
            self.call_ctrl(move |reply| ActorRequest::ExecuteDefragStep(config, dry_run, reply)),
        )
    }

    fn prune_history(
        &self,
        audit_before_unix_ms: Option<u64>,
        ops_before_unix_ms: Option<u64>,
        max_rows: u64,
    ) -> RepoFuture<'_, Result<PruneStats, StoreError>> {
        Box::pin(self.call_store(move |reply| {
            ActorRequest::PruneHistory(audit_before_unix_ms, ops_before_unix_ms, max_rows, reply)
        }))
    }

    fn heartbeat_with_metrics<'a>(
        &'a self,
        node: &'a NodeId,
        metrics: NodeHeartbeatMetrics,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<(), ControlError>> {
        let node = node.clone();
        Box::pin(self.call_ctrl(move |reply| {
            ActorRequest::HeartbeatWithMetrics(node, Box::new(metrics), now_unix_ms, reply)
        }))
    }

    fn execute_rebalance_step<'a>(
        &'a self,
        config: &'a RebalanceConfig,
        dry_run: bool,
    ) -> RepoFuture<'a, Result<RebalanceExecutionReport, ControlError>> {
        let config = *config;
        Box::pin(
            self.call_ctrl(move |reply| ActorRequest::ExecuteRebalanceStep(config, dry_run, reply)),
        )
    }

    fn queue_pending_assignment<'a>(
        &'a self,
        key: &'a SandboxKey,
        expected_revision: u64,
    ) -> RepoFuture<'a, Result<u64, ControlError>> {
        let key = key.clone();
        Box::pin(self.call_ctrl(move |reply| {
            ActorRequest::QueuePendingAssignment(key, expected_revision, reply)
        }))
    }

    fn claim_pending_assignments(
        &self,
        strategy: SchedulerStrategy,
        now_unix_ms: u64,
        max_heartbeat_age_ms: u64,
    ) -> RepoFuture<'_, Result<Vec<(NodeId, NodeCommand)>, ControlError>> {
        Box::pin(self.call_ctrl(move |reply| {
            ActorRequest::ClaimPendingAssignments(
                strategy,
                now_unix_ms,
                max_heartbeat_age_ms,
                reply,
            )
        }))
    }

    fn try_acquire_autoscaler_lease<'a>(
        &'a self,
        holder: &'a str,
        now_unix_ms: u64,
        lease_ttl_ms: u64,
    ) -> RepoFuture<'a, Result<Option<BTreeMap<String, u64>>, ControlError>> {
        let holder = holder.to_owned();
        Box::pin(self.call_ctrl(move |reply| {
            ActorRequest::TryAcquireAutoscalerLease(holder, now_unix_ms, lease_ttl_ms, reply)
        }))
    }

    fn commit_autoscaler_state<'a>(
        &'a self,
        holder: &'a str,
        idle_since_ms: &'a BTreeMap<String, u64>,
        release_lease: bool,
    ) -> RepoFuture<'a, Result<(), ControlError>> {
        let holder = holder.to_owned();
        let idle = idle_since_ms.clone();
        Box::pin(self.call_ctrl(move |reply| {
            ActorRequest::CommitAutoscalerState(holder, idle, release_lease, reply)
        }))
    }

    fn find_sandbox_by_id<'a>(
        &'a self,
        sandbox_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<PersistedSandbox>, StoreError>> {
        let sandbox_id = sandbox_id.to_owned();
        Box::pin(self.call_store(move |reply| ActorRequest::FindSandboxById(sandbox_id, reply)))
    }

    fn fork_with_policy<'a>(
        &'a self,
        source: &'a SandboxKey,
        child: &'a SandboxKey,
        idempotency_key: &'a IdempotencyKey,
        now_unix_ms: u64,
        policy_override: Option<&'a SandboxPolicy>,
    ) -> RepoFuture<'a, Result<OperationRef, ControlError>> {
        let source = source.clone();
        let child = child.clone();
        let idempotency_key = idempotency_key.clone();
        let policy_override = policy_override.cloned().map(Box::new);
        Box::pin(self.call_ctrl(move |reply| {
            ActorRequest::ForkWithPolicy(
                source,
                child,
                idempotency_key,
                now_unix_ms,
                policy_override,
                reply,
            )
        }))
    }

    fn upsert_template<'a>(
        &'a self,
        record: &'a TemplateRecord,
    ) -> RepoFuture<'a, Result<TemplateRecord, ControlError>> {
        let record = Box::new(record.clone());
        Box::pin(self.call_ctrl(move |reply| ActorRequest::UpsertTemplate(record, reply)))
    }

    fn get_template<'a>(
        &'a self,
        tenant: &'a str,
        id_or_alias: &'a str,
    ) -> RepoFuture<'a, Result<Option<TemplateRecord>, ControlError>> {
        let tenant = tenant.to_owned();
        let id_or_alias = id_or_alias.to_owned();
        Box::pin(self.call_ctrl(move |reply| ActorRequest::GetTemplate(tenant, id_or_alias, reply)))
    }

    fn list_templates<'a>(
        &'a self,
        tenant: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<TemplateRecord>, ControlError>> {
        let tenant = tenant.map(ToOwned::to_owned);
        Box::pin(self.call_ctrl(move |reply| ActorRequest::ListTemplates(tenant, reply)))
    }

    fn delete_template<'a>(
        &'a self,
        tenant: &'a str,
        id_or_alias: &'a str,
    ) -> RepoFuture<'a, Result<Option<TemplateRecord>, ControlError>> {
        let tenant = tenant.to_owned();
        let id_or_alias = id_or_alias.to_owned();
        Box::pin(
            self.call_ctrl(move |reply| ActorRequest::DeleteTemplate(tenant, id_or_alias, reply)),
        )
    }

    fn claim_pending_template_builds<'a>(
        &'a self,
        node_id: &'a str,
        pool: &'a str,
        max_claims: usize,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<Vec<NodeTemplateBuildDispatch>, ControlError>> {
        let node_id = node_id.to_owned();
        let pool = pool.to_owned();
        Box::pin(self.call_ctrl(move |reply| {
            ActorRequest::ClaimPendingTemplateBuilds(node_id, pool, max_claims, now_unix_ms, reply)
        }))
    }

    fn apply_template_build_event<'a>(
        &'a self,
        event: &'a TemplateBuildEvent,
    ) -> RepoFuture<'a, Result<TemplateRecord, ControlError>> {
        let event = Box::new(event.clone());
        Box::pin(self.call_ctrl(move |reply| ActorRequest::ApplyTemplateBuildEvent(event, reply)))
    }

    fn create_template_build<'a>(
        &'a self,
        input: &'a CreateTemplateBuildInput,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<(TemplateRecord, TemplateBuildRecord), ControlError>> {
        let input = Box::new(input.clone());
        Box::pin(
            self.call_ctrl(move |reply| {
                ActorRequest::CreateTemplateBuild(input, now_unix_ms, reply)
            }),
        )
    }

    fn start_template_build<'a>(
        &'a self,
        tenant: &'a str,
        template_id: &'a str,
        build_id: &'a str,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<(TemplateRecord, TemplateBuildRecord), ControlError>> {
        let tenant = tenant.to_owned();
        let template_id = template_id.to_owned();
        let build_id = build_id.to_owned();
        Box::pin(self.call_ctrl(move |reply| {
            ActorRequest::StartTemplateBuild(tenant, template_id, build_id, now_unix_ms, reply)
        }))
    }

    fn cancel_template_build<'a>(
        &'a self,
        tenant: &'a str,
        template_id: &'a str,
        build_id: &'a str,
        reason: Option<&'a str>,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<(TemplateRecord, TemplateBuildRecord), ControlError>> {
        let tenant = tenant.to_owned();
        let template_id = template_id.to_owned();
        let build_id = build_id.to_owned();
        let reason = reason.map(str::to_owned);
        Box::pin(self.call_ctrl(move |reply| {
            ActorRequest::CancelTemplateBuild(
                tenant,
                template_id,
                build_id,
                reason,
                now_unix_ms,
                reply,
            )
        }))
    }

    fn reap_expired_template_builds(
        &self,
        now_unix_ms: u64,
    ) -> RepoFuture<'_, Result<Vec<TemplateBuildRecord>, ControlError>> {
        Box::pin(
            self.call_ctrl(move |reply| {
                ActorRequest::ReapExpiredTemplateBuilds(now_unix_ms, reply)
            }),
        )
    }

    fn restore_checkpoint<'a>(
        &'a self,
        key: &'a SandboxKey,
        node: &'a NodeId,
        expected_revision: u64,
        idempotency_key: &'a IdempotencyKey,
        checkpoint_id: Option<&'a str>,
    ) -> RepoFuture<'a, Result<NodeCommand, ControlError>> {
        let key = key.clone();
        let node = node.clone();
        let idempotency_key = idempotency_key.clone();
        let checkpoint_id = checkpoint_id.map(ToOwned::to_owned);
        Box::pin(self.call_ctrl(move |reply| {
            ActorRequest::RestoreCheckpoint(
                key,
                node,
                expected_revision,
                idempotency_key,
                checkpoint_id,
                Box::default(),
                reply,
            )
        }))
    }

    fn restore_checkpoint_with_options<'a>(
        &'a self,
        key: &'a SandboxKey,
        node: &'a NodeId,
        expected_revision: u64,
        idempotency_key: &'a IdempotencyKey,
        checkpoint_id: Option<&'a str>,
        options: &'a crate::RestoreOptions,
    ) -> RepoFuture<'a, Result<NodeCommand, ControlError>> {
        let key = key.clone();
        let node = node.clone();
        let idempotency_key = idempotency_key.clone();
        let checkpoint_id = checkpoint_id.map(ToOwned::to_owned);
        let options = Box::new(options.clone());
        Box::pin(self.call_ctrl(move |reply| {
            ActorRequest::RestoreCheckpoint(
                key,
                node,
                expected_revision,
                idempotency_key,
                checkpoint_id,
                options,
                reply,
            )
        }))
    }

    fn fork_from_checkpoint<'a>(
        &'a self,
        source: &'a SandboxKey,
        child: &'a SandboxKey,
        idempotency_key: &'a IdempotencyKey,
        now_unix_ms: u64,
        policy_override: Option<&'a SandboxPolicy>,
        checkpoint_id: Option<&'a str>,
    ) -> RepoFuture<'a, Result<OperationRef, ControlError>> {
        let source = source.clone();
        let child = child.clone();
        let idempotency_key = idempotency_key.clone();
        let policy_override = policy_override.cloned().map(Box::new);
        let checkpoint_id = checkpoint_id.map(ToOwned::to_owned);
        Box::pin(self.call_ctrl(move |reply| {
            ActorRequest::ForkFromCheckpoint(
                source,
                child,
                idempotency_key,
                now_unix_ms,
                policy_override,
                checkpoint_id,
                Box::default(),
                reply,
            )
        }))
    }

    fn fork_from_checkpoint_with_options<'a>(
        &'a self,
        source: &'a SandboxKey,
        child: &'a SandboxKey,
        idempotency_key: &'a IdempotencyKey,
        now_unix_ms: u64,
        policy_override: Option<&'a SandboxPolicy>,
        checkpoint_id: Option<&'a str>,
        options: &'a crate::RestoreOptions,
    ) -> RepoFuture<'a, Result<OperationRef, ControlError>> {
        let source = source.clone();
        let child = child.clone();
        let idempotency_key = idempotency_key.clone();
        let policy_override = policy_override.cloned().map(Box::new);
        let checkpoint_id = checkpoint_id.map(ToOwned::to_owned);
        let options = Box::new(options.clone());
        Box::pin(self.call_ctrl(move |reply| {
            ActorRequest::ForkFromCheckpoint(
                source,
                child,
                idempotency_key,
                now_unix_ms,
                policy_override,
                checkpoint_id,
                options,
                reply,
            )
        }))
    }

    fn upsert_checkpoint<'a>(
        &'a self,
        record: &'a CheckpointRecord,
    ) -> RepoFuture<'a, Result<CheckpointRecord, ControlError>> {
        let record = Box::new(record.clone());
        Box::pin(self.call_ctrl(move |reply| ActorRequest::UpsertCheckpoint(record, reply)))
    }

    fn get_checkpoint<'a>(
        &'a self,
        tenant: &'a str,
        sandbox: &'a str,
        checkpoint_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<CheckpointRecord>, ControlError>> {
        let tenant = tenant.to_owned();
        let sandbox = sandbox.to_owned();
        let checkpoint_id = checkpoint_id.to_owned();
        Box::pin(self.call_ctrl(move |reply| {
            ActorRequest::GetCheckpoint(tenant, sandbox, checkpoint_id, reply)
        }))
    }

    fn list_checkpoints<'a>(
        &'a self,
        tenant: Option<&'a str>,
        sandbox: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<CheckpointRecord>, ControlError>> {
        let tenant = tenant.map(ToOwned::to_owned);
        let sandbox = sandbox.map(ToOwned::to_owned);
        Box::pin(self.call_ctrl(move |reply| ActorRequest::ListCheckpoints(tenant, sandbox, reply)))
    }

    fn request_delete_checkpoint<'a>(
        &'a self,
        tenant: &'a str,
        sandbox: &'a str,
        checkpoint_id: &'a str,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<CheckpointRecord, ControlError>> {
        let tenant = tenant.to_owned();
        let sandbox = sandbox.to_owned();
        let checkpoint_id = checkpoint_id.to_owned();
        Box::pin(self.call_ctrl(move |reply| {
            ActorRequest::RequestDeleteCheckpoint(
                tenant,
                sandbox,
                checkpoint_id,
                now_unix_ms,
                reply,
            )
        }))
    }

    fn pending_checkpoint_deletes<'a>(
        &'a self,
        pool: &'a str,
        max_items: usize,
    ) -> RepoFuture<'a, Result<Vec<NodeCheckpointDeleteDispatch>, ControlError>> {
        let pool = pool.to_owned();
        Box::pin(
            self.call_ctrl(move |reply| {
                ActorRequest::PendingCheckpointDeletes(pool, max_items, reply)
            }),
        )
    }

    fn apply_checkpoint_delete_event<'a>(
        &'a self,
        event: &'a CheckpointDeleteEvent,
    ) -> RepoFuture<'a, Result<Option<CheckpointRecord>, ControlError>> {
        let event = Box::new(event.clone());
        Box::pin(
            self.call_ctrl(move |reply| ActorRequest::ApplyCheckpointDeleteEvent(event, reply)),
        )
    }

    fn apply_checkpoint_durability_event<'a>(
        &'a self,
        event: &'a crate::CheckpointDurabilityEvent,
    ) -> RepoFuture<'a, Result<Option<CheckpointRecord>, ControlError>> {
        let event = Box::new(event.clone());
        Box::pin(
            self.call_ctrl(move |reply| ActorRequest::ApplyCheckpointDurabilityEvent(event, reply)),
        )
    }

    fn create_api_key<'a>(
        &'a self,
        record: &'a ApiKeyRecord,
    ) -> RepoFuture<'a, Result<ApiKeyRecord, ControlError>> {
        let record = Box::new(record.clone());
        Box::pin(self.call_ctrl(move |reply| ActorRequest::CreateApiKey(record, reply)))
    }

    fn get_api_key<'a>(
        &'a self,
        key_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<ApiKeyRecord>, ControlError>> {
        let key_id = key_id.to_owned();
        Box::pin(self.call_ctrl(move |reply| ActorRequest::GetApiKey(key_id, reply)))
    }

    fn list_api_keys<'a>(
        &'a self,
        tenant: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<ApiKeyRecord>, ControlError>> {
        let tenant = tenant.map(ToOwned::to_owned);
        Box::pin(self.call_ctrl(move |reply| ActorRequest::ListApiKeys(tenant, reply)))
    }

    fn revoke_api_key<'a>(
        &'a self,
        key_id: &'a str,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<Option<ApiKeyRecord>, ControlError>> {
        let key_id = key_id.to_owned();
        Box::pin(
            self.call_ctrl(move |reply| ActorRequest::RevokeApiKey(key_id, now_unix_ms, reply)),
        )
    }

    fn set_node_lifecycle_state<'a>(
        &'a self,
        node: &'a NodeId,
        state: crate::NodeLifecycleState,
        reason: Option<String>,
        deadline_unix_ms: Option<u64>,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<crate::NodeCapacityView, ControlError>> {
        let node = node.clone();
        Box::pin(self.call_ctrl(move |reply| {
            ActorRequest::SetNodeLifecycleState(
                node,
                state,
                reason,
                deadline_unix_ms,
                now_unix_ms,
                reply,
            )
        }))
    }

    fn apply_emergency_checkpoint<'a>(
        &'a self,
        report: &'a crate::EmergencyCheckpointReport,
    ) -> RepoFuture<'a, Result<SandboxRecord, ControlError>> {
        let report = Box::new(report.clone());
        Box::pin(self.call_ctrl(move |reply| ActorRequest::ApplyEmergencyCheckpoint(report, reply)))
    }

    fn register_release<'a>(
        &'a self,
        manifest: &'a crate::ReleaseManifest,
    ) -> RepoFuture<'a, Result<crate::ReleaseManifest, ControlError>> {
        let manifest = Box::new(manifest.clone());
        Box::pin(self.call_ctrl(move |reply| ActorRequest::RegisterRelease(manifest, reply)))
    }

    fn get_release<'a>(
        &'a self,
        release_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<crate::ReleaseManifest>, ControlError>> {
        let release_id = release_id.to_owned();
        Box::pin(self.call_ctrl(move |reply| ActorRequest::GetRelease(release_id, reply)))
    }

    fn list_releases(&self) -> RepoFuture<'_, Result<Vec<crate::ReleaseManifest>, ControlError>> {
        Box::pin(self.call_ctrl(ActorRequest::ListReleases))
    }

    fn create_rollout<'a>(
        &'a self,
        rollout: &'a crate::RolloutRecord,
    ) -> RepoFuture<'a, Result<crate::RolloutRecord, ControlError>> {
        let rollout = Box::new(rollout.clone());
        Box::pin(self.call_ctrl(move |reply| ActorRequest::CreateRollout(rollout, reply)))
    }

    fn get_rollout<'a>(
        &'a self,
        rollout_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<crate::RolloutRecord>, ControlError>> {
        let rollout_id = rollout_id.to_owned();
        Box::pin(self.call_ctrl(move |reply| ActorRequest::GetRollout(rollout_id, reply)))
    }

    fn list_rollouts<'a>(
        &'a self,
        pool: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<crate::RolloutRecord>, ControlError>> {
        let pool = pool.map(ToOwned::to_owned);
        Box::pin(self.call_ctrl(move |reply| ActorRequest::ListRollouts(pool, reply)))
    }

    fn update_rollout<'a>(
        &'a self,
        rollout: &'a crate::RolloutRecord,
    ) -> RepoFuture<'a, Result<crate::RolloutRecord, ControlError>> {
        let rollout = Box::new(rollout.clone());
        Box::pin(self.call_ctrl(move |reply| ActorRequest::UpdateRollout(rollout, reply)))
    }

    fn create_exchange<'a>(
        &'a self,
        request: &'a crate::CreateExchangeRequest,
    ) -> RepoFuture<'a, Result<crate::ExchangeRecord, ControlError>> {
        let request = Box::new(request.clone());
        Box::pin(self.call_ctrl(move |reply| ActorRequest::CreateExchange(request, reply)))
    }

    fn get_exchange<'a>(
        &'a self,
        tenant: &'a str,
        exchange_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<crate::ExchangeRecord>, ControlError>> {
        let tenant = tenant.to_owned();
        let exchange_id = exchange_id.to_owned();
        Box::pin(self.call_ctrl(move |reply| ActorRequest::GetExchange(tenant, exchange_id, reply)))
    }

    fn list_exchanges<'a>(
        &'a self,
        tenant: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<crate::ExchangeRecord>, ControlError>> {
        let tenant = tenant.map(ToOwned::to_owned);
        Box::pin(self.call_ctrl(move |reply| ActorRequest::ListExchanges(tenant, reply)))
    }

    fn seal_exchange_pack<'a>(
        &'a self,
        request: &'a crate::SealPackRequest,
    ) -> RepoFuture<'a, Result<crate::ExchangeRecord, ControlError>> {
        let request = Box::new(request.clone());
        Box::pin(self.call_ctrl(move |reply| ActorRequest::SealExchangePack(request, reply)))
    }

    fn commit_exchange_barrier<'a>(
        &'a self,
        request: &'a crate::CommitBarrierRequest,
    ) -> RepoFuture<'a, Result<crate::ExchangeRecord, ControlError>> {
        let request = Box::new(request.clone());
        Box::pin(self.call_ctrl(move |reply| ActorRequest::CommitExchangeBarrier(request, reply)))
    }

    fn list_exchange_ranges<'a>(
        &'a self,
        query: &'a crate::ExchangeRangeQuery,
    ) -> RepoFuture<'a, Result<crate::ExchangeRangesResponse, ControlError>> {
        let query = Box::new(query.clone());
        Box::pin(self.call_ctrl(move |reply| ActorRequest::ListExchangeRanges(query, reply)))
    }

    fn drop_exchange<'a>(
        &'a self,
        tenant: &'a str,
        exchange_id: &'a str,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<Option<crate::ExchangeRecord>, ControlError>> {
        let tenant = tenant.to_owned();
        let exchange_id = exchange_id.to_owned();
        Box::pin(self.call_ctrl(move |reply| {
            ActorRequest::DropExchange(tenant, exchange_id, now_unix_ms, reply)
        }))
    }

    fn create_private_network<'a>(
        &'a self,
        request: &'a crate::CreatePrivateNetworkRequest,
    ) -> RepoFuture<'a, Result<crate::PrivateNetworkRecord, ControlError>> {
        let request = Box::new(request.clone());
        Box::pin(self.call_ctrl(move |reply| ActorRequest::CreatePrivateNetwork(request, reply)))
    }

    fn get_private_network<'a>(
        &'a self,
        tenant: &'a str,
        network_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<crate::PrivateNetworkRecord>, ControlError>> {
        let tenant = tenant.to_owned();
        let network_id = network_id.to_owned();
        Box::pin(
            self.call_ctrl(move |reply| ActorRequest::GetPrivateNetwork(tenant, network_id, reply)),
        )
    }

    fn list_private_networks<'a>(
        &'a self,
        tenant: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<crate::PrivateNetworkRecord>, ControlError>> {
        let tenant = tenant.map(ToOwned::to_owned);
        Box::pin(self.call_ctrl(move |reply| ActorRequest::ListPrivateNetworks(tenant, reply)))
    }

    fn delete_private_network<'a>(
        &'a self,
        tenant: &'a str,
        network_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<crate::PrivateNetworkRecord>, ControlError>> {
        let tenant = tenant.to_owned();
        let network_id = network_id.to_owned();
        Box::pin(
            self.call_ctrl(move |reply| {
                ActorRequest::DeletePrivateNetwork(tenant, network_id, reply)
            }),
        )
    }

    fn clone_private_network<'a>(
        &'a self,
        request: &'a crate::ClonePrivateNetworkRequest,
    ) -> RepoFuture<'a, Result<crate::PrivateNetworkRecord, ControlError>> {
        let request = Box::new(request.clone());
        Box::pin(self.call_ctrl(move |reply| ActorRequest::ClonePrivateNetwork(request, reply)))
    }

    fn list_private_network_endpoints<'a>(
        &'a self,
        tenant: &'a str,
        network_id: &'a str,
    ) -> RepoFuture<'a, Result<Vec<crate::PrivateNetworkEndpoint>, ControlError>> {
        let tenant = tenant.to_owned();
        let network_id = network_id.to_owned();
        Box::pin(self.call_ctrl(move |reply| {
            ActorRequest::ListPrivateNetworkEndpoints(tenant, network_id, reply)
        }))
    }

    fn node_private_network_syncs<'a>(
        &'a self,
        node_id: &'a str,
    ) -> RepoFuture<'a, Result<Vec<crate::NodePrivateNetworkSync>, ControlError>> {
        let node_id = node_id.to_owned();
        Box::pin(self.call_ctrl(move |reply| ActorRequest::NodePrivateNetworkSyncs(node_id, reply)))
    }

    fn create_volume<'a>(
        &'a self,
        request: &'a crate::CreateVolumeRequest,
    ) -> RepoFuture<'a, Result<crate::VolumeRecord, ControlError>> {
        let request = Box::new(request.clone());
        Box::pin(self.call_ctrl(move |reply| ActorRequest::CreateVolume(request, reply)))
    }

    fn get_volume<'a>(
        &'a self,
        tenant: &'a str,
        volume_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<crate::VolumeRecord>, ControlError>> {
        let tenant = tenant.to_owned();
        let volume_id = volume_id.to_owned();
        Box::pin(self.call_ctrl(move |reply| ActorRequest::GetVolume(tenant, volume_id, reply)))
    }

    fn list_volumes<'a>(
        &'a self,
        tenant: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<crate::VolumeRecord>, ControlError>> {
        let tenant = tenant.map(ToOwned::to_owned);
        Box::pin(self.call_ctrl(move |reply| ActorRequest::ListVolumes(tenant, reply)))
    }

    fn delete_volume<'a>(
        &'a self,
        tenant: &'a str,
        volume_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<crate::VolumeRecord>, ControlError>> {
        let tenant = tenant.to_owned();
        let volume_id = volume_id.to_owned();
        Box::pin(self.call_ctrl(move |reply| ActorRequest::DeleteVolume(tenant, volume_id, reply)))
    }

    fn attach_volume<'a>(
        &'a self,
        request: &'a crate::AttachVolumeRequest,
    ) -> RepoFuture<'a, Result<crate::VolumeRecord, ControlError>> {
        let request = Box::new(request.clone());
        Box::pin(self.call_ctrl(move |reply| ActorRequest::AttachVolume(request, reply)))
    }

    fn detach_volume<'a>(
        &'a self,
        request: &'a crate::DetachVolumeRequest,
    ) -> RepoFuture<'a, Result<crate::VolumeRecord, ControlError>> {
        let request = Box::new(request.clone());
        Box::pin(self.call_ctrl(move |reply| ActorRequest::DetachVolume(request, reply)))
    }

    fn fence_volume<'a>(
        &'a self,
        request: &'a crate::FenceVolumeRequest,
    ) -> RepoFuture<'a, Result<crate::VolumeRecord, ControlError>> {
        let request = Box::new(request.clone());
        Box::pin(self.call_ctrl(move |reply| ActorRequest::FenceVolume(request, reply)))
    }

    fn fork_volume<'a>(
        &'a self,
        request: &'a crate::ForkVolumeRequest,
    ) -> RepoFuture<'a, Result<crate::VolumeRecord, ControlError>> {
        let request = Box::new(request.clone());
        Box::pin(self.call_ctrl(move |reply| ActorRequest::ForkVolume(request, reply)))
    }

    fn detach_sandbox_volumes<'a>(
        &'a self,
        tenant: &'a str,
        sandbox_id: &'a str,
        node_id: Option<&'a str>,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<usize, ControlError>> {
        let tenant = tenant.to_owned();
        let sandbox_id = sandbox_id.to_owned();
        let node_id = node_id.map(ToOwned::to_owned);
        Box::pin(
            self.call_ctrl(move |reply| ActorRequest::DetachSandboxVolumes {
                tenant,
                sandbox_id,
                node_id,
                now_unix_ms,
                reply,
            }),
        )
    }

    fn list_healthy_cache_nodes<'a>(
        &'a self,
        pool: &'a str,
        requester_az: Option<&'a str>,
        exclude_node_id: Option<&'a str>,
        now_unix_ms: u64,
        max_heartbeat_age_ms: u64,
    ) -> RepoFuture<'a, Result<Vec<crate::CacheNodeInfo>, StoreError>> {
        let pool = pool.to_owned();
        let requester_az = requester_az.map(ToOwned::to_owned);
        let exclude_node_id = exclude_node_id.map(ToOwned::to_owned);
        Box::pin(
            self.call_store(move |reply| ActorRequest::ListHealthyCacheNodes {
                pool,
                requester_az,
                exclude_node_id,
                now_unix_ms,
                max_heartbeat_age_ms,
                reply,
            }),
        )
    }
}
