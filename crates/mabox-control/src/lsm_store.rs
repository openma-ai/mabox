//! Lock-free embedded LSM-tree control-plane store backed by `fjall` + `papaya`.
//!
//! Combines a pure-Rust, RocksDB-class LSM-tree persistence engine (`fjall` v3,
//! eight isolated keyspaces, shared WAL journal, atomic cross-keyspace
//! `WriteBatch`, LZ4 compression) with a lock-free concurrent in-memory index
//! (`papaya::HashMap` + atomics).
//!
//! Zero `Mutex`, `RwLock`, or `Condvar` primitives exist in this module:
//! - Point lookups and indexed queries (`get_sandbox`, `get_operation`,
//!   `autopause_due`, `pending_node_commands`, `pending_node_execs`,
//!   `audit_events`) are served lock-free directly from `papaya` memory tables.
//! - Per-sandbox state transitions use lock-free compare-and-swap via
//!   `papaya::HashMap::compute` before committing an atomic cross-keyspace LSM
//!   `WriteBatch`.
//! - Concurrent duplicate idempotency keys coordinate via a lock-free two-phase
//!   atomic slot (`AtomicU8`: pending -> committed/aborted).

use std::collections::HashSet;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::thread::{self, JoinHandle, Thread};

type SandboxRevertEntry = (
    SandboxKey,
    Arc<Ordered<PersistedSandbox>>,
    Arc<Ordered<PersistedSandbox>>,
);
type OpRevertEntry = (
    String,
    Arc<Ordered<PersistedOperation>>,
    Arc<Ordered<PersistedOperation>>,
);

use fjall::{Database, Keyspace, KeyspaceCreateOptions, PersistMode};
use papaya::{Compute, HashMap as LockFreeMap, Operation};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::mpsc::{self, UnboundedSender};

use crate::sqlite_store::{
    SqliteDriver, SqliteDurability, SqliteOp, make_put_audit_event_op, make_put_exec_request_op,
    make_put_exec_result_op, make_put_node_op, make_put_operation_op, make_put_sandbox_op,
};
use crate::{
    ApiKeyRecord, AuditEvent, CheckpointDeleteEvent, CheckpointDurabilityEvent, CheckpointKind,
    CheckpointRecord, CheckpointRef, CheckpointRemoteState, CheckpointStatus, ControlError,
    ControlState, ControlStore, CreateRequest, CreateTemplateBuildInput,
    DEFAULT_BUILD_WORKER_LEASE_MS, DEFRAG_MIGRATION_PLANNED_ACTION, DefragConfig,
    DefragExecutionReport, DesiredState, ExecOperationRef, ExecRecord, ExecRequest, IdempotencyKey,
    LeaseRecord, METERING_STATE_TRANSITION_ACTION, NodeApplyRequest, NodeCheckpointDeleteDispatch,
    NodeCommand, NodeCommandKind, NodeDispatch, NodeEvent, NodeExecDispatch, NodeExecRequest,
    NodeExecResult, NodeHeartbeatMetrics, NodeId, NodeRestartReconcileReport, NodeSpec,
    NodeTemplateBuildDispatch, OperationKind, OperationListFilter, OperationListPage,
    OperationPhase, OperationRef, PREEMPTION_PARKED_ACTION, PersistedExecRequest,
    PersistedExecResult, PersistedIdempotency, PersistedNode, PersistedOperation, PersistedSandbox,
    PersistedSpec, PruneStats, RebalanceAction, RebalanceConfig, RebalanceExecutionReport,
    ResolvedParentTemplate, RestoreOptions, STATE_VERSION, SandboxKey, SandboxListFilter,
    SandboxListPage, SandboxPolicy, SandboxRecord, SandboxStateWire, SchedulerStrategy, StoreError,
    TemplateBuildEvent, TemplateBuildRecord, TemplateRecord, TemplateStatus,
    allocate_template_build_on_record, apply_template_build_event, cancel_template_build_on_record,
    check_template_delete_safety, claim_queued_template_build_on_record,
    command_is_valid_for_state, decode_operation_cursor, decode_sandbox_cursor, default_pool_id,
    encode_operation_cursor, encode_sandbox_cursor, extract_live_disk_snapshot_metadata,
    fail_active_builds_for_node_on_record, is_assignable_sandbox_state, is_default_pool_id,
    is_lifecycle_command_op, metering_state_transition_details, normalize_pool_id,
    normalize_template_record_with_parent, operation_matches_filter,
    reap_expired_template_builds_on_record, requested_audit_action,
    resolve_and_validate_incremental_parent, sandbox_blocks_node_drain, sandbox_matches_filter,
    start_template_build_on_record, transitioned_audit_action, unix_now_ms, validate_api_key_id,
    validate_api_key_record, validate_checkpoint_id, validate_checkpoint_metadata,
    validate_template_id,
};

use mabox_core::fsm::persistence::{
    CommitWaiterEffect, CommitWaiterEvent, CommitWaiterFsm, CommitWaiterPhase,
};
use mabox_core::fsm::sandbox::{IdemSlotEffect, IdemSlotEvent, IdemSlotFsm, IdemSlotState};

/// Leading magic byte distinguishing compact `MessagePack` records from legacy
/// JSON records (which always begin with `{` = `0x7b`).
const LSM_BIN_MAGIC: u8 = 0x01;

const META_KEY: &[u8] = b"meta";
const AUTOSCALER_KEY: &[u8] = b"autoscaler";

/// Durability level applied to every atomic LSM `WriteBatch` commit.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum LsmDurability {
    /// Flushes WAL bytes to OS page cache on every commit (survives process crash
    /// with maximum throughput).
    #[default]
    Buffered,
    /// Calls `fdatasync` on the WAL on every commit.
    SyncData,
    /// Calls full `fsync` on the WAL on every commit.
    SyncAll,
}

impl LsmDurability {
    /// Parses `MABOX_LSM_DURABILITY` (`buffered`, `sync-data`, `sync-all`).
    ///
    /// # Errors
    ///
    /// Returns a descriptive error string when the value is unrecognized.
    pub fn parse(raw: Option<&str>) -> Result<Self, String> {
        let Some(value) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
            return Ok(Self::Buffered);
        };
        if value.eq_ignore_ascii_case("buffered") || value.eq_ignore_ascii_case("buffer") {
            Ok(Self::Buffered)
        } else if value.eq_ignore_ascii_case("sync-data") || value.eq_ignore_ascii_case("sync_data")
        {
            Ok(Self::SyncData)
        } else if value.eq_ignore_ascii_case("sync-all") || value.eq_ignore_ascii_case("sync_all") {
            Ok(Self::SyncAll)
        } else {
            Err(format!(
                "unsupported MABOX_LSM_DURABILITY={value}; use buffered, sync-data, or sync-all"
            ))
        }
    }

    const fn persist_mode(self) -> PersistMode {
        match self {
            Self::Buffered => PersistMode::Buffer,
            Self::SyncData => PersistMode::SyncData,
            Self::SyncAll => PersistMode::SyncAll,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Ordered<T> {
    pub(crate) order: u64,
    pub(crate) item: T,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct LsmMeta {
    pub(crate) version: u32,
    pub(crate) store_revision: u64,
    pub(crate) next_sequence: u64,
    pub(crate) order_seq: u64,
}

struct IdemSlot {
    order: u64,
    op_id: String,
    state: AtomicU8,
}

impl IdemSlot {
    fn pending(order: u64, op_id: String) -> Self {
        Self {
            order,
            op_id,
            state: AtomicU8::new(IdemSlotState::Pending.as_u8()),
        }
    }

    fn committed(order: u64, op_id: String) -> Self {
        Self {
            order,
            op_id,
            state: AtomicU8::new(IdemSlotState::Committed.as_u8()),
        }
    }

    fn load_state(&self) -> IdemSlotState {
        IdemSlotState::from_u8(self.state.load(Ordering::Acquire))
    }

    fn wait_until_settled(&self) -> IdemSlotState {
        let mut spins = 0_u32;
        loop {
            let state = self.load_state();
            if state.is_settled() {
                return state;
            }
            if spins < 64 {
                std::hint::spin_loop();
                spins += 1;
            } else {
                std::thread::yield_now();
            }
        }
    }
}

struct IdemGuard<'a> {
    store: &'a LsmStore,
    key: &'a (String, String),
    slot: &'a Arc<IdemSlot>,
    fsm: IdemSlotState,
}

impl<'a> IdemGuard<'a> {
    const fn new(store: &'a LsmStore, key: &'a (String, String), slot: &'a Arc<IdemSlot>) -> Self {
        Self {
            store,
            key,
            slot,
            fsm: IdemSlotState::Pending,
        }
    }

    fn commit(mut self) {
        let (next, effect) = IdemSlotFsm::transition(self.fsm, IdemSlotEvent::Commit);
        self.fsm = next;
        if effect == Some(IdemSlotEffect::PublishCommitted) {
            self.slot.state.store(next.as_u8(), Ordering::Release);
        }
    }
}

impl Drop for IdemGuard<'_> {
    fn drop(&mut self) {
        let (next, effect) = IdemSlotFsm::transition(self.fsm, IdemSlotEvent::DropGuard);
        self.fsm = next;
        if effect == Some(IdemSlotEffect::RemoveAndPublishAborted) {
            self.store.abort_idem(self.key, self.slot, next);
        }
    }
}

struct SyncWaiter {
    state: AtomicU8,
    thread: Thread,
}

impl SyncWaiter {
    fn new() -> Self {
        Self {
            state: AtomicU8::new(CommitWaiterPhase::Pending.as_u8()),
            thread: thread::current(),
        }
    }

    fn wait(&self) -> CommitWaiterPhase {
        loop {
            let phase = CommitWaiterPhase::from_u8(self.state.load(Ordering::Acquire));
            if phase.is_settled() {
                return phase;
            }
            thread::park();
        }
    }

    fn settle(&self, event: CommitWaiterEvent) {
        let mut raw = self.state.load(Ordering::Acquire);
        loop {
            let current = CommitWaiterPhase::from_u8(raw);
            let (next, effect) = CommitWaiterFsm::transition(current, event);
            let Some(CommitWaiterEffect::PublishAndUnpark(target)) = effect else {
                return;
            };
            debug_assert_eq!(next, target);
            match self.state.compare_exchange_weak(
                raw,
                target.as_u8(),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.thread.unpark();
                    return;
                }
                Err(observed) => raw = observed,
            }
        }
    }
}

struct SyncLoopShutdownGuard<'a> {
    rx: &'a mut mpsc::UnboundedReceiver<Arc<SyncWaiter>>,
    waiters: Vec<Arc<SyncWaiter>>,
}

impl Drop for SyncLoopShutdownGuard<'_> {
    fn drop(&mut self) {
        self.rx.close();
        for waiter in self.waiters.drain(..) {
            waiter.settle(CommitWaiterEvent::AbortOnShutdownOrDrop);
        }
        while let Ok(waiter) = self.rx.try_recv() {
            waiter.settle(CommitWaiterEvent::AbortOnShutdownOrDrop);
        }
    }
}

struct FjallDriver {
    db: Database,
    ks_meta: Keyspace,
    ks_sandboxes: Keyspace,
    ks_operations: Keyspace,
    ks_idempotency: Keyspace,
    ks_nodes: Keyspace,
    ks_exec_requests: Keyspace,
    ks_exec_results: Keyspace,
    ks_audit_events: Keyspace,
    ks_templates: Keyspace,
    ks_checkpoints: Keyspace,
    ks_api_keys: Keyspace,
    ks_releases: Keyspace,
    ks_rollouts: Keyspace,
    ks_exchanges: Keyspace,
    ks_private_networks: Keyspace,
    ks_volumes: Keyspace,
    sync_tx: Option<UnboundedSender<Arc<SyncWaiter>>>,
    sync_thread: Option<JoinHandle<()>>,
}

enum PersistenceDriver {
    Fjall(Box<FjallDriver>),
    Sqlite(SqliteDriver),
}

enum PersistenceBatchInner<'a> {
    Fjall {
        driver: &'a FjallDriver,
        batch: fjall::OwnedWriteBatch,
    },
    Sqlite {
        ops: Vec<SqliteOp>,
    },
}

struct PersistenceBatch<'a> {
    inner: PersistenceBatchInner<'a>,
    deferred_audits: Option<Vec<AuditEvent>>,
}

impl<'a> std::ops::Deref for PersistenceBatch<'a> {
    type Target = PersistenceBatchInner<'a>;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl std::ops::DerefMut for PersistenceBatch<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

impl PersistenceBatch<'_> {
    fn put_audit_event(&mut self, order: u64, event: &AuditEvent) -> Result<(), StoreError> {
        if let Some(ref mut deferred) = self.deferred_audits {
            deferred.push(event.clone());
            return Ok(());
        }
        self.inner.put_audit_event_local(order, event)
    }
}

impl PersistenceBatchInner<'_> {
    fn put_sandbox(
        &mut self,
        key: &SandboxKey,
        record: &Ordered<PersistedSandbox>,
    ) -> Result<(), StoreError> {
        match self {
            Self::Fjall { driver, batch } => {
                batch.insert(
                    &driver.ks_sandboxes,
                    sandbox_storage_key(key),
                    encode_lsm_record(record)?,
                );
                Ok(())
            }
            Self::Sqlite { ops } => {
                ops.push(make_put_sandbox_op(record)?);
                Ok(())
            }
        }
    }

    fn remove_sandbox(&mut self, key: &SandboxKey) {
        match self {
            Self::Fjall { driver, batch } => {
                batch.remove(&driver.ks_sandboxes, sandbox_storage_key(key));
            }
            Self::Sqlite { ops } => {
                ops.push(SqliteOp::DeleteSandbox {
                    tenant: key.tenant.clone(),
                    sandbox: key.sandbox.as_str().to_owned(),
                });
            }
        }
    }

    fn put_operation(
        &mut self,
        op_id: &str,
        record: &Ordered<PersistedOperation>,
    ) -> Result<(), StoreError> {
        match self {
            Self::Fjall { driver, batch } => {
                batch.insert(
                    &driver.ks_operations,
                    op_id.as_bytes(),
                    encode_lsm_record(record)?,
                );
                Ok(())
            }
            Self::Sqlite { ops } => {
                ops.push(make_put_operation_op(record)?);
                Ok(())
            }
        }
    }

    fn remove_operation(&mut self, op_id: &str) {
        match self {
            Self::Fjall { driver, batch } => {
                batch.remove(&driver.ks_operations, op_id.as_bytes());
            }
            Self::Sqlite { ops } => {
                ops.push(SqliteOp::DeleteOperation {
                    id: op_id.to_owned(),
                });
            }
        }
    }

    fn put_idempotency(
        &mut self,
        record: &Ordered<PersistedIdempotency>,
    ) -> Result<(), StoreError> {
        match self {
            Self::Fjall { driver, batch } => {
                batch.insert(
                    &driver.ks_idempotency,
                    idem_storage_key(&record.item.tenant, &record.item.key),
                    encode_lsm_record(record)?,
                );
                Ok(())
            }
            Self::Sqlite { ops } => {
                ops.push(SqliteOp::PutIdempotency {
                    tenant: record.item.tenant.clone(),
                    key: record.item.key.clone(),
                    order: record.order,
                    operation_id: record.item.operation_id.clone(),
                });
                Ok(())
            }
        }
    }

    fn remove_idempotency(&mut self, tenant: &str, key: &str) {
        match self {
            Self::Fjall { driver, batch } => {
                batch.remove(&driver.ks_idempotency, idem_storage_key(tenant, key));
            }
            Self::Sqlite { ops } => {
                ops.push(SqliteOp::DeleteIdempotency {
                    tenant: tenant.to_owned(),
                    key: key.to_owned(),
                });
            }
        }
    }

    fn put_node(
        &mut self,
        node_id: &str,
        record: &Ordered<PersistedNode>,
    ) -> Result<(), StoreError> {
        match self {
            Self::Fjall { driver, batch } => {
                batch.insert(
                    &driver.ks_nodes,
                    node_id.as_bytes(),
                    encode_lsm_record(record)?,
                );
                Ok(())
            }
            Self::Sqlite { ops } => {
                ops.push(make_put_node_op(record)?);
                Ok(())
            }
        }
    }

    fn remove_node(&mut self, node_id: &str) {
        match self {
            Self::Fjall { driver, batch } => {
                batch.remove(&driver.ks_nodes, node_id.as_bytes());
            }
            Self::Sqlite { ops } => {
                ops.push(SqliteOp::DeleteNode {
                    id: node_id.to_owned(),
                });
            }
        }
    }

    fn put_exec_request(
        &mut self,
        op_id: &str,
        record: &Ordered<PersistedExecRequest>,
    ) -> Result<(), StoreError> {
        match self {
            Self::Fjall { driver, batch } => {
                batch.insert(
                    &driver.ks_exec_requests,
                    op_id.as_bytes(),
                    encode_lsm_record(record)?,
                );
                Ok(())
            }
            Self::Sqlite { ops } => {
                ops.push(make_put_exec_request_op(record)?);
                Ok(())
            }
        }
    }

    fn remove_exec_request(&mut self, op_id: &str) {
        match self {
            Self::Fjall { driver, batch } => {
                batch.remove(&driver.ks_exec_requests, op_id.as_bytes());
            }
            Self::Sqlite { ops } => {
                ops.push(SqliteOp::DeleteExecRequest {
                    operation_id: op_id.to_owned(),
                });
            }
        }
    }

    fn put_exec_result(
        &mut self,
        op_id: &str,
        record: &Ordered<PersistedExecResult>,
    ) -> Result<(), StoreError> {
        match self {
            Self::Fjall { driver, batch } => {
                batch.insert(
                    &driver.ks_exec_results,
                    op_id.as_bytes(),
                    encode_lsm_record(record)?,
                );
                Ok(())
            }
            Self::Sqlite { ops } => {
                ops.push(make_put_exec_result_op(record));
                Ok(())
            }
        }
    }

    fn remove_exec_result(&mut self, op_id: &str) {
        match self {
            Self::Fjall { driver, batch } => {
                batch.remove(&driver.ks_exec_results, op_id.as_bytes());
            }
            Self::Sqlite { ops } => {
                ops.push(SqliteOp::DeleteExecResult {
                    operation_id: op_id.to_owned(),
                });
            }
        }
    }

    fn put_audit_event_local(&mut self, order: u64, event: &AuditEvent) -> Result<(), StoreError> {
        match self {
            Self::Fjall { driver, batch } => {
                batch.insert(
                    &driver.ks_audit_events,
                    format_order_key(order),
                    encode_lsm_record(event)?,
                );
                Ok(())
            }
            Self::Sqlite { ops } => {
                ops.push(make_put_audit_event_op(order, event)?);
                Ok(())
            }
        }
    }

    fn remove_audit_event(&mut self, order: u64) {
        match self {
            Self::Fjall { driver, batch } => {
                batch.remove(&driver.ks_audit_events, format_order_key(order));
            }
            Self::Sqlite { ops } => {
                ops.push(SqliteOp::DeleteAuditEvent { order });
            }
        }
    }

    fn put_autoscaler_state(
        &mut self,
        state: &crate::autoscaler::PersistedAutoscalerState,
    ) -> Result<(), StoreError> {
        match self {
            Self::Fjall { driver, batch } => {
                batch.insert(&driver.ks_meta, AUTOSCALER_KEY, encode_lsm_record(state)?);
                Ok(())
            }
            Self::Sqlite { ops } => {
                let payload_json =
                    serde_json::to_string(state).map_err(StoreError::Serialization)?;
                ops.push(SqliteOp::PutAutoscalerState { payload_json });
                Ok(())
            }
        }
    }

    fn put_template(&mut self, record: &TemplateRecord) -> Result<(), StoreError> {
        match self {
            Self::Fjall { driver, batch } => {
                batch.insert(
                    &driver.ks_templates,
                    template_storage_key(&record.tenant, &record.template_id),
                    encode_lsm_record(record)?,
                );
                Ok(())
            }
            Self::Sqlite { ops } => {
                let payload_json =
                    serde_json::to_string(record).map_err(StoreError::Serialization)?;
                ops.push(SqliteOp::PutTemplate {
                    tenant: record.tenant.clone(),
                    template_id: record.template_id.clone(),
                    payload_json,
                });
                Ok(())
            }
        }
    }

    fn remove_template(&mut self, tenant: &str, template_id: &str) {
        match self {
            Self::Fjall { driver, batch } => {
                batch.remove(
                    &driver.ks_templates,
                    template_storage_key(tenant, template_id),
                );
            }
            Self::Sqlite { ops } => {
                ops.push(SqliteOp::DeleteTemplate {
                    tenant: tenant.to_owned(),
                    template_id: template_id.to_owned(),
                });
            }
        }
    }

    fn put_checkpoint(&mut self, record: &CheckpointRecord) -> Result<(), StoreError> {
        match self {
            Self::Fjall { driver, batch } => {
                batch.insert(
                    &driver.ks_checkpoints,
                    checkpoint_storage_key(&record.tenant, &record.sandbox, &record.checkpoint_id),
                    encode_lsm_record(record)?,
                );
                Ok(())
            }
            Self::Sqlite { ops } => {
                let payload_json =
                    serde_json::to_string(record).map_err(StoreError::Serialization)?;
                ops.push(SqliteOp::PutCheckpoint {
                    tenant: record.tenant.clone(),
                    sandbox: record.sandbox.clone(),
                    checkpoint_id: record.checkpoint_id.clone(),
                    payload_json,
                });
                Ok(())
            }
        }
    }

    fn remove_checkpoint(&mut self, tenant: &str, sandbox: &str, checkpoint_id: &str) {
        match self {
            Self::Fjall { driver, batch } => {
                batch.remove(
                    &driver.ks_checkpoints,
                    checkpoint_storage_key(tenant, sandbox, checkpoint_id),
                );
            }
            Self::Sqlite { ops } => {
                ops.push(SqliteOp::DeleteCheckpoint {
                    tenant: tenant.to_owned(),
                    sandbox: sandbox.to_owned(),
                    checkpoint_id: checkpoint_id.to_owned(),
                });
            }
        }
    }

    fn put_api_key(&mut self, record: &ApiKeyRecord) -> Result<(), StoreError> {
        match self {
            Self::Fjall { driver, batch } => {
                batch.insert(
                    &driver.ks_api_keys,
                    record.key_id.as_bytes(),
                    encode_lsm_record(record)?,
                );
                Ok(())
            }
            Self::Sqlite { ops } => {
                let payload_json =
                    serde_json::to_string(record).map_err(StoreError::Serialization)?;
                ops.push(SqliteOp::PutApiKey {
                    key_id: record.key_id.clone(),
                    tenant: record.tenant.clone(),
                    payload_json,
                });
                Ok(())
            }
        }
    }

    fn remove_api_key(&mut self, key_id: &str) {
        match self {
            Self::Fjall { driver, batch } => {
                batch.remove(&driver.ks_api_keys, key_id.as_bytes());
            }
            Self::Sqlite { ops } => {
                ops.push(SqliteOp::DeleteApiKey {
                    key_id: key_id.to_owned(),
                });
            }
        }
    }

    fn put_release(&mut self, record: &crate::ReleaseManifest) -> Result<(), StoreError> {
        match self {
            Self::Fjall { driver, batch } => {
                batch.insert(
                    &driver.ks_releases,
                    record.release_id.as_bytes(),
                    encode_lsm_record(record)?,
                );
                Ok(())
            }
            Self::Sqlite { ops } => {
                let payload_json =
                    serde_json::to_string(record).map_err(StoreError::Serialization)?;
                ops.push(SqliteOp::PutRelease {
                    release_id: record.release_id.clone(),
                    created_unix_ms: record.created_unix_ms,
                    payload_json,
                });
                Ok(())
            }
        }
    }

    fn remove_release(&mut self, release_id: &str) {
        match self {
            Self::Fjall { driver, batch } => {
                batch.remove(&driver.ks_releases, release_id.as_bytes());
            }
            Self::Sqlite { ops } => {
                ops.push(SqliteOp::DeleteRelease {
                    release_id: release_id.to_owned(),
                });
            }
        }
    }

    fn put_rollout(&mut self, record: &crate::RolloutRecord) -> Result<(), StoreError> {
        match self {
            Self::Fjall { driver, batch } => {
                batch.insert(
                    &driver.ks_rollouts,
                    record.rollout_id.as_bytes(),
                    encode_lsm_record(record)?,
                );
                Ok(())
            }
            Self::Sqlite { ops } => {
                let payload_json =
                    serde_json::to_string(record).map_err(StoreError::Serialization)?;
                ops.push(SqliteOp::PutRollout {
                    rollout_id: record.rollout_id.clone(),
                    pool: record.pool.clone(),
                    status: record.status.as_str().to_owned(),
                    updated_unix_ms: record.updated_unix_ms,
                    payload_json,
                });
                Ok(())
            }
        }
    }

    fn remove_rollout(&mut self, rollout_id: &str) {
        match self {
            Self::Fjall { driver, batch } => {
                batch.remove(&driver.ks_rollouts, rollout_id.as_bytes());
            }
            Self::Sqlite { ops } => {
                ops.push(SqliteOp::DeleteRollout {
                    rollout_id: rollout_id.to_owned(),
                });
            }
        }
    }

    fn put_exchange(&mut self, record: &crate::ExchangeRecord) -> Result<(), StoreError> {
        match self {
            Self::Fjall { driver, batch } => {
                let key = exchange_storage_key(&record.tenant, &record.exchange_id);
                batch.insert(&driver.ks_exchanges, key, encode_lsm_record(record)?);
                Ok(())
            }
            Self::Sqlite { ops } => {
                let payload_json =
                    serde_json::to_string(record).map_err(StoreError::Serialization)?;
                ops.push(SqliteOp::PutExchange {
                    tenant: record.tenant.clone(),
                    exchange_id: record.exchange_id.clone(),
                    pool: record.pool.clone(),
                    updated_unix_ms: record.updated_at_unix_ms,
                    payload_json,
                });
                Ok(())
            }
        }
    }

    fn remove_exchange(&mut self, tenant: &str, exchange_id: &str) {
        match self {
            Self::Fjall { driver, batch } => {
                batch.remove(
                    &driver.ks_exchanges,
                    exchange_storage_key(tenant, exchange_id),
                );
            }
            Self::Sqlite { ops } => {
                ops.push(SqliteOp::DeleteExchange {
                    tenant: tenant.to_owned(),
                    exchange_id: exchange_id.to_owned(),
                });
            }
        }
    }

    fn put_private_network(
        &mut self,
        record: &crate::PrivateNetworkRecord,
    ) -> Result<(), StoreError> {
        match self {
            Self::Fjall { driver, batch } => {
                let key = exchange_storage_key(&record.tenant, &record.network_id);
                batch.insert(&driver.ks_private_networks, key, encode_lsm_record(record)?);
                Ok(())
            }
            Self::Sqlite { ops } => {
                let payload_json =
                    serde_json::to_string(record).map_err(StoreError::Serialization)?;
                ops.push(SqliteOp::PutPrivateNetwork {
                    tenant: record.tenant.clone(),
                    network_id: record.network_id.clone(),
                    environment: record.environment.clone(),
                    updated_unix_ms: record.updated_at_unix_ms,
                    payload_json,
                });
                Ok(())
            }
        }
    }

    fn remove_private_network(&mut self, tenant: &str, network_id: &str) {
        match self {
            Self::Fjall { driver, batch } => {
                batch.remove(
                    &driver.ks_private_networks,
                    exchange_storage_key(tenant, network_id),
                );
            }
            Self::Sqlite { ops } => {
                ops.push(SqliteOp::DeletePrivateNetwork {
                    tenant: tenant.to_owned(),
                    network_id: network_id.to_owned(),
                });
            }
        }
    }

    fn put_volume(&mut self, record: &crate::VolumeRecord) -> Result<(), StoreError> {
        match self {
            Self::Fjall { driver, batch } => {
                let key = exchange_storage_key(&record.tenant, &record.volume_id);
                batch.insert(&driver.ks_volumes, key, encode_lsm_record(record)?);
                Ok(())
            }
            Self::Sqlite { ops } => {
                let payload_json =
                    serde_json::to_string(record).map_err(StoreError::Serialization)?;
                let driver = match record.driver {
                    crate::VolumeDriverKind::BlockUblk => "block_ublk",
                    crate::VolumeDriverKind::SharedPosix => "shared_posix",
                }
                .to_owned();
                let status = match record.status {
                    crate::VolumePhase::Available => "available",
                    crate::VolumePhase::Attached => "attached",
                    crate::VolumePhase::Deleted => "deleted",
                }
                .to_owned();
                ops.push(SqliteOp::PutVolume {
                    tenant: record.tenant.clone(),
                    volume_id: record.volume_id.clone(),
                    driver,
                    status,
                    epoch: record.epoch,
                    updated_unix_ms: record.updated_unix_ms,
                    payload_json,
                });
                Ok(())
            }
        }
    }

    fn remove_volume(&mut self, tenant: &str, volume_id: &str) {
        match self {
            Self::Fjall { driver, batch } => {
                batch.remove(&driver.ks_volumes, exchange_storage_key(tenant, volume_id));
            }
            Self::Sqlite { ops } => {
                ops.push(SqliteOp::DeleteVolume {
                    tenant: tenant.to_owned(),
                    volume_id: volume_id.to_owned(),
                });
            }
        }
    }
}

fn exchange_storage_key(tenant: &str, exchange_id: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(tenant.len() + exchange_id.len() + 1);
    key.extend_from_slice(tenant.as_bytes());
    key.push(0);
    key.extend_from_slice(exchange_id.as_bytes());
    key
}

struct LsmBackend {
    path: PathBuf,
    durability: LsmDurability,
    driver: PersistenceDriver,
    version: AtomicU64,
    store_revision: AtomicU64,
    next_sequence: AtomicU64,
    order_seq: AtomicU64,
    sandboxes: LockFreeMap<SandboxKey, Arc<Ordered<PersistedSandbox>>>,
    sandbox_ids: LockFreeMap<String, SandboxKey>,
    operations: LockFreeMap<String, Arc<Ordered<PersistedOperation>>>,
    running_ops: LockFreeMap<String, ()>,
    autopause_candidates: LockFreeMap<SandboxKey, ()>,
    idempotency: LockFreeMap<(String, String), Arc<IdemSlot>>,
    nodes: LockFreeMap<String, Arc<Ordered<PersistedNode>>>,
    exec_requests: LockFreeMap<String, Arc<Ordered<PersistedExecRequest>>>,
    exec_results: LockFreeMap<String, Arc<Ordered<PersistedExecResult>>>,
    audit_events: LockFreeMap<u64, Arc<AuditEvent>>,
    autoscaler_state: LockFreeMap<u8, Arc<crate::autoscaler::PersistedAutoscalerState>>,
    templates: LockFreeMap<(String, String), Arc<TemplateRecord>>,
    checkpoints: LockFreeMap<(String, String, String), Arc<CheckpointRecord>>,
    api_keys: LockFreeMap<String, Arc<ApiKeyRecord>>,
    releases: LockFreeMap<String, Arc<crate::ReleaseManifest>>,
    rollouts: LockFreeMap<String, Arc<crate::RolloutRecord>>,
    active_pool_rollouts: LockFreeMap<String, String>,
    exchanges: LockFreeMap<(String, String), Arc<crate::ExchangeRecord>>,
    private_networks: LockFreeMap<(String, String), Arc<crate::PrivateNetworkRecord>>,
    volumes: LockFreeMap<(String, String), Arc<crate::VolumeRecord>>,
    volume_write_lock: std::sync::Mutex<()>,
    external_audit_sink: LockFreeMap<u8, Arc<dyn crate::AuditStore>>,
    #[cfg(test)]
    load_state_calls: AtomicU64,
}

impl Drop for LsmBackend {
    fn drop(&mut self) {
        let meta = self.current_meta();
        match &mut self.driver {
            PersistenceDriver::Fjall(fjall) => {
                // Close the group-commit channel first so the flusher thread drains
                // any pending waiters and exits cleanly before final shutdown sync.
                let _ = fjall.sync_tx.take();
                if let Some(handle) = fjall.sync_thread.take() {
                    let _ = handle.join();
                }
                if let Ok(bytes) = encode_lsm_record(&meta) {
                    let _ = fjall.ks_meta.insert(META_KEY, bytes);
                }
                let _ = fjall.db.persist(PersistMode::SyncAll);
            }
            PersistenceDriver::Sqlite(sqlite) => {
                sqlite.shutdown(meta);
            }
        }
    }
}

impl LsmBackend {
    fn flush_all(&self) -> Result<(), StoreError> {
        let meta = self.current_meta();
        match &self.driver {
            PersistenceDriver::Fjall(fjall) => {
                let bytes = encode_lsm_record(&meta)?;
                fjall.ks_meta.insert(META_KEY, bytes).map_err(lsm_err)?;
                fjall.db.persist(PersistMode::SyncAll).map_err(lsm_err)
            }
            PersistenceDriver::Sqlite(sqlite) => sqlite.flush_meta(meta),
        }
    }

    fn current_meta(&self) -> LsmMeta {
        let version = u32::try_from(self.version.load(Ordering::Acquire)).unwrap_or(STATE_VERSION);
        LsmMeta {
            version: if version == 0 { STATE_VERSION } else { version },
            store_revision: self.store_revision.load(Ordering::Acquire),
            next_sequence: self.next_sequence.load(Ordering::Acquire),
            order_seq: self.order_seq.load(Ordering::Acquire),
        }
    }

    fn alloc_seq(&self) -> u64 {
        self.next_sequence.fetch_add(1, Ordering::AcqRel) + 1
    }

    fn alloc_order(&self) -> u64 {
        self.order_seq.fetch_add(1, Ordering::AcqRel) + 1
    }

    fn bump_store_revision(&self) -> u64 {
        self.store_revision.fetch_add(1, Ordering::AcqRel) + 1
    }

    fn sync_autopause_index(&self, key: &SandboxKey, sandbox: &PersistedSandbox) {
        let guard = self.autopause_candidates.pin();
        if sandbox.policy.autopause.enabled && sandbox.observed == SandboxStateWire::Running {
            guard.insert(key.clone(), ());
        } else {
            guard.remove(key);
        }
    }

    fn sync_running_op_index(&self, op: &PersistedOperation) {
        let guard = self.running_ops.pin();
        if op.phase == OperationPhase::Running {
            guard.insert(op.id.clone(), ());
        } else {
            guard.remove(&op.id);
        }
    }

    fn await_fjall_durability(&self, fjall: &FjallDriver) -> Result<(), StoreError> {
        let Some(tx) = fjall.sync_tx.as_ref() else {
            return Ok(());
        };
        let waiter = Arc::new(SyncWaiter::new());
        if tx.send(Arc::clone(&waiter)).is_err() {
            return fjall
                .db
                .persist(self.durability.persist_mode())
                .map_err(lsm_err);
        }
        if waiter.wait() == CommitWaiterPhase::Succeeded {
            Ok(())
        } else {
            // Re-run persist directly to surface the exact storage error.
            fjall
                .db
                .persist(self.durability.persist_mode())
                .map_err(lsm_err)
        }
    }

    fn external_audit_sink(&self) -> Option<Arc<dyn crate::AuditStore>> {
        self.external_audit_sink.pin().get(&0).cloned()
    }

    fn cache_audit_event(&self, order: u64, event: AuditEvent) {
        if self.external_audit_sink.pin().get(&0).is_none() {
            self.audit_events.pin().insert(order, Arc::new(event));
        }
    }

    fn flush_deferred_audits(&self, deferred: Option<Vec<AuditEvent>>) {
        let Some(events) = deferred else {
            return;
        };
        if events.is_empty() {
            return;
        }
        if let Some(sink) = self.external_audit_sink() {
            for event in events {
                sink.emit_background(event);
            }
        }
    }

    /// Commits a hot-path batch without touching the global `META_KEY`.
    ///
    /// Order and sequence counters are recovered from persisted records on
    /// reopen; metadata is written on `flush()`, `save()`, `commit()`, and
    /// `Drop`. Under `SyncData` / `SyncAll` (and always for SQLite),
    /// concurrent callers share a single lock-free group-commit barrier.
    fn commit_batch(&self, batch: PersistenceBatch<'_>) -> Result<(), StoreError> {
        let PersistenceBatch {
            inner,
            deferred_audits,
        } = batch;
        match (&self.driver, inner) {
            (PersistenceDriver::Fjall(fjall), PersistenceBatchInner::Fjall { batch, .. }) => {
                batch.commit().map_err(lsm_err)?;
                self.await_fjall_durability(fjall)?;
            }
            (PersistenceDriver::Sqlite(sqlite), PersistenceBatchInner::Sqlite { ops }) => {
                sqlite.commit_ops(ops)?;
            }
            _ => {
                return Err(StoreError::Backend(
                    "mismatched persistence batch for embedded store driver".into(),
                ));
            }
        }
        self.flush_deferred_audits(deferred_audits);
        Ok(())
    }

    /// Commits a full-state replacement batch together with an explicit
    /// metadata snapshot (`save` / `commit`).
    fn commit_batch_with_meta(&self, batch: PersistenceBatch<'_>) -> Result<(), StoreError> {
        let meta = self.current_meta();
        let PersistenceBatch {
            inner,
            deferred_audits,
        } = batch;
        match (&self.driver, inner) {
            (PersistenceDriver::Fjall(fjall), PersistenceBatchInner::Fjall { mut batch, .. }) => {
                let meta_bytes = encode_lsm_record(&meta)?;
                batch.insert(&fjall.ks_meta, META_KEY, meta_bytes);
                batch.commit().map_err(lsm_err)?;
                self.await_fjall_durability(fjall)?;
            }
            (PersistenceDriver::Sqlite(sqlite), PersistenceBatchInner::Sqlite { mut ops }) => {
                ops.push(SqliteOp::PutMeta(meta));
                sqlite.commit_ops(ops)?;
            }
            _ => {
                return Err(StoreError::Backend(
                    "mismatched persistence batch for embedded store driver".into(),
                ));
            }
        }
        self.flush_deferred_audits(deferred_audits);
        Ok(())
    }

    fn new_batch(&self) -> PersistenceBatch<'_> {
        let deferred_audits = self.external_audit_sink.pin().get(&0).map(|_| Vec::new());
        let inner = match &self.driver {
            PersistenceDriver::Fjall(fjall) => PersistenceBatchInner::Fjall {
                driver: fjall,
                batch: fjall.db.batch().durability(Some(PersistMode::Buffer)),
            },
            PersistenceDriver::Sqlite(_) => PersistenceBatchInner::Sqlite {
                ops: Vec::with_capacity(6),
            },
        };
        PersistenceBatch {
            inner,
            deferred_audits,
        }
    }
}

/// Lock-free embedded LSM-tree control-plane store (`fjall` v3 + `papaya`).
///
/// Cloning is O(1) via an atomic `Arc` reference count; all operations execute
/// without any mutex or reader-writer lock.
#[derive(Clone)]
pub struct LsmStore {
    inner: Arc<LsmBackend>,
}

impl fmt::Debug for LsmStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LsmStore")
            .field("path", &self.inner.path)
            .field("durability", &self.inner.durability)
            .field(
                "store_revision",
                &self.inner.store_revision.load(Ordering::Relaxed),
            )
            .finish()
    }
}

impl LsmStore {
    /// Opens or creates an embedded LSM-tree store at `dir` with default
    /// buffered WAL durability.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the directory cannot be opened or persisted
    /// records fail to decode.
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self, StoreError> {
        let durability =
            LsmDurability::parse(std::env::var("MABOX_LSM_DURABILITY").ok().as_deref())
                .map_err(StoreError::Backend)?;
        Self::open_with_durability(dir, durability)
    }

    /// Opens or creates an embedded LSM-tree store with explicit durability.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the directory cannot be opened or persisted
    /// records fail to decode.
    #[allow(clippy::too_many_lines)]
    pub fn open_with_durability(
        dir: impl Into<PathBuf>,
        durability: LsmDurability,
    ) -> Result<Self, StoreError> {
        let path = dir.into();
        let db = Database::builder(&path).open().map_err(lsm_err)?;
        let ks_meta = db
            .keyspace("meta", KeyspaceCreateOptions::default)
            .map_err(lsm_err)?;
        let ks_sandboxes = db
            .keyspace("sandboxes", KeyspaceCreateOptions::default)
            .map_err(lsm_err)?;
        let ks_operations = db
            .keyspace("operations", KeyspaceCreateOptions::default)
            .map_err(lsm_err)?;
        let ks_idempotency = db
            .keyspace("idempotency", KeyspaceCreateOptions::default)
            .map_err(lsm_err)?;
        let ks_nodes = db
            .keyspace("nodes", KeyspaceCreateOptions::default)
            .map_err(lsm_err)?;
        let ks_exec_requests = db
            .keyspace("exec_requests", KeyspaceCreateOptions::default)
            .map_err(lsm_err)?;
        let ks_exec_results = db
            .keyspace("exec_results", KeyspaceCreateOptions::default)
            .map_err(lsm_err)?;
        let ks_audit_events = db
            .keyspace("audit_events", KeyspaceCreateOptions::default)
            .map_err(lsm_err)?;
        let ks_templates = db
            .keyspace("templates", KeyspaceCreateOptions::default)
            .map_err(lsm_err)?;
        let ks_checkpoints = db
            .keyspace("checkpoints", KeyspaceCreateOptions::default)
            .map_err(lsm_err)?;
        let ks_api_keys = db
            .keyspace("api_keys", KeyspaceCreateOptions::default)
            .map_err(lsm_err)?;
        let ks_releases = db
            .keyspace("releases", KeyspaceCreateOptions::default)
            .map_err(lsm_err)?;
        let ks_rollouts = db
            .keyspace("rollouts", KeyspaceCreateOptions::default)
            .map_err(lsm_err)?;
        let ks_exchanges = db
            .keyspace("exchanges", KeyspaceCreateOptions::default)
            .map_err(lsm_err)?;
        let ks_private_networks = db
            .keyspace("private_networks", KeyspaceCreateOptions::default)
            .map_err(lsm_err)?;
        let ks_volumes = db
            .keyspace("volumes", KeyspaceCreateOptions::default)
            .map_err(lsm_err)?;

        let meta: LsmMeta = match ks_meta.get(META_KEY).map_err(lsm_err)? {
            Some(bytes) => decode_lsm_record(&bytes)?,
            None => LsmMeta {
                version: STATE_VERSION,
                store_revision: 0,
                next_sequence: 0,
                order_seq: 0,
            },
        };

        let sandboxes = LockFreeMap::new();
        let sandbox_ids = LockFreeMap::new();
        let autopause_candidates = LockFreeMap::new();
        let operations = LockFreeMap::new();
        let running_ops = LockFreeMap::new();
        let idempotency = LockFreeMap::new();
        let nodes = LockFreeMap::new();
        let exec_requests = LockFreeMap::new();
        let exec_results = LockFreeMap::new();
        let audit_events = LockFreeMap::new();

        let mut max_order = meta.order_seq;
        let mut max_seq = meta.next_sequence;
        let mut sandbox_rev_sum = 0_u64;

        {
            let sb_g = sandboxes.pin();
            let id_g = sandbox_ids.pin();
            let ap_g = autopause_candidates.pin();
            for entry in ks_sandboxes.iter() {
                let (_, value) = entry.into_inner().map_err(lsm_err)?;
                let ordered: Ordered<PersistedSandbox> = decode_lsm_record(&value)?;
                max_order = max_order.max(ordered.order);
                sandbox_rev_sum = sandbox_rev_sum.saturating_add(ordered.item.revision);
                let sb_key = persisted_sandbox_key(&ordered.item)?;
                if ordered.item.policy.autopause.enabled
                    && ordered.item.observed == SandboxStateWire::Running
                {
                    ap_g.insert(sb_key.clone(), ());
                }
                id_g.insert(ordered.item.sandbox.clone(), sb_key.clone());
                sb_g.insert(sb_key, Arc::new(ordered));
            }
        }
        {
            let op_g = operations.pin();
            let run_g = running_ops.pin();
            for entry in ks_operations.iter() {
                let (_, value) = entry.into_inner().map_err(lsm_err)?;
                let ordered: Ordered<PersistedOperation> = decode_lsm_record(&value)?;
                max_order = max_order.max(ordered.order);
                max_seq = max_seq.max(parse_seq_suffix(&ordered.item.id, "op-"));
                if ordered.item.phase == OperationPhase::Running {
                    run_g.insert(ordered.item.id.clone(), ());
                }
                op_g.insert(ordered.item.id.clone(), Arc::new(ordered));
            }
        }
        {
            let idem_g = idempotency.pin();
            for entry in ks_idempotency.iter() {
                let (_, value) = entry.into_inner().map_err(lsm_err)?;
                let ordered: Ordered<PersistedIdempotency> = decode_lsm_record(&value)?;
                max_order = max_order.max(ordered.order);
                idem_g.insert(
                    (ordered.item.tenant.clone(), ordered.item.key.clone()),
                    Arc::new(IdemSlot::committed(
                        ordered.order,
                        ordered.item.operation_id,
                    )),
                );
            }
        }
        {
            let node_g = nodes.pin();
            for entry in ks_nodes.iter() {
                let (_, value) = entry.into_inner().map_err(lsm_err)?;
                let ordered: Ordered<PersistedNode> = decode_lsm_record(&value)?;
                max_order = max_order.max(ordered.order);
                node_g.insert(ordered.item.id.clone(), Arc::new(ordered));
            }
        }
        {
            let req_g = exec_requests.pin();
            for entry in ks_exec_requests.iter() {
                let (_, value) = entry.into_inner().map_err(lsm_err)?;
                let ordered: Ordered<PersistedExecRequest> = decode_lsm_record(&value)?;
                max_order = max_order.max(ordered.order);
                req_g.insert(ordered.item.operation_id.clone(), Arc::new(ordered));
            }
        }
        {
            let res_g = exec_results.pin();
            for entry in ks_exec_results.iter() {
                let (_, value) = entry.into_inner().map_err(lsm_err)?;
                let ordered: Ordered<PersistedExecResult> = decode_lsm_record(&value)?;
                max_order = max_order.max(ordered.order);
                res_g.insert(ordered.item.operation_id.clone(), Arc::new(ordered));
            }
        }
        {
            let aud_g = audit_events.pin();
            for entry in ks_audit_events.iter() {
                let (key, value) = entry.into_inner().map_err(lsm_err)?;
                let event: AuditEvent = decode_lsm_record(&value)?;
                let order = parse_order_key(&key)?;
                max_order = max_order.max(order);
                max_seq = max_seq.max(parse_seq_suffix(&event.event_id, "audit-"));
                aud_g.insert(order, Arc::new(event));
            }
        }

        let effective_version = if meta.version == 0 {
            STATE_VERSION
        } else {
            meta.version
        };

        let (sync_tx, sync_thread) = if durability == LsmDurability::Buffered {
            (None, None)
        } else {
            let (tx, mut rx) = mpsc::unbounded_channel::<Arc<SyncWaiter>>();
            let sync_db = db.clone();
            let mode = durability.persist_mode();
            let handle = thread::Builder::new()
                .name("mabox-lsm-group-commit".into())
                .spawn(move || {
                    let mut guard = SyncLoopShutdownGuard {
                        rx: &mut rx,
                        waiters: Vec::with_capacity(64),
                    };
                    while let Some(first) = guard.rx.blocking_recv() {
                        guard.waiters.clear();
                        guard.waiters.push(first);
                        while let Ok(next) = guard.rx.try_recv() {
                            guard.waiters.push(next);
                        }
                        let event = if sync_db.persist(mode).is_ok() {
                            CommitWaiterEvent::CompleteOk
                        } else {
                            CommitWaiterEvent::CompleteErr
                        };
                        for waiter in guard.waiters.drain(..) {
                            waiter.settle(event);
                        }
                    }
                })
                .map_err(|error| {
                    StoreError::Backend(format!(
                        "failed to spawn LSM group-commit flusher thread: {error}"
                    ))
                })?;
            (Some(tx), Some(handle))
        };

        let autoscaler_state: LockFreeMap<u8, Arc<crate::autoscaler::PersistedAutoscalerState>> =
            LockFreeMap::new();
        if let Some(raw_as) = ks_meta.get(AUTOSCALER_KEY).map_err(lsm_err)? {
            let loaded: crate::autoscaler::PersistedAutoscalerState = decode_lsm_record(&raw_as)?;
            autoscaler_state.pin().insert(0, Arc::new(loaded));
        }
        let templates: LockFreeMap<(String, String), Arc<TemplateRecord>> = LockFreeMap::new();
        {
            let tmpl_g = templates.pin();
            for entry in ks_templates.iter() {
                let (_key, val) = entry.into_inner().map_err(lsm_err)?;
                let record: TemplateRecord = decode_lsm_record(&val)?;
                tmpl_g.insert(
                    (record.tenant.clone(), record.template_id.clone()),
                    Arc::new(record),
                );
            }
        }

        let checkpoints: LockFreeMap<(String, String, String), Arc<CheckpointRecord>> =
            LockFreeMap::new();
        {
            let cp_g = checkpoints.pin();
            for entry in ks_checkpoints.iter() {
                let (_key, val) = entry.into_inner().map_err(lsm_err)?;
                let record: CheckpointRecord = decode_lsm_record(&val)?;
                cp_g.insert(
                    (
                        record.tenant.clone(),
                        record.sandbox.clone(),
                        record.checkpoint_id.clone(),
                    ),
                    Arc::new(record),
                );
            }
        }

        let api_keys: LockFreeMap<String, Arc<ApiKeyRecord>> = LockFreeMap::new();
        {
            let key_g = api_keys.pin();
            for entry in ks_api_keys.iter() {
                let (_key, val) = entry.into_inner().map_err(lsm_err)?;
                let record: ApiKeyRecord = decode_lsm_record(&val)?;
                key_g.insert(record.key_id.clone(), Arc::new(record));
            }
        }

        let releases: LockFreeMap<String, Arc<crate::ReleaseManifest>> = LockFreeMap::new();
        {
            let rel_g = releases.pin();
            for entry in ks_releases.iter() {
                let (_key, val) = entry.into_inner().map_err(lsm_err)?;
                let record: crate::ReleaseManifest = decode_lsm_record(&val)?;
                rel_g.insert(record.release_id.clone(), Arc::new(record));
            }
        }

        let rollouts: LockFreeMap<String, Arc<crate::RolloutRecord>> = LockFreeMap::new();
        let active_pool_rollouts: LockFreeMap<String, String> = LockFreeMap::new();
        {
            let ro_g = rollouts.pin();
            let pool_g = active_pool_rollouts.pin();
            for entry in ks_rollouts.iter() {
                let (_key, val) = entry.into_inner().map_err(lsm_err)?;
                let record: crate::RolloutRecord = decode_lsm_record(&val)?;
                if !record.status.is_terminal() {
                    pool_g.insert(
                        normalize_pool_id(&record.pool).to_owned(),
                        record.rollout_id.clone(),
                    );
                }
                ro_g.insert(record.rollout_id.clone(), Arc::new(record));
            }
        }

        let exchanges: LockFreeMap<(String, String), Arc<crate::ExchangeRecord>> =
            LockFreeMap::new();
        {
            let ex_g = exchanges.pin();
            for entry in ks_exchanges.iter() {
                let (_key, val) = entry.into_inner().map_err(lsm_err)?;
                let record: crate::ExchangeRecord = decode_lsm_record(&val)?;
                ex_g.insert(
                    (record.tenant.clone(), record.exchange_id.clone()),
                    Arc::new(record),
                );
            }
        }
        let private_networks: LockFreeMap<(String, String), Arc<crate::PrivateNetworkRecord>> =
            LockFreeMap::new();
        {
            let net_g = private_networks.pin();
            for entry in ks_private_networks.iter() {
                let (_key, val) = entry.into_inner().map_err(lsm_err)?;
                let record: crate::PrivateNetworkRecord = decode_lsm_record(&val)?;
                net_g.insert(
                    (record.tenant.clone(), record.network_id.clone()),
                    Arc::new(record),
                );
            }
        }
        let volumes: LockFreeMap<(String, String), Arc<crate::VolumeRecord>> = LockFreeMap::new();
        {
            let vol_g = volumes.pin();
            for entry in ks_volumes.iter() {
                let (_key, val) = entry.into_inner().map_err(lsm_err)?;
                let record: crate::VolumeRecord = decode_lsm_record(&val)?;
                vol_g.insert(
                    (record.tenant.clone(), record.volume_id.clone()),
                    Arc::new(record),
                );
            }
        }

        Ok(Self {
            inner: Arc::new(LsmBackend {
                path,
                durability,
                driver: PersistenceDriver::Fjall(Box::new(FjallDriver {
                    db,
                    ks_meta,
                    ks_sandboxes,
                    ks_operations,
                    ks_idempotency,
                    ks_nodes,
                    ks_exec_requests,
                    ks_exec_results,
                    ks_audit_events,
                    ks_templates,
                    ks_checkpoints,
                    ks_api_keys,
                    ks_releases,
                    ks_rollouts,
                    ks_exchanges,
                    ks_private_networks,
                    ks_volumes,
                    sync_tx,
                    sync_thread,
                })),
                version: AtomicU64::new(u64::from(effective_version)),
                store_revision: AtomicU64::new(meta.store_revision.max(sandbox_rev_sum)),
                next_sequence: AtomicU64::new(max_seq),
                order_seq: AtomicU64::new(max_order),
                sandboxes,
                sandbox_ids,
                operations,
                running_ops,
                autopause_candidates,
                idempotency,
                nodes,
                exec_requests,
                exec_results,
                audit_events,
                autoscaler_state,
                templates,
                checkpoints,
                api_keys,
                releases,
                rollouts,
                active_pool_rollouts,
                exchanges,
                private_networks,
                volumes,
                volume_write_lock: std::sync::Mutex::new(()),
                external_audit_sink: LockFreeMap::new(),
                #[cfg(test)]
                load_state_calls: AtomicU64::new(0),
            }),
        })
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) fn open_sqlite_with_durability(
        path: PathBuf,
        durability: SqliteDurability,
    ) -> Result<Self, StoreError> {
        let (driver, loaded) = SqliteDriver::open(&path, durability)?;

        let sandboxes = LockFreeMap::new();
        let sandbox_ids = LockFreeMap::new();
        let autopause_candidates = LockFreeMap::new();
        let operations = LockFreeMap::new();
        let running_ops = LockFreeMap::new();
        let idempotency = LockFreeMap::new();
        let nodes = LockFreeMap::new();
        let exec_requests = LockFreeMap::new();
        let exec_results = LockFreeMap::new();
        let audit_events = LockFreeMap::new();
        let autoscaler_state: LockFreeMap<u8, Arc<crate::autoscaler::PersistedAutoscalerState>> =
            LockFreeMap::new();
        if let Some(loaded_as) = loaded.autoscaler {
            autoscaler_state.pin().insert(0, Arc::new(loaded_as));
        }
        let templates: LockFreeMap<(String, String), Arc<TemplateRecord>> = LockFreeMap::new();
        {
            let tmpl_g = templates.pin();
            for record in loaded.templates {
                tmpl_g.insert(
                    (record.tenant.clone(), record.template_id.clone()),
                    Arc::new(record),
                );
            }
        }
        let checkpoints: LockFreeMap<(String, String, String), Arc<CheckpointRecord>> =
            LockFreeMap::new();
        {
            let cp_g = checkpoints.pin();
            for record in loaded.checkpoints {
                cp_g.insert(
                    (
                        record.tenant.clone(),
                        record.sandbox.clone(),
                        record.checkpoint_id.clone(),
                    ),
                    Arc::new(record),
                );
            }
        }
        let api_keys: LockFreeMap<String, Arc<ApiKeyRecord>> = LockFreeMap::new();
        {
            let key_g = api_keys.pin();
            for record in loaded.api_keys {
                key_g.insert(record.key_id.clone(), Arc::new(record));
            }
        }
        let releases: LockFreeMap<String, Arc<crate::ReleaseManifest>> = LockFreeMap::new();
        {
            let rel_g = releases.pin();
            for record in loaded.releases {
                rel_g.insert(record.release_id.clone(), Arc::new(record));
            }
        }
        let rollouts: LockFreeMap<String, Arc<crate::RolloutRecord>> = LockFreeMap::new();
        let active_pool_rollouts: LockFreeMap<String, String> = LockFreeMap::new();
        {
            let ro_g = rollouts.pin();
            let pool_g = active_pool_rollouts.pin();
            for record in loaded.rollouts {
                if !record.status.is_terminal() {
                    pool_g.insert(
                        normalize_pool_id(&record.pool).to_owned(),
                        record.rollout_id.clone(),
                    );
                }
                ro_g.insert(record.rollout_id.clone(), Arc::new(record));
            }
        }
        let exchanges: LockFreeMap<(String, String), Arc<crate::ExchangeRecord>> =
            LockFreeMap::new();
        {
            let ex_g = exchanges.pin();
            for record in loaded.exchanges {
                ex_g.insert(
                    (record.tenant.clone(), record.exchange_id.clone()),
                    Arc::new(record),
                );
            }
        }
        let private_networks: LockFreeMap<(String, String), Arc<crate::PrivateNetworkRecord>> =
            LockFreeMap::new();
        {
            let net_g = private_networks.pin();
            for record in loaded.private_networks {
                net_g.insert(
                    (record.tenant.clone(), record.network_id.clone()),
                    Arc::new(record),
                );
            }
        }
        let volumes: LockFreeMap<(String, String), Arc<crate::VolumeRecord>> = LockFreeMap::new();
        {
            let vol_g = volumes.pin();
            for record in loaded.volumes {
                vol_g.insert(
                    (record.tenant.clone(), record.volume_id.clone()),
                    Arc::new(record),
                );
            }
        }

        let mut max_order = loaded.meta.order_seq;
        let mut max_seq = loaded.meta.next_sequence;
        let mut sandbox_rev_sum = 0_u64;

        {
            let sb_g = sandboxes.pin();
            let id_g = sandbox_ids.pin();
            let ap_g = autopause_candidates.pin();
            for ordered in loaded.sandboxes {
                max_order = max_order.max(ordered.order);
                sandbox_rev_sum = sandbox_rev_sum.saturating_add(ordered.item.revision);
                let sb_key = persisted_sandbox_key(&ordered.item)?;
                if ordered.item.policy.autopause.enabled
                    && ordered.item.observed == SandboxStateWire::Running
                {
                    ap_g.insert(sb_key.clone(), ());
                }
                id_g.insert(ordered.item.sandbox.clone(), sb_key.clone());
                sb_g.insert(sb_key, Arc::new(ordered));
            }
        }
        {
            let op_g = operations.pin();
            let run_g = running_ops.pin();
            for ordered in loaded.operations {
                max_order = max_order.max(ordered.order);
                max_seq = max_seq.max(parse_seq_suffix(&ordered.item.id, "op-"));
                if ordered.item.phase == OperationPhase::Running {
                    run_g.insert(ordered.item.id.clone(), ());
                }
                op_g.insert(ordered.item.id.clone(), Arc::new(ordered));
            }
        }
        {
            let idem_g = idempotency.pin();
            for ordered in loaded.idempotency {
                max_order = max_order.max(ordered.order);
                idem_g.insert(
                    (ordered.item.tenant.clone(), ordered.item.key.clone()),
                    Arc::new(IdemSlot::committed(
                        ordered.order,
                        ordered.item.operation_id,
                    )),
                );
            }
        }
        {
            let node_g = nodes.pin();
            for ordered in loaded.nodes {
                max_order = max_order.max(ordered.order);
                node_g.insert(ordered.item.id.clone(), Arc::new(ordered));
            }
        }
        {
            let req_g = exec_requests.pin();
            for ordered in loaded.exec_requests {
                max_order = max_order.max(ordered.order);
                req_g.insert(ordered.item.operation_id.clone(), Arc::new(ordered));
            }
        }
        {
            let res_g = exec_results.pin();
            for ordered in loaded.exec_results {
                max_order = max_order.max(ordered.order);
                res_g.insert(ordered.item.operation_id.clone(), Arc::new(ordered));
            }
        }
        {
            let aud_g = audit_events.pin();
            for (order, event) in loaded.audit_events {
                max_order = max_order.max(order);
                max_seq = max_seq.max(parse_seq_suffix(&event.event_id, "audit-"));
                aud_g.insert(order, Arc::new(event));
            }
        }

        let effective_version = if loaded.meta.version == 0 {
            STATE_VERSION
        } else {
            loaded.meta.version
        };

        Ok(Self {
            inner: Arc::new(LsmBackend {
                path,
                durability: durability.to_lsm_durability(),
                driver: PersistenceDriver::Sqlite(driver),
                version: AtomicU64::new(u64::from(effective_version)),
                store_revision: AtomicU64::new(loaded.meta.store_revision.max(sandbox_rev_sum)),
                next_sequence: AtomicU64::new(max_seq),
                order_seq: AtomicU64::new(max_order),
                sandboxes,
                sandbox_ids,
                operations,
                running_ops,
                autopause_candidates,
                idempotency,
                nodes,
                exec_requests,
                exec_results,
                audit_events,
                autoscaler_state,
                templates,
                checkpoints,
                api_keys,
                releases,
                rollouts,
                active_pool_rollouts,
                exchanges,
                private_networks,
                volumes,
                volume_write_lock: std::sync::Mutex::new(()),
                external_audit_sink: LockFreeMap::new(),
                #[cfg(test)]
                load_state_calls: AtomicU64::new(0),
            }),
        })
    }

    /// Returns the filesystem directory or database file backing this store.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.inner.path
    }

    /// Returns the configured durability mode.
    #[must_use]
    pub fn durability(&self) -> LsmDurability {
        self.inner.durability
    }

    /// Attaches (or clears) an external [`crate::AuditStore`] sink.
    ///
    /// When an external sink is attached, audit rows are no longer persisted
    /// into the control-plane LSM/SQLite store or its in-memory audit cache;
    /// instead they are forwarded to the external sink immediately after commit.
    pub fn set_audit_sink(&self, sink: Option<Arc<dyn crate::AuditStore>>) {
        let guard = self.inner.external_audit_sink.pin();
        if let Some(sink) = sink.filter(|s| s.is_external()) {
            guard.insert(0, sink);
        } else {
            guard.remove(&0);
        }
    }

    /// Wait-free lookup of the sandbox ID already bound to `(tenant, idempotency_key)`.
    #[must_use]
    pub fn lookup_idempotency_sandbox(
        &self,
        tenant: &str,
        idempotency_key: &str,
    ) -> Option<String> {
        let slot = self
            .inner
            .idempotency
            .pin()
            .get(&(tenant.to_owned(), idempotency_key.to_owned()))?
            .clone();
        if slot.wait_until_settled() != IdemSlotState::Committed {
            return None;
        }
        self.inner
            .operations
            .pin()
            .get(&slot.op_id)
            .map(|op| op.item.sandbox.clone())
    }

    /// Flushes metadata and fsyncs/checkpoints the write-ahead journal to disk.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the journal cannot be synced.
    pub fn flush(&self) -> Result<(), StoreError> {
        self.inner.flush_all()
    }

    /// Lock-free narrow projection computing [`crate::NodeCapacityView`] directly
    /// from `nodes` and `sandboxes` `papaya` tables without cloning sandboxes or
    /// loading operations, audit events, idempotency, checkpoints, or templates.
    #[must_use]
    pub fn node_capacities(&self) -> Vec<crate::NodeCapacityView> {
        let node_guard = self.inner.nodes.pin();
        let mut ordered_nodes: Vec<(u64, &PersistedNode)> = node_guard
            .values()
            .map(|entry| (entry.order, &entry.item))
            .collect();
        ordered_nodes.sort_by_key(|(order, _)| *order);
        let sb_guard = self.inner.sandboxes.pin();
        crate::compute_node_capacities(
            ordered_nodes.into_iter().map(|(_, node)| node),
            sb_guard.values().map(|entry| &entry.item),
        )
    }

    /// Lock-free narrow projection returning all registered [`PersistedNode`]
    /// records in insertion order without loading any other tables.
    #[must_use]
    pub fn list_nodes(&self) -> Vec<PersistedNode> {
        let node_guard = self.inner.nodes.pin();
        let mut ordered_nodes: Vec<(u64, PersistedNode)> = node_guard
            .values()
            .map(|entry| (entry.order, entry.item.clone()))
            .collect();
        ordered_nodes.sort_by_key(|(order, _)| *order);
        ordered_nodes.into_iter().map(|(_, node)| node).collect()
    }

    /// O(1) lock-free lookup of a single [`PersistedNode`] by `node_id`.
    #[must_use]
    pub fn get_node(&self, node_id: &str) -> Option<PersistedNode> {
        self.inner
            .nodes
            .pin()
            .get(node_id)
            .map(|entry| entry.item.clone())
    }

    /// Lock-free zero-allocation sum of non-`Stopped` allocated disk MiB for
    /// `tenant`, matching [`crate::tenant_allocated_disk_mib`].
    #[must_use]
    pub fn tenant_allocated_disk_mib(&self, tenant: &str) -> u64 {
        self.inner
            .sandboxes
            .pin()
            .values()
            .filter(|entry| {
                entry.item.tenant == tenant && entry.item.observed != SandboxStateWire::Stopped
            })
            .map(|entry| u64::from(entry.item.policy.disk_size_mib.unwrap_or(0)))
            .sum()
    }

    /// Lock-free narrow projection returning active anti-affinity peers in
    /// `(tenant, anti_affinity_key)` without materializing [`ControlState`].
    #[must_use]
    pub fn active_anti_affinity_peers(
        &self,
        tenant: &str,
        anti_affinity_key: &str,
        exclude_sandbox: Option<&str>,
    ) -> Vec<mabox_core::fsm::postgres_ha::PlacedPeer> {
        let normalized_key = anti_affinity_key.trim();
        let node_guard = self.inner.nodes.pin();
        self.inner
            .sandboxes
            .pin()
            .values()
            .filter_map(|entry| {
                let sb = &entry.item;
                if sb.tenant != tenant {
                    return None;
                }
                if exclude_sandbox == Some(sb.sandbox.as_str()) {
                    return None;
                }
                if !matches!(
                    sb.observed,
                    SandboxStateWire::Creating
                        | SandboxStateWire::Running
                        | SandboxStateWire::Stopping
                        | SandboxStateWire::Dormant
                ) {
                    return None;
                }
                let node_id = sb.assigned_node.as_deref()?;
                let peer_key = sb
                    .policy
                    .anti_affinity
                    .as_ref()
                    .map(mabox_core::AntiAffinityPolicy::normalized_key)?;
                if peer_key != normalized_key {
                    return None;
                }
                let az = node_guard
                    .get(node_id)
                    .and_then(|n| n.item.availability_zone.clone());
                Some(mabox_core::fsm::postgres_ha::PlacedPeer {
                    node_id: node_id.to_owned(),
                    availability_zone: az,
                })
            })
            .collect()
    }

    /// Loads a snapshot of the complete control-plane state from the lock-free
    /// in-memory tables sorted in deterministic insertion order.
    ///
    /// # Errors
    ///
    /// Never fails in-memory, matching [`ControlStore::load`].
    #[allow(clippy::too_many_lines)]
    pub fn load_state(&self) -> Result<ControlState, StoreError> {
        #[cfg(test)]
        self.inner.load_state_calls.fetch_add(1, Ordering::Relaxed);
        let mut sandboxes: Vec<(u64, PersistedSandbox)> = self
            .inner
            .sandboxes
            .pin()
            .values()
            .map(|entry| (entry.order, entry.item.clone()))
            .collect();
        sandboxes.sort_by_key(|(order, _)| *order);

        let mut operations: Vec<(u64, PersistedOperation)> = self
            .inner
            .operations
            .pin()
            .values()
            .map(|entry| (entry.order, entry.item.clone()))
            .collect();
        operations.sort_by_key(|(order, _)| *order);

        let mut idempotency: Vec<(u64, PersistedIdempotency)> = self
            .inner
            .idempotency
            .pin()
            .iter()
            .filter(|(_, slot)| slot.load_state() == IdemSlotState::Committed)
            .map(|((tenant, key), slot)| {
                (
                    slot.order,
                    PersistedIdempotency {
                        tenant: tenant.clone(),
                        key: key.clone(),
                        operation_id: slot.op_id.clone(),
                    },
                )
            })
            .collect();
        idempotency.sort_by_key(|(order, _)| *order);

        let mut nodes: Vec<(u64, PersistedNode)> = self
            .inner
            .nodes
            .pin()
            .values()
            .map(|entry| (entry.order, entry.item.clone()))
            .collect();
        nodes.sort_by_key(|(order, _)| *order);

        let mut exec_requests: Vec<(u64, PersistedExecRequest)> = self
            .inner
            .exec_requests
            .pin()
            .values()
            .map(|entry| (entry.order, entry.item.clone()))
            .collect();
        exec_requests.sort_by_key(|(order, _)| *order);

        let mut exec_results: Vec<(u64, PersistedExecResult)> = self
            .inner
            .exec_results
            .pin()
            .values()
            .map(|entry| (entry.order, entry.item.clone()))
            .collect();
        exec_results.sort_by_key(|(order, _)| *order);

        let mut audit_events: Vec<(u64, AuditEvent)> = self
            .inner
            .audit_events
            .pin()
            .iter()
            .map(|(&order, event)| (order, event.as_ref().clone()))
            .collect();
        audit_events.sort_by_key(|(order, _)| *order);

        let autoscaler = self
            .inner
            .autoscaler_state
            .pin()
            .get(&0)
            .map_or_else(Default::default, |entry| entry.as_ref().clone());
        let version =
            u32::try_from(self.inner.version.load(Ordering::Acquire)).unwrap_or(STATE_VERSION);
        let mut templates: Vec<TemplateRecord> = self
            .inner
            .templates
            .pin()
            .values()
            .map(|entry| entry.as_ref().clone())
            .collect();
        templates.sort_by(|a, b| (&a.tenant, &a.template_id).cmp(&(&b.tenant, &b.template_id)));
        let mut checkpoints: Vec<CheckpointRecord> = self
            .inner
            .checkpoints
            .pin()
            .values()
            .map(|entry| entry.as_ref().clone())
            .collect();
        checkpoints.sort_by(|a, b| {
            b.created_unix_ms.cmp(&a.created_unix_ms).then_with(|| {
                (&a.tenant, &a.sandbox, &a.checkpoint_id).cmp(&(
                    &b.tenant,
                    &b.sandbox,
                    &b.checkpoint_id,
                ))
            })
        });

        let mut api_keys: Vec<ApiKeyRecord> = self
            .inner
            .api_keys
            .pin()
            .values()
            .map(|entry| entry.as_ref().clone())
            .collect();
        api_keys.sort_by(|a, b| {
            b.created_unix_ms
                .cmp(&a.created_unix_ms)
                .then_with(|| a.key_id.cmp(&b.key_id))
        });

        let mut releases: Vec<crate::ReleaseManifest> = self
            .inner
            .releases
            .pin()
            .values()
            .map(|entry| entry.as_ref().clone())
            .collect();
        releases.sort_by(|a, b| {
            b.created_unix_ms
                .cmp(&a.created_unix_ms)
                .then_with(|| a.release_id.cmp(&b.release_id))
        });

        let mut rollouts: Vec<crate::RolloutRecord> = self
            .inner
            .rollouts
            .pin()
            .values()
            .map(|entry| entry.as_ref().clone())
            .collect();
        rollouts.sort_by(|a, b| {
            b.created_unix_ms
                .cmp(&a.created_unix_ms)
                .then_with(|| a.rollout_id.cmp(&b.rollout_id))
        });

        let mut exchanges: Vec<crate::ExchangeRecord> = self
            .inner
            .exchanges
            .pin()
            .values()
            .map(|entry| entry.as_ref().clone())
            .collect();
        exchanges.sort_by(|a, b| {
            b.updated_at_unix_ms
                .cmp(&a.updated_at_unix_ms)
                .then_with(|| a.exchange_id.cmp(&b.exchange_id))
        });

        let mut private_networks: Vec<crate::PrivateNetworkRecord> = self
            .inner
            .private_networks
            .pin()
            .values()
            .map(|entry| entry.as_ref().clone())
            .collect();
        private_networks.sort_by(|a, b| {
            b.updated_at_unix_ms
                .cmp(&a.updated_at_unix_ms)
                .then_with(|| a.network_id.cmp(&b.network_id))
        });

        let mut volumes: Vec<crate::VolumeRecord> = self
            .inner
            .volumes
            .pin()
            .values()
            .map(|entry| entry.as_ref().clone())
            .collect();
        volumes.sort_by(|a, b| {
            b.updated_unix_ms
                .cmp(&a.updated_unix_ms)
                .then_with(|| a.volume_id.cmp(&b.volume_id))
        });

        let mut attestation_keys = Vec::new();
        for (_, node) in &nodes {
            if let Some(pk) = &node.attestation_public_key {
                crate::upsert_attestation_key_in_vec(&mut attestation_keys, pk.clone());
            }
        }

        Ok(ControlState {
            version: if version == 0 { STATE_VERSION } else { version },
            store_revision: self.inner.store_revision.load(Ordering::Acquire),
            sandboxes: sandboxes.into_iter().map(|(_, item)| item).collect(),
            operations: operations.into_iter().map(|(_, item)| item).collect(),
            idempotency: idempotency.into_iter().map(|(_, item)| item).collect(),
            nodes: nodes.into_iter().map(|(_, item)| item).collect(),
            exec_requests: exec_requests.into_iter().map(|(_, item)| item).collect(),
            exec_results: exec_results.into_iter().map(|(_, item)| item).collect(),
            audit_events: audit_events.into_iter().map(|(_, item)| item).collect(),
            autoscaler,
            templates,
            checkpoints,
            api_keys,
            releases,
            rollouts,
            services: Vec::new(),
            service_revisions: Vec::new(),
            service_replicas: Vec::new(),
            exchanges,
            private_networks,
            volumes,
            attestation_keys,
            next_sequence: self.inner.next_sequence.load(Ordering::Acquire),
        })
    }

    /// Lock-free point lookup for one sandbox.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn load_state_call_count(&self) -> u64 {
        self.inner.load_state_calls.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn get_sandbox_ref(&self, key: &SandboxKey) -> Option<PersistedSandbox> {
        self.inner
            .sandboxes
            .pin()
            .get(key)
            .map(|entry| entry.item.clone())
    }

    /// Lock-free public sandbox lookup.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::NotFound`] when missing.
    pub fn get_public_sandbox(&self, key: &SandboxKey) -> Result<SandboxRecord, ControlError> {
        self.get_sandbox_ref(key)
            .ok_or_else(|| ControlError::NotFound(key.clone()))?
            .to_public()
    }

    /// Lock-free indexed query for running sandboxes due for autopause.
    #[must_use]
    pub fn autopause_due_items(&self, now_unix_ms: u64) -> Vec<PersistedSandbox> {
        let sb_g = self.inner.sandboxes.pin();
        let ap_g = self.inner.autopause_candidates.pin();
        let mut results: Vec<(u64, PersistedSandbox)> = ap_g
            .keys()
            .filter_map(|key| sb_g.get(key))
            .filter(|entry| {
                let sb = &entry.item;
                sb.policy.autopause.enabled
                    && sb.desired == DesiredState::Running
                    && sb.observed == SandboxStateWire::Running
                    && now_unix_ms
                        >= sb
                            .last_activity_unix_ms
                            .saturating_add(sb.policy.autopause.idle_ttl_ms)
                    && !sb.lease.is_hard_expired_at(now_unix_ms)
            })
            .map(|entry| (entry.order, entry.item.clone()))
            .collect();
        results.sort_by_key(|(order, _)| *order);
        results.into_iter().map(|(_, sb)| sb).collect()
    }

    /// Lock-free autopause due query returning public [`SandboxRecord`]s.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] if a stored record fails to decode.
    pub fn autopause_due_records(
        &self,
        now_unix_ms: u64,
    ) -> Result<Vec<SandboxRecord>, ControlError> {
        self.autopause_due_items(now_unix_ms)
            .iter()
            .map(PersistedSandbox::to_public)
            .collect()
    }

    /// Lock-free audit log query in append order.
    #[must_use]
    pub fn audit_events_list(&self) -> Vec<AuditEvent> {
        let mut events: Vec<(u64, AuditEvent)> = self
            .inner
            .audit_events
            .pin()
            .iter()
            .map(|(&order, event)| (order, event.as_ref().clone()))
            .collect();
        events.sort_by_key(|(order, _)| *order);
        events.into_iter().map(|(_, event)| event).collect()
    }

    /// Lock-free indexed lookup of pending node commands for `node`.
    #[must_use]
    pub fn pending_node_commands_items(
        &self,
        node: &NodeId,
    ) -> Vec<(PersistedOperation, PersistedSandbox)> {
        let run_g = self.inner.running_ops.pin();
        let op_g = self.inner.operations.pin();
        let sb_g = self.inner.sandboxes.pin();
        let mut rows: Vec<(u64, PersistedOperation, PersistedSandbox)> = run_g
            .keys()
            .filter_map(|op_id| op_g.get(op_id))
            .filter(|op| op.item.phase == OperationPhase::Running && op.item.command.is_some())
            .filter_map(|op| {
                let sb_key = persisted_op_sandbox_key(&op.item).ok()?;
                let sb = sb_g.get(&sb_key)?;
                (sb.item.assigned_node.as_deref() == Some(node.0.as_str())
                    && sb.item.runtime_generation == op.item.generation
                    && sb.item.fence_token == op.item.fence_token)
                    .then(|| (op.order, op.item.clone(), sb.item.clone()))
            })
            .collect();
        rows.sort_by_key(|(order, _, _)| *order);
        rows.into_iter().map(|(_, op, sb)| (op, sb)).collect()
    }

    /// Lock-free indexed lookup of pending guest execs for `node`.
    #[must_use]
    pub fn pending_node_execs_items(
        &self,
        node: &NodeId,
    ) -> Vec<(PersistedOperation, PersistedSandbox, PersistedExecRequest)> {
        let run_g = self.inner.running_ops.pin();
        let op_g = self.inner.operations.pin();
        let sb_g = self.inner.sandboxes.pin();
        let req_g = self.inner.exec_requests.pin();
        let mut rows: Vec<(
            u64,
            PersistedOperation,
            PersistedSandbox,
            PersistedExecRequest,
        )> = run_g
            .keys()
            .filter_map(|op_id| op_g.get(op_id))
            .filter(|op| {
                op.item.kind == OperationKind::Exec && op.item.phase == OperationPhase::Running
            })
            .filter_map(|op| {
                let sb_key = persisted_op_sandbox_key(&op.item).ok()?;
                let sb = sb_g.get(&sb_key)?;
                if sb.item.assigned_node.as_deref() != Some(node.0.as_str())
                    || sb.item.runtime_generation != op.item.generation
                    || sb.item.fence_token != op.item.fence_token
                {
                    return None;
                }
                let req = req_g.get(&op.item.id)?;
                Some((op.order, op.item.clone(), sb.item.clone(), req.item.clone()))
            })
            .collect();
        rows.sort_by_key(|(order, _, _, _)| *order);
        rows.into_iter()
            .map(|(_, op, sb, req)| (op, sb, req))
            .collect()
    }

    /// Lock-free pending commands and exec dispatches for a node poll.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] if a stored sandbox spec fails to decode.
    pub fn pending_dispatches(
        &self,
        node: &NodeId,
    ) -> Result<(Vec<NodeDispatch>, Vec<NodeExecDispatch>), ControlError> {
        let commands = self
            .pending_node_commands_items(node)
            .into_iter()
            .filter_map(|(operation, sandbox)| {
                let kind = operation.command.clone()?;
                Some((operation, sandbox, kind))
            })
            .map(|(operation, sandbox, kind)| {
                Ok(NodeDispatch {
                    tenant: sandbox.tenant.clone(),
                    request: NodeApplyRequest {
                        command: NodeCommand {
                            operation_id: operation.id,
                            sandbox: sandbox.sandbox,
                            generation: operation.generation,
                            fence_token: operation.fence_token,
                            kind,
                        },
                        spec: NodeSpec::from_spec_and_policy(
                            &sandbox.spec.to_spec()?,
                            sandbox.policy,
                        ),
                        peer_hints: Vec::new(),
                        local_only_checkpoint: false,
                        eager_peer_handoff: false,
                    },
                })
            })
            .collect::<Result<Vec<_>, ControlError>>()?;
        let execs = self
            .pending_node_execs_items(node)
            .into_iter()
            .map(|(operation, sandbox, request)| NodeExecDispatch {
                tenant: sandbox.tenant,
                request: NodeExecRequest {
                    operation_id: operation.id,
                    sandbox: sandbox.sandbox,
                    generation: operation.generation,
                    fence_token: operation.fence_token,
                    request: request.request,
                },
            })
            .collect();
        Ok((commands, execs))
    }

    /// Lock-free operation lookup with optional exec result.
    #[must_use]
    pub fn get_operation_ref(
        &self,
        operation_id: &str,
    ) -> Option<(PersistedOperation, Option<PersistedExecResult>)> {
        let op = self.inner.operations.pin().get(operation_id)?.item.clone();
        let res = self
            .inner
            .exec_results
            .pin()
            .get(operation_id)
            .map(|entry| entry.item.clone());
        Some((op, res))
    }

    /// Lock-free `record_audit`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when LSM persistence fails.
    #[allow(clippy::too_many_arguments)]
    pub fn record_audit(
        &self,
        tenant: &str,
        sandbox: &str,
        action: &str,
        actor: &str,
        at_unix_ms: u64,
        operation_id: Option<&str>,
        details: &Value,
    ) -> Result<AuditEvent, ControlError> {
        let seq = self.inner.alloc_seq();
        let order = self.inner.alloc_order();
        let _ = self.inner.bump_store_revision();
        let event = AuditEvent {
            event_id: format!("audit-{seq}"),
            at_unix_ms,
            tenant: tenant.to_owned(),
            sandbox: sandbox.to_owned(),
            action: action.to_owned(),
            actor: actor.to_owned(),
            operation_id: operation_id.map(str::to_owned),
            details: details.clone(),
        };
        let mut batch = self.inner.new_batch();
        batch.put_audit_event(order, &event)?;
        self.inner.commit_batch(batch)?;
        self.inner.cache_audit_event(order, event.clone());
        Ok(event)
    }

    /// Lock-free `heartbeat`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when LSM persistence fails.
    pub fn heartbeat(
        &self,
        node: &NodeId,
        capacity_cpu: u32,
        capacity_memory_mib: u64,
        now_unix_ms: u64,
    ) -> Result<(), ControlError> {
        self.heartbeat_with_metrics(
            node,
            NodeHeartbeatMetrics {
                capacity_cpu,
                capacity_memory_mib,
                ..NodeHeartbeatMetrics::default()
            },
            now_unix_ms,
        )
    }

    /// Lock-free `heartbeat` with physical baseline, RAM pressure, and Spot preemption flags.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when LSM persistence fails.
    #[allow(clippy::too_many_lines)]
    pub fn heartbeat_with_metrics(
        &self,
        node: &NodeId,
        metrics: NodeHeartbeatMetrics,
        now_unix_ms: u64,
    ) -> Result<(), ControlError> {
        let node_g = self.inner.nodes.pin();
        let existing_arc = node_g.get(&node.0).cloned();
        let order = existing_arc
            .as_ref()
            .map_or_else(|| self.inner.alloc_order(), |existing| existing.order);
        let pool = crate::normalize_pool_id(&metrics.pool).to_owned();
        let role = metrics.role;
        let recent_activity = metrics.recent_activity_sandboxes;
        let cached_artifacts = if role.is_cache_only() {
            Vec::new()
        } else {
            crate::normalize_cached_artifacts(metrics.cached_artifacts)
        };
        let peer_advertise_addr = crate::normalize_peer_advertise_addr(metrics.peer_advertise_addr);
        let mesh_advertise_addr = crate::normalize_mesh_advertise_addr(metrics.mesh_advertise_addr);
        let prev_mesh_addr = existing_arc
            .as_ref()
            .and_then(|e| e.item.mesh_advertise_addr.clone());
        let availability_zone = crate::normalize_availability_zone(metrics.availability_zone);
        let (
            prev_peer_addr,
            prev_availability_zone,
            prev_release,
            prev_agent_ver,
            prev_compat,
            prev_isolation,
            prev_caps,
            lifecycle_state,
            drain_reason,
            drain_deadline_unix_ms,
        ) = existing_arc.as_ref().map_or_else(
            || {
                (
                    None,
                    None,
                    String::new(),
                    String::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    crate::NodeLifecycleState::Active,
                    None,
                    None,
                )
            },
            |e| {
                (
                    e.item.peer_advertise_addr.clone(),
                    e.item.availability_zone.clone(),
                    e.item.release_id.clone(),
                    e.item.agent_version.clone(),
                    e.item.supported_compat_classes.clone(),
                    e.item.isolation_classes.clone(),
                    e.item.capabilities.clone(),
                    e.item.lifecycle_state,
                    e.item.drain_reason.clone(),
                    e.item.drain_deadline_unix_ms,
                )
            },
        );
        let prev_attestation_public_key = existing_arc
            .as_ref()
            .and_then(|e| e.item.attestation_public_key.clone());
        let prev_rdma_topology_domain = existing_arc
            .as_ref()
            .and_then(|e| e.item.rdma_topology_domain.clone());
        let (prev_unexpected_restart_count, prev_last_unexpected_restart_unix_ms) =
            existing_arc.as_ref().map_or((0, None), |e| {
                (
                    e.item.unexpected_restart_count,
                    e.item.last_unexpected_restart_unix_ms,
                )
            });
        let capacity_cpu = if role.is_cache_only() {
            0
        } else {
            metrics.capacity_cpu
        };
        let capacity_cpu_millicores = if role.is_cache_only() {
            0
        } else {
            metrics.capacity_cpu_millicores
        };
        let capacity_gpus = if role.is_cache_only() {
            0
        } else {
            metrics.capacity_gpus
        };
        let persisted = Arc::new(Ordered {
            order,
            item: PersistedNode {
                id: node.0.clone(),
                last_heartbeat_unix_ms: now_unix_ms,
                capacity_cpu,
                capacity_memory_mib: metrics.capacity_memory_mib,
                physical_cpu: metrics.physical_cpu,
                physical_memory_mib: metrics.physical_memory_mib,
                host_memory_used_pct: metrics.host_memory_used_pct,
                host_cpu_used_pct: metrics.host_cpu_used_pct,
                preempting: metrics.preempting,
                pool,
                availability_zone: availability_zone.or(prev_availability_zone),
                role,
                active_ingress_sandboxes: metrics.active_ingress_sandboxes,
                cached_artifacts,
                peer_advertise_addr: peer_advertise_addr.or(prev_peer_addr),
                mesh_advertise_addr: mesh_advertise_addr.or(prev_mesh_addr),
                release_id: if metrics.release_id.is_empty() {
                    prev_release
                } else {
                    metrics.release_id
                },
                agent_version: if metrics.agent_version.is_empty() {
                    prev_agent_ver
                } else {
                    metrics.agent_version
                },
                supported_compat_classes: if metrics.supported_compat_classes.is_empty() {
                    prev_compat
                } else {
                    metrics.supported_compat_classes
                },
                lifecycle_state,
                drain_reason,
                drain_deadline_unix_ms,
                reattach_capable: metrics.reattach_capable,
                isolation_classes: if metrics.isolation_classes.is_empty() {
                    prev_isolation
                } else {
                    crate::normalize_isolation_classes(metrics.isolation_classes)
                },
                capabilities: if metrics.capabilities.is_empty() {
                    prev_caps
                } else {
                    crate::normalize_runtime_capabilities(metrics.capabilities)
                },
                capacity_cpu_millicores,
                capacity_gpus,
                gpu_model: metrics.gpu_model,
                gpu_vram_mib: metrics.gpu_vram_mib,
                cuda_driver_version: metrics.cuda_driver_version,
                gpu_arch: metrics.gpu_arch,
                cuda_checkpoint_available: metrics.cuda_checkpoint_available,
                trusted_tenant_scope: metrics.trusted_tenant_scope,
                host_zram: metrics.host_zram,
                surplus_telemetry: metrics.surplus_telemetry,
                rdma_topology_domain: crate::normalize_rdma_topology_domain(
                    metrics.rdma_topology_domain,
                )
                .or(prev_rdma_topology_domain),
                attestation_public_key: metrics
                    .attestation_public_key
                    .or(prev_attestation_public_key),
                unexpected_restart_count: prev_unexpected_restart_count,
                last_unexpected_restart_unix_ms: prev_last_unexpected_restart_unix_ms,
            },
        });
        let _ = self.inner.bump_store_revision();
        let mut batch = self.inner.new_batch();
        batch.put_node(&node.0, persisted.as_ref())?;
        let mut touched_reverts: Vec<SandboxRevertEntry> = Vec::new();
        if !recent_activity.is_empty() {
            let id_g = self.inner.sandbox_ids.pin();
            let sb_g = self.inner.sandboxes.pin();
            let mut seen_keys = HashSet::with_capacity(recent_activity.len());
            let mut target_keys: Vec<SandboxKey> = Vec::with_capacity(recent_activity.len());
            for sb_id in recent_activity {
                if let Some(key) = id_g.get(sb_id.as_str())
                    && seen_keys.insert(key.clone())
                    && sb_g.get(key).is_some_and(|entry| {
                        entry.item.observed == SandboxStateWire::Running
                            && entry.item.assigned_node.as_deref() == Some(node.0.as_str())
                            && entry.item.last_activity_unix_ms < now_unix_ms
                    })
                {
                    target_keys.push(key.clone());
                }
            }
            for key in target_keys {
                let res = sb_g.compute(key.clone(), |entry| match entry {
                    Some((_, current))
                        if current.item.observed == SandboxStateWire::Running
                            && current.item.assigned_node.as_deref() == Some(node.0.as_str())
                            && current.item.last_activity_unix_ms < now_unix_ms =>
                    {
                        let mut updated = current.item.clone();
                        updated.last_activity_unix_ms = now_unix_ms;
                        Operation::Insert(Arc::new(Ordered {
                            order: current.order,
                            item: updated,
                        }))
                    }
                    _ => Operation::Abort(()),
                });
                if let Compute::Updated { old, new } = res {
                    let old_arc = Arc::clone(old.1);
                    let new_arc = Arc::clone(new.1);
                    if let Err(err) = batch.put_sandbox(&key, new_arc.as_ref()) {
                        drop(sb_g);
                        self.revert_sandbox(&key, &new_arc, &old_arc);
                        for (rk, rnew, rold) in touched_reverts {
                            self.revert_sandbox(&rk, &rnew, &rold);
                        }
                        return Err(ControlError::Store(err));
                    }
                    touched_reverts.push((key, new_arc, old_arc));
                }
            }
        }
        if let Err(err) = self.inner.commit_batch(batch) {
            for (rk, rnew, rold) in touched_reverts {
                self.revert_sandbox(&rk, &rnew, &rold);
            }
            return Err(ControlError::Store(err));
        }
        node_g.insert(node.0.clone(), persisted);
        Ok(())
    }

    /// Transitions a node's native release/maintenance lifecycle state (ADR-012).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::NodeNotFound`] if the node is unknown or
    /// [`ControlError::Store`] on persistence failure.
    #[allow(clippy::needless_pass_by_value)]
    pub fn set_node_lifecycle_state(
        &self,
        node: &NodeId,
        requested_state: crate::NodeLifecycleState,
        reason: Option<String>,
        deadline_unix_ms: Option<u64>,
        now_unix_ms: u64,
    ) -> Result<crate::NodeCapacityView, ControlError> {
        let node_g = self.inner.nodes.pin();
        let Some(existing) = node_g.get(&node.0).cloned() else {
            return Err(ControlError::NodeNotFound(node.clone()));
        };
        let active_on_node = self
            .inner
            .sandboxes
            .pin()
            .values()
            .filter(|sb| {
                sb.item.assigned_node.as_deref() == Some(node.as_str())
                    && sandbox_blocks_node_drain(&sb.item)
            })
            .count();
        let effective_state =
            if requested_state == crate::NodeLifecycleState::Draining && active_on_node == 0 {
                crate::NodeLifecycleState::Drained
            } else {
                requested_state
            };
        let mut updated = existing.item.clone();
        updated.lifecycle_state = effective_state;
        if effective_state == crate::NodeLifecycleState::Active {
            updated.drain_reason = None;
            updated.drain_deadline_unix_ms = None;
        } else {
            if reason.is_some() {
                updated.drain_reason.clone_from(&reason);
            }
            if deadline_unix_ms.is_some() {
                updated.drain_deadline_unix_ms = deadline_unix_ms;
            }
        }
        let ordered = Arc::new(Ordered {
            order: existing.order,
            item: updated,
        });
        let audit_seq = self.inner.alloc_seq();
        let audit_order = self.inner.alloc_order();
        let audit = AuditEvent {
            event_id: format!("audit-{audit_seq}"),
            at_unix_ms: now_unix_ms,
            tenant: "_system".to_owned(),
            sandbox: node.as_str().to_owned(),
            action: format!("node.{}", effective_state.as_str()),
            actor: "control-plane".to_owned(),
            operation_id: None,
            details: serde_json::json!({
                "node_id": node.as_str(),
                "lifecycle_state": effective_state.as_str(),
                "reason": reason,
                "drain_deadline_unix_ms": deadline_unix_ms,
                "active_sandboxes": active_on_node,
            }),
        };
        let _ = self.inner.bump_store_revision();
        let mut batch = self.inner.new_batch();
        batch.put_node(&node.0, ordered.as_ref())?;
        batch.put_audit_event(audit_order, &audit)?;
        self.inner.commit_batch(batch)?;
        node_g.insert(node.0.clone(), ordered);
        self.inner.cache_audit_event(audit_order, audit);
        self.load_state()?
            .node_capacities()
            .into_iter()
            .find(|v| v.id == node.0)
            .ok_or_else(|| ControlError::NodeNotFound(node.clone()))
    }

    /// Commits a fenced emergency preemption checkpoint uploaded by a worker
    /// during unplanned `SIGTERM` / Spot preemption (ADR-012).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::NotFound`] or [`ControlError::StaleFence`] on
    /// unknown sandbox or stale fence.
    #[allow(clippy::too_many_lines)]
    pub fn apply_emergency_checkpoint(
        &self,
        report: &crate::EmergencyCheckpointReport,
    ) -> Result<SandboxRecord, ControlError> {
        let key = SandboxKey::new(
            report.tenant.clone(),
            mabox_core::SandboxId::new(report.sandbox.clone())
                .map_err(|e| ControlError::InvalidIdentity(e.to_string()))?,
        )?;
        let sb_g = self.inner.sandboxes.pin();
        let mut error_out: Option<ControlError> = None;
        let compute = sb_g.compute(key.clone(), |entry| {
            let Some((_, current)) = entry else {
                error_out = Some(ControlError::NotFound(key.clone()));
                return Operation::Abort(());
            };
            let next_fence = match mabox_core::fsm::sandbox::validate_emergency_checkpoint(
                current.item.observed.into(),
                current.item.assigned_node.as_deref(),
                &report.node_id,
                mabox_core::fsm::FenceStamp::new(
                    current.item.runtime_generation,
                    current.item.fence_token,
                ),
                mabox_core::fsm::FenceStamp::new(report.generation, report.fence_token),
            ) {
                Ok(bumped) => bumped,
                Err(mabox_core::fsm::sandbox::SandboxFsmError::StaleFence { expected, .. }) => {
                    error_out = Some(ControlError::StaleFence {
                        expected_generation: expected.generation,
                        expected_fence: expected.fence_token,
                    });
                    return Operation::Abort(());
                }
                Err(mabox_core::fsm::sandbox::SandboxFsmError::WrongOwnerNode) => {
                    error_out = Some(ControlError::InvalidNodeState(format!(
                        "emergency checkpoint node {:?} does not own sandbox {}",
                        report.node_id, key.sandbox
                    )));
                    return Operation::Abort(());
                }
                Err(_) => {
                    error_out = Some(ControlError::InvalidNodeState(format!(
                        "cannot emergency-checkpoint terminal sandbox in state {:?}",
                        current.item.observed
                    )));
                    return Operation::Abort(());
                }
            };
            let mut updated = current.item.clone();
            updated.desired = DesiredState::Paused;
            updated.observed = SandboxStateWire::Paused;
            updated.checkpoint = Some(report.checkpoint.clone());
            updated.assigned_node = None;
            updated.pending_assignment = false;
            updated.fence_token = next_fence.fence_token;
            if let Some(compat) = report.compat_class_id.as_deref().filter(|s| !s.is_empty()) {
                updated.policy.required_compat_class = Some(compat.to_owned());
            }
            updated.revision = updated.revision.saturating_add(1);
            updated.last_activity_unix_ms = report.at_unix_ms;
            Operation::Insert(Arc::new(Ordered {
                order: current.order,
                item: updated,
            }))
        });
        if let Some(err) = error_out {
            return Err(err);
        }
        let Compute::Updated { old, new } = compute else {
            return Err(ControlError::NotFound(key));
        };
        let old_sb = Arc::clone(old.1);
        let new_sb = Arc::clone(new.1);
        drop(sb_g);
        let public = match new_sb.item.to_public() {
            Ok(public) => public,
            Err(err) => {
                self.revert_sandbox(&key, &new_sb, &old_sb);
                return Err(err);
            }
        };
        let failed_ops: Vec<OpRevertEntry> = {
            let op_g = self.inner.operations.pin();
            let matching_ids: Vec<String> = op_g
                .values()
                .filter(|entry| {
                    entry.item.tenant == key.tenant
                        && entry.item.sandbox == key.sandbox.as_str()
                        && matches!(
                            entry.item.phase,
                            OperationPhase::Pending | OperationPhase::Running
                        )
                })
                .map(|entry| entry.item.id.clone())
                .collect();
            let mut transitioned = Vec::new();
            for op_id in matching_ids {
                let res = op_g.compute(op_id.clone(), |entry| match entry {
                    Some((_, current))
                        if matches!(
                            current.item.phase,
                            OperationPhase::Pending | OperationPhase::Running
                        ) =>
                    {
                        let mut updated = current.item.clone();
                        updated.phase = OperationPhase::Failed;
                        updated.error = Some("sandbox preempted via emergency checkpoint".into());
                        Operation::Insert(Arc::new(Ordered {
                            order: current.order,
                            item: updated,
                        }))
                    }
                    _ => Operation::Abort(()),
                });
                if let Compute::Updated {
                    old: (_, prev_op),
                    new: (_, next_op),
                } = res
                {
                    transitioned.push((op_id, Arc::clone(prev_op), Arc::clone(next_op)));
                }
            }
            transitioned
        };
        let cp_key = (
            key.tenant.clone(),
            report.checkpoint.source_sandbox.clone(),
            report.checkpoint.checkpoint_id.clone(),
        );
        let durable_unix_ms = (!report.local_only_peer_handoff).then_some(report.at_unix_ms);
        let derived_gpu_compat = self
            .inner
            .nodes
            .pin()
            .get(&report.node_id)
            .and_then(|node| {
                node.item
                    .derive_gpu_checkpoint_compat(new_sb.item.policy.gpu_count)
            });
        let cp_rec = Arc::new(CheckpointRecord {
            tenant: key.tenant.clone(),
            sandbox: report.checkpoint.source_sandbox.clone(),
            checkpoint_id: report.checkpoint.checkpoint_id.clone(),
            status: CheckpointStatus::Active,
            pool: new_sb.item.pool_id().to_owned(),
            node_id: Some(report.node_id.clone()),
            storage_bytes: None,
            compat_class_id: report
                .compat_class_id
                .clone()
                .or_else(|| new_sb.item.policy.required_compat_class.clone()),
            gpu_compat: derived_gpu_compat,
            created_unix_ms: report.at_unix_ms,
            deleted_unix_ms: None,
            error: None,
            remote_state: if report.local_only_peer_handoff {
                CheckpointRemoteState::LocalOnly {
                    owner_node_id: report.node_id.clone(),
                }
            } else {
                CheckpointRemoteState::Durable
            },
            durable_unix_ms,
            snapshot_kind: CheckpointKind::FullMemoryAndDisk,
            metadata: std::collections::BTreeMap::new(),
            attestation: None,
        });
        let audit_seq = self.inner.alloc_seq();
        let audit_order = self.inner.alloc_order();
        let audit = AuditEvent {
            event_id: format!("audit-{audit_seq}"),
            at_unix_ms: report.at_unix_ms,
            tenant: key.tenant.clone(),
            sandbox: key.sandbox.as_str().to_owned(),
            action: "sandbox.emergency_checkpoint".to_owned(),
            actor: report.node_id.clone(),
            operation_id: None,
            details: serde_json::json!({
                "node_id": report.node_id,
                "generation": report.generation,
                "fence_token": report.fence_token,
                "checkpoint_id": report.checkpoint.checkpoint_id,
                "compat_class_id": report.compat_class_id,
            }),
        };
        let _ = self.inner.bump_store_revision();
        let mut batch = self.inner.new_batch();
        let persist_result = (|| -> Result<(), StoreError> {
            batch.put_sandbox(&key, new_sb.as_ref())?;
            for (op_id, _, next_op) in &failed_ops {
                batch.put_operation(op_id, next_op.as_ref())?;
            }
            batch.put_checkpoint(cp_rec.as_ref())?;
            batch.put_audit_event(audit_order, &audit)?;
            self.inner.commit_batch(batch)
        })();
        if let Err(err) = persist_result {
            self.revert_sandbox(&key, &new_sb, &old_sb);
            for (op_id, prev_op, next_op) in &failed_ops {
                self.revert_operation(op_id, next_op, prev_op);
            }
            return Err(ControlError::Store(err));
        }
        self.inner.sync_autopause_index(&key, &new_sb.item);
        for (_, _, next_op) in &failed_ops {
            self.inner.sync_running_op_index(&next_op.item);
        }
        self.inner.checkpoints.pin().insert(cp_key, cp_rec);
        self.inner.cache_audit_event(audit_order, audit);
        Ok(public)
    }

    /// Lock-free `create_with_policy`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on validation failure, duplicate sandbox,
    /// idempotency conflict, or persistence failure.
    #[allow(clippy::too_many_lines)]
    pub fn create_with_policy(
        &self,
        request: &CreateRequest,
        policy: &SandboxPolicy,
    ) -> Result<OperationRef, ControlError> {
        request
            .spec
            .validate()
            .map_err(|error| ControlError::InvalidSpec(error.to_string()))?;
        policy.validate()?;
        let normalized_policy;
        let policy = if policy.secrets.iter().any(|s| s.placeholder.is_empty()) {
            let mut copy = policy.clone();
            copy.ensure_secret_placeholders();
            normalized_policy = copy;
            &normalized_policy
        } else {
            policy
        };

        let idem_key = (
            request.key.tenant.clone(),
            request.idempotency_key.0.clone(),
        );
        loop {
            if let Some(existing) = self.inner.idempotency.pin().get(&idem_key).cloned() {
                if existing.wait_until_settled() == IdemSlotState::Aborted {
                    continue;
                }
                let operation = self
                    .inner
                    .operations
                    .pin()
                    .get(&existing.op_id)
                    .map(|entry| entry.item.clone())
                    .ok_or_else(|| {
                        ControlError::InvalidNodeState("idempotency record has no operation".into())
                    })?;
                let sandbox = self.get_sandbox_ref(&request.key).ok_or_else(|| {
                    ControlError::InvalidNodeState("idempotency record has no sandbox".into())
                })?;
                if sandbox.spec != PersistedSpec::from_spec(&request.spec)
                    || sandbox.policy != *policy
                {
                    return Err(ControlError::IdempotencyConflict);
                }
                let _ = self.inner.bump_store_revision();
                return build_replay_op_ref(&operation, &sandbox);
            }

            let op_seq = self.inner.alloc_seq();
            let order = self.inner.alloc_order();
            let op_id = format!("op-{op_seq}");
            let slot = Arc::new(IdemSlot::pending(order, op_id.clone()));

            let idem_g = self.inner.idempotency.pin();
            if let Err(occupied) = idem_g.try_insert(idem_key.clone(), Arc::clone(&slot)) {
                let existing = Arc::clone(occupied.current);
                drop(idem_g);
                if existing.wait_until_settled() == IdemSlotState::Aborted {
                    continue;
                }
                continue;
            }
            drop(idem_g);
            let idem_guard = IdemGuard::new(self, &idem_key, &slot);

            let sandbox_name = request.key.sandbox.as_str().to_owned();
            if self
                .inner
                .sandbox_ids
                .pin()
                .try_insert(sandbox_name.clone(), request.key.clone())
                .is_err()
            {
                return Err(ControlError::AlreadyExists(request.key.clone()));
            }
            if let Some(net_id) = policy.network.private_network_id.as_deref()
                && !self
                    .inner
                    .private_networks
                    .pin()
                    .contains_key(&(request.key.tenant.clone(), net_id.to_owned()))
            {
                self.inner.sandbox_ids.pin().remove(&sandbox_name);
                return Err(ControlError::PrivateNetworkNotFound {
                    tenant: request.key.tenant.clone(),
                    network_id: net_id.to_owned(),
                });
            }

            let sandbox = PersistedSandbox::new(
                &request.key,
                &request.spec,
                request.now_unix_ms,
                policy.clone(),
            );
            let public_sandbox = match sandbox.to_public() {
                Ok(public) => public,
                Err(error) => {
                    self.inner.sandbox_ids.pin().remove(&sandbox_name);
                    return Err(error);
                }
            };
            let operation = PersistedOperation {
                id: op_id.clone(),
                kind: OperationKind::Create,
                tenant: request.key.tenant.clone(),
                sandbox: sandbox_name.clone(),
                phase: OperationPhase::Pending,
                generation: sandbox.runtime_generation,
                fence_token: sandbox.fence_token,
                command: None,
                error: None,
                terminal_at_unix_ms: None,
                node_id: None,
            };
            let public_operation = match operation.to_public() {
                Ok(public) => public,
                Err(error) => {
                    self.inner.sandbox_ids.pin().remove(&sandbox_name);
                    return Err(error);
                }
            };
            let audit_seq = self.inner.alloc_seq();
            let audit = make_op_requested_audit(audit_seq, &operation);
            let ordered_sb = Arc::new(Ordered {
                order,
                item: sandbox,
            });
            let ordered_op = Arc::new(Ordered {
                order,
                item: operation,
            });
            let ordered_idem = Ordered {
                order,
                item: PersistedIdempotency {
                    tenant: request.key.tenant.clone(),
                    key: request.idempotency_key.0.clone(),
                    operation_id: op_id.clone(),
                },
            };

            let _ = self.inner.bump_store_revision();
            let mut batch = self.inner.new_batch();
            let persist_result = (|| -> Result<(), StoreError> {
                batch.put_sandbox(&request.key, ordered_sb.as_ref())?;
                batch.put_operation(&op_id, ordered_op.as_ref())?;
                batch.put_idempotency(&ordered_idem)?;
                batch.put_audit_event(order, &audit)?;
                self.inner.commit_batch(batch)
            })();
            if let Err(error) = persist_result {
                self.inner.sandbox_ids.pin().remove(&sandbox_name);
                return Err(ControlError::Store(error));
            }

            self.inner
                .sandboxes
                .pin()
                .insert(request.key.clone(), Arc::clone(&ordered_sb));
            self.inner
                .sync_autopause_index(&request.key, &ordered_sb.item);
            self.inner
                .operations
                .pin()
                .insert(op_id.clone(), Arc::clone(&ordered_op));
            self.inner.sync_running_op_index(&ordered_op.item);
            self.inner.cache_audit_event(order, audit);
            idem_guard.commit();

            return Ok(OperationRef {
                operation_id: op_id,
                sandbox: public_sandbox,
                operation: public_operation,
                command: None,
                replayed: false,
            });
        }
    }

    /// Lock-free `renew_lease`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on invalid extension, missing sandbox, hard
    /// expiry, revision conflict, or persistence failure.
    pub fn renew_lease(
        &self,
        key: &SandboxKey,
        expected_revision: u64,
        extension_ms: u64,
        now_unix_ms: u64,
    ) -> Result<SandboxRecord, ControlError> {
        if extension_ms == 0 {
            return Err(ControlError::InvalidSpec(
                "lease extension must be greater than zero".into(),
            ));
        }
        let sb_g = self.inner.sandboxes.pin();
        let compute = sb_g.compute(key.clone(), |entry| match entry {
            None => Operation::Abort(ControlError::NotFound(key.clone())),
            Some((_, current)) => {
                if current.item.revision != expected_revision {
                    return Operation::Abort(ControlError::RevisionConflict {
                        expected: expected_revision,
                        actual: current.item.revision,
                    });
                }
                if matches!(
                    current.item.observed,
                    SandboxStateWire::Stopped | SandboxStateWire::Failed
                ) {
                    return Operation::Abort(ControlError::InvalidNodeState(format!(
                        "cannot renew lease for terminal sandbox in state {:?}",
                        current.item.observed
                    )));
                }
                let mut updated = current.item.clone();
                if let Err(error) = updated.lease.renew(extension_ms, now_unix_ms) {
                    return Operation::Abort(error);
                }
                updated.last_activity_unix_ms = now_unix_ms;
                updated.revision = updated.revision.saturating_add(1);
                Operation::Insert(Arc::new(Ordered {
                    order: current.order,
                    item: updated,
                }))
            }
        });

        let (old_arc, new_arc) = match compute {
            Compute::Updated { old, new } => (Arc::clone(old.1), Arc::clone(new.1)),
            Compute::Aborted(error) => return Err(error),
            Compute::Inserted(_, _) | Compute::Removed(_, _) => {
                return Err(ControlError::NotFound(key.clone()));
            }
        };
        drop(sb_g);

        let public = new_arc.item.to_public()?;
        let _ = self.inner.bump_store_revision();
        let mut batch = self.inner.new_batch();
        batch.put_sandbox(key, new_arc.as_ref())?;
        if let Err(error) = self.inner.commit_batch(batch) {
            self.revert_sandbox(key, &new_arc, &old_arc);
            return Err(ControlError::Store(error));
        }
        self.inner.sync_autopause_index(key, &new_arc.item);
        Ok(public)
    }

    /// Lock-free durable update of a non-terminal sandbox's [`crate::NetworkPolicy`].
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on invalid policy, missing/terminal sandbox, or
    /// persistence failure.
    pub fn update_sandbox_network_policy(
        &self,
        key: &SandboxKey,
        network: &crate::NetworkPolicy,
        now_unix_ms: u64,
    ) -> Result<SandboxRecord, ControlError> {
        crate::validate_network_policy(network)?;
        let sb_g = self.inner.sandboxes.pin();
        let compute = sb_g.compute(key.clone(), |entry| match entry {
            None => Operation::Abort(ControlError::NotFound(key.clone())),
            Some((_, current)) => {
                if matches!(
                    current.item.observed,
                    SandboxStateWire::Stopped | SandboxStateWire::Failed
                ) {
                    return Operation::Abort(ControlError::InvalidNodeState(format!(
                        "cannot update network policy for terminal sandbox in state {:?}",
                        current.item.observed
                    )));
                }
                let mut updated = current.item.clone();
                updated.policy.network = network.clone();
                updated.last_activity_unix_ms = now_unix_ms;
                updated.revision = updated.revision.saturating_add(1);
                Operation::Insert(Arc::new(Ordered {
                    order: current.order,
                    item: updated,
                }))
            }
        });

        let (old_arc, new_arc) = match compute {
            Compute::Updated { old, new } => (Arc::clone(old.1), Arc::clone(new.1)),
            Compute::Aborted(error) => return Err(error),
            Compute::Inserted(_, _) | Compute::Removed(_, _) => {
                return Err(ControlError::NotFound(key.clone()));
            }
        };
        drop(sb_g);

        let public = new_arc.item.to_public()?;
        let _ = self.inner.bump_store_revision();
        let mut batch = self.inner.new_batch();
        batch.put_sandbox(key, new_arc.as_ref())?;
        if let Err(error) = self.inner.commit_batch(batch) {
            self.revert_sandbox(key, &new_arc, &old_arc);
            return Err(ControlError::Store(error));
        }
        Ok(public)
    }

    /// Lock-free `assign_node`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on missing node/sandbox, revision conflict,
    /// idempotency conflict, or persistence failure.
    #[allow(clippy::too_many_lines)]
    pub fn assign_node(
        &self,
        key: &SandboxKey,
        node: &NodeId,
        expected_revision: u64,
        idempotency_key: &IdempotencyKey,
    ) -> Result<NodeCommand, ControlError> {
        self.assign_node_inner(key, node, expected_revision, idempotency_key, None, None)
    }

    #[allow(clippy::too_many_lines)]
    fn assign_node_inner(
        &self,
        key: &SandboxKey,
        node: &NodeId,
        expected_revision: u64,
        idempotency_key: &IdempotencyKey,
        override_checkpoint: Option<&CheckpointRef>,
        restore_options: Option<&crate::RestoreOptions>,
    ) -> Result<NodeCommand, ControlError> {
        let idem_key = (key.tenant.clone(), idempotency_key.0.clone());
        loop {
            if let Some(existing) = self.inner.idempotency.pin().get(&idem_key).cloned() {
                if existing.wait_until_settled() == IdemSlotState::Aborted {
                    continue;
                }
                let operation = self
                    .inner
                    .operations
                    .pin()
                    .get(&existing.op_id)
                    .map(|entry| entry.item.clone())
                    .ok_or_else(|| {
                        ControlError::InvalidNodeState("idempotency record has no operation".into())
                    })?;
                if !matches!(
                    operation.kind,
                    OperationKind::Start | OperationKind::Restore
                ) {
                    return Err(ControlError::IdempotencyConflict);
                }
                let command_kind = operation.command.clone().ok_or_else(|| {
                    ControlError::InvalidNodeState("assignment operation has no command".into())
                })?;
                let _ = self.inner.bump_store_revision();
                return Ok(NodeCommand {
                    operation_id: operation.id,
                    sandbox: key.sandbox.as_str().to_owned(),
                    generation: operation.generation,
                    fence_token: operation.fence_token,
                    kind: command_kind,
                });
            }

            let op_seq = self.inner.alloc_seq();
            let order = self.inner.alloc_order();
            let op_id = format!("op-{op_seq}");
            let slot = Arc::new(IdemSlot::pending(order, op_id.clone()));

            let idem_g = self.inner.idempotency.pin();
            if let Err(occupied) = idem_g.try_insert(idem_key.clone(), Arc::clone(&slot)) {
                let existing = Arc::clone(occupied.current);
                drop(idem_g);
                let _ = existing.wait_until_settled();
                continue;
            }
            drop(idem_g);
            let idem_guard = IdemGuard::new(self, &idem_key, &slot);

            let Some((target_pool, target_lifecycle, target_role, target_az)) =
                self.inner.nodes.pin().get(&node.0).map(|entry| {
                    (
                        entry.item.pool_id().to_owned(),
                        entry.item.lifecycle_state,
                        entry.item.role,
                        entry.item.availability_zone.clone(),
                    )
                })
            else {
                return Err(ControlError::NodeNotFound(node.clone()));
            };
            if target_role.is_cache_only() {
                return Err(ControlError::InvalidNodeState(format!(
                    "node {} has role cache_only and cannot accept sandbox assignments",
                    node.0
                )));
            }
            if matches!(
                target_lifecycle,
                crate::NodeLifecycleState::Drained | crate::NodeLifecycleState::Retired
            ) {
                return Err(ControlError::InvalidNodeState(format!(
                    "node {} is {} and cannot accept sandbox assignments",
                    node.0,
                    target_lifecycle.as_str()
                )));
            }

            let target_cp = override_checkpoint
                .cloned()
                .or_else(|| self.get_sandbox_ref(key).and_then(|sb| sb.checkpoint));
            let resolved_snapshot_kind = target_cp
                .as_ref()
                .and_then(|cp| {
                    self.inner
                        .checkpoints
                        .pin()
                        .get(&(
                            key.tenant.clone(),
                            cp.source_sandbox.clone(),
                            cp.checkpoint_id.clone(),
                        ))
                        .map(|rec| rec.snapshot_kind)
                })
                .unwrap_or(CheckpointKind::FullMemoryAndDisk);

            // Fail-closed hard anti-affinity enforcement across nodes & AZs (`INV-S14`).
            let effective_anti_affinity = {
                let sb_read = self.inner.sandboxes.pin();
                sb_read.get(key).and_then(|current| {
                    let mut policy = current.item.policy.clone();
                    if let Some(opts) = restore_options {
                        let mut spec = current.item.spec.clone();
                        let _ = opts.validate_and_apply_for_snapshot_kind(
                            &mut spec,
                            &mut policy,
                            resolved_snapshot_kind,
                        );
                    }
                    policy.anti_affinity
                })
            };
            if let Some(aa) = effective_anti_affinity.as_ref()
                && aa.enforcement == mabox_core::AntiAffinityEnforcement::Hard
            {
                let norm_key = aa.normalized_key();
                let node_g = self.inner.nodes.pin();
                let sb_read = self.inner.sandboxes.pin();
                let mut peers = Vec::new();
                for (peer_key, peer_entry) in &sb_read {
                    if peer_key.tenant != key.tenant || peer_key.sandbox == key.sandbox {
                        continue;
                    }
                    let peer = &peer_entry.item;
                    if !matches!(
                        peer.observed,
                        SandboxStateWire::Creating
                            | SandboxStateWire::Running
                            | SandboxStateWire::Stopping
                            | SandboxStateWire::Dormant
                    ) {
                        continue;
                    }
                    let Some(peer_node) = peer.assigned_node.as_deref() else {
                        continue;
                    };
                    let matches_group = peer
                        .policy
                        .anti_affinity
                        .as_ref()
                        .is_some_and(|p| p.normalized_key() == norm_key);
                    if !matches_group {
                        continue;
                    }
                    let peer_az = node_g
                        .get(peer_node)
                        .and_then(|n| n.item.availability_zone.clone());
                    peers.push(mabox_core::fsm::postgres_ha::PlacedPeer {
                        node_id: peer_node.to_owned(),
                        availability_zone: peer_az,
                    });
                }
                if let mabox_core::fsm::postgres_ha::AntiAffinityDecision::Rejected(reason) =
                    mabox_core::fsm::postgres_ha::evaluate_anti_affinity_candidate(
                        aa,
                        &node.0,
                        target_az.as_deref(),
                        crate::placement_role_from_node_role(target_role),
                        &peers,
                    )
                {
                    return Err(ControlError::InvalidNodeState(
                        crate::format_anti_affinity_rejection(
                            key.sandbox.as_str(),
                            &node.0,
                            aa,
                            reason,
                        ),
                    ));
                }
            }

            let sb_g = self.inner.sandboxes.pin();
            let compute = sb_g.compute(key.clone(), |entry| match entry {
                None => Operation::Abort(ControlError::NotFound(key.clone())),
                Some((_, current)) => {
                    if !is_assignable_sandbox_state(current.item.observed) {
                        return Operation::Abort(ControlError::InvalidNodeState(format!(
                            "cannot assign sandbox {} in state {:?}",
                            key.sandbox, current.item.observed
                        )));
                    }
                    if !current.item.allows_pool(&target_pool) {
                        return Operation::Abort(ControlError::InvalidNodeState(format!(
                            "cross-pool assignment rejected: sandbox {} requires pool {}, node {} belongs to pool {target_pool}",
                            key.sandbox,
                            current.item.pool_id(),
                            node.0
                        )));
                    }
                    if current.item.revision != expected_revision {
                        return Operation::Abort(ControlError::RevisionConflict {
                            expected: expected_revision,
                            actual: current.item.revision,
                        });
                    }
                    let mut updated = current.item.clone();
                    if updated.fence_token > 0 {
                        updated.runtime_generation = updated.runtime_generation.saturating_add(1);
                    }
                    updated.desired = DesiredState::Running;
                    updated.assigned_node = Some(node.0.clone());
                    updated.pending_assignment = false;
                    updated.observed = SandboxStateWire::Creating;
                    if let Some(cp) = override_checkpoint {
                        updated.checkpoint = Some(cp.clone());
                    }
                    let default_opts = RestoreOptions::default();
                    let effective_opts = restore_options.unwrap_or(&default_opts);
                    if let Err(error) = effective_opts.validate_and_apply_for_snapshot_kind(
                        &mut updated.spec,
                        &mut updated.policy,
                        resolved_snapshot_kind,
                    ) {
                        return Operation::Abort(error);
                    }
                    updated.fence_token = updated.fence_token.saturating_add(1);
                    updated.revision = updated.revision.saturating_add(1);
                    Operation::Insert(Arc::new(Ordered {
                        order: current.order,
                        item: updated,
                    }))
                }
            });
            let (old_arc, new_arc) = match compute {
                Compute::Updated { old, new } => (Arc::clone(old.1), Arc::clone(new.1)),
                Compute::Aborted(error) => {
                    drop(sb_g);
                    return Err(error);
                }
                Compute::Inserted(_, _) | Compute::Removed(_, _) => {
                    drop(sb_g);
                    return Err(ControlError::NotFound(key.clone()));
                }
            };
            drop(sb_g);

            let (operation_kind, command_kind) = new_arc.item.checkpoint.as_ref().map_or(
                (OperationKind::Start, NodeCommandKind::Start),
                |checkpoint| {
                    (
                        OperationKind::Restore,
                        NodeCommandKind::Restore {
                            checkpoint: checkpoint.clone(),
                        },
                    )
                },
            );
            let generation = new_arc.item.runtime_generation;
            let fence_token = new_arc.item.fence_token;
            let operation = PersistedOperation {
                id: op_id.clone(),
                kind: operation_kind,
                tenant: key.tenant.clone(),
                sandbox: key.sandbox.as_str().to_owned(),
                phase: OperationPhase::Running,
                generation,
                fence_token,
                command: Some(command_kind.clone()),
                error: None,
                terminal_at_unix_ms: None,
                node_id: Some(node.0.clone()),
            };
            let audit_seq = self.inner.alloc_seq();
            let audit = make_op_requested_audit(audit_seq, &operation);
            let ordered_op = Arc::new(Ordered {
                order,
                item: operation,
            });
            let ordered_idem = Ordered {
                order,
                item: PersistedIdempotency {
                    tenant: key.tenant.clone(),
                    key: idempotency_key.0.clone(),
                    operation_id: op_id.clone(),
                },
            };

            let settled_create_ops: Vec<(String, Arc<Ordered<PersistedOperation>>)> = self
                .inner
                .operations
                .pin()
                .iter()
                .filter_map(|(id, op)| {
                    if op.item.tenant == key.tenant
                        && op.item.sandbox == key.sandbox.as_str()
                        && op.item.kind == OperationKind::Create
                        && op.item.phase == OperationPhase::Pending
                    {
                        let mut updated = op.item.clone();
                        updated.phase = OperationPhase::Succeeded;
                        updated.terminal_at_unix_ms = Some(unix_now_ms());
                        if updated.node_id.is_none() {
                            updated.node_id = Some(node.0.clone());
                        }
                        Some((
                            id.clone(),
                            Arc::new(Ordered {
                                order: op.order,
                                item: updated,
                            }),
                        ))
                    } else {
                        None
                    }
                })
                .collect();

            let _ = self.inner.bump_store_revision();
            let mut batch = self.inner.new_batch();
            let persist_result = (|| -> Result<(), StoreError> {
                batch.put_sandbox(key, new_arc.as_ref())?;
                for (settled_id, settled_op) in &settled_create_ops {
                    batch.put_operation(settled_id, settled_op.as_ref())?;
                }
                batch.put_operation(&op_id, ordered_op.as_ref())?;
                batch.put_idempotency(&ordered_idem)?;
                batch.put_audit_event(order, &audit)?;
                self.inner.commit_batch(batch)
            })();
            if let Err(error) = persist_result {
                self.revert_sandbox(key, &new_arc, &old_arc);
                return Err(ControlError::Store(error));
            }

            self.inner.sync_autopause_index(key, &new_arc.item);
            {
                let ops_pin = self.inner.operations.pin();
                for (settled_id, settled_op) in &settled_create_ops {
                    ops_pin.insert(settled_id.clone(), Arc::clone(settled_op));
                    self.inner.sync_running_op_index(&settled_op.item);
                }
                ops_pin.insert(op_id.clone(), Arc::clone(&ordered_op));
            }
            self.inner.sync_running_op_index(&ordered_op.item);
            self.inner.cache_audit_event(order, audit);
            idem_guard.commit();

            return Ok(NodeCommand {
                operation_id: op_id,
                sandbox: key.sandbox.as_str().to_owned(),
                generation,
                fence_token,
                kind: command_kind,
            });
        }
    }

    /// Lock-free `restore`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when missing checkpoint or assignment fails.
    pub fn restore(
        &self,
        key: &SandboxKey,
        node: &NodeId,
        expected_revision: u64,
        idempotency_key: &IdempotencyKey,
    ) -> Result<NodeCommand, ControlError> {
        self.restore_checkpoint(key, node, expected_revision, idempotency_key, None)
    }

    /// Lock-free `restore_checkpoint`, restoring either the latest checkpoint
    /// (`None`) or an explicit historical `checkpoint_id`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when the checkpoint is missing/deleting or assignment fails.
    pub fn restore_checkpoint(
        &self,
        key: &SandboxKey,
        node: &NodeId,
        expected_revision: u64,
        idempotency_key: &IdempotencyKey,
        checkpoint_id: Option<&str>,
    ) -> Result<NodeCommand, ControlError> {
        self.restore_checkpoint_with_options(
            key,
            node,
            expected_revision,
            idempotency_key,
            checkpoint_id,
            &crate::RestoreOptions::default(),
        )
    }

    /// Lock-free `restore_checkpoint` with optional [`crate::RestoreOptions`]
    /// (`restore_mode` and VM shape resize).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when the checkpoint is missing/deleting, resize
    /// violates strict memory restore, or assignment fails.
    pub fn restore_checkpoint_with_options(
        &self,
        key: &SandboxKey,
        node: &NodeId,
        expected_revision: u64,
        idempotency_key: &IdempotencyKey,
        checkpoint_id: Option<&str>,
        options: &crate::RestoreOptions,
    ) -> Result<NodeCommand, ControlError> {
        if let Some(cp_id) = checkpoint_id {
            validate_checkpoint_id(cp_id)?;
        }
        // Allow idempotent replay even if checkpoint state changed later.
        let idem_key = (key.tenant.clone(), idempotency_key.0.clone());
        if self.inner.idempotency.pin().get(&idem_key).is_some() {
            return self.assign_node_inner(
                key,
                node,
                expected_revision,
                idempotency_key,
                None,
                None,
            );
        }
        let sandbox = self
            .get_sandbox_ref(key)
            .ok_or_else(|| ControlError::NotFound(key.clone()))?;
        let resolved =
            self.resolve_checkpoint_for_sandbox(key, sandbox.checkpoint.as_ref(), checkpoint_id)?;
        self.assign_node_inner(
            key,
            node,
            expected_revision,
            idempotency_key,
            checkpoint_id.map(|_| &resolved),
            (!options.is_empty()).then_some(options),
        )
    }

    fn resolve_checkpoint_for_sandbox(
        &self,
        key: &SandboxKey,
        current_checkpoint: Option<&CheckpointRef>,
        requested_checkpoint_id: Option<&str>,
    ) -> Result<CheckpointRef, ControlError> {
        let cp_g = self.inner.checkpoints.pin();
        if let Some(req_id) = requested_checkpoint_id {
            validate_checkpoint_id(req_id)?;
            if let Some(rec) = cp_g.get(&(
                key.tenant.clone(),
                key.sandbox.as_str().to_owned(),
                req_id.to_owned(),
            )) {
                if mabox_core::fsm::checkpoint::evaluate_checkpoint_resolvable(
                    rec.status.as_fsm_status(),
                )
                .is_err()
                {
                    return Err(ControlError::InvalidNodeState(format!(
                        "checkpoint {}/{req_id} is being deleted",
                        key.sandbox
                    )));
                }
                return Ok(CheckpointRef {
                    source_sandbox: rec.sandbox.clone(),
                    checkpoint_id: rec.checkpoint_id.clone(),
                });
            }
            if let Some(cur) = current_checkpoint
                && cur.checkpoint_id == req_id
            {
                let is_deleting = cp_g.values().any(|cp| {
                    cp.tenant == key.tenant
                        && cp.sandbox == cur.source_sandbox
                        && cp.checkpoint_id == cur.checkpoint_id
                        && mabox_core::fsm::checkpoint::evaluate_checkpoint_resolvable(
                            cp.status.as_fsm_status(),
                        )
                        .is_err()
                });
                if is_deleting {
                    return Err(ControlError::InvalidNodeState(format!(
                        "checkpoint {}/{} is being deleted",
                        cur.source_sandbox, cur.checkpoint_id
                    )));
                }
                return Ok(cur.clone());
            }
            return Err(ControlError::MissingCheckpoint(key.clone()));
        }

        let Some(cur) = current_checkpoint else {
            return Err(ControlError::MissingCheckpoint(key.clone()));
        };
        let is_deleting = cp_g.values().any(|cp| {
            cp.tenant == key.tenant
                && cp.sandbox == cur.source_sandbox
                && cp.checkpoint_id == cur.checkpoint_id
                && mabox_core::fsm::checkpoint::evaluate_checkpoint_resolvable(
                    cp.status.as_fsm_status(),
                )
                .is_err()
        });
        if is_deleting {
            return Err(ControlError::InvalidNodeState(format!(
                "checkpoint {}/{} is being deleted",
                cur.source_sandbox, cur.checkpoint_id
            )));
        }
        Ok(cur.clone())
    }

    /// Lock-free node lifecycle command (`pause`, `resume`, `destroy`).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on invalid state, revision conflict,
    /// idempotency conflict, or persistence failure.
    #[allow(clippy::too_many_lines)]
    pub fn request_node_command(
        &self,
        key: &SandboxKey,
        expected_revision: u64,
        idempotency_key: &IdempotencyKey,
        kind: OperationKind,
        desired: DesiredState,
        command_kind: &NodeCommandKind,
    ) -> Result<OperationRef, ControlError> {
        if let NodeCommandKind::LiveDiskSnapshot {
            checkpoint_id,
            metadata,
        } = command_kind
        {
            validate_checkpoint_id(checkpoint_id)?;
            validate_checkpoint_metadata(metadata)?;
        }
        let idem_key = (key.tenant.clone(), idempotency_key.0.clone());
        loop {
            if let Some(existing) = self.inner.idempotency.pin().get(&idem_key).cloned() {
                if existing.wait_until_settled() == IdemSlotState::Aborted {
                    continue;
                }
                let operation = self
                    .inner
                    .operations
                    .pin()
                    .get(&existing.op_id)
                    .map(|entry| entry.item.clone())
                    .ok_or_else(|| {
                        ControlError::InvalidNodeState("idempotency record has no operation".into())
                    })?;
                if operation.kind != kind {
                    return Err(ControlError::IdempotencyConflict);
                }
                let sandbox = self
                    .get_sandbox_ref(key)
                    .ok_or_else(|| ControlError::NotFound(key.clone()))?;
                let _ = self.inner.bump_store_revision();
                return build_replay_op_ref(&operation, &sandbox);
            }

            let op_seq = self.inner.alloc_seq();
            let order = self.inner.alloc_order();
            let op_id = format!("op-{op_seq}");
            let slot = Arc::new(IdemSlot::pending(order, op_id.clone()));

            let idem_g = self.inner.idempotency.pin();
            if let Err(occupied) = idem_g.try_insert(idem_key.clone(), Arc::clone(&slot)) {
                let existing = Arc::clone(occupied.current);
                drop(idem_g);
                let _ = existing.wait_until_settled();
                continue;
            }
            drop(idem_g);
            let idem_guard = IdemGuard::new(self, &idem_key, &slot);

            let sb_g = self.inner.sandboxes.pin();
            let compute = sb_g.compute(key.clone(), |entry| match entry {
                None => Operation::Abort(ControlError::NotFound(key.clone())),
                Some((_, current)) => {
                    if current.item.revision != expected_revision {
                        return Operation::Abort(ControlError::RevisionConflict {
                            expected: expected_revision,
                            actual: current.item.revision,
                        });
                    }
                    if !command_is_valid_for_state(command_kind, current.item.observed) {
                        return Operation::Abort(ControlError::InvalidNodeState(
                            "requested node operation is incompatible with observed sandbox state"
                                .into(),
                        ));
                    }
                    if current.item.assigned_node.is_none() {
                        return Operation::Abort(ControlError::InvalidNodeState(
                            "sandbox has not been assigned to a node".into(),
                        ));
                    }
                    let mut has_in_flight_destroy = false;
                    let mut has_in_flight_other_lifecycle = false;
                    for op in self.inner.operations.pin().values() {
                        if op.item.tenant == key.tenant
                            && op.item.sandbox == key.sandbox.as_str()
                            && op.item.generation == current.item.runtime_generation
                            && op.item.fence_token == current.item.fence_token
                            && matches!(
                                op.item.phase,
                                OperationPhase::Pending | OperationPhase::Running
                            )
                            && is_lifecycle_command_op(op.item.kind)
                        {
                            if op.item.kind == OperationKind::Destroy {
                                has_in_flight_destroy = true;
                            } else {
                                has_in_flight_other_lifecycle = true;
                            }
                        }
                    }
                    let preemption = mabox_core::fsm::sandbox::evaluate_lifecycle_op_preemption(
                        kind == OperationKind::Destroy,
                        has_in_flight_destroy,
                        has_in_flight_other_lifecycle,
                    );
                    if preemption
                        == mabox_core::fsm::sandbox::LifecyclePreemptionDecision::RejectConflict
                    {
                        return Operation::Abort(ControlError::InvalidNodeState(
                            "conflicting lifecycle operation is already in flight for sandbox"
                                .into(),
                        ));
                    }
                    let mut updated = current.item.clone();
                    if preemption
                        == mabox_core::fsm::sandbox::LifecyclePreemptionDecision::PreemptAndBumpFence
                    {
                        updated.fence_token = updated.fence_token.saturating_add(1);
                    }
                    updated.desired = desired;
                    updated.revision = updated.revision.saturating_add(1);
                    Operation::Insert(Arc::new(Ordered {
                        order: current.order,
                        item: updated,
                    }))
                }
            });
            let (old_arc, new_arc) = match compute {
                Compute::Updated { old, new } => (Arc::clone(old.1), Arc::clone(new.1)),
                Compute::Aborted(error) => {
                    drop(sb_g);
                    return Err(error);
                }
                Compute::Inserted(_, _) | Compute::Removed(_, _) => {
                    drop(sb_g);
                    return Err(ControlError::NotFound(key.clone()));
                }
            };
            drop(sb_g);

            let public_sandbox = match new_arc.item.to_public() {
                Ok(public) => public,
                Err(error) => {
                    self.revert_sandbox(key, &new_arc, &old_arc);
                    return Err(error);
                }
            };
            let generation = new_arc.item.runtime_generation;
            let fence_token = new_arc.item.fence_token;
            let operation = PersistedOperation {
                id: op_id.clone(),
                kind,
                tenant: key.tenant.clone(),
                sandbox: new_arc.item.sandbox.clone(),
                phase: OperationPhase::Running,
                generation,
                fence_token,
                command: Some(command_kind.clone()),
                error: None,
                terminal_at_unix_ms: None,
                node_id: new_arc.item.assigned_node.clone(),
            };
            let public_operation = match operation.to_public() {
                Ok(public) => public,
                Err(error) => {
                    self.revert_sandbox(key, &new_arc, &old_arc);
                    return Err(error);
                }
            };
            let audit_seq = self.inner.alloc_seq();
            let audit = make_op_requested_audit(audit_seq, &operation);
            let ordered_op = Arc::new(Ordered {
                order,
                item: operation,
            });
            let ordered_idem = Ordered {
                order,
                item: PersistedIdempotency {
                    tenant: key.tenant.clone(),
                    key: idempotency_key.0.clone(),
                    operation_id: op_id.clone(),
                },
            };

            let preempted_ops: Vec<(String, Arc<Ordered<PersistedOperation>>)> =
                if kind == OperationKind::Destroy && fence_token > old_arc.item.fence_token {
                    self.inner
                        .operations
                        .pin()
                        .iter()
                        .filter_map(|(id, op)| {
                            if op.item.tenant == key.tenant
                                && op.item.sandbox == key.sandbox.as_str()
                                && op.item.generation == generation
                                && op.item.fence_token == old_arc.item.fence_token
                                && matches!(
                                    op.item.phase,
                                    OperationPhase::Pending | OperationPhase::Running
                                )
                                && is_lifecycle_command_op(op.item.kind)
                                && op.item.kind != OperationKind::Destroy
                            {
                                let mut failed = op.item.clone();
                                failed.phase = OperationPhase::Failed;
                                failed.error = Some("preempted by destroy".to_owned());
                                Some((
                                    id.clone(),
                                    Arc::new(Ordered {
                                        order: op.order,
                                        item: failed,
                                    }),
                                ))
                            } else {
                                None
                            }
                        })
                        .collect()
                } else {
                    Vec::new()
                };

            let _ = self.inner.bump_store_revision();
            let mut batch = self.inner.new_batch();
            let persist_result = (|| -> Result<(), StoreError> {
                batch.put_sandbox(key, new_arc.as_ref())?;
                for (preempted_id, preempted_op) in &preempted_ops {
                    batch.put_operation(preempted_id, preempted_op.as_ref())?;
                }
                batch.put_operation(&op_id, ordered_op.as_ref())?;
                batch.put_idempotency(&ordered_idem)?;
                batch.put_audit_event(order, &audit)?;
                self.inner.commit_batch(batch)
            })();
            if let Err(error) = persist_result {
                self.revert_sandbox(key, &new_arc, &old_arc);
                return Err(ControlError::Store(error));
            }

            {
                let ops_pin = self.inner.operations.pin();
                for (preempted_id, preempted_op) in &preempted_ops {
                    ops_pin.insert(preempted_id.clone(), Arc::clone(preempted_op));
                    self.inner.sync_running_op_index(&preempted_op.item);
                }
                ops_pin.insert(op_id.clone(), Arc::clone(&ordered_op));
            }
            self.inner.sync_running_op_index(&ordered_op.item);
            self.inner.cache_audit_event(order, audit);
            idem_guard.commit();

            return Ok(OperationRef {
                operation_id: op_id.clone(),
                sandbox: public_sandbox,
                operation: public_operation,
                command: Some(NodeCommand {
                    operation_id: op_id,
                    sandbox: key.sandbox.as_str().to_owned(),
                    generation,
                    fence_token,
                    kind: command_kind.clone(),
                }),
                replayed: false,
            });
        }
    }

    /// Lock-free `apply_node_event`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on mismatched sandbox/operation, stale fence,
    /// or persistence failure.
    pub fn apply_node_event(
        &self,
        key: &SandboxKey,
        event: &NodeEvent,
    ) -> Result<SandboxRecord, ControlError> {
        self.apply_node_event_at(key, event, unix_now_ms())
    }

    /// Lock-free `apply_node_event` with an explicit audit timestamp.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on mismatched sandbox/operation, stale fence,
    /// or persistence failure.
    #[allow(clippy::too_many_lines)]
    pub fn apply_node_event_at(
        &self,
        key: &SandboxKey,
        event: &NodeEvent,
        at_unix_ms: u64,
    ) -> Result<SandboxRecord, ControlError> {
        if event.sandbox != key.sandbox.as_str() {
            return Err(ControlError::InvalidNodeState(
                "node event sandbox does not match the target".into(),
            ));
        }
        let existing_op = self
            .inner
            .operations
            .pin()
            .get(&event.operation_id)
            .cloned()
            .ok_or_else(|| {
                ControlError::InvalidNodeState("node event references an unknown operation".into())
            })?;
        if existing_op.item.tenant != key.tenant || existing_op.item.sandbox != key.sandbox.as_str()
        {
            return Err(ControlError::InvalidNodeState(
                "node event operation does not belong to the target".into(),
            ));
        }

        // Verify fence before transitioning operation phase.
        let current_sb = self
            .get_sandbox_ref(key)
            .ok_or_else(|| ControlError::NotFound(key.clone()))?;
        if mabox_core::fsm::sandbox::validate_node_event_fences(
            mabox_core::fsm::FenceStamp::new(current_sb.runtime_generation, current_sb.fence_token),
            mabox_core::fsm::FenceStamp::new(
                existing_op.item.generation,
                existing_op.item.fence_token,
            ),
            mabox_core::fsm::FenceStamp::new(event.generation, event.fence_token),
        )
        .is_err()
        {
            return Err(ControlError::StaleFence {
                expected_generation: current_sb.runtime_generation,
                expected_fence: current_sb.fence_token,
            });
        }

        let target_phase = if event.error.is_some() {
            OperationPhase::Failed
        } else {
            OperationPhase::Succeeded
        };
        let completed_at_ms = at_unix_ms;
        let op_g = self.inner.operations.pin();
        let op_compute = op_g.compute(event.operation_id.clone(), |entry| match entry {
            None => Operation::Abort(false),
            Some((_, current)) => {
                if mabox_core::fsm::sandbox::validate_exec_completion(matches!(
                    current.item.phase,
                    OperationPhase::Succeeded | OperationPhase::Failed
                ))
                .is_err()
                {
                    return Operation::Abort(true);
                }
                let mut updated = current.item.clone();
                updated.phase = target_phase;
                updated.error.clone_from(&event.error);
                updated.terminal_at_unix_ms = Some(completed_at_ms);
                if updated.node_id.is_none() {
                    updated.node_id.clone_from(&current_sb.assigned_node);
                }
                Operation::Insert(Arc::new(Ordered {
                    order: current.order,
                    item: updated,
                }))
            }
        });
        let (old_op, new_op) = match op_compute {
            Compute::Updated { old, new } => (Arc::clone(old.1), Arc::clone(new.1)),
            Compute::Aborted(true) => {
                drop(op_g);
                let _ = self.inner.bump_store_revision();
                return self.get_public_sandbox(key);
            }
            Compute::Aborted(false) | Compute::Inserted(_, _) | Compute::Removed(_, _) => {
                return Err(ControlError::InvalidNodeState(
                    "node event references an unknown operation".into(),
                ));
            }
        };
        drop(op_g);

        let is_wake = matches!(
            new_op.item.kind,
            OperationKind::Resume | OperationKind::Restore
        );
        let is_live_disk_snapshot = new_op.item.kind == OperationKind::LiveDiskSnapshot;
        let live_snapshot_metadata =
            extract_live_disk_snapshot_metadata(new_op.item.command.as_ref());
        let sb_g = self.inner.sandboxes.pin();
        let sb_compute =
            sb_g.compute(key.clone(), |entry| match entry {
                None => Operation::Abort(ControlError::NotFound(key.clone())),
                Some((_, current)) => {
                    if mabox_core::fsm::sandbox::validate_fence_exact(
                        mabox_core::fsm::FenceStamp::new(
                            current.item.runtime_generation,
                            current.item.fence_token,
                        ),
                        mabox_core::fsm::FenceStamp::new(event.generation, event.fence_token),
                    )
                    .is_err()
                    {
                        return Operation::Abort(ControlError::StaleFence {
                            expected_generation: current.item.runtime_generation,
                            expected_fence: current.item.fence_token,
                        });
                    }
                    let effects =
                        match mabox_core::fsm::sandbox::evaluate_node_event_transition_with_op(
                            current.item.observed.into(),
                            event.observed.into(),
                            event.error.is_some(),
                            is_wake,
                            is_live_disk_snapshot,
                        ) {
                            Ok(effects) => effects,
                            Err(err) => {
                                return Operation::Abort(crate::map_node_event_fsm_error(
                                    err,
                                    event.observed,
                                ));
                            }
                        };
                    let mut updated = current.item.clone();
                    updated.observed = event.observed;
                    if let Some(desired_state) = effects.revert_desired_to {
                        match desired_state {
                            mabox_core::SandboxState::Running => {
                                updated.desired = DesiredState::Running;
                            }
                            mabox_core::SandboxState::Paused => {
                                updated.desired = DesiredState::Paused;
                            }
                            mabox_core::SandboxState::Stopped => {
                                updated.desired = DesiredState::Stopped;
                            }
                            mabox_core::SandboxState::Creating
                            | mabox_core::SandboxState::Dormant
                            | mabox_core::SandboxState::Stopping
                            | mabox_core::SandboxState::Failed => {}
                        }
                    }
                    if effects.refresh_activity {
                        updated.last_activity_unix_ms = at_unix_ms;
                    }
                    if event.checkpoint.is_some() {
                        updated.checkpoint.clone_from(&event.checkpoint);
                    }
                    if effects.clear_assigned_node {
                        updated.assigned_node = None;
                    }
                    updated.revision = updated.revision.saturating_add(1);
                    Operation::Insert(Arc::new(Ordered {
                        order: current.order,
                        item: updated,
                    }))
                }
            });
        let (old_sb, new_sb) = match sb_compute {
            Compute::Updated { old, new } => (Arc::clone(old.1), Arc::clone(new.1)),
            Compute::Aborted(error) => {
                drop(sb_g);
                self.revert_operation(&event.operation_id, &new_op, &old_op);
                return Err(error);
            }
            Compute::Inserted(_, _) | Compute::Removed(_, _) => {
                drop(sb_g);
                self.revert_operation(&event.operation_id, &new_op, &old_op);
                return Err(ControlError::NotFound(key.clone()));
            }
        };
        drop(sb_g);

        let public = match new_sb.item.to_public() {
            Ok(public) => public,
            Err(error) => {
                self.revert_sandbox(key, &new_sb, &old_sb);
                self.revert_operation(&event.operation_id, &new_op, &old_op);
                return Err(error);
            }
        };
        let audit_seq = self.inner.alloc_seq();
        let order = self.inner.alloc_order();
        let audit = make_op_transitioned_audit_at(audit_seq, &new_op.item, at_unix_ms);
        let committed_effects = mabox_core::fsm::sandbox::evaluate_node_event_transition_with_op(
            old_sb.item.observed.into(),
            new_sb.item.observed.into(),
            event.error.is_some(),
            is_wake,
            is_live_disk_snapshot,
        )
        .ok();
        let metering_audit = committed_effects
            .is_some_and(|e| e.emit_metering_transition)
            .then(|| {
                let m_seq = self.inner.alloc_seq();
                let m_order = self.inner.alloc_order();
                let m_event = make_metering_state_transition_audit(
                    m_seq,
                    &new_op.item.tenant,
                    &new_op.item.sandbox,
                    Some(new_op.item.id.clone()),
                    new_sb.item.observed,
                    new_sb.item.spec.vcpu_count,
                    new_sb.item.spec.memory_mib,
                    new_sb.item.runtime_generation,
                    new_sb.item.fence_token,
                    at_unix_ms,
                );
                (m_order, m_event)
            });
        let _ = self.inner.bump_store_revision();

        let checkpoint_record = if committed_effects.is_some_and(|e| e.record_active_checkpoint) {
            event.checkpoint.as_ref().map(|cp| {
                let cp_key = (
                    key.tenant.clone(),
                    cp.source_sandbox.clone(),
                    cp.checkpoint_id.clone(),
                );
                let snapshot_kind = if is_live_disk_snapshot {
                    CheckpointKind::DiskOnly
                } else {
                    CheckpointKind::FullMemoryAndDisk
                };
                let compat_class_id = if is_live_disk_snapshot {
                    None
                } else {
                    new_sb.item.policy.required_compat_class.clone()
                };
                let existing = self.inner.checkpoints.pin().get(&cp_key).cloned();
                let derived_gpu_compat = new_sb
                    .item
                    .assigned_node
                    .as_deref()
                    .and_then(|nid| self.inner.nodes.pin().get(nid).cloned())
                    .and_then(|node| {
                        node.item
                            .derive_gpu_checkpoint_compat(new_sb.item.policy.gpu_count)
                    });
                let mut rec = existing.map_or_else(
                    || CheckpointRecord {
                        tenant: key.tenant.clone(),
                        sandbox: cp.source_sandbox.clone(),
                        checkpoint_id: cp.checkpoint_id.clone(),
                        status: CheckpointStatus::Active,
                        pool: new_sb.item.pool_id().to_owned(),
                        node_id: new_sb.item.assigned_node.clone(),
                        storage_bytes: None,
                        compat_class_id: compat_class_id.clone(),
                        gpu_compat: derived_gpu_compat.clone(),
                        created_unix_ms: at_unix_ms,
                        deleted_unix_ms: None,
                        error: None,
                        remote_state: CheckpointRemoteState::Durable,
                        durable_unix_ms: None,
                        snapshot_kind,
                        metadata: live_snapshot_metadata.clone(),
                        attestation: event.attestation.clone(),
                    },
                    |prev| prev.as_ref().clone(),
                );
                rec.status = CheckpointStatus::Active;
                rec.deleted_unix_ms = None;
                rec.error = None;
                rec.snapshot_kind = snapshot_kind;
                if !live_snapshot_metadata.is_empty() {
                    rec.metadata = live_snapshot_metadata.clone();
                }
                if is_live_disk_snapshot {
                    rec.compat_class_id = None;
                }
                if rec.node_id.is_none() {
                    rec.node_id.clone_from(&new_sb.item.assigned_node);
                }
                if rec.gpu_compat.is_none() {
                    rec.gpu_compat = derived_gpu_compat;
                }
                if rec.attestation.is_none() && event.attestation.is_some() {
                    rec.attestation.clone_from(&event.attestation);
                }
                (cp_key, Arc::new(rec))
            })
        } else {
            None
        };

        let mut batch = self.inner.new_batch();
        let persist_result = (|| -> Result<(), StoreError> {
            batch.put_operation(&new_op.item.id, new_op.as_ref())?;
            batch.put_sandbox(key, new_sb.as_ref())?;
            if let Some((_, ref rec)) = checkpoint_record {
                batch.put_checkpoint(rec.as_ref())?;
            }
            batch.put_audit_event(order, &audit)?;
            if let Some((m_order, ref m_event)) = metering_audit {
                batch.put_audit_event(m_order, m_event)?;
            }
            self.inner.commit_batch(batch)
        })();
        if let Err(error) = persist_result {
            self.revert_sandbox(key, &new_sb, &old_sb);
            self.revert_operation(&event.operation_id, &new_op, &old_op);
            return Err(ControlError::Store(error));
        }

        if let Some((cp_key, rec)) = checkpoint_record {
            self.inner.checkpoints.pin().insert(cp_key, rec);
        }

        self.inner.sync_autopause_index(key, &new_sb.item);
        self.inner.sync_running_op_index(&new_op.item);
        self.inner.cache_audit_event(order, audit);
        if let Some((m_order, m_event)) = metering_audit {
            self.inner.cache_audit_event(m_order, m_event);
        }
        Ok(public)
    }

    /// Lock-free `exec`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on validation, revision conflict, invalid state,
    /// idempotency conflict, or persistence failure.
    #[allow(clippy::too_many_lines)]
    pub fn exec(
        &self,
        key: &SandboxKey,
        expected_revision: u64,
        idempotency_key: &IdempotencyKey,
        request: &ExecRequest,
    ) -> Result<ExecOperationRef, ControlError> {
        if request.program.trim().is_empty() {
            return Err(ControlError::InvalidSpec(
                "exec program must not be empty".into(),
            ));
        }
        let idem_key = (key.tenant.clone(), idempotency_key.0.clone());
        loop {
            if let Some(existing) = self.inner.idempotency.pin().get(&idem_key).cloned() {
                if existing.wait_until_settled() == IdemSlotState::Aborted {
                    continue;
                }
                let operation = self
                    .inner
                    .operations
                    .pin()
                    .get(&existing.op_id)
                    .map(|entry| entry.item.clone())
                    .ok_or_else(|| {
                        ControlError::InvalidNodeState(
                            "exec idempotency record has no operation".into(),
                        )
                    })?;
                if operation.kind != OperationKind::Exec {
                    return Err(ControlError::IdempotencyConflict);
                }
                let sandbox = self
                    .get_sandbox_ref(key)
                    .ok_or_else(|| ControlError::NotFound(key.clone()))?;
                let persisted = self
                    .inner
                    .exec_requests
                    .pin()
                    .get(&operation.id)
                    .map(|entry| entry.item.clone())
                    .ok_or_else(|| {
                        ControlError::InvalidNodeState(
                            "exec operation has no persisted request".into(),
                        )
                    })?;
                let _ = self.inner.bump_store_revision();
                return Ok(ExecOperationRef {
                    operation_id: operation.id.clone(),
                    sandbox: sandbox.to_public()?,
                    operation: operation.to_public()?,
                    request: NodeExecRequest {
                        operation_id: operation.id,
                        sandbox: sandbox.sandbox,
                        generation: operation.generation,
                        fence_token: operation.fence_token,
                        request: persisted.request,
                    },
                    replayed: true,
                });
            }

            let op_seq = self.inner.alloc_seq();
            let order = self.inner.alloc_order();
            let op_id = format!("op-{op_seq}");
            let slot = Arc::new(IdemSlot::pending(order, op_id.clone()));

            let idem_g = self.inner.idempotency.pin();
            if let Err(occupied) = idem_g.try_insert(idem_key.clone(), Arc::clone(&slot)) {
                let existing = Arc::clone(occupied.current);
                drop(idem_g);
                let _ = existing.wait_until_settled();
                continue;
            }
            drop(idem_g);
            let idem_guard = IdemGuard::new(self, &idem_key, &slot);

            let sb_g = self.inner.sandboxes.pin();
            let compute = sb_g.compute(key.clone(), |entry| match entry {
                None => Operation::Abort(ControlError::NotFound(key.clone())),
                Some((_, current)) => {
                    if current.item.revision != expected_revision {
                        return Operation::Abort(ControlError::RevisionConflict {
                            expected: expected_revision,
                            actual: current.item.revision,
                        });
                    }
                    if current.item.observed != SandboxStateWire::Running {
                        return Operation::Abort(ControlError::InvalidNodeState(
                            "exec requires a running sandbox".into(),
                        ));
                    }
                    if current.item.assigned_node.is_none() {
                        return Operation::Abort(ControlError::InvalidNodeState(
                            "sandbox has not been assigned to a node".into(),
                        ));
                    }
                    let mut updated = current.item.clone();
                    updated.last_activity_unix_ms = unix_now_ms();
                    updated.revision = updated.revision.saturating_add(1);
                    Operation::Insert(Arc::new(Ordered {
                        order: current.order,
                        item: updated,
                    }))
                }
            });
            let (old_arc, new_arc) = match compute {
                Compute::Updated { old, new } => (Arc::clone(old.1), Arc::clone(new.1)),
                Compute::Aborted(error) => {
                    drop(sb_g);
                    return Err(error);
                }
                Compute::Inserted(_, _) | Compute::Removed(_, _) => {
                    drop(sb_g);
                    return Err(ControlError::NotFound(key.clone()));
                }
            };
            drop(sb_g);

            let public_sandbox = match new_arc.item.to_public() {
                Ok(public) => public,
                Err(error) => {
                    self.revert_sandbox(key, &new_arc, &old_arc);
                    return Err(error);
                }
            };
            let generation = new_arc.item.runtime_generation;
            let fence_token = new_arc.item.fence_token;
            let operation = PersistedOperation {
                id: op_id.clone(),
                kind: OperationKind::Exec,
                tenant: key.tenant.clone(),
                sandbox: key.sandbox.as_str().to_owned(),
                phase: OperationPhase::Running,
                generation,
                fence_token,
                command: None,
                error: None,
                terminal_at_unix_ms: None,
                node_id: new_arc.item.assigned_node.clone(),
            };
            let public_operation = match operation.to_public() {
                Ok(public) => public,
                Err(error) => {
                    self.revert_sandbox(key, &new_arc, &old_arc);
                    return Err(error);
                }
            };
            let exec_req = PersistedExecRequest {
                operation_id: op_id.clone(),
                tenant: key.tenant.clone(),
                sandbox: key.sandbox.as_str().to_owned(),
                request: request.clone(),
            };
            let audit_seq = self.inner.alloc_seq();
            let audit = make_op_requested_audit(audit_seq, &operation);
            let ordered_op = Arc::new(Ordered {
                order,
                item: operation,
            });
            let ordered_req = Arc::new(Ordered {
                order,
                item: exec_req,
            });
            let ordered_idem = Ordered {
                order,
                item: PersistedIdempotency {
                    tenant: key.tenant.clone(),
                    key: idempotency_key.0.clone(),
                    operation_id: op_id.clone(),
                },
            };

            let _ = self.inner.bump_store_revision();
            let mut batch = self.inner.new_batch();
            let persist_result = (|| -> Result<(), StoreError> {
                batch.put_sandbox(key, new_arc.as_ref())?;
                batch.put_operation(&op_id, ordered_op.as_ref())?;
                batch.put_exec_request(&op_id, ordered_req.as_ref())?;
                batch.put_idempotency(&ordered_idem)?;
                batch.put_audit_event(order, &audit)?;
                self.inner.commit_batch(batch)
            })();
            if let Err(error) = persist_result {
                self.revert_sandbox(key, &new_arc, &old_arc);
                return Err(ControlError::Store(error));
            }

            self.inner
                .exec_requests
                .pin()
                .insert(op_id.clone(), Arc::clone(&ordered_req));
            self.inner
                .operations
                .pin()
                .insert(op_id.clone(), Arc::clone(&ordered_op));
            self.inner.sync_running_op_index(&ordered_op.item);
            self.inner.cache_audit_event(order, audit);
            idem_guard.commit();

            return Ok(ExecOperationRef {
                operation_id: op_id.clone(),
                sandbox: public_sandbox,
                operation: public_operation,
                request: NodeExecRequest {
                    operation_id: op_id,
                    sandbox: key.sandbox.as_str().to_owned(),
                    generation,
                    fence_token,
                    request: request.clone(),
                },
                replayed: false,
            });
        }
    }

    /// Lock-free `apply_node_exec_result`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on invalid operation, stale fence, or
    /// persistence failure.
    #[allow(clippy::too_many_lines)]
    pub fn apply_node_exec_result(
        &self,
        key: &SandboxKey,
        result: &NodeExecResult,
    ) -> Result<ExecRecord, ControlError> {
        if result.sandbox != key.sandbox.as_str() {
            return Err(ControlError::InvalidNodeState(
                "exec result sandbox does not match the target".into(),
            ));
        }
        let op_entry = self
            .inner
            .operations
            .pin()
            .get(&result.operation_id)
            .cloned()
            .ok_or_else(|| {
                ControlError::InvalidNodeState("exec result references an unknown operation".into())
            })?;
        if op_entry.item.kind != OperationKind::Exec
            || op_entry.item.tenant != key.tenant
            || op_entry.item.sandbox != key.sandbox.as_str()
        {
            return Err(ControlError::InvalidNodeState(
                "exec result operation does not belong to the target".into(),
            ));
        }
        if op_entry.item.generation != result.generation
            || op_entry.item.fence_token != result.fence_token
        {
            return Err(ControlError::StaleFence {
                expected_generation: op_entry.item.generation,
                expected_fence: op_entry.item.fence_token,
            });
        }

        let exit_code = if result.error.is_some() {
            None
        } else {
            Some(result.exit_code)
        };
        let order = self.inner.alloc_order();
        let persisted_res = Arc::new(Ordered {
            order,
            item: PersistedExecResult {
                operation_id: result.operation_id.clone(),
                request_id: result.request_id,
                stdout: result.stdout.clone(),
                stderr: result.stderr.clone(),
                exit_code,
                error: result.error.clone(),
                attestation: result.attestation.clone(),
            },
        });
        // Publish exec_result BEFORE transitioning operation phase so concurrent
        // readers (e.g. live exec streams) can never observe a Succeeded operation
        // with a missing ExecRecord.
        if let Err(occupied) = self
            .inner
            .exec_results
            .pin()
            .try_insert(result.operation_id.clone(), Arc::clone(&persisted_res))
        {
            let existing = &occupied.current.item;
            let _ = self.inner.bump_store_revision();
            return Ok(ExecRecord {
                operation_id: existing.operation_id.clone(),
                request_id: existing.request_id,
                stdout: existing.stdout.clone(),
                stderr: existing.stderr.clone(),
                exit_code: existing.exit_code,
                error: existing.error.clone(),
                attestation: existing.attestation.clone(),
            });
        }

        let target_phase = if result.error.is_some() {
            OperationPhase::Failed
        } else {
            OperationPhase::Succeeded
        };
        let completed_at_ms = unix_now_ms();
        let op_g = self.inner.operations.pin();
        let op_compute = op_g.compute(result.operation_id.clone(), |entry| match entry {
            None => Operation::Abort(None),
            Some((_, current)) => {
                if mabox_core::fsm::sandbox::validate_exec_running_for_completion(
                    current.item.phase == OperationPhase::Running,
                )
                .is_err()
                {
                    return Operation::Abort(Some(current.item.phase));
                }
                let mut updated = current.item.clone();
                updated.phase = target_phase;
                updated.error.clone_from(&result.error);
                updated.terminal_at_unix_ms = Some(completed_at_ms);
                Operation::Insert(Arc::new(Ordered {
                    order: current.order,
                    item: updated,
                }))
            }
        });
        let (old_op, new_op) = match op_compute {
            Compute::Updated { old, new } => (Arc::clone(old.1), Arc::clone(new.1)),
            Compute::Aborted(Some(phase)) => {
                drop(op_g);
                self.inner.exec_results.pin().remove(&result.operation_id);
                return Err(ControlError::InvalidNodeState(format!(
                    "exec operation {} is no longer running ({phase:?})",
                    result.operation_id
                )));
            }
            Compute::Aborted(None) | Compute::Inserted(_, _) | Compute::Removed(_, _) => {
                drop(op_g);
                self.inner.exec_results.pin().remove(&result.operation_id);
                return Err(ControlError::InvalidNodeState(
                    "exec result references an unknown operation".into(),
                ));
            }
        };
        drop(op_g);

        let audit_seq = self.inner.alloc_seq();
        let audit = make_op_transitioned_audit(audit_seq, &new_op.item);
        let _ = self.inner.bump_store_revision();

        let mut batch = self.inner.new_batch();
        let persist_result = (|| -> Result<(), StoreError> {
            batch.put_exec_result(&result.operation_id, persisted_res.as_ref())?;
            batch.put_operation(&new_op.item.id, new_op.as_ref())?;
            batch.put_audit_event(order, &audit)?;
            self.inner.commit_batch(batch)
        })();
        if let Err(error) = persist_result {
            self.revert_operation(&result.operation_id, &new_op, &old_op);
            self.inner.exec_results.pin().remove(&result.operation_id);
            return Err(ControlError::Store(error));
        }

        self.inner.sync_running_op_index(&new_op.item);
        self.inner.cache_audit_event(order, audit);
        // Refresh last_activity_unix_ms on exec completion (without bumping revision)
        // so long-running execs are not immediately autopaused upon completion.
        let completed_at = unix_now_ms();
        let sb_g = self.inner.sandboxes.pin();
        if let Compute::Updated { new, .. } = sb_g.compute(key.clone(), |entry| match entry {
            Some((_, current))
                if current.item.observed == SandboxStateWire::Running
                    && completed_at > current.item.last_activity_unix_ms =>
            {
                let mut updated = current.item.clone();
                updated.last_activity_unix_ms = completed_at;
                Operation::Insert(Arc::new(Ordered {
                    order: current.order,
                    item: updated,
                }))
            }
            _ => Operation::Abort(()),
        }) {
            let mut act_batch = self.inner.new_batch();
            if act_batch.put_sandbox(key, new.1.as_ref()).is_ok() {
                let _ = self.inner.commit_batch(act_batch);
            }
        }
        Ok(ExecRecord {
            operation_id: result.operation_id.clone(),
            request_id: result.request_id,
            stdout: result.stdout.clone(),
            stderr: result.stderr.clone(),
            exit_code,
            error: result.error.clone(),
            attestation: result.attestation.clone(),
        })
    }

    /// Lock-free `fork`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on missing source/checkpoint, duplicate child,
    /// or persistence failure.
    #[allow(clippy::too_many_lines)]
    pub fn fork(
        &self,
        source: &SandboxKey,
        child: &SandboxKey,
        idempotency_key: &IdempotencyKey,
        now_unix_ms: u64,
    ) -> Result<OperationRef, ControlError> {
        self.fork_with_policy(source, child, idempotency_key, now_unix_ms, None)
    }

    /// Lock-free `fork` with optional runtime [`SandboxPolicy`] override so
    /// child sandboxes never inherit build-time network allowlists or parent
    /// secrets.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when source/checkpoint is missing, child exists,
    /// policy override is invalid, or commit fails.
    #[allow(clippy::too_many_lines)]
    pub fn fork_with_policy(
        &self,
        source: &SandboxKey,
        child: &SandboxKey,
        idempotency_key: &IdempotencyKey,
        now_unix_ms: u64,
        policy_override: Option<&SandboxPolicy>,
    ) -> Result<OperationRef, ControlError> {
        self.fork_from_checkpoint(
            source,
            child,
            idempotency_key,
            now_unix_ms,
            policy_override,
            None,
        )
    }

    /// Lock-free `fork_from_checkpoint`, cloning either the latest checkpoint
    /// (`None`) or an explicit historical `checkpoint_id` with optional policy override.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when source/checkpoint is missing or deleting,
    /// child exists, policy override is invalid, or commit fails.
    pub fn fork_from_checkpoint(
        &self,
        source: &SandboxKey,
        child: &SandboxKey,
        idempotency_key: &IdempotencyKey,
        now_unix_ms: u64,
        policy_override: Option<&SandboxPolicy>,
        checkpoint_id: Option<&str>,
    ) -> Result<OperationRef, ControlError> {
        self.fork_from_checkpoint_with_options(
            source,
            child,
            idempotency_key,
            now_unix_ms,
            policy_override,
            checkpoint_id,
            &crate::RestoreOptions::default(),
        )
    }

    /// Lock-free `fork_from_checkpoint` with optional [`crate::RestoreOptions`].
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on missing source/checkpoint, invalid options,
    /// or idempotency conflicts.
    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    pub fn fork_from_checkpoint_with_options(
        &self,
        source: &SandboxKey,
        child: &SandboxKey,
        idempotency_key: &IdempotencyKey,
        now_unix_ms: u64,
        policy_override: Option<&SandboxPolicy>,
        checkpoint_id: Option<&str>,
        options: &crate::RestoreOptions,
    ) -> Result<OperationRef, ControlError> {
        if let Some(cp_id) = checkpoint_id {
            validate_checkpoint_id(cp_id)?;
        }
        let normalized_override = match policy_override {
            Some(policy) => {
                let mut cloned = policy.clone();
                cloned.validate()?;
                cloned.ensure_secret_placeholders();
                Some(cloned)
            }
            None => None,
        };
        let idem_key = (child.tenant.clone(), idempotency_key.0.clone());
        loop {
            if let Some(existing) = self.inner.idempotency.pin().get(&idem_key).cloned() {
                if existing.wait_until_settled() == IdemSlotState::Aborted {
                    continue;
                }
                let operation = self
                    .inner
                    .operations
                    .pin()
                    .get(&existing.op_id)
                    .map(|entry| entry.item.clone())
                    .ok_or_else(|| {
                        ControlError::InvalidNodeState(
                            "fork idempotency record has no operation".into(),
                        )
                    })?;
                let sandbox = self.get_sandbox_ref(child).ok_or_else(|| {
                    ControlError::InvalidNodeState("fork idempotency record has no sandbox".into())
                })?;
                let _ = self.inner.bump_store_revision();
                return build_replay_op_ref(&operation, &sandbox);
            }

            let op_seq = self.inner.alloc_seq();
            let order = self.inner.alloc_order();
            let op_id = format!("op-{op_seq}");
            let slot = Arc::new(IdemSlot::pending(order, op_id.clone()));

            let idem_g = self.inner.idempotency.pin();
            if let Err(occupied) = idem_g.try_insert(idem_key.clone(), Arc::clone(&slot)) {
                let existing = Arc::clone(occupied.current);
                drop(idem_g);
                let _ = existing.wait_until_settled();
                continue;
            }
            drop(idem_g);
            let idem_guard = IdemGuard::new(self, &idem_key, &slot);

            let child_name = child.sandbox.as_str().to_owned();
            if self
                .inner
                .sandbox_ids
                .pin()
                .try_insert(child_name.clone(), child.clone())
                .is_err()
            {
                return Err(ControlError::AlreadyExists(child.clone()));
            }
            if source.tenant != child.tenant {
                self.inner.sandbox_ids.pin().remove(&child_name);
                return Err(ControlError::InvalidNodeState(format!(
                    "cross-tenant fork is forbidden: source tenant {:?} != child tenant {:?}",
                    source.tenant, child.tenant
                )));
            }

            let Some(source_record) = self.get_sandbox_ref(source) else {
                self.inner.sandbox_ids.pin().remove(&child_name);
                return Err(ControlError::NotFound(source.clone()));
            };
            let is_dormant_fork =
                source_record.observed == SandboxStateWire::Dormant && checkpoint_id.is_none();
            let (checkpoint, snapshot_kind) = if is_dormant_fork {
                (None, CheckpointKind::DiskOnly)
            } else {
                let cp = match self.resolve_checkpoint_for_sandbox(
                    source,
                    source_record.checkpoint.as_ref(),
                    checkpoint_id,
                ) {
                    Ok(cp) => cp,
                    Err(error) => {
                        self.inner.sandbox_ids.pin().remove(&child_name);
                        return Err(error);
                    }
                };
                let kind = self
                    .inner
                    .checkpoints
                    .pin()
                    .get(&(
                        source.tenant.clone(),
                        cp.source_sandbox.clone(),
                        cp.checkpoint_id.clone(),
                    ))
                    .map_or(CheckpointKind::FullMemoryAndDisk, |rec| rec.snapshot_kind);
                (Some(cp), kind)
            };

            let source_fence = source_record.fence_token;
            let source_assigned_node = source_record.assigned_node.clone();
            let mut child_record = source_record;
            child.tenant.clone_into(&mut child_record.tenant);
            child_name.clone_into(&mut child_record.sandbox);
            child_record.observed = SandboxStateWire::Creating;
            child_record.desired = DesiredState::Running;
            child_record.runtime_generation = child_record.runtime_generation.saturating_add(1);
            child_record.fence_token = 0;
            child_record.assigned_node = None;
            child_record.pending_assignment = false;
            child_record.restore_outcome = None;
            child_record.revision = 1;
            child_record.checkpoint = checkpoint;
            if let Some(mut override_policy) = normalized_override.clone() {
                if override_policy.pool.trim().is_empty()
                    || is_default_pool_id(&override_policy.pool)
                {
                    override_policy.pool.clone_from(&child_record.policy.pool);
                }
                child_record.policy = override_policy;
            }
            if is_dormant_fork {
                child_record.policy.lazy_compute = true;
            }
            child_record.policy.prepare_for_fork(
                child.sandbox.as_str(),
                child_record.runtime_generation,
                normalized_override.is_some(),
            );
            if is_dormant_fork {
                child_record.policy.labels.insert(
                    crate::DORMANT_FORK_SOURCE_LABEL.to_owned(),
                    source.sandbox.as_str().to_owned(),
                );
                child_record.policy.labels.insert(
                    crate::DORMANT_FORK_SOURCE_FENCE_LABEL.to_owned(),
                    source_fence.to_string(),
                );
                if let Some(node_id) = source_assigned_node {
                    child_record
                        .policy
                        .labels
                        .insert(crate::DORMANT_FORK_SOURCE_NODE_LABEL.to_owned(), node_id);
                }
            }
            if let Err(error) = options.validate_and_apply_for_snapshot_kind(
                &mut child_record.spec,
                &mut child_record.policy,
                snapshot_kind,
            ) {
                self.inner.sandbox_ids.pin().remove(&child_name);
                return Err(error);
            }
            if let Some(net_id) = child_record.policy.network.private_network_id.as_deref()
                && !self
                    .inner
                    .private_networks
                    .pin()
                    .contains_key(&(child.tenant.clone(), net_id.to_owned()))
            {
                self.inner.sandbox_ids.pin().remove(&child_name);
                return Err(ControlError::PrivateNetworkNotFound {
                    tenant: child.tenant.clone(),
                    network_id: net_id.to_owned(),
                });
            }
            let spec = match child_record.spec.to_spec() {
                Ok(spec) => spec,
                Err(error) => {
                    self.inner.sandbox_ids.pin().remove(&child_name);
                    return Err(error);
                }
            };
            child_record.lease = LeaseRecord::from_spec(&spec, now_unix_ms);
            child_record.last_activity_unix_ms = now_unix_ms;
            let public_sandbox = match child_record.to_public() {
                Ok(public) => public,
                Err(error) => {
                    self.inner.sandbox_ids.pin().remove(&child_name);
                    return Err(error);
                }
            };

            let operation = PersistedOperation {
                id: op_id.clone(),
                kind: OperationKind::Fork,
                tenant: child.tenant.clone(),
                sandbox: child_name.clone(),
                phase: OperationPhase::Succeeded,
                generation: child_record.runtime_generation,
                fence_token: 0,
                command: None,
                error: None,
                terminal_at_unix_ms: Some(now_unix_ms),
                node_id: None,
            };
            let public_operation = match operation.to_public() {
                Ok(public) => public,
                Err(error) => {
                    self.inner.sandbox_ids.pin().remove(&child_name);
                    return Err(error);
                }
            };
            let audit_seq = self.inner.alloc_seq();
            let audit = make_op_requested_audit(audit_seq, &operation);
            let ordered_sb = Arc::new(Ordered {
                order,
                item: child_record,
            });
            let ordered_op = Arc::new(Ordered {
                order,
                item: operation,
            });
            let ordered_idem = Ordered {
                order,
                item: PersistedIdempotency {
                    tenant: child.tenant.clone(),
                    key: idempotency_key.0.clone(),
                    operation_id: op_id.clone(),
                },
            };

            let _ = self.inner.bump_store_revision();
            let mut batch = self.inner.new_batch();
            let persist_result = (|| -> Result<(), StoreError> {
                batch.put_sandbox(child, ordered_sb.as_ref())?;
                batch.put_operation(&op_id, ordered_op.as_ref())?;
                batch.put_idempotency(&ordered_idem)?;
                batch.put_audit_event(order, &audit)?;
                self.inner.commit_batch(batch)
            })();
            if let Err(error) = persist_result {
                self.inner.sandbox_ids.pin().remove(&child_name);
                return Err(ControlError::Store(error));
            }

            self.inner
                .sandboxes
                .pin()
                .insert(child.clone(), Arc::clone(&ordered_sb));
            self.inner.sync_autopause_index(child, &ordered_sb.item);
            self.inner
                .operations
                .pin()
                .insert(op_id.clone(), Arc::clone(&ordered_op));
            self.inner.sync_running_op_index(&ordered_op.item);
            self.inner.cache_audit_event(order, audit);
            idem_guard.commit();

            return Ok(OperationRef {
                operation_id: op_id,
                sandbox: public_sandbox,
                operation: public_operation,
                command: None,
                replayed: false,
            });
        }
    }

    /// Lock-free `reconcile_node_restart`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when LSM persistence fails.
    pub fn reconcile_node_restart(&self, node: &NodeId) -> Result<u64, ControlError> {
        self.reconcile_node_restart_at(node, unix_now_ms())
    }

    /// Lock-free `reconcile_node_restart` with an explicit audit timestamp.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when LSM persistence fails.
    pub fn reconcile_node_restart_at(
        &self,
        node: &NodeId,
        at_unix_ms: u64,
    ) -> Result<u64, ControlError> {
        let empty = HashSet::new();
        Ok(self
            .reconcile_node_restart_preserving_at(node, &empty, at_unix_ms)?
            .failed_sandboxes)
    }

    /// Lock-free selective restart reconciliation preserving sandboxes the
    /// restarted worker successfully reattached.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when LSM persistence fails.
    pub fn reconcile_node_restart_preserving(
        &self,
        node: &NodeId,
        preserved_sandboxes: &HashSet<String>,
    ) -> Result<NodeRestartReconcileReport, ControlError> {
        self.reconcile_node_restart_preserving_at(node, preserved_sandboxes, unix_now_ms())
    }

    /// Lock-free selective restart reconciliation with an explicit audit timestamp.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when LSM persistence fails.
    #[allow(clippy::too_many_lines)]
    pub fn reconcile_node_restart_preserving_at(
        &self,
        node: &NodeId,
        preserved_sandboxes: &HashSet<String>,
        at_unix_ms: u64,
    ) -> Result<NodeRestartReconcileReport, ControlError> {
        let mut candidate_keys: Vec<(u64, SandboxKey)> = self
            .inner
            .sandboxes
            .pin()
            .iter()
            .filter(|(_, entry)| {
                entry.item.assigned_node.as_deref() == Some(node.0.as_str())
                    && !matches!(
                        entry.item.observed,
                        SandboxStateWire::Stopped | SandboxStateWire::Failed
                    )
            })
            .map(|(k, entry)| (entry.order, k.clone()))
            .collect();
        candidate_keys.sort_by_key(|(order, _)| *order);

        let mut affected = HashSet::new();
        let mut preserved = Vec::new();
        let mut preserved_audits = Vec::new();
        let mut metering_transitions = Vec::new();
        let mut batch = self.inner.new_batch();
        let sb_g = self.inner.sandboxes.pin();
        for (_, key) in candidate_keys {
            if let Some(current) = sb_g.get(&key)
                && current.item.assigned_node.as_deref() == Some(node.0.as_str())
                && preserved_sandboxes.contains(&current.item.sandbox)
                && matches!(
                    current.item.observed,
                    SandboxStateWire::Running | SandboxStateWire::Paused
                )
            {
                preserved.push(current.item.sandbox.clone());
                preserved_audits.push((
                    current.item.tenant.clone(),
                    current.item.sandbox.clone(),
                    current.item.observed,
                    current.item.runtime_generation,
                    current.item.fence_token,
                ));
                continue;
            }
            let compute = sb_g.compute(key.clone(), |entry| match entry {
                Some((_, current))
                    if current.item.assigned_node.as_deref() == Some(node.0.as_str())
                        && !matches!(
                            current.item.observed,
                            SandboxStateWire::Stopped | SandboxStateWire::Failed
                        ) =>
                {
                    let mut updated = current.item.clone();
                    updated.observed = SandboxStateWire::Failed;
                    updated.desired = DesiredState::Stopped;
                    updated.assigned_node = None;
                    updated.runtime_generation = updated.runtime_generation.saturating_add(1);
                    updated.fence_token = updated.fence_token.saturating_add(1);
                    updated.revision = updated.revision.saturating_add(1);
                    Operation::Insert(Arc::new(Ordered {
                        order: current.order,
                        item: updated,
                    }))
                }
                _ => Operation::Abort(()),
            });
            if let Compute::Updated { new, .. } = compute {
                self.inner.sync_autopause_index(&key, &new.1.item);
                batch.put_sandbox(&key, new.1.as_ref())?;
                affected.insert((key.tenant.clone(), key.sandbox.as_str().to_owned()));
                metering_transitions.push((
                    new.1.item.tenant.clone(),
                    new.1.item.sandbox.clone(),
                    new.1.item.spec.vcpu_count,
                    new.1.item.spec.memory_mib,
                    new.1.item.runtime_generation,
                    new.1.item.fence_token,
                ));
            }
        }
        drop(sb_g);

        for (tenant, sandbox, observed, generation, fence_token) in preserved_audits {
            let audit_seq = self.inner.alloc_seq();
            let audit_order = self.inner.alloc_order();
            let audit = AuditEvent {
                event_id: format!("audit-{audit_seq}"),
                at_unix_ms,
                tenant,
                sandbox,
                action: "node.reattached".into(),
                actor: "control-plane".into(),
                operation_id: None,
                details: json!({
                    "node_id": node.0,
                    "observed": observed,
                    "generation": generation,
                    "fence_token": fence_token,
                }),
            };
            batch.put_audit_event(audit_order, &audit)?;
            self.inner.cache_audit_event(audit_order, audit);
        }

        if !affected.is_empty() {
            let mut matching_ops: Vec<(u64, String)> = self
                .inner
                .operations
                .pin()
                .values()
                .filter(|entry| {
                    matches!(
                        entry.item.phase,
                        OperationPhase::Pending | OperationPhase::Running
                    ) && affected.contains(&(entry.item.tenant.clone(), entry.item.sandbox.clone()))
                })
                .map(|entry| (entry.order, entry.item.id.clone()))
                .collect();
            matching_ops.sort_by_key(|(order, _)| *order);

            let op_g = self.inner.operations.pin();
            for (_, op_id) in matching_ops {
                let compute = op_g.compute(op_id.clone(), |entry| match entry {
                    Some((_, current))
                        if matches!(
                            current.item.phase,
                            OperationPhase::Pending | OperationPhase::Running
                        ) =>
                    {
                        let mut updated = current.item.clone();
                        updated.phase = OperationPhase::Failed;
                        updated.error = Some("node agent restarted before runtime reattach".into());
                        updated.terminal_at_unix_ms = Some(at_unix_ms);
                        Operation::Insert(Arc::new(Ordered {
                            order: current.order,
                            item: updated,
                        }))
                    }
                    _ => Operation::Abort(()),
                });
                if let Compute::Updated { new, .. } = compute {
                    self.inner.sync_running_op_index(&new.1.item);
                    batch.put_operation(&op_id, new.1.as_ref())?;
                    let audit_seq = self.inner.alloc_seq();
                    let audit_order = self.inner.alloc_order();
                    let audit = make_op_transitioned_audit_at(audit_seq, &new.1.item, at_unix_ms);
                    batch.put_audit_event(audit_order, &audit)?;
                    self.inner.cache_audit_event(audit_order, audit);
                }
            }
            for (tenant, sandbox, vcpu_count, memory_mib, generation, fence_token) in
                metering_transitions
            {
                let audit_seq = self.inner.alloc_seq();
                let audit_order = self.inner.alloc_order();
                let audit = make_metering_state_transition_audit(
                    audit_seq,
                    &tenant,
                    &sandbox,
                    None,
                    SandboxStateWire::Failed,
                    vcpu_count,
                    memory_mib,
                    generation,
                    fence_token,
                    at_unix_ms,
                );
                batch.put_audit_event(audit_order, &audit)?;
                self.inner.cache_audit_event(audit_order, audit);
            }
        }

        let failed_templates = self.fail_building_templates_for_node_in_batch(
            node.0.as_str(),
            "builder node restarted before template build completed",
            at_unix_ms,
            &mut batch,
        )?;

        let failed_closed_count = affected.len() as u64;
        if failed_closed_count > 0 {
            let nodes_g = self.inner.nodes.pin();
            if let Some(existing_node) = nodes_g.get(&node.0) {
                let mut updated_node = existing_node.item.clone();
                updated_node.unexpected_restart_count = updated_node
                    .unexpected_restart_count
                    .saturating_add(failed_closed_count);
                updated_node.last_unexpected_restart_unix_ms = Some(at_unix_ms);
                let updated_arc = Arc::new(Ordered {
                    order: existing_node.order,
                    item: updated_node,
                });
                batch.put_node(&node.0, updated_arc.as_ref())?;
                nodes_g.insert(node.0.clone(), updated_arc);
            }
        }

        let _ = self.inner.bump_store_revision();
        self.inner.commit_batch(batch)?;
        if !failed_templates.is_empty() {
            let tmpl_g = self.inner.templates.pin();
            for (tkey, tmpl) in failed_templates {
                tmpl_g.insert(tkey, tmpl);
            }
        }
        Ok(NodeRestartReconcileReport {
            failed_sandboxes: failed_closed_count,
            preserved_sandboxes: preserved,
        })
    }

    /// Lock-free paginated sandbox listing served directly from `papaya` memory tables.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] when `filter.cursor` is malformed.
    pub fn list_sandboxes_page(
        &self,
        filter: &SandboxListFilter,
    ) -> Result<SandboxListPage, ControlError> {
        let cursor_pair = match filter.cursor.as_deref() {
            Some(raw) => Some(decode_sandbox_cursor(raw).ok_or_else(|| {
                ControlError::InvalidSpec(format!("invalid sandbox list cursor: {raw:?}"))
            })?),
            None => None,
        };
        let limit = filter.effective_limit();
        let mut matched: Vec<PersistedSandbox> = self
            .inner
            .sandboxes
            .pin()
            .values()
            .filter(|entry| sandbox_matches_filter(&entry.item, filter))
            .filter(|entry| {
                cursor_pair.is_none_or(|(ct, cs)| {
                    (entry.item.tenant.as_str(), entry.item.sandbox.as_str()) > (ct, cs)
                })
            })
            .map(|entry| entry.item.clone())
            .collect();
        matched.sort_by(|a, b| {
            a.tenant
                .cmp(&b.tenant)
                .then_with(|| a.sandbox.cmp(&b.sandbox))
        });
        let next_cursor = if matched.len() > limit {
            matched.truncate(limit);
            matched
                .last()
                .map(|sb| encode_sandbox_cursor(&sb.tenant, &sb.sandbox))
        } else {
            None
        };
        Ok(SandboxListPage {
            sandboxes: matched,
            next_cursor,
        })
    }

    /// Lock-free newest-first paginated operation listing served directly from `papaya` memory tables.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] when `filter.cursor` is malformed.
    pub fn list_operations_page(
        &self,
        filter: &OperationListFilter,
    ) -> Result<OperationListPage, ControlError> {
        let cursor_pair = match filter.cursor.as_deref() {
            Some(raw) => Some(decode_operation_cursor(raw).ok_or_else(|| {
                ControlError::InvalidSpec(format!("invalid operation list cursor: {raw:?}"))
            })?),
            None => None,
        };
        let limit = filter.effective_limit();
        let mut matched: Vec<(u64, PersistedOperation)> = self
            .inner
            .operations
            .pin()
            .values()
            .filter(|entry| operation_matches_filter(&entry.item, filter))
            .filter(|entry| {
                cursor_pair.is_none_or(|(c_order, c_id)| {
                    (entry.order, entry.item.id.as_str()) < (c_order, c_id)
                })
            })
            .map(|entry| (entry.order, entry.item.clone()))
            .collect();
        matched.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.id.cmp(&a.1.id)));
        let next_cursor = if matched.len() > limit {
            matched.truncate(limit);
            matched
                .last()
                .map(|(order, op)| encode_operation_cursor(*order, &op.id))
        } else {
            None
        };
        Ok(OperationListPage {
            operations: matched.into_iter().map(|(_, op)| op).collect(),
            next_cursor,
        })
    }

    /// Lock-free selective Track A reattach reconciliation (ADR-012): preserves
    /// sandboxes matching a verified live `mabox-vm-shim` fence and fails
    /// closed any unverified sandboxes assigned to `node`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when LSM persistence fails.
    #[allow(clippy::too_many_lines)]
    pub fn reconcile_node_reattach(
        &self,
        node: &NodeId,
        reattached: &[crate::ReattachedSandbox],
        at_unix_ms: u64,
    ) -> Result<crate::ReattachReconciliationReport, ControlError> {
        let verified: HashSet<(&str, &str, u64, u64)> = reattached
            .iter()
            .filter(|r| {
                matches!(
                    r.observed,
                    SandboxStateWire::Running | SandboxStateWire::Paused
                )
            })
            .map(|r| {
                (
                    r.tenant.as_str(),
                    r.sandbox.as_str(),
                    r.generation,
                    r.fence_token,
                )
            })
            .collect();

        let mut candidate_keys: Vec<(u64, SandboxKey)> = self
            .inner
            .sandboxes
            .pin()
            .iter()
            .filter(|(_, entry)| {
                entry.item.assigned_node.as_deref() == Some(node.0.as_str())
                    && !matches!(
                        entry.item.observed,
                        SandboxStateWire::Stopped | SandboxStateWire::Failed
                    )
            })
            .map(|(k, entry)| (entry.order, k.clone()))
            .collect();
        candidate_keys.sort_by_key(|(order, _)| *order);

        let mut preserved_count = 0_u64;
        let mut affected = HashSet::new();
        let mut metering_transitions = Vec::new();
        let mut batch = self.inner.new_batch();
        let sb_g = self.inner.sandboxes.pin();
        for (_, key) in candidate_keys {
            let mut was_preserved = false;
            let compute = sb_g.compute(key.clone(), |entry| match entry {
                Some((_, current))
                    if current.item.assigned_node.as_deref() == Some(node.0.as_str())
                        && !matches!(
                            current.item.observed,
                            SandboxStateWire::Stopped | SandboxStateWire::Failed
                        ) =>
                {
                    if verified.contains(&(
                        current.item.tenant.as_str(),
                        current.item.sandbox.as_str(),
                        current.item.runtime_generation,
                        current.item.fence_token,
                    )) {
                        was_preserved = true;
                        return Operation::Abort(());
                    }
                    let mut updated = current.item.clone();
                    updated.observed = SandboxStateWire::Failed;
                    updated.desired = DesiredState::Stopped;
                    updated.assigned_node = None;
                    updated.runtime_generation = updated.runtime_generation.saturating_add(1);
                    updated.fence_token = updated.fence_token.saturating_add(1);
                    updated.revision = updated.revision.saturating_add(1);
                    Operation::Insert(Arc::new(Ordered {
                        order: current.order,
                        item: updated,
                    }))
                }
                _ => Operation::Abort(()),
            });
            if was_preserved {
                preserved_count = preserved_count.saturating_add(1);
            } else if let Compute::Updated { new, .. } = compute {
                self.inner.sync_autopause_index(&key, &new.1.item);
                batch.put_sandbox(&key, new.1.as_ref())?;
                affected.insert((key.tenant.clone(), key.sandbox.as_str().to_owned()));
                metering_transitions.push((
                    new.1.item.tenant.clone(),
                    new.1.item.sandbox.clone(),
                    new.1.item.spec.vcpu_count,
                    new.1.item.spec.memory_mib,
                    new.1.item.runtime_generation,
                    new.1.item.fence_token,
                ));
            }
        }
        drop(sb_g);

        if !affected.is_empty() {
            let mut matching_ops: Vec<(u64, String)> = self
                .inner
                .operations
                .pin()
                .values()
                .filter(|entry| {
                    matches!(
                        entry.item.phase,
                        OperationPhase::Pending | OperationPhase::Running
                    ) && affected.contains(&(entry.item.tenant.clone(), entry.item.sandbox.clone()))
                })
                .map(|entry| (entry.order, entry.item.id.clone()))
                .collect();
            matching_ops.sort_by_key(|(order, _)| *order);

            let op_g = self.inner.operations.pin();
            for (_, op_id) in matching_ops {
                let compute = op_g.compute(op_id.clone(), |entry| match entry {
                    Some((_, current))
                        if matches!(
                            current.item.phase,
                            OperationPhase::Pending | OperationPhase::Running
                        ) =>
                    {
                        let mut updated = current.item.clone();
                        updated.phase = OperationPhase::Failed;
                        updated.error =
                            Some("node restarted without verified shim reattach".to_owned());
                        updated.terminal_at_unix_ms = Some(at_unix_ms);
                        Operation::Insert(Arc::new(Ordered {
                            order: current.order,
                            item: updated,
                        }))
                    }
                    _ => Operation::Abort(()),
                });
                if let Compute::Updated { new, .. } = compute {
                    self.inner.sync_running_op_index(&new.1.item);
                    batch.put_operation(&op_id, new.1.as_ref())?;
                    let audit_seq = self.inner.alloc_seq();
                    let audit_order = self.inner.alloc_order();
                    let audit = make_op_transitioned_audit_at(audit_seq, &new.1.item, at_unix_ms);
                    batch.put_audit_event(audit_order, &audit)?;
                    self.inner.cache_audit_event(audit_order, audit);
                }
            }
            for (tenant, sandbox, vcpu_count, memory_mib, generation, fence_token) in
                metering_transitions
            {
                let audit_seq = self.inner.alloc_seq();
                let audit_order = self.inner.alloc_order();
                let audit = make_metering_state_transition_audit(
                    audit_seq,
                    &tenant,
                    &sandbox,
                    None,
                    SandboxStateWire::Failed,
                    vcpu_count,
                    memory_mib,
                    generation,
                    fence_token,
                    at_unix_ms,
                );
                batch.put_audit_event(audit_order, &audit)?;
                self.inner.cache_audit_event(audit_order, audit);
            }
        }

        let failed_templates = self.fail_building_templates_for_node_in_batch(
            node.0.as_str(),
            "builder node restarted before template build completed",
            at_unix_ms,
            &mut batch,
        )?;

        let failed_closed_count = affected.len() as u64;
        if failed_closed_count > 0 {
            let nodes_g = self.inner.nodes.pin();
            if let Some(existing_node) = nodes_g.get(&node.0) {
                let mut updated_node = existing_node.item.clone();
                updated_node.unexpected_restart_count = updated_node
                    .unexpected_restart_count
                    .saturating_add(failed_closed_count);
                updated_node.last_unexpected_restart_unix_ms = Some(at_unix_ms);
                let updated_arc = Arc::new(Ordered {
                    order: existing_node.order,
                    item: updated_node,
                });
                batch.put_node(&node.0, updated_arc.as_ref())?;
                nodes_g.insert(node.0.clone(), updated_arc);
            }
        }
        if preserved_count > 0 || failed_closed_count > 0 {
            let audit_seq = self.inner.alloc_seq();
            let audit_order = self.inner.alloc_order();
            let audit = AuditEvent {
                event_id: format!("audit-{audit_seq}"),
                at_unix_ms,
                tenant: "_system".to_owned(),
                sandbox: node.as_str().to_owned(),
                action: "node.reattach_reconciled".to_owned(),
                actor: node.as_str().to_owned(),
                operation_id: None,
                details: serde_json::json!({
                    "node_id": node.as_str(),
                    "preserved_count": preserved_count,
                    "failed_closed_count": failed_closed_count,
                }),
            };
            batch.put_audit_event(audit_order, &audit)?;
            self.inner.cache_audit_event(audit_order, audit);
        }
        if preserved_count > 0 || failed_closed_count > 0 || !failed_templates.is_empty() {
            let _ = self.inner.bump_store_revision();
            self.inner.commit_batch(batch)?;
            if !failed_templates.is_empty() {
                let tmpl_g = self.inner.templates.pin();
                for (tkey, tmpl) in failed_templates {
                    tmpl_g.insert(tkey, tmpl);
                }
            }
        }

        Ok(crate::ReattachReconciliationReport {
            preserved_count,
            failed_closed_count,
        })
    }

    /// Lock-free `execute_defrag_step`: advances pending fenced defragmentation restores
    /// and initiates pauses for newly planned low-utilization node migrations.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when metadata cannot be read or committed.
    #[allow(clippy::too_many_lines)]
    pub fn execute_defrag_step(
        &self,
        config: &DefragConfig,
        dry_run: bool,
    ) -> Result<DefragExecutionReport, ControlError> {
        let mut restored_operations = Vec::new();
        let mut paused_operations = Vec::new();
        let audit_at = if config.now_unix_ms > 0 {
            config.now_unix_ms
        } else {
            unix_now_ms()
        };

        if !dry_run {
            let state = self.load_state()?;
            for pending in state.pending_defrag_restores()? {
                if restored_operations.len() >= config.max_migrations {
                    break;
                }
                match self.restore(
                    &pending.key,
                    &pending.target_node,
                    pending.expected_revision,
                    &pending.idempotency_key,
                ) {
                    Ok(cmd) => restored_operations.push(cmd.operation_id),
                    Err(
                        ControlError::RevisionConflict { .. }
                        | ControlError::MissingCheckpoint(_)
                        | ControlError::NodeNotFound(_)
                        | ControlError::InvalidNodeState(_),
                    ) => {}
                    Err(error) => return Err(error),
                }
            }
        }

        let plan_state = self.load_state()?;
        let remaining_budget = if dry_run {
            config.max_migrations
        } else {
            config
                .max_migrations
                .saturating_sub(restored_operations.len())
        };
        let plan_cfg = DefragConfig {
            max_migrations: remaining_budget,
            ..*config
        };
        let planned = plan_state.plan_defrag(&plan_cfg);

        if !dry_run {
            for plan in &planned {
                let key = SandboxKey::new(
                    plan.tenant.clone(),
                    mabox_core::SandboxId::new(plan.sandbox.clone())
                        .map_err(|error| ControlError::InvalidIdentity(error.to_string()))?,
                )?;
                let idem = IdempotencyKey::new(format!(
                    "defrag-pause-{}-g{}-r{}",
                    plan.sandbox, plan.current_generation, plan.current_revision
                ))?;
                let checkpoint_id =
                    format!("defrag-g{}-{}", plan.current_generation, plan.target_node);
                match self.request_node_command(
                    &key,
                    plan.current_revision,
                    &idem,
                    OperationKind::Snapshot,
                    DesiredState::Paused,
                    &NodeCommandKind::Snapshot {
                        checkpoint_id: checkpoint_id.clone(),
                    },
                ) {
                    Ok(op) => {
                        let op_id = op.operation_id.clone();
                        if !op.replayed {
                            self.record_audit(
                                &plan.tenant,
                                &plan.sandbox,
                                DEFRAG_MIGRATION_PLANNED_ACTION,
                                "control-plane",
                                audit_at,
                                Some(op_id.as_str()),
                                &json!({
                                    "source_node": plan.source_node,
                                    "target_node": plan.target_node,
                                    "source_generation": plan.current_generation,
                                    "fence_token": plan.current_fence_token,
                                    "checkpoint_id": checkpoint_id,
                                    "transport": plan.transport.as_str(),
                                    "eager_handoff": false,
                                }),
                            )?;
                        }
                        paused_operations.push(op_id);
                    }
                    Err(
                        ControlError::RevisionConflict { .. } | ControlError::InvalidNodeState(_),
                    ) => {}
                    Err(error) => return Err(error),
                }
            }
        }

        let drained_nodes = self.load_state()?.drained_node_ids();
        Ok(DefragExecutionReport {
            planned,
            paused_operations,
            restored_operations,
            drained_nodes,
        })
    }

    /// Lock-free two-phase smooth rebalance evacuation step.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when metadata cannot be read or committed.
    #[allow(clippy::too_many_lines)]
    pub fn execute_rebalance_step(
        &self,
        config: &RebalanceConfig,
        dry_run: bool,
    ) -> Result<RebalanceExecutionReport, ControlError> {
        let mut restored_operations = Vec::new();
        let mut paused_operations = Vec::new();
        let mut parked_operations = Vec::new();
        let audit_at = if config.now_unix_ms > 0 {
            config.now_unix_ms
        } else {
            unix_now_ms()
        };

        if !dry_run {
            let state = self.load_state()?;
            for pending in state.pending_defrag_restores()? {
                if restored_operations.len() >= config.max_migrations {
                    break;
                }
                match self.restore(
                    &pending.key,
                    &pending.target_node,
                    pending.expected_revision,
                    &pending.idempotency_key,
                ) {
                    Ok(cmd) => restored_operations.push(cmd.operation_id),
                    Err(
                        ControlError::RevisionConflict { .. }
                        | ControlError::MissingCheckpoint(_)
                        | ControlError::NodeNotFound(_)
                        | ControlError::InvalidNodeState(_),
                    ) => {}
                    Err(error) => return Err(error),
                }
            }
        }

        let plan_state = self.load_state()?;
        let remaining_budget = if dry_run {
            config.max_migrations
        } else {
            config
                .max_migrations
                .saturating_sub(restored_operations.len())
        };
        let plan_cfg = RebalanceConfig {
            max_migrations: remaining_budget,
            ..*config
        };
        let planned = plan_state.plan_rebalance(&plan_cfg);

        if !dry_run {
            for entry in &planned {
                let plan = &entry.migration;
                let key = SandboxKey::new(
                    plan.tenant.clone(),
                    mabox_core::SandboxId::new(plan.sandbox.clone())
                        .map_err(|error| ControlError::InvalidIdentity(error.to_string()))?,
                )?;
                let idem = IdempotencyKey::new(format!(
                    "rebalance-pause-{}-g{}-r{}",
                    plan.sandbox, plan.current_generation, plan.current_revision
                ))?;
                let checkpoint_id = match entry.action {
                    RebalanceAction::Migrate => format!(
                        "rebalance-{}-g{}-{}",
                        entry.reason.as_str(),
                        plan.current_generation,
                        plan.target_node
                    ),
                    RebalanceAction::ParkInObjectStore => format!(
                        "preempt-park-g{}-r{}",
                        plan.current_generation, plan.current_revision
                    ),
                };
                match self.request_node_command(
                    &key,
                    plan.current_revision,
                    &idem,
                    OperationKind::Snapshot,
                    DesiredState::Paused,
                    &NodeCommandKind::Snapshot {
                        checkpoint_id: checkpoint_id.clone(),
                    },
                ) {
                    Ok(op) => {
                        let op_id = op.operation_id.clone();
                        if !op.replayed {
                            let audit_action = match entry.action {
                                RebalanceAction::Migrate => DEFRAG_MIGRATION_PLANNED_ACTION,
                                RebalanceAction::ParkInObjectStore => PREEMPTION_PARKED_ACTION,
                            };
                            self.record_audit(
                                &plan.tenant,
                                &plan.sandbox,
                                audit_action,
                                "control-plane",
                                audit_at,
                                Some(op_id.as_str()),
                                &json!({
                                    "source_node": plan.source_node,
                                    "target_node": plan.target_node,
                                    "source_generation": plan.current_generation,
                                    "fence_token": plan.current_fence_token,
                                    "checkpoint_id": checkpoint_id,
                                    "reason": entry.reason.as_str(),
                                    "action": entry.action,
                                    "transport": plan.transport.as_str(),
                                    "eager_handoff": matches!(
                                        entry.reason,
                                        crate::RebalanceReason::Draining
                                            | crate::RebalanceReason::Preempting
                                    ),
                                }),
                            )?;
                        }
                        match entry.action {
                            RebalanceAction::Migrate => paused_operations.push(op_id),
                            RebalanceAction::ParkInObjectStore => parked_operations.push(op_id),
                        }
                    }
                    Err(
                        ControlError::RevisionConflict { .. } | ControlError::InvalidNodeState(_),
                    ) => {}
                    Err(error) => return Err(error),
                }
            }
        }

        let final_caps = self.load_state()?.node_capacities();
        let mut overcommitted_nodes: Vec<String> = final_caps
            .iter()
            .filter(|node| node.overcommitted)
            .map(|node| node.id.clone())
            .collect();
        overcommitted_nodes.sort();
        let mut preempting_nodes: Vec<String> = final_caps
            .iter()
            .filter(|node| node.preempting)
            .map(|node| node.id.clone())
            .collect();
        preempting_nodes.sort();
        let mut draining_nodes: Vec<String> = final_caps
            .iter()
            .filter(|node| node.lifecycle_state == crate::NodeLifecycleState::Draining)
            .map(|node| node.id.clone())
            .collect();
        draining_nodes.sort();
        let mut drained_nodes: Vec<String> = final_caps
            .iter()
            .filter(|node| node.lifecycle_state == crate::NodeLifecycleState::Drained)
            .map(|node| node.id.clone())
            .collect();
        drained_nodes.sort();

        Ok(RebalanceExecutionReport {
            planned,
            paused_operations,
            parked_operations,
            restored_operations,
            overcommitted_nodes,
            preempting_nodes,
            draining_nodes,
            drained_nodes,
        })
    }

    /// Marks an unassigned `Creating` sandbox as durably queued for automatic
    /// placement once worker capacity arrives.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when the sandbox does not exist, its revision
    /// conflicts, or persistence fails.
    pub fn queue_pending_assignment(
        &self,
        key: &SandboxKey,
        expected_revision: u64,
    ) -> Result<u64, ControlError> {
        let sb_g = self.inner.sandboxes.pin();
        let compute = sb_g.compute(key.clone(), |entry| match entry {
            None => Operation::Abort(ControlError::NotFound(key.clone())),
            Some((_, current)) => {
                if current.item.revision != expected_revision {
                    return Operation::Abort(ControlError::RevisionConflict {
                        expected: expected_revision,
                        actual: current.item.revision,
                    });
                }
                if current.item.observed != SandboxStateWire::Creating
                    || current.item.assigned_node.is_some()
                {
                    return Operation::Abort(ControlError::InvalidNodeState(format!(
                        "sandbox {} is not unassigned in Creating state ({:?})",
                        current.item.sandbox, current.item.observed
                    )));
                }
                let mut updated = current.item.clone();
                updated.pending_assignment = true;
                Operation::Insert(Arc::new(Ordered {
                    order: current.order,
                    item: updated,
                }))
            }
        });
        let (old_arc, new_arc) = match compute {
            Compute::Updated { old, new } => (Arc::clone(old.1), Arc::clone(new.1)),
            Compute::Aborted(error) => return Err(error),
            Compute::Inserted(_, _) | Compute::Removed(_, _) => {
                return Err(ControlError::NotFound(key.clone()));
            }
        };
        drop(sb_g);

        let rev = new_arc.item.revision;
        let _ = self.inner.bump_store_revision();
        let mut batch = self.inner.new_batch();
        batch.put_sandbox(key, new_arc.as_ref())?;
        if let Err(error) = self.inner.commit_batch(batch) {
            self.revert_sandbox(key, &new_arc, &old_arc);
            return Err(ControlError::Store(error));
        }
        Ok(rev)
    }

    /// Auto-claims durably queued unassigned `Creating` sandboxes onto available
    /// worker nodes using `strategy`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when metadata cannot be read or committed.
    pub fn claim_pending_assignments(
        &self,
        strategy: SchedulerStrategy,
        now_unix_ms: u64,
        max_heartbeat_age_ms: u64,
    ) -> Result<Vec<(NodeId, NodeCommand)>, ControlError> {
        // Lock-free papaya short-circuit: avoid full `load_state()` on worker
        // heartbeats when no sandboxes are queued for placement.
        {
            let sb_guard = self.inner.sandboxes.pin();
            let has_pending = sb_guard.values().any(|sb| {
                sb.item.pending_assignment
                    && sb.item.observed == SandboxStateWire::Creating
                    && sb.item.desired == DesiredState::Running
                    && sb.item.assigned_node.is_none()
            });
            if !has_pending {
                return Ok(Vec::new());
            }
        }

        let mut state = self.load_state()?;
        let mut pending_indices: Vec<usize> = state
            .sandboxes
            .iter()
            .enumerate()
            .filter_map(|(idx, sb)| {
                (sb.pending_assignment
                    && sb.observed == SandboxStateWire::Creating
                    && sb.desired == DesiredState::Running
                    && sb.assigned_node.is_none())
                .then_some(idx)
            })
            .collect();
        if pending_indices.is_empty() {
            return Ok(Vec::new());
        }
        pending_indices.sort_by(|&left, &right| {
            state.sandboxes[left]
                .tenant
                .cmp(&state.sandboxes[right].tenant)
                .then_with(|| {
                    state.sandboxes[left]
                        .sandbox
                        .cmp(&state.sandboxes[right].sandbox)
                })
        });

        let mut capacities = state.node_capacities();
        let mut assigned = Vec::with_capacity(pending_indices.len());
        for idx in pending_indices {
            let preferred_artifacts =
                crate::sandbox_preferred_artifacts(&state.sandboxes[idx], None, None);
            let Ok(Some(target)) = state.select_node_for_sandbox_from_capacities(
                &capacities,
                &state.sandboxes[idx],
                None,
                now_unix_ms,
                max_heartbeat_age_ms,
                strategy,
                &preferred_artifacts,
                None,
            ) else {
                continue;
            };
            let tenant = state.sandboxes[idx].tenant.clone();
            let sandbox_name = state.sandboxes[idx].sandbox.clone();
            let revision = state.sandboxes[idx].revision;
            let key = SandboxKey::new(
                tenant,
                mabox_core::SandboxId::new(sandbox_name.clone())
                    .map_err(|error| ControlError::InvalidIdentity(error.to_string()))?,
            )?;
            let node_id = NodeId::new(target.id.clone())?;
            let idem = IdempotencyKey::new(format!("auto-claim-{sandbox_name}-r{revision}"))?;
            match self.assign_node(&key, &node_id, revision, &idem) {
                Ok(cmd) => {
                    state.sandboxes[idx].assigned_node = Some(target.id.clone());
                    state.sandboxes[idx].pending_assignment = false;
                    state.sandboxes[idx].revision = state.sandboxes[idx].revision.saturating_add(1);
                    if let Some(cap) = capacities.iter_mut().find(|n| n.id == target.id) {
                        cap.record_active_sandbox_allocation(&state.sandboxes[idx]);
                    }
                    assigned.push((node_id, cmd));
                }
                Err(ControlError::RevisionConflict { .. } | ControlError::InvalidNodeState(_)) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(assigned)
    }

    /// Lock-free atomic CAS lease acquisition via `papaya::HashMap::compute`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when LSM persistence fails.
    pub fn try_acquire_autoscaler_lease(
        &self,
        holder: &str,
        now_unix_ms: u64,
        lease_ttl_ms: u64,
    ) -> Result<Option<std::collections::BTreeMap<String, u64>>, ControlError> {
        let expires_at =
            mabox_core::fsm::rollout::compute_autoscaler_lease_expiry(now_unix_ms, lease_ttl_ms);
        let guard = self.inner.autoscaler_state.pin();
        let outcome = guard.compute(0, |existing| {
            let current = existing.map(|(_, value)| value.as_ref());
            let can_acquire = current.is_none_or(|state| {
                mabox_core::fsm::rollout::can_acquire_autoscaler_lease(
                    &state.lease_holder,
                    state.lease_expires_at_unix_ms,
                    holder,
                    now_unix_ms,
                )
            });
            if !can_acquire {
                return Operation::Abort(());
            }
            let idle_since_ms = current.map_or_default(|state| state.idle_since_ms.clone());
            Operation::Insert(Arc::new(crate::autoscaler::PersistedAutoscalerState {
                lease_holder: holder.to_owned(),
                lease_expires_at_unix_ms: expires_at,
                idle_since_ms,
            }))
        });
        let (Compute::Inserted(_, updated)
        | Compute::Updated {
            new: (_, updated), ..
        }) = outcome
        else {
            return Ok(None);
        };
        let mut batch = self.inner.new_batch();
        batch.put_autoscaler_state(updated.as_ref())?;
        self.inner.commit_batch(batch)?;
        Ok(Some(updated.idle_since_ms.clone()))
    }

    /// Lock-free conditional CAS commit of updated autoscaler idle timestamps and
    /// optional lease release.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when LSM persistence fails.
    pub fn commit_autoscaler_state(
        &self,
        holder: &str,
        idle_since_ms: &std::collections::BTreeMap<String, u64>,
        release_lease: bool,
    ) -> Result<(), ControlError> {
        let guard = self.inner.autoscaler_state.pin();
        let outcome = guard.compute(0, |existing| {
            let Some((_, current)) = existing else {
                return Operation::Abort(());
            };
            if !mabox_core::fsm::rollout::can_commit_autoscaler_state(
                &current.lease_holder,
                current.lease_expires_at_unix_ms,
                holder,
                release_lease,
            ) {
                return Operation::Abort(());
            }
            Operation::Insert(Arc::new(crate::autoscaler::PersistedAutoscalerState {
                lease_holder: if release_lease {
                    String::new()
                } else {
                    current.lease_holder.clone()
                },
                lease_expires_at_unix_ms: if release_lease {
                    0
                } else {
                    current.lease_expires_at_unix_ms
                },
                idle_since_ms: idle_since_ms.clone(),
            }))
        });
        if let Compute::Updated {
            old: (_, prev),
            new: (_, updated),
        } = outcome
        {
            let prev_arc = Arc::clone(prev);
            let updated_arc = Arc::clone(updated);
            drop(guard);
            let mut batch = self.inner.new_batch();
            let persist_result = (|| -> Result<(), StoreError> {
                batch.put_autoscaler_state(updated_arc.as_ref())?;
                self.inner.commit_batch(batch)
            })();
            if let Err(err) = persist_result {
                let _ = self.inner.autoscaler_state.pin().compute(0, |entry| {
                    if entry.is_some_and(|(_, cur)| Arc::ptr_eq(cur, &updated_arc)) {
                        Operation::Insert(Arc::clone(&prev_arc))
                    } else {
                        Operation::Abort(())
                    }
                });
                return Err(ControlError::Store(err));
            }
        }
        Ok(())
    }

    /// Looks up a persisted sandbox by globally unique `sandbox_id` for ingress routing.
    #[must_use]
    pub fn find_sandbox_by_id(&self, sandbox_id: &str) -> Option<PersistedSandbox> {
        let key = self.inner.sandbox_ids.pin().get(sandbox_id)?.clone();
        self.inner
            .sandboxes
            .pin()
            .get(&key)
            .map(|entry| entry.item.clone())
    }

    /// Lock-free `reconcile_autopause`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when pausing a candidate fails.
    pub fn reconcile_autopause(&self, now_unix_ms: u64) -> Result<Vec<OperationRef>, ControlError> {
        let active_ingress: HashSet<(String, String)> = {
            let node_g = self.inner.nodes.pin();
            node_g
                .iter()
                .filter(|(_, entry)| {
                    now_unix_ms.saturating_sub(entry.item.last_heartbeat_unix_ms) <= 60_000
                })
                .flat_map(|(_, entry)| {
                    let node_id = entry.item.id.clone();
                    entry
                        .item
                        .active_ingress_sandboxes
                        .iter()
                        .map(move |sb_id| (node_id.clone(), sb_id.clone()))
                })
                .collect()
        };
        let in_flight_ops: HashSet<(String, String)> = {
            let op_g = self.inner.operations.pin();
            let sb_g = self.inner.sandboxes.pin();
            op_g.iter()
                .filter(|(_, entry)| {
                    matches!(
                        entry.item.phase,
                        OperationPhase::Pending | OperationPhase::Running
                    )
                })
                .filter(|(_, entry)| {
                    persisted_op_sandbox_key(&entry.item)
                        .ok()
                        .and_then(|sb_key| sb_g.get(&sb_key))
                        .is_some_and(|sb| {
                            sb.item.runtime_generation == entry.item.generation
                                && sb.item.fence_token == entry.item.fence_token
                        })
                })
                .map(|(_, entry)| (entry.item.tenant.clone(), entry.item.sandbox.clone()))
                .collect()
        };
        let candidates = self.autopause_due_records(now_unix_ms)?;
        let mut operations = Vec::new();
        for sandbox in candidates {
            let Some(assigned_node) = sandbox.assigned_node.as_ref() else {
                continue;
            };
            if sandbox.desired != DesiredState::Running
                || active_ingress.contains(&(
                    assigned_node.as_str().to_owned(),
                    sandbox.key.sandbox.as_str().to_owned(),
                ))
                || in_flight_ops.contains(&(
                    sandbox.key.tenant.clone(),
                    sandbox.key.sandbox.as_str().to_owned(),
                ))
            {
                continue;
            }
            let grace_deadline = sandbox
                .last_activity_unix_ms
                .saturating_add(sandbox.policy.autopause.idle_ttl_ms)
                .saturating_add(sandbox.policy.autopause.grace_period_ms);
            if now_unix_ms < grace_deadline {
                continue;
            }
            let checkpoint_id = format!(
                "autopause-{}-{}-r{}",
                sandbox.key.sandbox, sandbox.last_activity_unix_ms, sandbox.revision
            );
            let idempotency_key = IdempotencyKey::new(format!(
                "autopause-{}-{}-r{}",
                sandbox.key.sandbox, sandbox.last_activity_unix_ms, sandbox.revision
            ))?;
            match self.request_node_command(
                &sandbox.key,
                sandbox.revision,
                &idempotency_key,
                OperationKind::Snapshot,
                DesiredState::Paused,
                &NodeCommandKind::Snapshot { checkpoint_id },
            ) {
                Ok(op) => operations.push(op),
                Err(ControlError::RevisionConflict { .. } | ControlError::InvalidNodeState(_)) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(operations)
    }

    /// Lock-free query for active sandboxes whose hard lease deadline has elapsed.
    #[must_use]
    pub fn expired_leases_due_items(&self, now_unix_ms: u64) -> Vec<PersistedSandbox> {
        let mut results: Vec<(u64, PersistedSandbox)> = self
            .inner
            .sandboxes
            .pin()
            .values()
            .filter(|entry| {
                entry.item.desired != DesiredState::Stopped
                    && !matches!(
                        entry.item.observed,
                        SandboxStateWire::Stopped | SandboxStateWire::Failed
                    )
                    && entry.item.lease.is_hard_expired_at(now_unix_ms)
            })
            .map(|entry| (entry.order, entry.item.clone()))
            .collect();
        results.sort_by_key(|(order, _)| *order);
        results.into_iter().map(|(_, sb)| sb).collect()
    }

    /// Lock-free hard-TTL lease query returning public [`SandboxRecord`]s.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] if a stored record fails to decode.
    pub fn expired_leases_due_records(
        &self,
        now_unix_ms: u64,
    ) -> Result<Vec<SandboxRecord>, ControlError> {
        self.expired_leases_due_items(now_unix_ms)
            .iter()
            .map(PersistedSandbox::to_public)
            .collect()
    }

    /// Lock-free hard-TTL lease reclamation.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on persistence failure.
    pub fn reconcile_expired_leases(
        &self,
        now_unix_ms: u64,
    ) -> Result<Vec<OperationRef>, ControlError> {
        let candidates = self.expired_leases_due_records(now_unix_ms)?;
        let mut operations = Vec::new();
        for sandbox in candidates {
            if sandbox.desired == DesiredState::Stopped {
                continue;
            }
            let idempotency_key = IdempotencyKey::new(format!(
                "lease-expire-{}-g{}-f{}",
                sandbox.key.sandbox, sandbox.runtime_generation, sandbox.fence_token
            ))?;
            if sandbox.assigned_node.is_some()
                && matches!(
                    sandbox.observed,
                    mabox_core::SandboxState::Running
                        | mabox_core::SandboxState::Paused
                        | mabox_core::SandboxState::Dormant
                )
            {
                match self.request_node_command(
                    &sandbox.key,
                    sandbox.revision,
                    &idempotency_key,
                    OperationKind::Destroy,
                    DesiredState::Stopped,
                    &NodeCommandKind::Destroy,
                ) {
                    Ok(op) => operations.push(op),
                    Err(
                        ControlError::RevisionConflict { .. } | ControlError::InvalidNodeState(_),
                    ) => {}
                    Err(error) => return Err(error),
                }
            } else if let Some(op) =
                self.expire_unassigned_sandbox(&sandbox.key, sandbox.revision, &idempotency_key)?
            {
                operations.push(op);
            }
        }
        Ok(operations)
    }

    /// Counts non-terminal sandboxes belonging to `tenant` for quota admission.
    #[must_use]
    pub fn active_sandbox_count(&self, tenant: &str) -> u64 {
        self.inner
            .sandboxes
            .pin()
            .values()
            .filter(|entry| {
                entry.item.tenant == tenant
                    && !matches!(
                        entry.item.observed,
                        SandboxStateWire::Stopped | SandboxStateWire::Failed
                    )
            })
            .count() as u64
    }

    #[allow(clippy::too_many_lines)]
    fn expire_unassigned_sandbox(
        &self,
        key: &SandboxKey,
        expected_revision: u64,
        idempotency_key: &IdempotencyKey,
    ) -> Result<Option<OperationRef>, ControlError> {
        let idem_key = (key.tenant.clone(), idempotency_key.0.clone());
        if self.inner.idempotency.pin().get(&idem_key).is_some() {
            return Ok(None);
        }

        let op_seq = self.inner.alloc_seq();
        let order = self.inner.alloc_order();
        let op_id = format!("op-{op_seq}");
        let slot = Arc::new(IdemSlot::pending(order, op_id.clone()));
        if self
            .inner
            .idempotency
            .pin()
            .try_insert(idem_key.clone(), Arc::clone(&slot))
            .is_err()
        {
            return Ok(None);
        }
        let idem_guard = IdemGuard::new(self, &idem_key, &slot);

        let sb_g = self.inner.sandboxes.pin();
        let compute = sb_g.compute(key.clone(), |entry| match entry {
            Some((_, current))
                if current.item.revision == expected_revision
                    && !matches!(
                        current.item.observed,
                        SandboxStateWire::Stopped | SandboxStateWire::Failed
                    ) =>
            {
                let mut updated = current.item.clone();
                updated.desired = DesiredState::Stopped;
                updated.observed = SandboxStateWire::Stopped;
                updated.assigned_node = None;
                updated.fence_token = updated.fence_token.saturating_add(1);
                updated.revision = updated.revision.saturating_add(1);
                Operation::Insert(Arc::new(Ordered {
                    order: current.order,
                    item: updated,
                }))
            }
            _ => Operation::Abort(()),
        });
        let Compute::Updated { old, new } = compute else {
            return Ok(None);
        };
        let prev_arc = Arc::clone(old.1);
        let new_arc = Arc::clone(new.1);
        drop(sb_g);

        let generation = new_arc.item.runtime_generation;
        let fence_token = new_arc.item.fence_token;
        let public_sandbox = match new_arc.item.to_public() {
            Ok(public) => public,
            Err(error) => {
                self.revert_sandbox(key, &new_arc, &prev_arc);
                return Err(error);
            }
        };
        let operation = PersistedOperation {
            id: op_id.clone(),
            kind: OperationKind::Destroy,
            tenant: key.tenant.clone(),
            sandbox: key.sandbox.as_str().to_owned(),
            phase: OperationPhase::Succeeded,
            generation,
            fence_token,
            command: None,
            error: None,
            terminal_at_unix_ms: Some(unix_now_ms()),
            node_id: None,
        };
        let public_operation = match operation.to_public() {
            Ok(public) => public,
            Err(error) => {
                self.revert_sandbox(key, &new_arc, &prev_arc);
                return Err(error);
            }
        };
        let audit_seq = self.inner.alloc_seq();
        let audit = make_op_requested_audit(audit_seq, &operation);
        let ordered_op = Arc::new(Ordered {
            order,
            item: operation,
        });
        let ordered_idem = Ordered {
            order,
            item: PersistedIdempotency {
                tenant: key.tenant.clone(),
                key: idempotency_key.0.clone(),
                operation_id: op_id.clone(),
            },
        };

        // Scan all operations (not only running_ops) so Pending ops like Create
        // are also failed closed on hard lease expiry.
        let mut failed_ops = Vec::new();
        {
            let op_g = self.inner.operations.pin();
            for op in op_g.values() {
                if op.item.tenant == key.tenant
                    && op.item.sandbox == key.sandbox.as_str()
                    && matches!(
                        op.item.phase,
                        OperationPhase::Pending | OperationPhase::Running
                    )
                {
                    let mut failed = op.item.clone();
                    failed.phase = OperationPhase::Failed;
                    failed.error = Some("sandbox hard lease expired".into());
                    failed_ops.push(Arc::new(Ordered {
                        order: op.order,
                        item: failed,
                    }));
                }
            }
        }
        let _ = self.inner.bump_store_revision();
        let mut batch = self.inner.new_batch();
        let persist_result = (|| -> Result<(), StoreError> {
            batch.put_sandbox(key, new_arc.as_ref())?;
            batch.put_operation(&op_id, ordered_op.as_ref())?;
            for failed in &failed_ops {
                batch.put_operation(&failed.item.id, failed.as_ref())?;
            }
            batch.put_idempotency(&ordered_idem)?;
            batch.put_audit_event(order, &audit)?;
            self.inner.commit_batch(batch)
        })();
        if let Err(error) = persist_result {
            self.revert_sandbox(key, &new_arc, &prev_arc);
            return Err(ControlError::Store(error));
        }
        for failed in failed_ops {
            self.inner
                .operations
                .pin()
                .insert(failed.item.id.clone(), Arc::clone(&failed));
            self.inner.sync_running_op_index(&failed.item);
        }

        self.inner.sync_autopause_index(key, &new_arc.item);
        self.inner
            .operations
            .pin()
            .insert(op_id.clone(), Arc::clone(&ordered_op));
        self.inner.sync_running_op_index(&ordered_op.item);
        self.inner.cache_audit_event(order, audit);
        idem_guard.commit();

        Ok(Some(OperationRef {
            operation_id: op_id,
            sandbox: public_sandbox,
            operation: public_operation,
            command: None,
            replayed: false,
        }))
    }

    /// Reclaims up to `max_rows` aged historical operations and audit events
    /// from both in-memory `papaya` indexes and on-disk `fjall` keyspaces.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the prune `WriteBatch` cannot be committed.
    #[allow(clippy::too_many_lines)]
    pub fn prune_history(
        &self,
        audit_before_unix_ms: Option<u64>,
        ops_before_unix_ms: Option<u64>,
        max_rows: usize,
    ) -> Result<PruneStats, StoreError> {
        let limit = max_rows.clamp(1, 50_000);
        let mut stats = PruneStats::default();
        let mut batch = self.inner.new_batch();
        let mut dirty = false;

        if let Some(ops_cutoff) = ops_before_unix_ms {
            let mut latest_audit_by_op: std::collections::HashMap<String, u64> =
                std::collections::HashMap::new();
            for event in self.inner.audit_events.pin().values() {
                if let Some(op_id) = &event.operation_id {
                    latest_audit_by_op
                        .entry(op_id.clone())
                        .and_modify(|ts| *ts = (*ts).max(event.at_unix_ms))
                        .or_insert(event.at_unix_ms);
                }
            }
            let mut aged_ops: Vec<(u64, String)> = self
                .inner
                .operations
                .pin()
                .values()
                .filter(|entry| {
                    let terminal_at = entry
                        .item
                        .terminal_at_unix_ms
                        .or_else(|| latest_audit_by_op.get(&entry.item.id).copied());
                    matches!(
                        entry.item.phase,
                        OperationPhase::Succeeded | OperationPhase::Failed
                    ) && terminal_at.is_some_and(|ts| ts < ops_cutoff)
                })
                .map(|entry| (entry.order, entry.item.id.clone()))
                .collect();
            aged_ops.sort_by_key(|(order, _)| *order);
            aged_ops.truncate(limit);

            if !aged_ops.is_empty() {
                let op_set: HashSet<String> = aged_ops.into_iter().map(|(_, id)| id).collect();
                // Remove idempotency keys BEFORE operations so concurrent retries
                // never observe a committed IdemSlot referencing a pruned operation.
                let idem_g = self.inner.idempotency.pin();
                let aged_idem: Vec<(String, String)> = idem_g
                    .iter()
                    .filter(|(_, slot)| {
                        slot.load_state() == IdemSlotState::Committed
                            && op_set.contains(&slot.op_id)
                    })
                    .map(|(k, _)| k.clone())
                    .collect();
                for (tenant, key) in aged_idem {
                    if idem_g.remove(&(tenant.clone(), key.clone())).is_some() {
                        batch.remove_idempotency(&tenant, &key);
                        stats.idempotency_keys_deleted += 1;
                        dirty = true;
                    }
                }
                let op_g = self.inner.operations.pin();
                let req_g = self.inner.exec_requests.pin();
                let exec_result_g = self.inner.exec_results.pin();
                for op_id in &op_set {
                    if op_g.remove(op_id).is_some() {
                        batch.remove_operation(op_id);
                        stats.operations_deleted += 1;
                        dirty = true;
                    }
                    if req_g.remove(op_id).is_some() {
                        batch.remove_exec_request(op_id);
                        stats.exec_requests_deleted += 1;
                        dirty = true;
                    }
                    if exec_result_g.remove(op_id).is_some() {
                        batch.remove_exec_result(op_id);
                        stats.exec_results_deleted += 1;
                        dirty = true;
                    }
                }
            }
        }

        if let Some(audit_cutoff) = audit_before_unix_ms {
            let aud_g = self.inner.audit_events.pin();
            let mut aged_orders: Vec<u64> = aud_g
                .iter()
                .filter(|(_, event)| event.at_unix_ms < audit_cutoff)
                .map(|(&order, _)| order)
                .collect();
            aged_orders.sort_unstable();
            aged_orders.truncate(limit);
            for order in aged_orders {
                if aud_g.remove(&order).is_some() {
                    batch.remove_audit_event(order);
                    stats.audit_events_deleted += 1;
                    dirty = true;
                }
            }
        }

        if dirty {
            self.inner.commit_batch(batch)?;
        }
        Ok(stats)
    }

    #[allow(clippy::type_complexity)]
    fn fail_building_templates_for_node_in_batch(
        &self,
        node_id: &str,
        reason: &str,
        at_unix_ms: u64,
        batch: &mut PersistenceBatch<'_>,
    ) -> Result<Vec<((String, String), Arc<TemplateRecord>)>, StoreError> {
        let tmpl_g = self.inner.templates.pin();
        let mut updates = Vec::new();
        for (tkey, tmpl) in &tmpl_g {
            let mut next = tmpl.as_ref().clone();
            if fail_active_builds_for_node_on_record(&mut next, node_id, reason, at_unix_ms) {
                batch.put_template(&next)?;
                updates.push((tkey.clone(), Arc::new(next)));
            }
        }
        Ok(updates)
    }

    fn abort_idem(&self, key: &(String, String), slot: &Arc<IdemSlot>, aborted: IdemSlotState) {
        let _ = self
            .inner
            .idempotency
            .pin()
            .remove_if(key, |_, current| Arc::ptr_eq(current, slot));
        slot.state.store(aborted.as_u8(), Ordering::Release);
    }

    fn revert_sandbox(
        &self,
        key: &SandboxKey,
        expected: &Arc<Ordered<PersistedSandbox>>,
        previous: &Arc<Ordered<PersistedSandbox>>,
    ) {
        let _ = self.inner.sandboxes.pin().compute(key.clone(), |entry| {
            if entry.is_some_and(|(_, cur)| Arc::ptr_eq(cur, expected)) {
                Operation::Insert(Arc::clone(previous))
            } else {
                Operation::Abort(())
            }
        });
    }

    fn revert_operation(
        &self,
        op_id: &str,
        expected: &Arc<Ordered<PersistedOperation>>,
        previous: &Arc<Ordered<PersistedOperation>>,
    ) {
        let _ = self
            .inner
            .operations
            .pin()
            .compute(op_id.to_owned(), |entry| {
                if entry.is_some_and(|(_, cur)| Arc::ptr_eq(cur, expected)) {
                    Operation::Insert(Arc::clone(previous))
                } else {
                    Operation::Abort(())
                }
            });
    }

    #[allow(clippy::too_many_lines)]
    fn replace_full_state(
        &self,
        expected_revision: u64,
        state: &ControlState,
        allow_initial_insert: bool,
    ) -> Result<(), StoreError> {
        let current_rev = self.inner.store_revision.load(Ordering::Acquire);
        let initial_empty = allow_initial_insert && current_rev == 0;
        let cas_expected = if initial_empty { 0 } else { expected_revision };
        if self
            .inner
            .store_revision
            .compare_exchange(
                cas_expected,
                state.store_revision,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return Err(StoreError::Conflict);
        }

        let effective_version = if state.version == 0 {
            STATE_VERSION
        } else {
            state.version
        };
        self.inner
            .version
            .store(u64::from(effective_version), Ordering::Release);
        self.inner
            .next_sequence
            .fetch_max(state.next_sequence, Ordering::AcqRel);

        let mut batch = self.inner.new_batch();

        // Clear removed keys from each keyspace/table and rebuild memory tables atomically.
        let mut next_sb_keys = HashSet::with_capacity(state.sandboxes.len());
        let sb_g = self.inner.sandboxes.pin();
        let id_g = self.inner.sandbox_ids.pin();
        let ap_g = self.inner.autopause_candidates.pin();
        for (idx, sb) in state.sandboxes.iter().enumerate() {
            let order = (idx as u64) + 1;
            let key = persisted_sandbox_key(sb)?;
            next_sb_keys.insert(key.clone());
            let ordered = Arc::new(Ordered {
                order,
                item: sb.clone(),
            });
            batch.put_sandbox(&key, ordered.as_ref())?;
            sb_g.insert(key.clone(), ordered);
            id_g.insert(sb.sandbox.clone(), key.clone());
            if sb.policy.autopause.enabled && sb.observed == SandboxStateWire::Running {
                ap_g.insert(key, ());
            } else {
                ap_g.remove(&key);
            }
        }
        let stale_sb_keys: Vec<SandboxKey> = sb_g
            .keys()
            .filter(|k| !next_sb_keys.contains(*k))
            .cloned()
            .collect();
        for stale in stale_sb_keys {
            batch.remove_sandbox(&stale);
            sb_g.remove(&stale);
            id_g.remove(stale.sandbox.as_str());
            ap_g.remove(&stale);
        }

        let mut next_op_ids = HashSet::with_capacity(state.operations.len());
        let op_g = self.inner.operations.pin();
        let run_g = self.inner.running_ops.pin();
        for (idx, op) in state.operations.iter().enumerate() {
            let order = (idx as u64) + 1;
            next_op_ids.insert(op.id.clone());
            let ordered = Arc::new(Ordered {
                order,
                item: op.clone(),
            });
            batch.put_operation(&op.id, ordered.as_ref())?;
            op_g.insert(op.id.clone(), ordered);
            if op.phase == OperationPhase::Running {
                run_g.insert(op.id.clone(), ());
            } else {
                run_g.remove(&op.id);
            }
        }
        let stale_ops: Vec<String> = op_g
            .keys()
            .filter(|id| !next_op_ids.contains(*id))
            .cloned()
            .collect();
        for stale in stale_ops {
            batch.remove_operation(&stale);
            op_g.remove(&stale);
            run_g.remove(&stale);
        }

        let mut next_idem_keys = HashSet::with_capacity(state.idempotency.len());
        let idem_g = self.inner.idempotency.pin();
        for (idx, idem) in state.idempotency.iter().enumerate() {
            let order = (idx as u64) + 1;
            let k = (idem.tenant.clone(), idem.key.clone());
            next_idem_keys.insert(k.clone());
            let ordered = Ordered {
                order,
                item: idem.clone(),
            };
            batch.put_idempotency(&ordered)?;
            idem_g.insert(
                k,
                Arc::new(IdemSlot::committed(order, idem.operation_id.clone())),
            );
        }
        let stale_idem: Vec<(String, String)> = idem_g
            .keys()
            .filter(|k| !next_idem_keys.contains(*k))
            .cloned()
            .collect();
        for (tenant, key) in stale_idem {
            batch.remove_idempotency(&tenant, &key);
            idem_g.remove(&(tenant, key));
        }

        let mut next_node_ids = HashSet::with_capacity(state.nodes.len());
        let node_g = self.inner.nodes.pin();
        for (idx, node) in state.nodes.iter().enumerate() {
            let order = (idx as u64) + 1;
            next_node_ids.insert(node.id.clone());
            let ordered = Arc::new(Ordered {
                order,
                item: node.clone(),
            });
            batch.put_node(&node.id, ordered.as_ref())?;
            node_g.insert(node.id.clone(), ordered);
        }
        let stale_nodes: Vec<String> = node_g
            .keys()
            .filter(|id| !next_node_ids.contains(*id))
            .cloned()
            .collect();
        for stale in stale_nodes {
            batch.remove_node(&stale);
            node_g.remove(&stale);
        }

        let mut next_req_ids = HashSet::with_capacity(state.exec_requests.len());
        let req_g = self.inner.exec_requests.pin();
        for (idx, req) in state.exec_requests.iter().enumerate() {
            let order = (idx as u64) + 1;
            next_req_ids.insert(req.operation_id.clone());
            let ordered = Arc::new(Ordered {
                order,
                item: req.clone(),
            });
            batch.put_exec_request(&req.operation_id, ordered.as_ref())?;
            req_g.insert(req.operation_id.clone(), ordered);
        }
        let stale_reqs: Vec<String> = req_g
            .keys()
            .filter(|id| !next_req_ids.contains(*id))
            .cloned()
            .collect();
        for stale in stale_reqs {
            batch.remove_exec_request(&stale);
            req_g.remove(&stale);
        }

        let mut next_exec_result_ids = HashSet::with_capacity(state.exec_results.len());
        let exec_result_guard = self.inner.exec_results.pin();
        for (idx, res) in state.exec_results.iter().enumerate() {
            let order = (idx as u64) + 1;
            next_exec_result_ids.insert(res.operation_id.clone());
            let ordered = Arc::new(Ordered {
                order,
                item: res.clone(),
            });
            batch.put_exec_result(&res.operation_id, ordered.as_ref())?;
            exec_result_guard.insert(res.operation_id.clone(), ordered);
        }
        let stale_exec_results: Vec<String> = exec_result_guard
            .keys()
            .filter(|id| !next_exec_result_ids.contains(*id))
            .cloned()
            .collect();
        for stale in stale_exec_results {
            batch.remove_exec_result(&stale);
            exec_result_guard.remove(&stale);
        }

        let aud_g = self.inner.audit_events.pin();
        let existing_audit_orders: Vec<u64> = aud_g.keys().copied().collect();
        let mut next_audit_orders = HashSet::with_capacity(state.audit_events.len());
        for (idx, event) in state.audit_events.iter().enumerate() {
            let order = (idx as u64) + 1;
            next_audit_orders.insert(order);
            batch.put_audit_event(order, event)?;
            aud_g.insert(order, Arc::new(event.clone()));
        }
        for stale in existing_audit_orders {
            if !next_audit_orders.contains(&stale) {
                batch.remove_audit_event(stale);
                aud_g.remove(&stale);
            }
        }

        let tmpl_g = self.inner.templates.pin();
        let existing_tmpls: Vec<(String, String)> = tmpl_g.keys().cloned().collect();
        let mut next_tmpls = HashSet::with_capacity(state.templates.len());
        for tmpl in &state.templates {
            let key = (tmpl.tenant.clone(), tmpl.template_id.clone());
            next_tmpls.insert(key.clone());
            batch.put_template(tmpl)?;
            tmpl_g.insert(key, Arc::new(tmpl.clone()));
        }
        for stale in existing_tmpls {
            if !next_tmpls.contains(&stale) {
                batch.remove_template(&stale.0, &stale.1);
                tmpl_g.remove(&stale);
            }
        }

        let cp_g = self.inner.checkpoints.pin();
        let existing_cps: Vec<(String, String, String)> = cp_g.keys().cloned().collect();
        let mut next_cps = HashSet::with_capacity(state.checkpoints.len());
        for cp in &state.checkpoints {
            let key = (
                cp.tenant.clone(),
                cp.sandbox.clone(),
                cp.checkpoint_id.clone(),
            );
            next_cps.insert(key.clone());
            batch.put_checkpoint(cp)?;
            cp_g.insert(key, Arc::new(cp.clone()));
        }
        for stale in existing_cps {
            if !next_cps.contains(&stale) {
                batch.remove_checkpoint(&stale.0, &stale.1, &stale.2);
                cp_g.remove(&stale);
            }
        }

        let key_g = self.inner.api_keys.pin();
        let existing_keys: Vec<String> = key_g.keys().cloned().collect();
        let mut next_keys = HashSet::with_capacity(state.api_keys.len());
        for api_key in &state.api_keys {
            next_keys.insert(api_key.key_id.clone());
            batch.put_api_key(api_key)?;
            key_g.insert(api_key.key_id.clone(), Arc::new(api_key.clone()));
        }
        for stale in existing_keys {
            if !next_keys.contains(&stale) {
                batch.remove_api_key(&stale);
                key_g.remove(&stale);
            }
        }

        batch.put_autoscaler_state(&state.autoscaler)?;
        self.inner
            .autoscaler_state
            .pin()
            .insert(0, Arc::new(state.autoscaler.clone()));

        let releases_g = self.inner.releases.pin();
        let existing_releases: Vec<String> = releases_g.keys().cloned().collect();
        let mut next_releases = HashSet::with_capacity(state.releases.len());
        for rel in &state.releases {
            next_releases.insert(rel.release_id.clone());
            batch.put_release(rel)?;
            releases_g.insert(rel.release_id.clone(), Arc::new(rel.clone()));
        }
        for stale in existing_releases {
            if !next_releases.contains(&stale) {
                batch.remove_release(&stale);
                releases_g.remove(&stale);
            }
        }

        let ro_g = self.inner.rollouts.pin();
        let pool_g = self.inner.active_pool_rollouts.pin();
        let existing_rollouts: Vec<String> = ro_g.keys().cloned().collect();
        let existing_pools: Vec<String> = pool_g.keys().cloned().collect();
        let mut next_rollouts = HashSet::with_capacity(state.rollouts.len());
        let mut next_active_pools = HashSet::new();
        for ro in &state.rollouts {
            next_rollouts.insert(ro.rollout_id.clone());
            batch.put_rollout(ro)?;
            ro_g.insert(ro.rollout_id.clone(), Arc::new(ro.clone()));
            if !ro.status.is_terminal() {
                let norm_pool = normalize_pool_id(&ro.pool).to_owned();
                pool_g.insert(norm_pool.clone(), ro.rollout_id.clone());
                next_active_pools.insert(norm_pool);
            }
        }
        for stale in existing_rollouts {
            if !next_rollouts.contains(&stale) {
                batch.remove_rollout(&stale);
                ro_g.remove(&stale);
            }
        }
        for stale_pool in existing_pools {
            if !next_active_pools.contains(&stale_pool) {
                pool_g.remove(&stale_pool);
            }
        }

        let ex_g = self.inner.exchanges.pin();
        let existing_exchanges: Vec<(String, String)> = ex_g.keys().cloned().collect();
        let mut next_exchanges = HashSet::with_capacity(state.exchanges.len());
        for ex in &state.exchanges {
            let key = (ex.tenant.clone(), ex.exchange_id.clone());
            next_exchanges.insert(key.clone());
            batch.put_exchange(ex)?;
            ex_g.insert(key, Arc::new(ex.clone()));
        }
        for stale in existing_exchanges {
            if !next_exchanges.contains(&stale) {
                batch.remove_exchange(&stale.0, &stale.1);
                ex_g.remove(&stale);
            }
        }

        let net_g = self.inner.private_networks.pin();
        let existing_nets: Vec<(String, String)> = net_g.keys().cloned().collect();
        let mut next_nets = HashSet::with_capacity(state.private_networks.len());
        for net in &state.private_networks {
            let key = (net.tenant.clone(), net.network_id.clone());
            next_nets.insert(key.clone());
            batch.put_private_network(net)?;
            net_g.insert(key, Arc::new(net.clone()));
        }
        for stale in existing_nets {
            if !next_nets.contains(&stale) {
                batch.remove_private_network(&stale.0, &stale.1);
                net_g.remove(&stale);
            }
        }

        let vol_g = self.inner.volumes.pin();
        let existing_vols: Vec<(String, String)> = vol_g.keys().cloned().collect();
        let mut next_vols = HashSet::with_capacity(state.volumes.len());
        for vol in &state.volumes {
            let key = (vol.tenant.clone(), vol.volume_id.clone());
            next_vols.insert(key.clone());
            batch.put_volume(vol)?;
            vol_g.insert(key, Arc::new(vol.clone()));
        }
        for stale in existing_vols {
            if !next_vols.contains(&stale) {
                batch.remove_volume(&stale.0, &stale.1);
                vol_g.remove(&stale);
            }
        }

        let max_len = [
            state.sandboxes.len(),
            state.operations.len(),
            state.idempotency.len(),
            state.nodes.len(),
            state.exec_requests.len(),
            state.exec_results.len(),
            state.audit_events.len(),
        ]
        .into_iter()
        .max()
        .unwrap_or(0) as u64;
        self.inner.order_seq.fetch_max(max_len, Ordering::AcqRel);
        self.inner.commit_batch_with_meta(batch)
    }
    /// Persists or updates a dynamic template record.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on validation or commit failure.
    pub fn upsert_template(&self, record: &TemplateRecord) -> Result<TemplateRecord, ControlError> {
        validate_template_id(&record.template_id)?;
        if let Some(alias) = &record.alias {
            validate_template_id(alias)?;
        }
        record.spec.validate()?;
        let mut normalized = record.clone();
        if normalized.effective_base_template_id().is_some() {
            let tenant_templates = self.list_templates(Some(&normalized.tenant));
            let require_ready = normalized.status == TemplateStatus::Pending;
            if let Some(parent) = resolve_and_validate_incremental_parent(
                &normalized,
                &tenant_templates,
                require_ready,
            )? {
                normalize_template_record_with_parent(&mut normalized, parent);
            }
        }
        let key = (normalized.tenant.clone(), normalized.template_id.clone());
        let mut batch = self.inner.new_batch();
        batch.put_template(&normalized)?;
        self.inner.commit_batch_with_meta(batch)?;
        self.inner
            .templates
            .pin()
            .insert(key, Arc::new(normalized.clone()));
        Ok(normalized)
    }

    /// Wait-free lookup of a template by `(tenant, template_id_or_alias)`.
    #[must_use]
    pub fn get_template(&self, tenant: &str, id_or_alias: &str) -> Option<TemplateRecord> {
        let guard = self.inner.templates.pin();
        if let Some(exact) = guard.get(&(tenant.to_owned(), id_or_alias.to_owned())) {
            return Some(exact.as_ref().clone());
        }
        guard
            .values()
            .find(|t| t.tenant == tenant && t.alias.as_deref() == Some(id_or_alias))
            .map(|t| t.as_ref().clone())
    }

    /// Wait-free listing of durable templates, optionally filtered by `tenant`.
    #[must_use]
    pub fn list_templates(&self, tenant: Option<&str>) -> Vec<TemplateRecord> {
        let mut out: Vec<TemplateRecord> = self
            .inner
            .templates
            .pin()
            .values()
            .filter(|t| tenant.is_none_or(|want| t.tenant == want))
            .map(|t| t.as_ref().clone())
            .collect();
        out.sort_by(|a, b| (&a.tenant, &a.template_id).cmp(&(&b.tenant, &b.template_id)));
        out
    }

    /// Deletes a template by `(tenant, template_id_or_alias)` and returns the
    /// deleted record when present.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on persistence failure.
    pub fn delete_template(
        &self,
        tenant: &str,
        id_or_alias: &str,
    ) -> Result<Option<TemplateRecord>, ControlError> {
        let Some(found) = self.get_template(tenant, id_or_alias) else {
            return Ok(None);
        };
        let tenant_templates = self.list_templates(Some(tenant));
        check_template_delete_safety(tenant, &found.template_id, &tenant_templates)?;
        let key = (found.tenant.clone(), found.template_id.clone());
        let mut batch = self.inner.new_batch();
        batch.remove_template(&found.tenant, &found.template_id);
        self.inner.commit_batch_with_meta(batch)?;
        self.inner.templates.pin().remove(&key);
        Ok(Some(found))
    }

    /// Allocates a two-phase [`TemplateBuildRecord`] atomically via lock-free CAS
    /// without mutating an existing live `Ready` template version (`INV-S23`, ADR-024).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on validation, FSM, or commit failure.
    pub fn create_template_build(
        &self,
        input: &CreateTemplateBuildInput,
        now_unix_ms: u64,
    ) -> Result<(TemplateRecord, TemplateBuildRecord), ControlError> {
        let tenant_templates = self.list_templates(Some(&input.tenant));
        let key = (input.tenant.clone(), input.template_id.clone());
        let guard = self.inner.templates.pin();
        let mut outcome: Result<Option<(TemplateRecord, TemplateBuildRecord)>, ControlError> =
            Ok(None);
        let res = guard.compute(key, |entry| {
            let existing = entry.map(|(_, cur)| cur.as_ref());
            match allocate_template_build_on_record(existing, input, &tenant_templates, now_unix_ms)
            {
                Ok((updated, build)) => {
                    outcome = Ok(Some((updated.clone(), build)));
                    Operation::Insert(Arc::new(updated))
                }
                Err(err) => {
                    outcome = Err(err);
                    Operation::Abort(())
                }
            }
        });
        match (res, outcome) {
            (
                Compute::Inserted(_, updated)
                | Compute::Updated {
                    new: (_, updated), ..
                },
                Ok(Some((_, build))),
            ) => {
                let mut batch = self.inner.new_batch();
                batch.put_template(updated.as_ref())?;
                self.inner.commit_batch_with_meta(batch)?;
                Ok((updated.as_ref().clone(), build))
            }
            (_, Err(err)) => Err(err),
            _ => Err(ControlError::InvalidNodeState(
                "failed to allocate template build".to_owned(),
            )),
        }
    }

    /// Starts (enqueues) a Phase 1 `Waiting`/`Uploading` build via lock-free CAS
    /// (`INV-S23`, ADR-024).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when missing, expired/invalid phase, or commit fails.
    pub fn start_template_build(
        &self,
        tenant: &str,
        template_id: &str,
        build_id: &str,
        now_unix_ms: u64,
    ) -> Result<(TemplateRecord, TemplateBuildRecord), ControlError> {
        let Some(resolved) = self.get_template(tenant, template_id) else {
            return Err(ControlError::InvalidSpec(format!(
                "template {tenant}/{template_id} not found"
            )));
        };
        let tenant_templates = self.list_templates(Some(tenant));
        let key = (resolved.tenant, resolved.template_id);
        let guard = self.inner.templates.pin();
        let mut outcome: Result<Option<TemplateBuildRecord>, ControlError> = Ok(None);
        let res = guard.compute(key, |entry| {
            if let Some((_, current)) = entry {
                let mut next = current.as_ref().clone();
                match start_template_build_on_record(
                    &mut next,
                    build_id,
                    &tenant_templates,
                    now_unix_ms,
                ) {
                    Ok(started) => {
                        outcome = Ok(Some(started));
                        Operation::Insert(Arc::new(next))
                    }
                    Err(err) => {
                        outcome = Err(err);
                        Operation::Abort(())
                    }
                }
            } else {
                outcome = Err(ControlError::InvalidSpec(format!(
                    "template {tenant}/{template_id} not found"
                )));
                Operation::Abort(())
            }
        });
        match (res, outcome) {
            (
                Compute::Updated {
                    new: (_, updated), ..
                },
                Ok(Some(started)),
            ) => {
                let mut batch = self.inner.new_batch();
                batch.put_template(updated.as_ref())?;
                self.inner.commit_batch_with_meta(batch)?;
                Ok((updated.as_ref().clone(), started))
            }
            (_, Err(err)) => Err(err),
            _ => Err(ControlError::InvalidSpec(format!(
                "template {tenant}/{template_id} not found"
            ))),
        }
    }

    /// Explicitly cancels a two-phase build prior to `Publishing` via lock-free CAS
    /// (`INV-S23`, ADR-024).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when missing, `Publishing`/terminal, or commit fails.
    pub fn cancel_template_build(
        &self,
        tenant: &str,
        template_id: &str,
        build_id: &str,
        reason: Option<&str>,
        now_unix_ms: u64,
    ) -> Result<(TemplateRecord, TemplateBuildRecord), ControlError> {
        let Some(resolved) = self.get_template(tenant, template_id) else {
            return Err(ControlError::InvalidSpec(format!(
                "template {tenant}/{template_id} not found"
            )));
        };
        let key = (resolved.tenant, resolved.template_id);
        let guard = self.inner.templates.pin();
        let mut outcome: Result<Option<TemplateBuildRecord>, ControlError> = Ok(None);
        let res = guard.compute(key, |entry| {
            if let Some((_, current)) = entry {
                let mut next = current.as_ref().clone();
                match cancel_template_build_on_record(&mut next, build_id, reason, now_unix_ms) {
                    Ok(cancelled) => {
                        outcome = Ok(Some(cancelled));
                        Operation::Insert(Arc::new(next))
                    }
                    Err(err) => {
                        outcome = Err(err);
                        Operation::Abort(())
                    }
                }
            } else {
                outcome = Err(ControlError::InvalidSpec(format!(
                    "template {tenant}/{template_id} not found"
                )));
                Operation::Abort(())
            }
        });
        match (res, outcome) {
            (
                Compute::Updated {
                    new: (_, updated), ..
                },
                Ok(Some(cancelled)),
            ) => {
                let mut batch = self.inner.new_batch();
                batch.put_template(updated.as_ref())?;
                self.inner.commit_batch_with_meta(batch)?;
                Ok((updated.as_ref().clone(), cancelled))
            }
            (_, Err(err)) => Err(err),
            _ => Err(ControlError::InvalidSpec(format!(
                "template {tenant}/{template_id} not found"
            ))),
        }
    }

    /// Reaps expired `Waiting`/`Uploading` orphan allocations and expired-lease
    /// `Building` jobs across all templates (`INV-L10`, ADR-024).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on persistence failure.
    pub fn reap_expired_template_builds(
        &self,
        now_unix_ms: u64,
    ) -> Result<Vec<TemplateBuildRecord>, ControlError> {
        let guard = self.inner.templates.pin();
        let keys: Vec<(String, String)> = guard
            .iter()
            .filter(|(_, t)| !t.builds.is_empty())
            .map(|(k, _)| k.clone())
            .collect();
        let mut reaped_all = Vec::new();
        let mut batch = self.inner.new_batch();
        let mut dirty = false;
        for key in keys {
            let mut local_reaped = Vec::new();
            let res = guard.compute(key, |entry| match entry {
                Some((_, current)) => {
                    let mut next = current.as_ref().clone();
                    let reaped = reap_expired_template_builds_on_record(&mut next, now_unix_ms);
                    if reaped.is_empty() {
                        Operation::Abort(())
                    } else {
                        local_reaped = reaped;
                        Operation::Insert(Arc::new(next))
                    }
                }
                None => Operation::Abort(()),
            });
            if let Compute::Updated {
                new: (_, updated), ..
            } = res
            {
                batch.put_template(updated.as_ref())?;
                dirty = true;
                reaped_all.extend(local_reaped);
            }
        }
        if dirty {
            self.inner.commit_batch_with_meta(batch)?;
        }
        Ok(reaped_all)
    }

    /// Atomically claims up to `max_claims` `Pending`/`Queued` template builds
    /// in `pool` for builder worker `node_id`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on persistence failure.
    pub fn claim_pending_template_builds(
        &self,
        node_id: &str,
        pool: &str,
        max_claims: usize,
        now_unix_ms: u64,
    ) -> Result<Vec<NodeTemplateBuildDispatch>, ControlError> {
        if max_claims == 0 {
            return Ok(Vec::new());
        }
        let target_pool = normalize_pool_id(pool);
        let guard = self.inner.templates.pin();
        let candidate_keys: Vec<(String, String)> = guard
            .iter()
            .filter(|(_, t)| t.has_queued_build_for_pool(target_pool))
            .map(|(k, _)| k.clone())
            .collect();
        let mut claimed = Vec::new();
        let mut batch = self.inner.new_batch();
        for key in candidate_keys {
            while claimed.len() < max_claims {
                let mut dispatched = None;
                let res = guard.compute(key.clone(), |entry| match entry {
                    Some((_, current)) if current.has_queued_build_for_pool(target_pool) => {
                        let mut next = current.as_ref().clone();
                        if let Some(d) = claim_queued_template_build_on_record(
                            &mut next,
                            node_id,
                            target_pool,
                            now_unix_ms,
                            DEFAULT_BUILD_WORKER_LEASE_MS,
                        ) {
                            dispatched = Some(d);
                            Operation::Insert(Arc::new(next))
                        } else {
                            Operation::Abort(())
                        }
                    }
                    _ => Operation::Abort(()),
                });
                if let (
                    Compute::Updated {
                        new: (_, updated), ..
                    },
                    Some(raw),
                ) = (res, dispatched)
                {
                    batch.put_template(updated.as_ref())?;
                    let parent = raw
                        .base_template_id
                        .as_deref()
                        .and_then(|parent_id| self.get_template(&raw.tenant, parent_id))
                        .map(|parent_rec| ResolvedParentTemplate::from_record(&parent_rec));
                    claimed.push(NodeTemplateBuildDispatch {
                        tenant: raw.tenant,
                        template_id: raw.template_id,
                        version: raw.version,
                        build_id: raw.build_id,
                        build_epoch: raw.build_epoch,
                        spec: raw.spec,
                        parent,
                    });
                } else {
                    break;
                }
            }
            if claimed.len() >= max_claims {
                break;
            }
        }
        if !claimed.is_empty() {
            self.inner.commit_batch_with_meta(batch)?;
        }
        Ok(claimed)
    }

    /// Applies a worker [`TemplateBuildEvent`] using lock-free CAS.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] when the template does not exist,
    /// or [`ControlError::Store`] on persistence failure.
    pub fn apply_template_build_event(
        &self,
        event: &TemplateBuildEvent,
    ) -> Result<TemplateRecord, ControlError> {
        let key = (event.tenant.clone(), event.template_id.clone());
        let guard = self.inner.templates.pin();
        let res = guard.compute(key, |entry| match entry {
            Some((_, current)) => {
                let mut next = current.as_ref().clone();
                apply_template_build_event(&mut next, event);
                Operation::Insert(Arc::new(next))
            }
            None => Operation::Abort(()),
        });
        match res {
            Compute::Updated {
                new: (_, updated), ..
            } => {
                let mut batch = self.inner.new_batch();
                batch.put_template(updated.as_ref())?;
                self.inner.commit_batch_with_meta(batch)?;
                Ok(updated.as_ref().clone())
            }
            _ => Err(ControlError::InvalidSpec(format!(
                "template {}/{} not found",
                event.tenant, event.template_id
            ))),
        }
    }

    /// Persists or updates a durable checkpoint record.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on validation or commit failure.
    pub fn upsert_checkpoint(
        &self,
        record: &CheckpointRecord,
    ) -> Result<CheckpointRecord, ControlError> {
        validate_checkpoint_id(&record.checkpoint_id)?;
        let key = (
            record.tenant.clone(),
            record.sandbox.clone(),
            record.checkpoint_id.clone(),
        );
        let cp_g = self.inner.checkpoints.pin();
        let mut next = record.clone();
        if let Some(prev) = cp_g.get(&key) {
            next.created_unix_ms = prev.created_unix_ms.min(record.created_unix_ms);
        }
        let mut batch = self.inner.new_batch();
        batch.put_checkpoint(&next)?;
        self.inner.commit_batch_with_meta(batch)?;
        cp_g.insert(key, Arc::new(next.clone()));
        Ok(next)
    }

    /// Wait-free lookup of a single checkpoint record.
    #[must_use]
    pub fn get_checkpoint(
        &self,
        tenant: &str,
        sandbox: &str,
        checkpoint_id: &str,
    ) -> Option<CheckpointRecord> {
        self.inner
            .checkpoints
            .pin()
            .get(&(
                tenant.to_owned(),
                sandbox.to_owned(),
                checkpoint_id.to_owned(),
            ))
            .map(|entry| entry.as_ref().clone())
    }

    /// Wait-free listing of tracked checkpoints filtered by optional `tenant`
    /// and `sandbox`, ordered newest-first.
    #[must_use]
    pub fn list_checkpoints(
        &self,
        tenant: Option<&str>,
        sandbox: Option<&str>,
    ) -> Vec<CheckpointRecord> {
        let mut out: Vec<CheckpointRecord> = self
            .inner
            .checkpoints
            .pin()
            .values()
            .filter(|cp| {
                tenant.is_none_or(|t| cp.tenant == t) && sandbox.is_none_or(|s| cp.sandbox == s)
            })
            .map(|cp| cp.as_ref().clone())
            .collect();
        out.sort_by(|a, b| {
            b.created_unix_ms
                .cmp(&a.created_unix_ms)
                .then_with(|| a.checkpoint_id.cmp(&b.checkpoint_id))
        });
        out
    }

    /// Marks a checkpoint `Deleting` after verifying fail-closed pin safety
    /// against active templates, non-`Stopped` sandboxes, and in-flight restore ops.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`], [`ControlError::MissingCheckpoint`],
    /// [`ControlError::InvalidNodeState`] (pinned), or [`ControlError::Store`].
    #[allow(clippy::too_many_lines)]
    pub fn request_delete_checkpoint(
        &self,
        tenant: &str,
        sandbox: &str,
        checkpoint_id: &str,
        now_unix_ms: u64,
    ) -> Result<CheckpointRecord, ControlError> {
        validate_checkpoint_id(checkpoint_id)?;
        // Fail-closed tenant-scoped pin safety checks across templates, sandboxes, and in-flight restores.
        let template_pin = self.inner.templates.pin().values().find_map(|tmpl| {
            if tmpl.status == TemplateStatus::Deleting || tmpl.tenant != tenant {
                return None;
            }
            let pinned_primary = tmpl
                .golden_snapshot
                .as_ref()
                .is_some_and(|g| g.source_sandbox == sandbox && g.checkpoint_id == checkpoint_id);
            let pinned_compat = tmpl
                .golden_snapshots_by_compat
                .values()
                .any(|g| g.source_sandbox == sandbox && g.checkpoint_id == checkpoint_id);
            (pinned_primary || pinned_compat).then(|| tmpl.template_id.clone())
        });
        let active_sandbox_pin = self.inner.sandboxes.pin().values().find_map(|sb| {
            if sb.item.tenant != tenant || sb.item.observed == SandboxStateWire::Stopped {
                return None;
            }
            sb.item
                .checkpoint
                .as_ref()
                .is_some_and(|cp| cp.source_sandbox == sandbox && cp.checkpoint_id == checkpoint_id)
                .then(|| sb.item.sandbox.clone())
        });
        let active_sandbox_template_pin = self.inner.sandboxes.pin().values().find_map(|sb| {
            if sb.item.tenant != tenant || sb.item.observed == SandboxStateWire::Stopped {
                return None;
            }
            sb.item
                .policy
                .template_snapshot
                .as_ref()
                .is_some_and(|g| g.source_sandbox == sandbox && g.checkpoint_id == checkpoint_id)
                .then(|| sb.item.sandbox.clone())
        });
        let in_flight_restore_pin = {
            let ops_g = self.inner.operations.pin();
            ops_g.values().find_map(|op| {
                (op.item.tenant == tenant
                    && matches!(
                        op.item.phase,
                        OperationPhase::Pending | OperationPhase::Running
                    )
                    && matches!(
                        &op.item.command,
                        Some(NodeCommandKind::Restore { checkpoint })
                            if checkpoint.source_sandbox == sandbox
                                && checkpoint.checkpoint_id == checkpoint_id
                    ))
                .then(|| op.item.id.clone())
            })
        };
        match mabox_core::fsm::checkpoint::evaluate_checkpoint_delete_pins(
            template_pin.is_some(),
            active_sandbox_pin.is_some(),
            active_sandbox_template_pin.is_some(),
            in_flight_restore_pin.is_some(),
        ) {
            Ok(()) => {}
            Err(mabox_core::fsm::checkpoint::CheckpointPinKind::Template) => {
                return Err(ControlError::InvalidNodeState(format!(
                    "checkpoint {sandbox}/{checkpoint_id} is pinned by template {}",
                    template_pin.unwrap_or_default()
                )));
            }
            Err(mabox_core::fsm::checkpoint::CheckpointPinKind::ActiveSandbox) => {
                return Err(ControlError::InvalidNodeState(format!(
                    "checkpoint {sandbox}/{checkpoint_id} is pinned by active sandbox {}",
                    active_sandbox_pin.unwrap_or_default()
                )));
            }
            Err(mabox_core::fsm::checkpoint::CheckpointPinKind::ActiveSandboxTemplate) => {
                return Err(ControlError::InvalidNodeState(format!(
                    "checkpoint {sandbox}/{checkpoint_id} is pinned by active sandbox {} template snapshot",
                    active_sandbox_template_pin.unwrap_or_default()
                )));
            }
            Err(mabox_core::fsm::checkpoint::CheckpointPinKind::InFlightRestore) => {
                return Err(ControlError::InvalidNodeState(format!(
                    "checkpoint {sandbox}/{checkpoint_id} is referenced by in-flight restore operation {}",
                    in_flight_restore_pin.unwrap_or_default()
                )));
            }
        }

        let key = (
            tenant.to_owned(),
            sandbox.to_owned(),
            checkpoint_id.to_owned(),
        );
        let cp_g = self.inner.checkpoints.pin();
        let res = cp_g.compute(key, |entry| match entry {
            Some((_, current)) => {
                let mut next = current.as_ref().clone();
                next.status = CheckpointStatus::Deleting;
                next.deleted_unix_ms = Some(now_unix_ms);
                next.error = None;
                Operation::Insert(Arc::new(next))
            }
            None => Operation::Abort(()),
        });
        match res {
            Compute::Updated {
                new: (_, updated), ..
            } => {
                let mut batch = self.inner.new_batch();
                batch.put_checkpoint(updated.as_ref())?;
                self.inner.commit_batch_with_meta(batch)?;
                Ok(updated.as_ref().clone())
            }
            _ => Err(mabox_core::SandboxId::new(sandbox.to_owned())
                .ok()
                .and_then(|sb_id| SandboxKey::new(tenant, sb_id).ok())
                .map_or_else(
                    || {
                        ControlError::InvalidSpec(format!(
                            "checkpoint {tenant}/{sandbox}/{checkpoint_id} not found"
                        ))
                    },
                    ControlError::MissingCheckpoint,
                )),
        }
    }

    /// Returns up to `max_items` pending `Deleting` checkpoints for `pool`.
    #[must_use]
    pub fn pending_checkpoint_deletes(
        &self,
        pool: &str,
        max_items: usize,
    ) -> Vec<NodeCheckpointDeleteDispatch> {
        if max_items == 0 {
            return Vec::new();
        }
        let target_pool = normalize_pool_id(pool);
        self.inner
            .checkpoints
            .pin()
            .values()
            .filter(|cp| {
                cp.status == CheckpointStatus::Deleting
                    && normalize_pool_id(&cp.pool) == target_pool
            })
            .take(max_items)
            .map(|cp| {
                let (target_node_id, local_only) = match &cp.remote_state {
                    CheckpointRemoteState::LocalOnly { owner_node_id } => {
                        (Some(owner_node_id.clone()), true)
                    }
                    _ => (None, false),
                };
                NodeCheckpointDeleteDispatch {
                    tenant: cp.tenant.clone(),
                    source_sandbox: cp.sandbox.clone(),
                    checkpoint_id: cp.checkpoint_id.clone(),
                    pool: cp.pool.clone(),
                    target_node_id,
                    local_only,
                }
            })
            .collect()
    }

    /// Commits a worker [`CheckpointDeleteEvent`]: deletes the record and appends
    /// an audit event when `event.deleted` is true, or stores the error otherwise.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::Store`] on persistence failure.
    pub fn apply_checkpoint_delete_event(
        &self,
        event: &CheckpointDeleteEvent,
    ) -> Result<Option<CheckpointRecord>, ControlError> {
        let key = (
            event.tenant.clone(),
            event.source_sandbox.clone(),
            event.checkpoint_id.clone(),
        );
        let cp_g = self.inner.checkpoints.pin();
        if event.deleted {
            let Some(prev) = cp_g.get(&key).cloned() else {
                return Ok(None);
            };
            if mabox_core::fsm::checkpoint::evaluate_checkpoint_delete_event(
                prev.status.as_fsm_status(),
                true,
            )
            .is_err()
            {
                return Err(ControlError::InvalidNodeState(format!(
                    "cannot finalize delete for checkpoint {}/{}/{} in status {:?}",
                    event.tenant, event.source_sandbox, event.checkpoint_id, prev.status
                )));
            }
            let mut removed = prev.as_ref().clone();
            removed.deleted_unix_ms = Some(event.at_unix_ms);
            removed.error = None;
            let audit_seq = self.inner.alloc_seq();
            let order = self.inner.alloc_order();
            let audit = AuditEvent {
                event_id: format!("audit-{audit_seq}"),
                at_unix_ms: event.at_unix_ms,
                tenant: event.tenant.clone(),
                sandbox: event.source_sandbox.clone(),
                action: "checkpoint.deleted".to_owned(),
                actor: event.node_id.clone(),
                operation_id: None,
                details: json!({
                    "checkpoint_id": event.checkpoint_id,
                    "gc_deleted_blobs": event.gc_deleted_blobs,
                }),
            };
            let mut batch = self.inner.new_batch();
            batch.remove_checkpoint(&event.tenant, &event.source_sandbox, &event.checkpoint_id);
            batch.put_audit_event(order, &audit)?;
            self.inner.commit_batch_with_meta(batch)?;
            cp_g.remove(&key);
            self.inner.cache_audit_event(order, audit);
            Ok(Some(removed))
        } else {
            let res = cp_g.compute(key, |entry| match entry {
                Some((_, current)) => {
                    match mabox_core::fsm::checkpoint::evaluate_checkpoint_delete_event(
                        current.status.as_fsm_status(),
                        false,
                    ) {
                        Ok(
                            mabox_core::fsm::checkpoint::CheckpointDeleteOutcome::KeepDeletingWithError,
                        ) => {
                            let mut next = current.as_ref().clone();
                            next.error.clone_from(&event.error);
                            Operation::Insert(Arc::new(next))
                        }
                        Ok(mabox_core::fsm::checkpoint::CheckpointDeleteOutcome::FinalizeDeleted)
                        | Err(_) => Operation::Abort(Some(current.status)),
                    }
                }
                None => Operation::Abort(None),
            });
            match res {
                Compute::Updated {
                    new: (_, updated), ..
                } => {
                    let mut batch = self.inner.new_batch();
                    batch.put_checkpoint(updated.as_ref())?;
                    self.inner.commit_batch_with_meta(batch)?;
                    Ok(Some(updated.as_ref().clone()))
                }
                Compute::Aborted(Some(status)) => Err(ControlError::InvalidNodeState(format!(
                    "cannot finalize delete for checkpoint {}/{}/{} in status {status:?}",
                    event.tenant, event.source_sandbox, event.checkpoint_id
                ))),
                _ => Ok(None),
            }
        }
    }

    /// Updates (or records) the [`CheckpointRemoteState`] of a checkpoint
    /// (`Uploading` -> `Durable` or `Failed`), preventing out-of-order
    /// `Uploading` reports from regressing a confirmed `Durable` checkpoint.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::Store`] on persistence failure.
    #[allow(clippy::too_many_lines)]
    pub fn apply_checkpoint_durability_event(
        &self,
        event: &CheckpointDurabilityEvent,
    ) -> Result<Option<CheckpointRecord>, ControlError> {
        let cp_g = self.inner.checkpoints.pin();
        let resolved_tenant = if event.tenant.is_empty() {
            let Some((tenant, _, _)) = cp_g.iter().find_map(|(k, _)| {
                (k.1 == event.source_sandbox && k.2 == event.checkpoint_id).then_some(k)
            }) else {
                return Ok(None);
            };
            tenant.clone()
        } else {
            event.tenant.clone()
        };
        let key = (
            resolved_tenant.clone(),
            event.source_sandbox.clone(),
            event.checkpoint_id.clone(),
        );
        let fallback_pool = mabox_core::SandboxId::new(event.source_sandbox.clone())
            .ok()
            .and_then(|sb_id| SandboxKey::new(&resolved_tenant, sb_id).ok())
            .and_then(|sb_key| {
                self.inner
                    .sandboxes
                    .pin()
                    .get(&sb_key)
                    .map(|sb| sb.item.pool_id().to_owned())
            })
            .unwrap_or_else(default_pool_id);
        let mut regressed = false;
        let updated = if let Some(existing) = cp_g.get(&key).cloned() {
            let transition =
                mabox_core::fsm::checkpoint::evaluate_checkpoint_durability_transition(
                    existing.status.as_fsm_status(),
                    existing.durable_unix_ms.is_some(),
                    event.remote_state.as_fsm_kind(),
                )
                .map_err(|_| {
                    ControlError::InvalidNodeState(format!(
                        "cannot update durability for deleting checkpoint {}/{}/{}",
                        existing.tenant, existing.sandbox, existing.checkpoint_id
                    ))
                })?;
            let mut next = existing.as_ref().clone();
            if matches!(
                transition,
                mabox_core::fsm::checkpoint::DurabilityTransition::IgnoreMonotonicRegression
            ) {
                regressed = true;
                next
            } else {
                next.remote_state = event.remote_state.clone();
                match &event.remote_state {
                    CheckpointRemoteState::Durable => {
                        next.durable_unix_ms = Some(event.at_unix_ms);
                        next.error = None;
                    }
                    CheckpointRemoteState::Failed { reason } => {
                        next.error = Some(reason.clone());
                    }
                    CheckpointRemoteState::Uploading { owner_node_id }
                    | CheckpointRemoteState::LocalOnly { owner_node_id } => {
                        if next.node_id.is_none() {
                            next.node_id = Some(owner_node_id.clone());
                        }
                    }
                }
                next
            }
        } else {
            // Never resurrect deleted or unknown checkpoints; only allow upsert
            // during the narrow race where a fast background upload finishes
            // before an in-flight Pause/Snapshot/LiveDiskSnapshot event arrives.
            let inflight_op = self
                .inner
                .operations
                .pin()
                .values()
                .find(|op| {
                    op.item.tenant == resolved_tenant
                        && op.item.sandbox == event.source_sandbox
                        && matches!(
                            op.item.phase,
                            OperationPhase::Pending | OperationPhase::Running
                        )
                        && matches!(
                            op.item.kind,
                            OperationKind::Pause
                                | OperationKind::Snapshot
                                | OperationKind::LiveDiskSnapshot
                        )
                })
                .cloned();
            let already_deleted = self.inner.audit_events.pin().values().any(|audit| {
                audit.tenant == resolved_tenant
                    && audit.sandbox == event.source_sandbox
                    && audit.action == "checkpoint.deleted"
                    && audit
                        .details
                        .get("checkpoint_id")
                        .and_then(serde_json::Value::as_str)
                        == Some(event.checkpoint_id.as_str())
            });
            let Some(inflight_op) = inflight_op else {
                return Ok(None);
            };
            if already_deleted {
                return Ok(None);
            }
            let snapshot_kind = if inflight_op.item.kind == OperationKind::LiveDiskSnapshot {
                CheckpointKind::DiskOnly
            } else {
                CheckpointKind::FullMemoryAndDisk
            };
            let metadata = extract_live_disk_snapshot_metadata(inflight_op.item.command.as_ref());
            CheckpointRecord {
                tenant: resolved_tenant,
                sandbox: event.source_sandbox.clone(),
                checkpoint_id: event.checkpoint_id.clone(),
                status: CheckpointStatus::Active,
                pool: fallback_pool,
                node_id: Some(event.node_id.clone()),
                storage_bytes: None,
                compat_class_id: None,
                gpu_compat: None,
                created_unix_ms: event.at_unix_ms,
                deleted_unix_ms: None,
                error: match &event.remote_state {
                    CheckpointRemoteState::Failed { reason } => Some(reason.clone()),
                    _ => None,
                },
                durable_unix_ms: event.remote_state.is_durable().then_some(event.at_unix_ms),
                remote_state: event.remote_state.clone(),
                snapshot_kind,
                metadata,
                attestation: None,
            }
        };
        if regressed {
            return Ok(Some(updated));
        }
        let mut batch = self.inner.new_batch();
        batch.put_checkpoint(&updated)?;
        let maybe_audit = if matches!(event.remote_state, CheckpointRemoteState::Uploading { .. }) {
            None
        } else {
            let audit_seq = self.inner.alloc_seq();
            let order = self.inner.alloc_order();
            let action = match &event.remote_state {
                CheckpointRemoteState::Durable => "checkpoint.durable",
                CheckpointRemoteState::LocalOnly { .. } => "checkpoint.local_only",
                CheckpointRemoteState::Failed { .. } => "checkpoint.upload_failed",
                CheckpointRemoteState::Uploading { .. } => unreachable!(),
            };
            let audit = AuditEvent {
                event_id: format!("audit-{audit_seq}"),
                at_unix_ms: event.at_unix_ms,
                tenant: updated.tenant.clone(),
                sandbox: event.source_sandbox.clone(),
                action: action.to_owned(),
                actor: event.node_id.clone(),
                operation_id: None,
                details: json!({
                    "checkpoint_id": event.checkpoint_id,
                    "remote_state": event.remote_state,
                }),
            };
            batch.put_audit_event(order, &audit)?;
            Some((order, audit))
        };
        self.inner.commit_batch_with_meta(batch)?;
        cp_g.insert(key, Arc::new(updated.clone()));
        if let Some((order, audit)) = maybe_audit {
            self.inner.cache_audit_event(order, audit);
        }
        Ok(Some(updated))
    }

    /// Creates a new scoped API key record (hash-only) in LSM/SQLite.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on validation, duplicate `key_id`, or store failure.
    pub fn create_api_key(&self, record: &ApiKeyRecord) -> Result<ApiKeyRecord, ControlError> {
        validate_api_key_record(record)?;
        let key_g = self.inner.api_keys.pin();
        let inserted = key_g.compute(record.key_id.clone(), |entry| match entry {
            Some(_) => Operation::Abort(()),
            None => Operation::Insert(Arc::new(record.clone())),
        });
        if !matches!(inserted, Compute::Inserted(_, _)) {
            return Err(ControlError::InvalidNodeState(format!(
                "api key {} already exists",
                record.key_id
            )));
        }
        let seq = self.inner.alloc_seq();
        let order = self.inner.alloc_order();
        let audit = AuditEvent {
            event_id: format!("audit-{seq}"),
            at_unix_ms: record.created_unix_ms,
            tenant: record.tenant.clone(),
            sandbox: record.key_id.clone(),
            action: "api_key.created".to_owned(),
            actor: "control-plane".to_owned(),
            operation_id: None,
            details: json!({
                "key_id": record.key_id,
                "role": record.role.as_str(),
                "tenant": record.tenant,
            }),
        };
        let mut batch = self.inner.new_batch();
        if let Err(err) = (|| -> Result<(), StoreError> {
            batch.put_api_key(record)?;
            batch.put_audit_event(order, &audit)?;
            self.inner.commit_batch_with_meta(batch)
        })() {
            key_g.remove(&record.key_id);
            return Err(ControlError::Store(err));
        }
        self.inner.cache_audit_event(order, audit);
        Ok(record.clone())
    }

    /// Looks up one API key record by `key_id`.
    #[must_use]
    pub fn get_api_key(&self, key_id: &str) -> Option<ApiKeyRecord> {
        self.inner
            .api_keys
            .pin()
            .get(key_id)
            .map(|r| r.as_ref().clone())
    }

    /// Lists API key records, optionally filtered by `tenant`.
    #[must_use]
    pub fn list_api_keys(&self, tenant: Option<&str>) -> Vec<ApiKeyRecord> {
        let mut out: Vec<ApiKeyRecord> = self
            .inner
            .api_keys
            .pin()
            .values()
            .filter(|k| tenant.is_none_or(|t| k.tenant == t))
            .map(|k| k.as_ref().clone())
            .collect();
        out.sort_by(|a, b| {
            b.created_unix_ms
                .cmp(&a.created_unix_ms)
                .then_with(|| a.key_id.cmp(&b.key_id))
        });
        out
    }

    /// Revokes and removes a persisted API key record by `key_id`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on validation or store failure.
    pub fn revoke_api_key(
        &self,
        key_id: &str,
        now_unix_ms: u64,
    ) -> Result<Option<ApiKeyRecord>, ControlError> {
        validate_api_key_id(key_id)?;
        let key_g = self.inner.api_keys.pin();
        let Some(existing) = key_g.get(key_id).cloned() else {
            return Ok(None);
        };
        let mut removed = existing.as_ref().clone();
        removed.revoked = true;
        let seq = self.inner.alloc_seq();
        let order = self.inner.alloc_order();
        let audit = AuditEvent {
            event_id: format!("audit-{seq}"),
            at_unix_ms: now_unix_ms,
            tenant: removed.tenant.clone(),
            sandbox: removed.key_id.clone(),
            action: "api_key.revoked".to_owned(),
            actor: "control-plane".to_owned(),
            operation_id: None,
            details: json!({
                "key_id": removed.key_id,
                "role": removed.role.as_str(),
                "tenant": removed.tenant,
            }),
        };
        let mut batch = self.inner.new_batch();
        batch.remove_api_key(key_id);
        batch.put_audit_event(order, &audit)?;
        self.inner.commit_batch_with_meta(batch)?;
        key_g.remove(key_id);
        self.inner.cache_audit_event(order, audit);
        Ok(Some(removed))
    }

    /// Registers an immutable release manifest (ADR-012).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on validation failure, immutable conflict, or LSM commit error.
    pub fn register_release(
        &self,
        manifest: &crate::ReleaseManifest,
    ) -> Result<crate::ReleaseManifest, ControlError> {
        manifest.validate()?;
        let rel_g = self.inner.releases.pin();
        if let Some(existing) = rel_g.get(&manifest.release_id) {
            if existing.as_ref() == manifest {
                return Ok(existing.as_ref().clone());
            }
            return Err(ControlError::InvalidSpec(format!(
                "release_id {:?} already registered with a different immutable manifest",
                manifest.release_id
            )));
        }
        let audit_seq = self.inner.alloc_seq();
        let audit_order = self.inner.alloc_order();
        let audit = AuditEvent {
            event_id: format!("audit-{audit_seq}"),
            at_unix_ms: manifest.created_unix_ms,
            tenant: "_system".to_owned(),
            sandbox: manifest.release_id.clone(),
            action: "release.registered".to_owned(),
            actor: "control-plane".to_owned(),
            operation_id: None,
            details: serde_json::json!({
                "release_id": manifest.release_id,
                "git_sha": manifest.git_sha,
                "compat_class_id": manifest.runtime_compat.compat_class_id,
            }),
        };
        let mut batch = self.inner.new_batch();
        batch.put_release(manifest)?;
        batch.put_audit_event(audit_order, &audit)?;
        self.inner.commit_batch_with_meta(batch)?;
        rel_g.insert(manifest.release_id.clone(), Arc::new(manifest.clone()));
        self.inner.cache_audit_event(audit_order, audit);
        Ok(manifest.clone())
    }

    /// Looks up one registered release manifest by `release_id`.
    #[must_use]
    pub fn get_release(&self, release_id: &str) -> Option<crate::ReleaseManifest> {
        self.inner
            .releases
            .pin()
            .get(release_id)
            .map(|r| r.as_ref().clone())
    }

    /// Lists all registered release manifests newest first.
    #[must_use]
    pub fn list_releases(&self) -> Vec<crate::ReleaseManifest> {
        let mut out: Vec<crate::ReleaseManifest> = self
            .inner
            .releases
            .pin()
            .values()
            .map(|r| r.as_ref().clone())
            .collect();
        out.sort_by(|a, b| {
            b.created_unix_ms
                .cmp(&a.created_unix_ms)
                .then_with(|| a.release_id.cmp(&b.release_id))
        });
        out
    }

    /// Creates a new native rollout record (ADR-012).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on missing release, duplicate id, active pool rollout, or commit error.
    pub fn create_rollout(
        &self,
        rollout: &crate::RolloutRecord,
    ) -> Result<crate::RolloutRecord, ControlError> {
        if self
            .inner
            .releases
            .pin()
            .get(&rollout.target_release_id)
            .is_none()
        {
            return Err(ControlError::InvalidSpec(format!(
                "target release {:?} is not registered",
                rollout.target_release_id
            )));
        }
        let norm_pool = normalize_pool_id(&rollout.pool).to_owned();
        let ro_g = self.inner.rollouts.pin();
        let pool_g = self.inner.active_pool_rollouts.pin();
        let claimed_pool = rollout.status.as_fsm_status().is_active();
        if claimed_pool
            && pool_g
                .try_insert(norm_pool.clone(), rollout.rollout_id.clone())
                .is_err()
        {
            return Err(ControlError::InvalidSpec(format!(
                "pool {norm_pool:?} already has an active non-terminal rollout"
            )));
        }
        let next_arc = Arc::new(rollout.clone());
        if ro_g
            .try_insert(rollout.rollout_id.clone(), Arc::clone(&next_arc))
            .is_err()
        {
            if claimed_pool {
                let _ = pool_g.remove_if(&norm_pool, |_, cur| cur == &rollout.rollout_id);
            }
            return Err(ControlError::InvalidSpec(format!(
                "rollout_id {:?} already exists",
                rollout.rollout_id
            )));
        }
        let audit_seq = self.inner.alloc_seq();
        let audit_order = self.inner.alloc_order();
        let audit = AuditEvent {
            event_id: format!("audit-{audit_seq}"),
            at_unix_ms: rollout.created_unix_ms,
            tenant: "_system".to_owned(),
            sandbox: rollout.rollout_id.clone(),
            action: "rollout.created".to_owned(),
            actor: "control-plane".to_owned(),
            operation_id: None,
            details: serde_json::json!({
                "rollout_id": rollout.rollout_id,
                "pool": norm_pool,
                "from_release_id": rollout.from_release_id,
                "target_release_id": rollout.target_release_id,
                "effective_strategy": rollout.effective_strategy.as_str(),
            }),
        };
        let mut batch = self.inner.new_batch();
        let persist_result = (|| -> Result<(), StoreError> {
            batch.put_rollout(rollout)?;
            batch.put_audit_event(audit_order, &audit)?;
            self.inner.commit_batch_with_meta(batch)
        })();
        if let Err(err) = persist_result {
            let _ = ro_g.remove_if(&rollout.rollout_id, |_, cur| Arc::ptr_eq(cur, &next_arc));
            if claimed_pool {
                let _ = pool_g.remove_if(&norm_pool, |_, cur| cur == &rollout.rollout_id);
            }
            return Err(ControlError::Store(err));
        }
        self.inner.cache_audit_event(audit_order, audit);
        Ok(rollout.clone())
    }

    /// Looks up one rollout record by `rollout_id`.
    #[must_use]
    pub fn get_rollout(&self, rollout_id: &str) -> Option<crate::RolloutRecord> {
        self.inner
            .rollouts
            .pin()
            .get(rollout_id)
            .map(|r| r.as_ref().clone())
    }

    /// Lists rollout records, optionally filtered by `pool`.
    #[must_use]
    pub fn list_rollouts(&self, pool: Option<&str>) -> Vec<crate::RolloutRecord> {
        let target_pool = pool.map(normalize_pool_id);
        let mut out: Vec<crate::RolloutRecord> = self
            .inner
            .rollouts
            .pin()
            .values()
            .filter(|r| target_pool.is_none_or(|p| normalize_pool_id(&r.pool) == p))
            .map(|r| r.as_ref().clone())
            .collect();
        out.sort_by(|a, b| {
            b.created_unix_ms
                .cmp(&a.created_unix_ms)
                .then_with(|| a.rollout_id.cmp(&b.rollout_id))
        });
        out
    }

    /// Persists an updated rollout record and appends an audit event.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] if the rollout does not exist or commit fails.
    #[allow(clippy::too_many_lines)]
    pub fn update_rollout(
        &self,
        rollout: &crate::RolloutRecord,
    ) -> Result<crate::RolloutRecord, ControlError> {
        let ro_g = self.inner.rollouts.pin();
        let mut abort_err: Option<ControlError> = None;
        let outcome = ro_g.compute(rollout.rollout_id.clone(), |entry| {
            let Some((_, existing)) = entry else {
                abort_err = Some(ControlError::InvalidSpec(format!(
                    "rollout {:?} not found",
                    rollout.rollout_id
                )));
                return Operation::Abort(());
            };
            if existing.status.is_terminal() && rollout.status != existing.status {
                abort_err = Some(ControlError::InvalidSpec(format!(
                    "cannot transition terminal rollout {:?} from {} to {}",
                    rollout.rollout_id,
                    existing.status.as_str(),
                    rollout.status.as_str()
                )));
                return Operation::Abort(());
            }
            Operation::Insert(Arc::new(rollout.clone()))
        });
        if let Some(err) = abort_err {
            return Err(err);
        }
        let Compute::Updated {
            old: (_, prev),
            new: (_, updated),
        } = outcome
        else {
            return Err(ControlError::InvalidSpec(format!(
                "rollout {:?} not found",
                rollout.rollout_id
            )));
        };
        let prev_arc = Arc::clone(prev);
        let updated_arc = Arc::clone(updated);
        let action = if rollout.status == crate::RolloutStatus::RolledBack {
            "rollout.rolled_back"
        } else if rollout.status == crate::RolloutStatus::Succeeded {
            "rollout.succeeded"
        } else {
            "rollout.updated"
        };
        let audit_seq = self.inner.alloc_seq();
        let audit_order = self.inner.alloc_order();
        let audit = AuditEvent {
            event_id: format!("audit-{audit_seq}"),
            at_unix_ms: rollout.updated_unix_ms,
            tenant: "_system".to_owned(),
            sandbox: rollout.rollout_id.clone(),
            action: action.to_owned(),
            actor: "control-plane".to_owned(),
            operation_id: None,
            details: serde_json::json!({
                "rollout_id": rollout.rollout_id,
                "pool": rollout.pool,
                "phase": rollout.phase.as_str(),
                "status": rollout.status.as_str(),
                "current_wave_index": rollout.current_wave_index,
                "rollback_reason": rollout.rollback_reason,
            }),
        };
        let mut batch = self.inner.new_batch();
        let persist_result = (|| -> Result<(), StoreError> {
            batch.put_rollout(rollout)?;
            batch.put_audit_event(audit_order, &audit)?;
            self.inner.commit_batch_with_meta(batch)
        })();
        if let Err(err) = persist_result {
            let _ = ro_g.compute(rollout.rollout_id.clone(), |entry| {
                if entry.is_some_and(|(_, cur)| Arc::ptr_eq(cur, &updated_arc)) {
                    Operation::Insert(Arc::clone(&prev_arc))
                } else {
                    Operation::Abort(())
                }
            });
            return Err(ControlError::Store(err));
        }
        if rollout.status.is_terminal() {
            let norm_pool = normalize_pool_id(&rollout.pool);
            let _ = self
                .inner
                .active_pool_rollouts
                .pin()
                .remove_if(norm_pool, |_, cur| cur == &rollout.rollout_id);
        }
        self.inner.cache_audit_event(audit_order, audit);
        Ok(rollout.clone())
    }

    /// Creates (or idempotently replays) a tenant-scoped artifact exchange.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on validation failure, idempotency conflict, or commit error.
    pub fn create_exchange(
        &self,
        request: &crate::CreateExchangeRequest,
    ) -> Result<crate::ExchangeRecord, ControlError> {
        let key = (
            request.tenant.trim().to_owned(),
            request.exchange_id.clone(),
        );
        let ex_g = self.inner.exchanges.pin();
        let mut abort_err: Option<ControlError> = None;
        let mut created_new = false;
        let mut replay_rec: Option<crate::ExchangeRecord> = None;
        let outcome = ex_g.compute(key.clone(), |entry| {
            let existing = entry.map(|(_, cur)| cur.as_ref());
            match crate::apply_create_exchange(existing, request) {
                Ok((record, is_new)) => {
                    if is_new {
                        created_new = true;
                        Operation::Insert(Arc::new(record))
                    } else {
                        replay_rec = Some(record);
                        Operation::Abort(())
                    }
                }
                Err(err) => {
                    abort_err = Some(err);
                    Operation::Abort(())
                }
            }
        });
        if let Some(err) = abort_err {
            return Err(err);
        }
        if !created_new && let Some(rec) = replay_rec {
            return Ok(rec);
        }
        let (prev_opt, next_arc) = match outcome {
            Compute::Inserted(_, new) => (None, Arc::clone(new)),
            Compute::Updated {
                old: (_, prev),
                new: (_, new),
            } => (Some(Arc::clone(prev)), Arc::clone(new)),
            _ => {
                return Err(ControlError::InvalidSpec(
                    "exchange create state transition failed".into(),
                ));
            }
        };
        let mut batch = self.inner.new_batch();
        let persist_result = (|| -> Result<(), StoreError> {
            batch.put_exchange(next_arc.as_ref())?;
            self.inner.commit_batch_with_meta(batch)
        })();
        if let Err(err) = persist_result {
            let _ = ex_g.compute(key, |entry| {
                if entry.is_some_and(|(_, cur)| Arc::ptr_eq(cur, &next_arc)) {
                    match &prev_opt {
                        Some(prev) => Operation::Insert(Arc::clone(prev)),
                        None => Operation::Remove,
                    }
                } else {
                    Operation::Abort(())
                }
            });
            return Err(ControlError::Store(err));
        }
        Ok(next_arc.as_ref().clone())
    }

    /// Looks up one exchange record by `(tenant, exchange_id)`.
    #[must_use]
    pub fn get_exchange(&self, tenant: &str, exchange_id: &str) -> Option<crate::ExchangeRecord> {
        self.inner
            .exchanges
            .pin()
            .get(&(tenant.to_owned(), exchange_id.to_owned()))
            .map(|r| r.as_ref().clone())
    }

    /// Lists exchange records, optionally filtered by `tenant`, newest updated first.
    #[must_use]
    pub fn list_exchanges(&self, tenant: Option<&str>) -> Vec<crate::ExchangeRecord> {
        let mut out: Vec<crate::ExchangeRecord> = self
            .inner
            .exchanges
            .pin()
            .values()
            .filter(|r| tenant.is_none_or(|t| r.tenant == t))
            .map(|r| r.as_ref().clone())
            .collect();
        out.sort_by(|a, b| {
            b.updated_at_unix_ms
                .cmp(&a.updated_at_unix_ms)
                .then_with(|| a.exchange_id.cmp(&b.exchange_id))
        });
        out
    }

    /// Registers one sealed CAS Pack Blob on `(request.tenant, request.exchange_id)`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on missing/expired exchange, stale fence, or conflict.
    pub fn seal_exchange_pack(
        &self,
        request: &crate::SealPackRequest,
    ) -> Result<crate::ExchangeRecord, ControlError> {
        let key = (request.tenant.clone(), request.exchange_id.clone());
        let ex_g = self.inner.exchanges.pin();
        let mut abort_err: Option<ControlError> = None;
        let mut replay_rec: Option<crate::ExchangeRecord> = None;
        let outcome = ex_g.compute(key.clone(), |entry| {
            let Some((_, existing)) = entry else {
                abort_err = Some(ControlError::ExchangeNotFound {
                    tenant: request.tenant.clone(),
                    exchange_id: request.exchange_id.clone(),
                });
                return Operation::Abort(());
            };
            match crate::apply_seal_pack(existing.as_ref(), request) {
                Ok((updated, true)) => Operation::Insert(Arc::new(updated)),
                Ok((existing_copy, false)) => {
                    replay_rec = Some(existing_copy);
                    Operation::Abort(())
                }
                Err(err) => {
                    abort_err = Some(err);
                    Operation::Abort(())
                }
            }
        });
        if let Some(err) = abort_err {
            return Err(err);
        }
        if let Some(rec) = replay_rec {
            return Ok(rec);
        }
        let Compute::Updated {
            old: (_, prev),
            new: (_, updated),
        } = outcome
        else {
            return Err(ControlError::ExchangeNotFound {
                tenant: request.tenant.clone(),
                exchange_id: request.exchange_id.clone(),
            });
        };
        let prev_arc = Arc::clone(prev);
        let updated_arc = Arc::clone(updated);
        let mut batch = self.inner.new_batch();
        let persist_result = (|| -> Result<(), StoreError> {
            batch.put_exchange(updated_arc.as_ref())?;
            self.inner.commit_batch_with_meta(batch)
        })();
        if let Err(err) = persist_result {
            let _ = ex_g.compute(key, |entry| {
                if entry.is_some_and(|(_, cur)| Arc::ptr_eq(cur, &updated_arc)) {
                    Operation::Insert(Arc::clone(&prev_arc))
                } else {
                    Operation::Abort(())
                }
            });
            return Err(ControlError::Store(err));
        }
        Ok(updated_arc.as_ref().clone())
    }

    /// Commits a fenced exchange barrier (optionally registering `final_pack`).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on missing/expired exchange, stale fence, or conflict.
    pub fn commit_exchange_barrier(
        &self,
        request: &crate::CommitBarrierRequest,
    ) -> Result<crate::ExchangeRecord, ControlError> {
        let key = (request.tenant.clone(), request.exchange_id.clone());
        let ex_g = self.inner.exchanges.pin();
        let mut abort_err: Option<ControlError> = None;
        let mut replay_rec: Option<crate::ExchangeRecord> = None;
        let outcome = ex_g.compute(key.clone(), |entry| {
            let Some((_, existing)) = entry else {
                abort_err = Some(ControlError::ExchangeNotFound {
                    tenant: request.tenant.clone(),
                    exchange_id: request.exchange_id.clone(),
                });
                return Operation::Abort(());
            };
            match crate::apply_commit_barrier(existing.as_ref(), request) {
                Ok((updated, true)) => Operation::Insert(Arc::new(updated)),
                Ok((existing_copy, false)) => {
                    replay_rec = Some(existing_copy);
                    Operation::Abort(())
                }
                Err(err) => {
                    abort_err = Some(err);
                    Operation::Abort(())
                }
            }
        });
        if let Some(err) = abort_err {
            return Err(err);
        }
        if let Some(rec) = replay_rec {
            return Ok(rec);
        }
        let Compute::Updated {
            old: (_, prev),
            new: (_, updated),
        } = outcome
        else {
            return Err(ControlError::ExchangeNotFound {
                tenant: request.tenant.clone(),
                exchange_id: request.exchange_id.clone(),
            });
        };
        let prev_arc = Arc::clone(prev);
        let updated_arc = Arc::clone(updated);
        let mut batch = self.inner.new_batch();
        let persist_result = (|| -> Result<(), StoreError> {
            batch.put_exchange(updated_arc.as_ref())?;
            self.inner.commit_batch_with_meta(batch)
        })();
        if let Err(err) = persist_result {
            let _ = ex_g.compute(key, |entry| {
                if entry.is_some_and(|(_, cur)| Arc::ptr_eq(cur, &updated_arc)) {
                    Operation::Insert(Arc::clone(&prev_arc))
                } else {
                    Operation::Abort(())
                }
            });
            return Err(ControlError::Store(err));
        }
        Ok(updated_arc.as_ref().clone())
    }

    /// Returns healthy same-pool, same-AZ Tier-2 `CacheOnly` nodes for worker
    /// heartbeat discovery (Issue #85 Phase 2).
    #[must_use]
    pub fn list_healthy_cache_nodes(
        &self,
        pool: &str,
        requester_az: Option<&str>,
        exclude_node_id: Option<&str>,
        now_unix_ms: u64,
        max_heartbeat_age_ms: u64,
    ) -> Vec<crate::CacheNodeInfo> {
        let nodes: Vec<PersistedNode> = self
            .inner
            .nodes
            .pin()
            .values()
            .map(|ordered| ordered.item.clone())
            .collect();
        crate::collect_healthy_cache_nodes(
            &nodes,
            pool,
            requester_az,
            exclude_node_id,
            now_unix_ms,
            max_heartbeat_age_ms,
        )
    }

    /// Queries item and partition ranges for an active exchange, attaching live
    /// intra-cluster `peer_hints` from node heartbeats.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::NotFound`] if the exchange is missing or expired.
    pub fn list_exchange_ranges(
        &self,
        query: &crate::ExchangeRangeQuery,
    ) -> Result<crate::ExchangeRangesResponse, ControlError> {
        let Some(exchange) = self.get_exchange(&query.tenant, &query.exchange_id) else {
            return Err(ControlError::ExchangeNotFound {
                tenant: query.tenant.clone(),
                exchange_id: query.exchange_id.clone(),
            });
        };
        let nodes: Vec<PersistedNode> = self
            .inner
            .nodes
            .pin()
            .values()
            .map(|ordered| ordered.item.clone())
            .collect();
        crate::build_exchange_ranges_response(&exchange, &nodes, query)
    }

    /// Drops an exchange by `(tenant, exchange_id)` and returns the removed record.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on persistence commit error.
    pub fn drop_exchange(
        &self,
        tenant: &str,
        exchange_id: &str,
        _now_unix_ms: u64,
    ) -> Result<Option<crate::ExchangeRecord>, ControlError> {
        let key = (tenant.to_owned(), exchange_id.to_owned());
        let ex_g = self.inner.exchanges.pin();
        let Some(removed) = ex_g.remove(&key).cloned() else {
            return Ok(None);
        };
        let mut batch = self.inner.new_batch();
        batch.remove_exchange(tenant, exchange_id);
        if let Err(err) = self.inner.commit_batch_with_meta(batch) {
            ex_g.insert(key, removed);
            return Err(ControlError::Store(err));
        }
        Ok(Some(removed.as_ref().clone()))
    }

    /// Creates (or idempotently replays) a tenant-scoped `PrivateNetwork`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on invalid spec, overlapping CIDR, conflict, or storage error.
    pub fn create_private_network(
        &self,
        request: &crate::CreatePrivateNetworkRequest,
    ) -> Result<crate::PrivateNetworkRecord, ControlError> {
        let net_g = self.inner.private_networks.pin();
        let existing_all: Vec<crate::PrivateNetworkRecord> =
            net_g.values().map(|v| v.as_ref().clone()).collect();
        let (record, created_new) = crate::apply_create_private_network(&existing_all, request)?;
        if created_new {
            let key = (record.tenant.clone(), record.network_id.clone());
            let mut batch = self.inner.new_batch();
            batch.put_private_network(&record)?;
            self.inner
                .commit_batch_with_meta(batch)
                .map_err(ControlError::Store)?;
            net_g.insert(key, Arc::new(record.clone()));
        }
        Ok(record)
    }

    /// Looks up one `PrivateNetwork` by `(tenant, network_id)`.
    #[must_use]
    pub fn get_private_network(
        &self,
        tenant: &str,
        network_id: &str,
    ) -> Option<crate::PrivateNetworkRecord> {
        self.inner
            .private_networks
            .pin()
            .get(&(tenant.to_owned(), network_id.to_owned()))
            .map(|entry| entry.as_ref().clone())
    }

    /// Lists `PrivateNetwork`s, optionally filtered by `tenant`, newest updated first.
    #[must_use]
    pub fn list_private_networks(&self, tenant: Option<&str>) -> Vec<crate::PrivateNetworkRecord> {
        let mut out: Vec<crate::PrivateNetworkRecord> = self
            .inner
            .private_networks
            .pin()
            .values()
            .filter(|entry| tenant.is_none_or(|t| entry.tenant == t))
            .map(|entry| entry.as_ref().clone())
            .collect();
        out.sort_by(|a, b| {
            b.updated_at_unix_ms
                .cmp(&a.updated_at_unix_ms)
                .then_with(|| a.network_id.cmp(&b.network_id))
        });
        out
    }

    /// Deletes a tenant-scoped `PrivateNetwork` when no active sandboxes remain attached.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] when live sandboxes are attached or store commit fails.
    pub fn delete_private_network(
        &self,
        tenant: &str,
        network_id: &str,
    ) -> Result<Option<crate::PrivateNetworkRecord>, ControlError> {
        let key = (tenant.to_owned(), network_id.to_owned());
        let net_g = self.inner.private_networks.pin();
        if !net_g.contains_key(&key) {
            return Ok(None);
        }
        let sandboxes: Vec<PersistedSandbox> = self
            .inner
            .sandboxes
            .pin()
            .values()
            .map(|e| e.item.clone())
            .collect();
        crate::ensure_private_network_deletable(tenant, network_id, &sandboxes, &[])?;
        let Some(removed) = net_g.remove(&key).cloned() else {
            return Ok(None);
        };
        let mut batch = self.inner.new_batch();
        batch.remove_private_network(tenant, network_id);
        if let Err(err) = self.inner.commit_batch_with_meta(batch) {
            net_g.insert(key, removed);
            return Err(ControlError::Store(err));
        }
        Ok(Some(removed.as_ref().clone()))
    }

    /// Clones a tenant-scoped `PrivateNetwork` into a fresh isolated `target_network_id`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::PrivateNetworkNotFound`], [`ControlError::InvalidSpec`],
    /// [`ControlError::IdempotencyConflict`], or store error.
    pub fn clone_private_network(
        &self,
        request: &crate::ClonePrivateNetworkRequest,
    ) -> Result<crate::PrivateNetworkRecord, ControlError> {
        let net_g = self.inner.private_networks.pin();
        let existing_all: Vec<crate::PrivateNetworkRecord> =
            net_g.values().map(|v| v.as_ref().clone()).collect();
        let (record, created_new) = crate::apply_clone_private_network(&existing_all, request)?;
        if created_new {
            let key = (record.tenant.clone(), record.network_id.clone());
            let mut batch = self.inner.new_batch();
            batch.put_private_network(&record)?;
            self.inner
                .commit_batch_with_meta(batch)
                .map_err(ControlError::Store)?;
            net_g.insert(key, Arc::new(record.clone()));
        }
        Ok(record)
    }

    /// Creates (or idempotently returns) a tenant-scoped persistent volume.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on invalid spec, conflict, or storage error.
    pub fn create_volume(
        &self,
        request: &crate::CreateVolumeRequest,
    ) -> Result<crate::VolumeRecord, ControlError> {
        let _guard = self
            .inner
            .volume_write_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let vol_g = self.inner.volumes.pin();
        let key = (request.tenant.clone(), request.volume_id.clone());
        let existing = vol_g.get(&key).map(AsRef::as_ref);
        let (record, created_new) = crate::apply_create_volume(existing, request)?;
        if created_new {
            let mut batch = self.inner.new_batch();
            batch.put_volume(&record)?;
            self.inner
                .commit_batch_with_meta(batch)
                .map_err(ControlError::Store)?;
            vol_g.insert(key, Arc::new(record.clone()));
        }
        Ok(record)
    }

    /// Fetches one persistent volume by `(tenant, volume_id)`.
    #[must_use]
    pub fn get_volume(&self, tenant: &str, volume_id: &str) -> Option<crate::VolumeRecord> {
        self.inner
            .volumes
            .pin()
            .get(&(tenant.to_owned(), volume_id.to_owned()))
            .map(|entry| entry.as_ref().clone())
    }

    /// Lists persistent volumes, optionally filtered by `tenant`, newest updated first.
    #[must_use]
    pub fn list_volumes(&self, tenant: Option<&str>) -> Vec<crate::VolumeRecord> {
        let mut out: Vec<crate::VolumeRecord> = self
            .inner
            .volumes
            .pin()
            .values()
            .filter(|entry| tenant.is_none_or(|t| entry.tenant == t))
            .map(|entry| entry.as_ref().clone())
            .collect();
        out.sort_by(|a, b| {
            b.updated_unix_ms
                .cmp(&a.updated_unix_ms)
                .then_with(|| a.volume_id.cmp(&b.volume_id))
        });
        out
    }

    /// Deletes a tenant-scoped persistent volume when unattached.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::VolumeConflict`] when attached, or store error.
    pub fn delete_volume(
        &self,
        tenant: &str,
        volume_id: &str,
    ) -> Result<Option<crate::VolumeRecord>, ControlError> {
        let _guard = self
            .inner
            .volume_write_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (tenant.to_owned(), volume_id.to_owned());
        let vol_g = self.inner.volumes.pin();
        let Some(existing) = vol_g.get(&key).cloned() else {
            return Ok(None);
        };
        crate::ensure_volume_deletable(&existing, tenant)?;
        let Some(removed) = vol_g.remove(&key).cloned() else {
            return Ok(None);
        };
        let mut batch = self.inner.new_batch();
        batch.remove_volume(tenant, volume_id);
        if let Err(err) = self.inner.commit_batch_with_meta(batch) {
            vol_g.insert(key, removed);
            return Err(ControlError::Store(err));
        }
        Ok(Some(removed.as_ref().clone()))
    }

    /// Attaches a sandbox to a persistent volume, advancing `epoch` atomically.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::VolumeNotFound`], [`ControlError::VolumeConflict`], or store error.
    pub fn attach_volume(
        &self,
        request: &crate::AttachVolumeRequest,
    ) -> Result<crate::VolumeRecord, ControlError> {
        let _guard = self
            .inner
            .volume_write_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (request.tenant.clone(), request.volume_id.clone());
        let vol_g = self.inner.volumes.pin();
        let Some(existing) = vol_g.get(&key) else {
            return Err(ControlError::VolumeNotFound {
                tenant: request.tenant.clone(),
                volume_id: request.volume_id.clone(),
            });
        };
        let mut updated = existing.as_ref().clone();
        let _ = crate::apply_attach_volume(&mut updated, request)?;
        let mut batch = self.inner.new_batch();
        batch.put_volume(&updated)?;
        self.inner
            .commit_batch_with_meta(batch)
            .map_err(ControlError::Store)?;
        vol_g.insert(key, Arc::new(updated.clone()));
        Ok(updated)
    }

    /// Detaches a sandbox from a persistent volume, advancing `epoch` atomically.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::VolumeNotFound`], [`ControlError::VolumeConflict`], or store error.
    pub fn detach_volume(
        &self,
        request: &crate::DetachVolumeRequest,
    ) -> Result<crate::VolumeRecord, ControlError> {
        let _guard = self
            .inner
            .volume_write_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (request.tenant.clone(), request.volume_id.clone());
        let vol_g = self.inner.volumes.pin();
        let Some(existing) = vol_g.get(&key) else {
            return Err(ControlError::VolumeNotFound {
                tenant: request.tenant.clone(),
                volume_id: request.volume_id.clone(),
            });
        };
        let mut updated = existing.as_ref().clone();
        crate::apply_detach_volume(&mut updated, request)?;
        let mut batch = self.inner.new_batch();
        batch.put_volume(&updated)?;
        self.inner
            .commit_batch_with_meta(batch)
            .map_err(ControlError::Store)?;
        vol_g.insert(key, Arc::new(updated.clone()));
        Ok(updated)
    }

    /// Fences the previous owner host of a co-located `SharedPosix` workspace,
    /// advancing `epoch` and rebinding `owner_node` (`INV-S45`, `INV-L33`).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on missing volume, guard rejection, or store error.
    pub fn fence_volume(
        &self,
        request: &crate::FenceVolumeRequest,
    ) -> Result<crate::VolumeRecord, ControlError> {
        let _guard = self
            .inner
            .volume_write_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (request.tenant.clone(), request.volume_id.clone());
        let vol_g = self.inner.volumes.pin();
        let Some(existing) = vol_g.get(&key) else {
            return Err(ControlError::VolumeNotFound {
                tenant: request.tenant.clone(),
                volume_id: request.volume_id.clone(),
            });
        };
        let mut updated = existing.as_ref().clone();
        crate::apply_fence_volume(&mut updated, request)?;
        let mut batch = self.inner.new_batch();
        batch.put_volume(&updated)?;
        self.inner
            .commit_batch_with_meta(batch)
            .map_err(ControlError::Store)?;
        vol_g.insert(key, Arc::new(updated.clone()));
        Ok(updated)
    }

    /// Creates a live `#88` `CoW` branch from an existing co-located `SharedPosix`
    /// workspace without interrupting active writers (`INV-S45`).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on missing source, conflict, or store error.
    pub fn fork_volume(
        &self,
        request: &crate::ForkVolumeRequest,
    ) -> Result<crate::VolumeRecord, ControlError> {
        let _guard = self
            .inner
            .volume_write_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let vol_g = self.inner.volumes.pin();
        let src_key = (request.tenant.clone(), request.source_volume_id.clone());
        let Some(source) = vol_g.get(&src_key) else {
            return Err(ControlError::VolumeNotFound {
                tenant: request.tenant.clone(),
                volume_id: request.source_volume_id.clone(),
            });
        };
        let dst_key = (request.tenant.clone(), request.target_volume_id.clone());
        let existing_target = vol_g.get(&dst_key).map(AsRef::as_ref);
        let (record, created_new) =
            crate::apply_fork_volume(source.as_ref(), existing_target, request)?;
        if created_new {
            let mut batch = self.inner.new_batch();
            batch.put_volume(&record)?;
            self.inner
                .commit_batch_with_meta(batch)
                .map_err(ControlError::Store)?;
            vol_g.insert(dst_key, Arc::new(record.clone()));
        }
        Ok(record)
    }

    /// Detaches all volumes attached to `sandbox_id` upon terminal transition.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on storage error.
    pub fn detach_sandbox_volumes(
        &self,
        tenant: &str,
        sandbox_id: &str,
        node_id: Option<&str>,
        now_unix_ms: u64,
    ) -> Result<usize, ControlError> {
        let _guard = self
            .inner
            .volume_write_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let vol_g = self.inner.volumes.pin();
        let mut mutated = Vec::new();
        for (key, entry) in &vol_g {
            if key.0 != tenant {
                continue;
            }
            if !entry
                .attachments
                .iter()
                .any(|att| att.sandbox_id == sandbox_id)
            {
                continue;
            }
            let mut updated = entry.as_ref().clone();
            if crate::apply_detach_sandbox_from_volume(
                &mut updated,
                sandbox_id,
                node_id,
                now_unix_ms,
            ) {
                mutated.push((key.clone(), updated));
            }
        }
        if mutated.is_empty() {
            return Ok(0);
        }
        let mut batch = self.inner.new_batch();
        for (_, rec) in &mutated {
            batch.put_volume(rec)?;
        }
        self.inner
            .commit_batch_with_meta(batch)
            .map_err(ControlError::Store)?;
        let count = mutated.len();
        for (key, rec) in mutated {
            vol_g.insert(key, Arc::new(rec));
        }
        Ok(count)
    }

    /// Projects live internal DNS and private IP endpoint bindings for `(tenant, network_id)`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::PrivateNetworkNotFound`] when missing.
    pub fn list_private_network_endpoints(
        &self,
        tenant: &str,
        network_id: &str,
    ) -> Result<Vec<crate::PrivateNetworkEndpoint>, ControlError> {
        let Some(network) = self.get_private_network(tenant, network_id) else {
            return Err(ControlError::PrivateNetworkNotFound {
                tenant: tenant.to_owned(),
                network_id: network_id.to_owned(),
            });
        };
        let sandboxes: Vec<PersistedSandbox> = self
            .inner
            .sandboxes
            .pin()
            .values()
            .map(|e| e.item.clone())
            .collect();
        let nodes: Vec<PersistedNode> = self
            .inner
            .nodes
            .pin()
            .values()
            .map(|e| e.item.clone())
            .collect();
        Ok(crate::build_private_network_endpoints(
            &network,
            &sandboxes,
            &[],
            &[],
            &[],
            &nodes,
        ))
    }

    /// Returns scoped [`crate::NodePrivateNetworkSync`] snapshots strictly for
    /// networks active on `node_id`.
    #[must_use]
    pub fn node_private_network_syncs(&self, node_id: &str) -> Vec<crate::NodePrivateNetworkSync> {
        let networks = self.list_private_networks(None);
        let sandboxes: Vec<PersistedSandbox> = self
            .inner
            .sandboxes
            .pin()
            .values()
            .map(|e| e.item.clone())
            .collect();
        let nodes: Vec<PersistedNode> = self
            .inner
            .nodes
            .pin()
            .values()
            .map(|e| e.item.clone())
            .collect();
        crate::build_node_private_network_syncs(
            node_id,
            &networks,
            &sandboxes,
            &[],
            &[],
            &[],
            &nodes,
        )
    }
}

impl ControlStore for LsmStore {
    fn load(&self) -> Result<ControlState, StoreError> {
        self.load_state()
    }

    fn save(&mut self, state: &ControlState) -> Result<(), StoreError> {
        self.replace_full_state(state.store_revision.saturating_sub(1), state, true)
    }

    fn commit(&mut self, before: &ControlState, after: &ControlState) -> Result<(), StoreError> {
        self.replace_full_state(before.store_revision, after, false)
    }

    fn get_sandbox(&self, key: &SandboxKey) -> Result<Option<PersistedSandbox>, StoreError> {
        Ok(self.get_sandbox_ref(key))
    }

    fn expired_leases_due(&self, now_unix_ms: u64) -> Result<Vec<PersistedSandbox>, StoreError> {
        Ok(self.expired_leases_due_items(now_unix_ms))
    }

    fn autopause_due(&self, now_unix_ms: u64) -> Result<Vec<PersistedSandbox>, StoreError> {
        Ok(self.autopause_due_items(now_unix_ms))
    }

    fn audit_events(&self) -> Result<Vec<AuditEvent>, StoreError> {
        Ok(self.audit_events_list())
    }

    fn pending_node_commands(
        &self,
        node: &NodeId,
    ) -> Result<Vec<(PersistedOperation, PersistedSandbox)>, StoreError> {
        Ok(self.pending_node_commands_items(node))
    }

    fn pending_node_execs(
        &self,
        node: &NodeId,
    ) -> Result<Vec<(PersistedOperation, PersistedSandbox, PersistedExecRequest)>, StoreError> {
        Ok(self.pending_node_execs_items(node))
    }

    fn get_operation(
        &self,
        operation_id: &str,
    ) -> Result<Option<(PersistedOperation, Option<PersistedExecResult>)>, StoreError> {
        Ok(self.get_operation_ref(operation_id))
    }

    fn check_ready(&self) -> Result<(), StoreError> {
        match &self.inner.driver {
            PersistenceDriver::Fjall(fjall) => {
                let _ = fjall.ks_meta.get(META_KEY).map_err(lsm_err)?;
                Ok(())
            }
            PersistenceDriver::Sqlite(_) => Ok(()),
        }
    }

    fn try_record_audit(
        &mut self,
        tenant: &str,
        sandbox: &str,
        action: &str,
        actor: &str,
        at_unix_ms: u64,
        operation_id: Option<&str>,
        details: &Value,
    ) -> Result<Option<AuditEvent>, ControlError> {
        Self::record_audit(
            self,
            tenant,
            sandbox,
            action,
            actor,
            at_unix_ms,
            operation_id,
            details,
        )
        .map(Some)
    }

    fn try_create_with_policy(
        &mut self,
        request: &CreateRequest,
        policy: &SandboxPolicy,
    ) -> Result<Option<OperationRef>, ControlError> {
        Self::create_with_policy(self, request, policy).map(Some)
    }

    fn try_heartbeat(
        &mut self,
        node: &NodeId,
        capacity_cpu: u32,
        capacity_memory_mib: u64,
        now_unix_ms: u64,
    ) -> Result<Option<()>, ControlError> {
        Self::heartbeat(self, node, capacity_cpu, capacity_memory_mib, now_unix_ms).map(Some)
    }

    fn try_heartbeat_with_metrics(
        &mut self,
        node: &NodeId,
        metrics: NodeHeartbeatMetrics,
        now_unix_ms: u64,
    ) -> Result<Option<()>, ControlError> {
        Self::heartbeat_with_metrics(self, node, metrics, now_unix_ms).map(Some)
    }

    fn try_exec(
        &mut self,
        key: &SandboxKey,
        expected_revision: u64,
        idempotency_key: &IdempotencyKey,
        request: &ExecRequest,
    ) -> Result<Option<ExecOperationRef>, ControlError> {
        Self::exec(self, key, expected_revision, idempotency_key, request).map(Some)
    }

    fn try_apply_node_exec_result(
        &mut self,
        key: &SandboxKey,
        result: &NodeExecResult,
    ) -> Result<Option<ExecRecord>, ControlError> {
        Self::apply_node_exec_result(self, key, result).map(Some)
    }

    fn try_reconcile_node_restart(&mut self, node: &NodeId) -> Result<Option<u64>, ControlError> {
        Self::reconcile_node_restart(self, node).map(Some)
    }

    fn try_reconcile_node_restart_at(
        &mut self,
        node: &NodeId,
        at_unix_ms: u64,
    ) -> Result<Option<u64>, ControlError> {
        Self::reconcile_node_restart_at(self, node, at_unix_ms).map(Some)
    }

    fn try_reconcile_node_restart_preserving_at(
        &mut self,
        node: &NodeId,
        preserved_sandboxes: &HashSet<String>,
        at_unix_ms: u64,
    ) -> Result<Option<NodeRestartReconcileReport>, ControlError> {
        Self::reconcile_node_restart_preserving_at(self, node, preserved_sandboxes, at_unix_ms)
            .map(Some)
    }

    fn try_list_sandboxes_page(
        &self,
        filter: &SandboxListFilter,
    ) -> Result<Option<SandboxListPage>, StoreError> {
        Self::list_sandboxes_page(self, filter)
            .map(Some)
            .map_err(|err| StoreError::Backend(err.to_string()))
    }

    fn try_list_operations_page(
        &self,
        filter: &OperationListFilter,
    ) -> Result<Option<OperationListPage>, StoreError> {
        Self::list_operations_page(self, filter)
            .map(Some)
            .map_err(|err| StoreError::Backend(err.to_string()))
    }

    fn try_assign_node(
        &mut self,
        key: &SandboxKey,
        node: &NodeId,
        expected_revision: u64,
        idempotency_key: &IdempotencyKey,
    ) -> Result<Option<NodeCommand>, ControlError> {
        Self::assign_node(self, key, node, expected_revision, idempotency_key).map(Some)
    }

    fn try_apply_node_event(
        &mut self,
        key: &SandboxKey,
        event: &NodeEvent,
    ) -> Result<Option<SandboxRecord>, ControlError> {
        Self::apply_node_event(self, key, event).map(Some)
    }

    fn try_apply_node_event_at(
        &mut self,
        key: &SandboxKey,
        event: &NodeEvent,
        at_unix_ms: u64,
    ) -> Result<Option<SandboxRecord>, ControlError> {
        Self::apply_node_event_at(self, key, event, at_unix_ms).map(Some)
    }

    fn try_request_node_command(
        &mut self,
        key: &SandboxKey,
        expected_revision: u64,
        idempotency_key: &IdempotencyKey,
        kind: OperationKind,
        desired: DesiredState,
        command_kind: &NodeCommandKind,
    ) -> Result<Option<OperationRef>, ControlError> {
        Self::request_node_command(
            self,
            key,
            expected_revision,
            idempotency_key,
            kind,
            desired,
            command_kind,
        )
        .map(Some)
    }

    fn try_renew_lease(
        &mut self,
        key: &SandboxKey,
        expected_revision: u64,
        extension_ms: u64,
        now_unix_ms: u64,
    ) -> Result<Option<SandboxRecord>, ControlError> {
        Self::renew_lease(self, key, expected_revision, extension_ms, now_unix_ms).map(Some)
    }

    fn try_fork(
        &mut self,
        source: &SandboxKey,
        child: &SandboxKey,
        idempotency_key: &IdempotencyKey,
        now_unix_ms: u64,
    ) -> Result<Option<OperationRef>, ControlError> {
        Self::fork(self, source, child, idempotency_key, now_unix_ms).map(Some)
    }
}

fn encode_lsm_record<T: Serialize>(value: &T) -> Result<Vec<u8>, StoreError> {
    let mut out = Vec::with_capacity(256);
    out.push(LSM_BIN_MAGIC);
    rmp_serde::encode::write_named(&mut out, value)
        .map_err(|error| StoreError::Backend(format!("LSM MessagePack encode failed: {error}")))?;
    Ok(out)
}

fn decode_lsm_record<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T, StoreError> {
    if let Some(payload) = bytes.strip_prefix(&[LSM_BIN_MAGIC]) {
        rmp_serde::from_slice(payload)
            .map_err(|error| StoreError::Backend(format!("LSM MessagePack decode failed: {error}")))
    } else {
        serde_json::from_slice(bytes).map_err(StoreError::Serialization)
    }
}

fn lsm_err(error: impl fmt::Display) -> StoreError {
    StoreError::Backend(format!("LSM store error: {error}"))
}

fn sandbox_storage_key(key: &SandboxKey) -> Vec<u8> {
    let mut out = Vec::with_capacity(key.tenant.len() + 1 + key.sandbox.as_str().len());
    out.extend_from_slice(key.tenant.as_bytes());
    out.push(0);
    out.extend_from_slice(key.sandbox.as_str().as_bytes());
    out
}

fn template_storage_key(tenant: &str, template_id: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(tenant.len() + 1 + template_id.len());
    out.extend_from_slice(tenant.as_bytes());
    out.push(0);
    out.extend_from_slice(template_id.as_bytes());
    out
}

fn checkpoint_storage_key(tenant: &str, sandbox: &str, checkpoint_id: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(tenant.len() + 1 + sandbox.len() + 1 + checkpoint_id.len());
    out.extend_from_slice(tenant.as_bytes());
    out.push(0);
    out.extend_from_slice(sandbox.as_bytes());
    out.push(0);
    out.extend_from_slice(checkpoint_id.as_bytes());
    out
}

fn idem_storage_key(tenant: &str, key: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(tenant.len() + 1 + key.len());
    out.extend_from_slice(tenant.as_bytes());
    out.push(0);
    out.extend_from_slice(key.as_bytes());
    out
}

fn format_order_key(order: u64) -> [u8; 8] {
    order.to_be_bytes()
}

fn parse_order_key(bytes: &[u8]) -> Result<u64, StoreError> {
    let array: [u8; 8] = bytes
        .try_into()
        .map_err(|_| StoreError::Backend("invalid LSM audit order key length".into()))?;
    Ok(u64::from_be_bytes(array))
}

fn parse_seq_suffix(id: &str, prefix: &str) -> u64 {
    id.strip_prefix(prefix)
        .and_then(|rest| rest.parse::<u64>().ok())
        .unwrap_or(0)
}

fn persisted_sandbox_key(sb: &PersistedSandbox) -> Result<SandboxKey, StoreError> {
    let id = mabox_core::SandboxId::new(sb.sandbox.clone())
        .map_err(|error| StoreError::Backend(format!("invalid stored sandbox id: {error}")))?;
    SandboxKey::new(sb.tenant.clone(), id)
        .map_err(|error| StoreError::Backend(format!("invalid stored sandbox key: {error}")))
}

fn persisted_op_sandbox_key(op: &PersistedOperation) -> Result<SandboxKey, StoreError> {
    let id = mabox_core::SandboxId::new(op.sandbox.clone())
        .map_err(|error| StoreError::Backend(format!("invalid stored sandbox id: {error}")))?;
    SandboxKey::new(op.tenant.clone(), id)
        .map_err(|error| StoreError::Backend(format!("invalid stored sandbox key: {error}")))
}

fn make_op_requested_audit(seq: u64, operation: &PersistedOperation) -> AuditEvent {
    AuditEvent {
        event_id: format!("audit-{seq}"),
        at_unix_ms: unix_now_ms(),
        tenant: operation.tenant.clone(),
        sandbox: operation.sandbox.clone(),
        action: requested_audit_action(operation.kind),
        actor: "control-plane".into(),
        operation_id: Some(operation.id.clone()),
        details: json!({"phase": operation.phase}),
    }
}

fn make_op_transitioned_audit(seq: u64, operation: &PersistedOperation) -> AuditEvent {
    make_op_transitioned_audit_at(seq, operation, unix_now_ms())
}

fn make_op_transitioned_audit_at(
    seq: u64,
    operation: &PersistedOperation,
    at_unix_ms: u64,
) -> AuditEvent {
    AuditEvent {
        event_id: format!("audit-{seq}"),
        at_unix_ms,
        tenant: operation.tenant.clone(),
        sandbox: operation.sandbox.clone(),
        action: transitioned_audit_action(operation.kind),
        actor: "control-plane".into(),
        operation_id: Some(operation.id.clone()),
        details: json!({"phase": operation.phase, "error": operation.error}),
    }
}

#[allow(clippy::too_many_arguments)]
fn make_metering_state_transition_audit(
    seq: u64,
    tenant: &str,
    sandbox: &str,
    operation_id: Option<String>,
    observed: SandboxStateWire,
    vcpu_count: u8,
    memory_mib: u32,
    generation: u64,
    fence_token: u64,
    at_unix_ms: u64,
) -> AuditEvent {
    AuditEvent {
        event_id: format!("audit-{seq}"),
        at_unix_ms,
        tenant: tenant.to_owned(),
        sandbox: sandbox.to_owned(),
        action: METERING_STATE_TRANSITION_ACTION.to_owned(),
        actor: "control-plane".into(),
        operation_id,
        details: metering_state_transition_details(
            observed,
            vcpu_count,
            memory_mib,
            generation,
            fence_token,
        ),
    }
}

fn build_replay_op_ref(
    operation: &PersistedOperation,
    sandbox: &PersistedSandbox,
) -> Result<OperationRef, ControlError> {
    Ok(OperationRef {
        operation_id: operation.id.clone(),
        sandbox: sandbox.to_public()?,
        operation: operation.to_public()?,
        command: operation.command.as_ref().map(|kind| NodeCommand {
            operation_id: operation.id.clone(),
            sandbox: sandbox.sandbox.clone(),
            generation: operation.generation,
            fence_token: operation.fence_token,
            kind: kind.clone(),
        }),
        replayed: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lsm_store_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<LsmStore>();
    }

    #[test]
    fn lsm_durability_parses_all_modes_and_rejects_unknown() {
        assert_eq!(
            LsmDurability::parse(None).expect("default"),
            LsmDurability::Buffered
        );
        assert_eq!(
            LsmDurability::parse(Some("buffered")).expect("buffered"),
            LsmDurability::Buffered
        );
        assert_eq!(
            LsmDurability::parse(Some("sync-data")).expect("sync-data"),
            LsmDurability::SyncData
        );
        assert_eq!(
            LsmDurability::parse(Some("sync_all")).expect("sync_all"),
            LsmDurability::SyncAll
        );
        assert!(LsmDurability::parse(Some("none")).is_err());
    }

    #[test]
    fn binary_and_legacy_json_records_decode_identically() {
        let event = AuditEvent {
            event_id: "audit-42".into(),
            at_unix_ms: 1_700_000_000_000,
            tenant: "t1".into(),
            sandbox: "sb-1".into(),
            action: "operation.create.requested".into(),
            actor: "control-plane".into(),
            operation_id: Some("op-41".into()),
            details: json!({"phase": "Pending", "nested": {"count": 7, "ok": true, "err": null}}),
        };
        let encoded = encode_lsm_record(&event).expect("msgpack encode");
        assert_eq!(encoded.first().copied(), Some(LSM_BIN_MAGIC));
        let decoded_bin: AuditEvent = decode_lsm_record(&encoded).expect("msgpack decode");
        assert_eq!(decoded_bin, event);

        let legacy_json = serde_json::to_vec(&event).expect("json encode");
        assert_eq!(legacy_json.first().copied(), Some(b'{'));
        let decoded_json: AuditEvent = decode_lsm_record(&legacy_json).expect("json decode");
        assert_eq!(decoded_json, event);
        assert!(encoded.len() < legacy_json.len());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn lsm_autopause_resets_activity_on_resume_skips_active_exec_and_tracks_recent_activity() {
        use std::collections::BTreeMap;
        use std::time::Duration;

        use crate::{AutopausePolicy, CheckpointRef};
        use mabox_core::{SandboxId, SandboxSpec};

        let dir = std::env::temp_dir().join(format!(
            "mabox-lsm-autopause-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let store = LsmStore::open(&dir).expect("open lsm");
        let node = NodeId::new("lsm-node-1").expect("node");
        store
            .heartbeat_with_metrics(
                &node,
                NodeHeartbeatMetrics {
                    capacity_cpu: 4,
                    capacity_memory_mib: 8_192,
                    ..NodeHeartbeatMetrics::default()
                },
                1_000,
            )
            .expect("hb");

        let sb_key = SandboxKey::new("t-lsm", SandboxId::new("sb-lsm").expect("id")).expect("key");
        let spec = SandboxSpec {
            image_ref: "oci://example/base".into(),
            vcpu_count: 2,
            memory_mib: 1_024,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(5),
        };
        let policy = SandboxPolicy {
            autopause: AutopausePolicy {
                enabled: true,
                idle_ttl_ms: 5_000,
                grace_period_ms: 1_000,
            },
            ..SandboxPolicy::default()
        };
        let created = store
            .create_with_policy(
                &CreateRequest {
                    key: sb_key.clone(),
                    spec,
                    idempotency_key: IdempotencyKey::new("lsm-create").expect("k"),
                    now_unix_ms: 1_000,
                },
                &policy,
            )
            .expect("create");
        let assigned = store
            .assign_node(
                &sb_key,
                &node,
                created.sandbox.revision,
                &IdempotencyKey::new("lsm-assign").expect("k"),
            )
            .expect("assign");
        store
            .apply_node_event_at(
                &sb_key,
                &NodeEvent {
                    operation_id: assigned.operation_id,
                    sandbox: "sb-lsm".into(),
                    generation: assigned.generation,
                    fence_token: assigned.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
                1_100,
            )
            .expect("running");

        // Active Exec exempts sandbox from autopause.
        let running = store.find_sandbox_by_id("sb-lsm").expect("sb");
        let exec_op = store
            .exec(
                &sb_key,
                running.revision,
                &IdempotencyKey::new("lsm-exec").expect("k"),
                &ExecRequest {
                    request_id: 1,
                    program: "/bin/sleep".into(),
                    args: vec!["10".into()],
                    cwd: None,
                    env: BTreeMap::new(),
                    timeout_ms: None,
                },
            )
            .expect("exec");
        let exec_activity = store
            .find_sandbox_by_id("sb-lsm")
            .expect("sb")
            .last_activity_unix_ms;
        let past_ttl = exec_activity.saturating_add(20_000);
        assert_eq!(
            store
                .reconcile_autopause(past_ttl)
                .expect("skip busy exec")
                .len(),
            0
        );

        store
            .apply_node_exec_result(
                &sb_key,
                &NodeExecResult {
                    operation_id: exec_op.operation_id,
                    sandbox: "sb-lsm".into(),
                    generation: exec_op.request.generation,
                    fence_token: exec_op.request.fence_token,
                    request_id: 1,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    exit_code: 0,
                    error: None,
                    attestation: None,
                },
            )
            .expect("finish exec");

        // Heartbeat with `recent_activity_sandboxes` bumps activity without bumping revision.
        let rev_before = store.find_sandbox_by_id("sb-lsm").expect("sb").revision;
        store
            .heartbeat_with_metrics(
                &node,
                NodeHeartbeatMetrics {
                    capacity_cpu: 4,
                    capacity_memory_mib: 8_192,
                    recent_activity_sandboxes: vec!["sb-lsm".into()],
                    ..NodeHeartbeatMetrics::default()
                },
                past_ttl,
            )
            .expect("hb recent activity");
        let refreshed = store.find_sandbox_by_id("sb-lsm").expect("sb");
        assert_eq!(refreshed.last_activity_unix_ms, past_ttl);
        assert_eq!(refreshed.revision, rev_before);
        assert_eq!(
            store
                .reconcile_autopause(past_ttl + 5_999)
                .expect("not due yet")
                .len(),
            0
        );

        // Autopause fires once silent past idle_ttl + grace, then resume resets activity.
        let pause_at = past_ttl + 6_000;
        let paused = store.reconcile_autopause(pause_at).expect("autopause");
        assert_eq!(paused.len(), 1);
        store
            .apply_node_event_at(
                &sb_key,
                &NodeEvent {
                    operation_id: paused[0].operation_id.clone(),
                    sandbox: "sb-lsm".into(),
                    generation: paused[0].sandbox.runtime_generation,
                    fence_token: paused[0].sandbox.fence_token,
                    observed: SandboxStateWire::Paused,
                    checkpoint: Some(CheckpointRef {
                        source_sandbox: "sb-lsm".into(),
                        checkpoint_id: "lsm-cp-1".into(),
                    }),
                    error: None,
                    attestation: None,
                },
                pause_at + 200,
            )
            .expect("paused");
        let paused_sb = store.find_sandbox_by_id("sb-lsm").expect("sb");
        let resumed = store
            .request_node_command(
                &sb_key,
                paused_sb.revision,
                &IdempotencyKey::new("lsm-resume").expect("k"),
                OperationKind::Resume,
                DesiredState::Running,
                &NodeCommandKind::Resume,
            )
            .expect("resume");
        let resumed_at = past_ttl + 90_000;
        store
            .apply_node_event_at(
                &sb_key,
                &NodeEvent {
                    operation_id: resumed.operation_id,
                    sandbox: "sb-lsm".into(),
                    generation: resumed.sandbox.runtime_generation,
                    fence_token: resumed.sandbox.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
                resumed_at,
            )
            .expect("running after resume");
        let resumed_sb = store.find_sandbox_by_id("sb-lsm").expect("sb");
        assert_eq!(resumed_sb.last_activity_unix_ms, resumed_at);
        assert_eq!(
            store
                .reconcile_autopause(resumed_at + 5_999)
                .expect("must not immediately re-pause")
                .len(),
            0
        );
        assert_eq!(
            store
                .reconcile_autopause(resumed_at + 6_000)
                .expect("pauses after post-resume idle window")
                .len(),
            1
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn lsm_store_guards_autoscaler_release_pending_expiry_and_replace_state() {
        let dir = std::env::temp_dir().join(format!(
            "mabox-lsm-guards-{}-{}",
            std::process::id(),
            unix_now_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let store = LsmStore::open(&dir).expect("open lsm");

        // 1. Autoscaler release clears lease_holder and blocks stale-holder ABA commits.
        assert!(
            store
                .try_acquire_autoscaler_lease("h1", 1_000, 30_000)
                .expect("acquire")
                .is_some()
        );
        let mut idle = std::collections::BTreeMap::new();
        idle.insert("node-1".to_owned(), 1_000);
        store
            .commit_autoscaler_state("h1", &idle, true)
            .expect("release");
        let mut stale = std::collections::BTreeMap::new();
        stale.insert("node-stale".to_owned(), 9_999);
        store
            .commit_autoscaler_state("h1", &stale, false)
            .expect("stale ignored");
        let loaded = store.load_state().expect("load");
        assert_eq!(loaded.autoscaler.lease_holder, "");
        assert_eq!(loaded.autoscaler.idle_since_ms, idle);

        // 2. Unassigned hard-expired sandbox fails Pending Create op and detaches attached volumes.
        let sb_key = SandboxKey::new(
            "t1",
            mabox_core::SandboxId::new("sb-exp-pending").expect("id"),
        )
        .expect("key");
        let spec = mabox_core::SandboxSpec {
            image_ref: "oci://example/base".into(),
            vcpu_count: 1,
            memory_mib: 256,
            hard_ttl: Some(std::time::Duration::from_millis(500)),
            lease_ttl: Some(std::time::Duration::from_millis(500)),
            renewal_window: std::time::Duration::from_millis(100),
        };
        let created = store
            .create_with_policy(
                &CreateRequest {
                    key: sb_key.clone(),
                    spec,
                    idempotency_key: IdempotencyKey::new("c-exp-p").expect("idem"),
                    now_unix_ms: 1_000,
                },
                &SandboxPolicy::default(),
            )
            .expect("create");
        let reaped = store.reconcile_expired_leases(2_000).expect("reap");
        assert_eq!(reaped.len(), 1);
        let (create_op, _) = store
            .get_operation_ref(&created.operation_id)
            .expect("create op");
        assert_eq!(create_op.phase, OperationPhase::Failed);

        // 3. replace_full_state restores autoscaler_state cleanly.
        let current_rev = store.load_state().expect("state").store_revision;
        let mut replacement = store.load_state().expect("base state");
        replacement.store_revision = current_rev + 1;
        replacement.autoscaler.lease_holder = "h2".into();
        replacement.autoscaler.lease_expires_at_unix_ms = 50_000;
        store
            .replace_full_state(current_rev, &replacement, false)
            .expect("replace");
        let after_replace = store.load_state().expect("after replace");
        assert_eq!(after_replace.autoscaler.lease_holder, "h2");
        assert_eq!(after_replace.autoscaler.lease_expires_at_unix_ms, 50_000);

        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    #[allow(clippy::too_many_lines, clippy::similar_names)]
    fn destroy_preempts_in_flight_resume_and_assign_settles_create_op_both_backends() {
        let dir = std::env::temp_dir().join(format!(
            "mabox-issue-221-preempt-{}-{}",
            std::process::id(),
            unix_now_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let lsm = LsmStore::open(&dir).expect("open lsm");
        let mut svc = crate::ControlPlane::new(crate::MemoryStore::default());

        let node = NodeId::new("node-221").expect("node");
        let key = SandboxKey::new("t-221", mabox_core::SandboxId::new("sb-221").expect("sb"))
            .expect("key");
        let spec = mabox_core::SandboxSpec {
            image_ref: "base.ext4".into(),
            vcpu_count: 2,
            memory_mib: 1024,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: std::time::Duration::from_secs(5),
        };
        let hb_metrics = NodeHeartbeatMetrics {
            capacity_cpu: 16,
            capacity_memory_mib: 32768,
            ..NodeHeartbeatMetrics::default()
        };

        // --- 1. ControlService (InMemory / File / SQLite core path) ---
        svc.heartbeat_with_metrics(node.clone(), hb_metrics.clone(), 1_000)
            .expect("svc hb");
        let created_svc = svc
            .create(CreateRequest {
                key: key.clone(),
                spec: spec.clone(),
                idempotency_key: IdempotencyKey::new("c-svc").expect("idem"),
                now_unix_ms: 1_000,
            })
            .expect("svc create");
        assert_eq!(created_svc.operation.phase, OperationPhase::Pending);

        let start_cmd_svc = svc
            .assign_node(
                &key,
                &node,
                created_svc.sandbox.revision,
                IdempotencyKey::new("a-svc").expect("idem"),
            )
            .expect("svc assign");
        let (create_op_after_assign, _) = svc
            .get_operation(&created_svc.operation_id)
            .expect("svc create op")
            .expect("some op");
        assert_eq!(
            create_op_after_assign.phase,
            OperationPhase::Succeeded,
            "assign_node must settle Pending Create op to Succeeded"
        );
        let running_svc = svc
            .apply_node_event(
                &key,
                NodeEvent {
                    operation_id: start_cmd_svc.operation_id,
                    sandbox: key.sandbox.as_str().to_owned(),
                    generation: start_cmd_svc.generation,
                    fence_token: start_cmd_svc.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
            )
            .expect("svc start event");
        let pause_svc = svc
            .pause(
                &key,
                running_svc.revision,
                IdempotencyKey::new("p-svc").expect("idem"),
                "cp-221",
            )
            .expect("svc pause");
        let paused_svc = svc
            .apply_node_event(
                &key,
                NodeEvent {
                    operation_id: pause_svc.operation_id,
                    sandbox: key.sandbox.as_str().to_owned(),
                    generation: pause_svc.operation.generation,
                    fence_token: pause_svc.operation.fence_token,
                    observed: SandboxStateWire::Paused,
                    checkpoint: Some(CheckpointRef {
                        checkpoint_id: "cp-221".to_owned(),
                        source_sandbox: key.sandbox.as_str().to_owned(),
                    }),
                    error: None,
                    attestation: None,
                },
            )
            .expect("svc pause event");
        let resume_svc = svc
            .resume(
                &key,
                paused_svc.revision,
                IdempotencyKey::new("r-svc").expect("idem"),
            )
            .expect("svc resume");
        let resume_fence_svc = resume_svc.operation.fence_token;

        // Destroy MUST preempt in-flight Resume and bump fence_token by +1.
        let destroy_svc = svc
            .destroy(
                &key,
                resume_svc.sandbox.revision,
                IdempotencyKey::new("d-svc").expect("idem"),
            )
            .expect("destroy must preempt in-flight resume");
        assert_eq!(destroy_svc.operation.fence_token, resume_fence_svc + 1);
        let (preempted_resume, _) = svc
            .get_operation(&resume_svc.operation_id)
            .expect("resume op")
            .expect("some resume op");
        assert_eq!(preempted_resume.phase, OperationPhase::Failed);
        assert_eq!(
            preempted_resume.error.as_deref(),
            Some("preempted by destroy")
        );

        // Stale Resume NodeEvent carrying old fence MUST be rejected (`INV-S1`).
        assert!(
            svc.apply_node_event(
                &key,
                NodeEvent {
                    operation_id: resume_svc.operation_id.clone(),
                    sandbox: key.sandbox.as_str().to_owned(),
                    generation: resume_svc.operation.generation,
                    fence_token: resume_fence_svc,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
            )
            .is_err()
        );

        // Second concurrent Destroy is still rejected.
        assert!(
            svc.destroy(
                &key,
                destroy_svc.sandbox.revision,
                IdempotencyKey::new("d2-svc").expect("idem"),
            )
            .is_err()
        );

        // Authoritative Destroy event settles sandbox to Stopped.
        let stopped_svc = svc
            .apply_node_event(
                &key,
                NodeEvent {
                    operation_id: destroy_svc.operation_id,
                    sandbox: key.sandbox.as_str().to_owned(),
                    generation: destroy_svc.operation.generation,
                    fence_token: destroy_svc.operation.fence_token,
                    observed: SandboxStateWire::Stopped,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
            )
            .expect("svc destroy event");
        assert_eq!(stopped_svc.observed, mabox_core::SandboxState::Stopped);

        // --- 2. LsmStore parity ---
        lsm.heartbeat_with_metrics(&node, hb_metrics, 1_000)
            .expect("lsm hb");
        let created_lsm = lsm
            .create_with_policy(
                &CreateRequest {
                    key: key.clone(),
                    spec,
                    idempotency_key: IdempotencyKey::new("c-lsm").expect("idem"),
                    now_unix_ms: 1_000,
                },
                &SandboxPolicy::default(),
            )
            .expect("lsm create");
        assert_eq!(created_lsm.operation.phase, OperationPhase::Pending);

        let start_cmd_lsm = lsm
            .assign_node(
                &key,
                &node,
                created_lsm.sandbox.revision,
                &IdempotencyKey::new("a-lsm").expect("idem"),
            )
            .expect("lsm assign");
        let (create_lsm_op, _) = lsm
            .get_operation_ref(&created_lsm.operation_id)
            .expect("lsm create op");
        assert_eq!(create_lsm_op.phase, OperationPhase::Succeeded);

        let running_lsm = lsm
            .apply_node_event(
                &key,
                &NodeEvent {
                    operation_id: start_cmd_lsm.operation_id,
                    sandbox: key.sandbox.as_str().to_owned(),
                    generation: start_cmd_lsm.generation,
                    fence_token: start_cmd_lsm.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
            )
            .expect("lsm start event");
        let pause_lsm = lsm
            .request_node_command(
                &key,
                running_lsm.revision,
                &IdempotencyKey::new("p-lsm").expect("idem"),
                OperationKind::Pause,
                DesiredState::Paused,
                &NodeCommandKind::Pause,
            )
            .expect("lsm pause");
        let paused_lsm = lsm
            .apply_node_event(
                &key,
                &NodeEvent {
                    operation_id: pause_lsm.operation_id,
                    sandbox: key.sandbox.as_str().to_owned(),
                    generation: pause_lsm.operation.generation,
                    fence_token: pause_lsm.operation.fence_token,
                    observed: SandboxStateWire::Paused,
                    checkpoint: Some(CheckpointRef {
                        checkpoint_id: "cp-221-lsm".to_owned(),
                        source_sandbox: key.sandbox.as_str().to_owned(),
                    }),
                    error: None,
                    attestation: None,
                },
            )
            .expect("lsm pause event");
        let resume_lsm = lsm
            .request_node_command(
                &key,
                paused_lsm.revision,
                &IdempotencyKey::new("r-lsm").expect("idem"),
                OperationKind::Resume,
                DesiredState::Running,
                &NodeCommandKind::Resume,
            )
            .expect("lsm resume");
        let resume_fence_lsm = resume_lsm.operation.fence_token;

        let destroy_lsm = lsm
            .request_node_command(
                &key,
                resume_lsm.sandbox.revision,
                &IdempotencyKey::new("d-lsm").expect("idem"),
                OperationKind::Destroy,
                DesiredState::Stopped,
                &NodeCommandKind::Destroy,
            )
            .expect("lsm destroy must preempt in-flight resume");
        assert_eq!(destroy_lsm.operation.fence_token, resume_fence_lsm + 1);
        let (preempted_lsm_op, _) = lsm
            .get_operation_ref(&resume_lsm.operation_id)
            .expect("lsm resume op");
        assert_eq!(preempted_lsm_op.phase, OperationPhase::Failed);
        assert_eq!(
            preempted_lsm_op.error.as_deref(),
            Some("preempted by destroy")
        );

        // Stale Resume event rejected on LSM store too.
        assert!(
            lsm.apply_node_event(
                &key,
                &NodeEvent {
                    operation_id: resume_lsm.operation_id,
                    sandbox: key.sandbox.as_str().to_owned(),
                    generation: resume_lsm.operation.generation,
                    fence_token: resume_fence_lsm,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
            )
            .is_err()
        );

        let stopped_lsm = lsm
            .apply_node_event(
                &key,
                &NodeEvent {
                    operation_id: destroy_lsm.operation_id,
                    sandbox: key.sandbox.as_str().to_owned(),
                    generation: destroy_lsm.operation.generation,
                    fence_token: destroy_lsm.operation.fence_token,
                    observed: SandboxStateWire::Stopped,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
            )
            .expect("lsm destroy event");
        assert_eq!(stopped_lsm.observed, mabox_core::SandboxState::Stopped);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn lsm_prune_history_uses_persisted_terminal_at_and_restart_counters_with_external_audit_sink_issue_145()
     {
        let dir = std::env::temp_dir().join(format!(
            "mabox-lsm-prune-ext-audit-{}-{}",
            std::process::id(),
            unix_now_ms()
        ));
        let mut lsm = LsmStore::open(&dir).expect("open lsm");
        let node = NodeId::new("node-ext-1").expect("node");
        let node_idle = NodeId::new("node-ext-idle").expect("node idle");
        let node_reattach = NodeId::new("node-ext-reattach").expect("node reattach");
        for nid in [&node, &node_idle, &node_reattach] {
            lsm.heartbeat_with_metrics(nid, NodeHeartbeatMetrics::default(), 1_000)
                .expect("hb");
        }
        // Zero-sandbox restart & reattach must NOT stamp last_unexpected_restart_unix_ms
        // (kills `failed_sandboxes > 0` -> `>=` and `failed_closed_count > 0` -> `>=`/`==`).
        assert_eq!(
            lsm.reconcile_node_restart_at(&node_idle, 1_500)
                .expect("zero restart"),
            0
        );
        let zero_reattach = lsm
            .reconcile_node_reattach(&node_idle, &[], 1_600)
            .expect("zero reattach");
        assert_eq!(zero_reattach.failed_closed_count, 0);
        let idle_after_zero = lsm
            .load()
            .expect("load zero")
            .nodes
            .into_iter()
            .find(|n| n.id == "node-ext-idle")
            .expect("idle node");
        assert_eq!(idle_after_zero.unexpected_restart_count, 0);
        assert_eq!(idle_after_zero.last_unexpected_restart_unix_ms, None);

        // Fail-closed reattach with 1 active sandbox MUST increment persisted restart counter
        // (kills `failed_closed_count > 0` -> `<` in LsmStore::reconcile_node_reattach).
        let reattach_key = SandboxKey::new(
            "acme",
            mabox_core::SandboxId::new("sb-ext-reattach").expect("sb"),
        )
        .expect("key");
        let cr_re = lsm
            .create_with_policy(
                &CreateRequest {
                    key: reattach_key.clone(),
                    spec: mabox_core::SandboxSpec {
                        image_ref: "/rootfs.ext4".into(),
                        vcpu_count: 1,
                        memory_mib: 256,
                        hard_ttl: None,
                        lease_ttl: None,
                        renewal_window: std::time::Duration::from_secs(30),
                    },
                    idempotency_key: IdempotencyKey::new("cr-ext-re").expect("idem"),
                    now_unix_ms: 1_000,
                },
                &SandboxPolicy::default(),
            )
            .expect("create re");
        let as_re = lsm
            .assign_node(
                &reattach_key,
                &node_reattach,
                cr_re.sandbox.revision,
                &IdempotencyKey::new("as-ext-re").expect("idem"),
            )
            .expect("assign re");
        lsm.apply_node_event_at(
            &reattach_key,
            &NodeEvent {
                operation_id: as_re.operation_id,
                sandbox: reattach_key.sandbox.as_str().to_owned(),
                generation: as_re.generation,
                fence_token: as_re.fence_token,
                observed: SandboxStateWire::Running,
                checkpoint: None,
                error: None,
                attestation: None,
            },
            2_000,
        )
        .expect("running re");
        let fail_reattach = lsm
            .reconcile_node_reattach(&node_reattach, &[], 2_500)
            .expect("fail reattach");
        assert_eq!(fail_reattach.failed_closed_count, 1);
        let reattach_node_after = lsm
            .load()
            .expect("load reattach")
            .nodes
            .into_iter()
            .find(|n| n.id == "node-ext-reattach")
            .expect("reattach node");
        assert_eq!(reattach_node_after.unexpected_restart_count, 1);
        assert_eq!(
            reattach_node_after.last_unexpected_restart_unix_ms,
            Some(2_500)
        );

        let key = SandboxKey::new("acme", mabox_core::SandboxId::new("sb-ext-1").expect("sb"))
            .expect("key");
        let created = lsm
            .create_with_policy(
                &CreateRequest {
                    key: key.clone(),
                    spec: mabox_core::SandboxSpec {
                        image_ref: "/rootfs.ext4".into(),
                        vcpu_count: 1,
                        memory_mib: 256,
                        hard_ttl: None,
                        lease_ttl: None,
                        renewal_window: std::time::Duration::from_secs(30),
                    },
                    idempotency_key: IdempotencyKey::new("cr-ext-1").expect("idem"),
                    now_unix_ms: 1_000,
                },
                &SandboxPolicy::default(),
            )
            .expect("create");
        let assigned = lsm
            .assign_node(
                &key,
                &node,
                created.sandbox.revision,
                &IdempotencyKey::new("as-ext-1").expect("idem"),
            )
            .expect("assign");
        lsm.apply_node_event_at(
            &key,
            &NodeEvent {
                operation_id: assigned.operation_id.clone(),
                sandbox: key.sandbox.as_str().to_owned(),
                generation: assigned.generation,
                fence_token: assigned.fence_token,
                observed: SandboxStateWire::Running,
                checkpoint: None,
                error: None,
                attestation: None,
            },
            2_000,
        )
        .expect("running");

        // Trigger unexpected restart to verify persisted restart counter & failed op timestamp.
        let failed_count = lsm
            .reconcile_node_restart_at(&node, 3_000)
            .expect("restart");
        assert_eq!(failed_count, 1);
        let state_after = lsm.load().expect("load");
        let persisted_node = state_after
            .nodes
            .iter()
            .find(|n| n.id == "node-ext-1")
            .expect("node");
        assert_eq!(persisted_node.unexpected_restart_count, 1);
        assert_eq!(persisted_node.last_unexpected_restart_unix_ms, Some(3_000));

        // Wipe in-memory audit events to simulate `external_audit_sink` mode (zero local audit_events).
        let mut stripped = state_after.clone();
        stripped.audit_events.clear();
        stripped.store_revision = stripped.store_revision.saturating_add(1);
        lsm.commit(&state_after, &stripped)
            .expect("commit stripped");

        // Cutoff earlier than or equal to terminal_at_unix_ms (2_000) must NOT prune any terminal operations
        // (kills both `&&` -> `||` and `<` -> `<=` on `LsmStore::prune_history`).
        let pruned_early = lsm
            .prune_history(Some(2_000), Some(2_000), 100)
            .expect("early prune");
        assert_eq!(
            pruned_early.operations_deleted, 0,
            "terminal operations at or newer than ops_cutoff must not be pruned"
        );

        let pruned = lsm
            .prune_history(Some(5_000), Some(5_000), 100)
            .expect("prune");
        assert!(
            pruned.operations_deleted >= 1,
            "prune_history must prune aged terminal operations using persisted terminal_at_unix_ms even with empty audit_events"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
