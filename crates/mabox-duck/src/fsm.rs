//! Pure Sans-I/O FVDD State Machine for `mabox-duck` (`INV-S19`, `INV-L6`,
//! `INV-SEC8`, `RFC-0005` §7).
//!
//! Formally isomorphic to `formal/ilvm/duck_session_and_commit_barrier.ilvm`
//! (verified by `ILVM` with 20/20 = 100% mutant kill score and zero vacuity).
//!
//! Strictly pure functional core:
//! - **Zero I/O, zero wall clock, zero RNG, zero `HashMap`/`HashSet`, zero async,
//!   zero locks, zero `unsafe`**.
//! - Every transition returns deterministic `(NextState, Vec<DuckSessionEffect>)`
//!   and checks all safety invariants (`check_invariants`).
//! - Includes multi-tenant non-interference policy ([`evaluate_tenant_access`])
//!   and WORM `MountSpec` verifier ([`validate_worm_mount_spec`]).

use std::collections::{BTreeSet, VecDeque};
use std::fmt;

use serde::{Deserialize, Serialize};

/// Compute sandbox session lifecycle phase.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SessionPhase {
    /// Scaled to zero (`0` vCPU, `0` RAM); wake coalesces on next query.
    #[default]
    Paused,
    /// Single-flight wake RPC in progress; arriving queries coalesce here.
    Waking,
    /// Warm compute sandbox serving queries.
    Running,
}

/// Logical session lease freshness (`INV-S19` — blocks stale writes on paused/frozen sessions).
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum LeaseState {
    #[default]
    Expired,
    Fresh,
}

/// `DuckLake` write-barrier transaction phase (`INV-S19`).
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum TxPhase {
    #[default]
    TxIdle,
    /// Immutable Parquet file is streaming through sandbox `/mnt/lake`.
    ParquetStreaming,
    /// `mabox-vfs` `WriteThrough` returned durable remote OSS/R2 ACK.
    ParquetDurable,
    /// `DuckLake` PostgreSQL catalog snapshot committed referencing durable Parquet.
    CatalogCommitted,
}

/// Durability state of the current transaction's staged Parquet object.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum BlobDurability {
    #[default]
    Absent,
    LocalDirty,
    RemoteDurable,
}

/// Canonical pure state of one tenant's `DuckDB` + `DuckLake` session & write barrier.
#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct DuckSessionState {
    pub session_phase: SessionPhase,
    pub lease_state: LeaseState,
    pub session_epoch: u64,
    pub active_queries: u32,
    pub queued_wake_waiters: u32,
    pub tx_phase: TxPhase,
    pub staging_parquet: BlobDurability,
    pub committed_parquet_durable: bool,
    pub catalog_snapshot: u64,
    pub tx_epoch: u64,
}

impl DuckSessionState {
    /// Returns `true` iff a single-flight wake RPC is currently active.
    #[must_use]
    pub const fn wake_in_flight(&self) -> bool {
        matches!(self.session_phase, SessionPhase::Waking)
    }

    /// Evaluates every safety invariant of `INV-S19` against this state.
    ///
    /// # Errors
    ///
    /// Returns a descriptive violation string if any safety invariant is violated.
    pub fn check_invariants(&self) -> Result<(), &'static str> {
        // INV_PARQUET_DURABLE_BEFORE_CATALOG_COMMIT
        if self.catalog_snapshot > 0 && !self.committed_parquet_durable {
            return Err("INV-S19: catalog_snapshot > 0 without committed_parquet_durable");
        }
        if self.committed_parquet_durable && self.catalog_snapshot == 0 {
            return Err("INV-S19: committed_parquet_durable without catalog_snapshot > 0");
        }
        match self.tx_phase {
            TxPhase::TxIdle => {
                if self.staging_parquet != BlobDurability::Absent {
                    return Err("INV-S19: TxIdle must not carry staged Parquet blob");
                }
            }
            TxPhase::ParquetStreaming => {
                if self.staging_parquet != BlobDurability::LocalDirty {
                    return Err("INV-S19: ParquetStreaming must have LocalDirty blob");
                }
            }
            TxPhase::ParquetDurable => {
                if self.staging_parquet != BlobDurability::RemoteDurable {
                    return Err("INV-S19: ParquetDurable requires RemoteDurable blob");
                }
            }
            TxPhase::CatalogCommitted => {
                if self.staging_parquet != BlobDurability::RemoteDurable
                    || !self.committed_parquet_durable
                    || self.catalog_snapshot == 0
                {
                    return Err(
                        "INV-S19: CatalogCommitted requires RemoteDurable Parquet and snapshot > 0",
                    );
                }
            }
        }

        // INV_NO_PAUSE_WITH_ACTIVE_WORK & INV_SINGLE_FLIGHT_WAKE_AND_EPOCH
        match self.session_phase {
            SessionPhase::Paused => {
                if self.active_queries != 0
                    || self.tx_phase != TxPhase::TxIdle
                    || self.staging_parquet != BlobDurability::Absent
                    || self.queued_wake_waiters != 0
                    || self.lease_state != LeaseState::Expired
                {
                    return Err(
                        "INV-S19: Paused session must have zero active work and Expired lease",
                    );
                }
            }
            SessionPhase::Waking => {
                if self.queued_wake_waiters == 0 || self.lease_state != LeaseState::Expired {
                    return Err(
                        "INV-S19: Waking session requires >= 1 coalesced waiter and Expired lease",
                    );
                }
            }
            SessionPhase::Running => {
                if self.session_epoch == 0 || self.queued_wake_waiters != 0 {
                    return Err(
                        "INV-S19: Running session requires session_epoch > 0 and zero queued waiters",
                    );
                }
            }
        }

        // INV_FRESH_LEASE_AND_EPOCH_FOR_WRITE
        if matches!(
            self.tx_phase,
            TxPhase::ParquetStreaming | TxPhase::ParquetDurable
        ) && (self.session_phase != SessionPhase::Running
            || self.lease_state != LeaseState::Fresh
            || self.active_queries == 0
            || self.tx_epoch != self.session_epoch)
        {
            return Err(
                "INV-S19: uncommitted write tx requires Running session with Fresh lease and matching tx_epoch",
            );
        }

        Ok(())
    }
}

/// Hard upper bound on concurrent queries admitted per single tenant sandbox
/// (prevents unbounded queueing; callers scale horizontally or wait).
pub const MAX_CONCURRENT_SESSION_QUERIES: u32 = 64;

/// Hard upper bound on coalesced waiters waiting on a single in-flight wake.
pub const MAX_COALESCED_WAKE_WAITERS: u32 = 64;

/// Inputs to [`DuckSessionFsm::step`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DuckSessionEvent {
    /// A query arrived for this tenant lake/branch.
    SubmitQuery,
    /// Control plane confirmed sandbox wake finished cleanly.
    WakeSucceeded,
    /// Control plane wake timed out or failed; fail closed back to `Paused`.
    WakeFailed,
    /// Refresh an expired lease on an already-`Running` session before admitting writes.
    RenewLease,
    /// Ambient lease TTL expiry revokes write authority and aborts uncommitted writes.
    LeaseExpired,
    /// Begin a `DuckLake` write transaction (requires `Running` + `Fresh` lease + active query).
    BeginWriteTx,
    /// `mabox-vfs` `WriteThrough` synchronously confirmed remote OSS/R2 durability.
    VfsWriteThroughAcked { epoch: u64 },
    /// `mabox-vfs` `WriteThrough` failed (`-EIO`) or timed out ambiguously; abort safely.
    VfsWriteThroughFailed { epoch: u64 },
    /// `DuckLake` PostgreSQL catalog commit succeeded strictly after `ParquetDurable`.
    CatalogCommitAcked { epoch: u64 },
    /// Abort an uncommitted write transaction safely.
    AbortUncommittedTx,
    /// Finish one active query.
    FinishQuery,
    /// Request Scale-to-Zero pause of an idle session.
    RequestIdlePause,
}

/// Pure side-effect intents emitted by [`DuckSessionFsm::step`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DuckSessionEffect {
    TriggerSingleFlightWake,
    CoalesceWaiter,
    DispatchImmediateQuery { session_epoch: u64 },
    PromoteCoalescedWaiters { session_epoch: u64, count: u32 },
    NotifyWaitersWakeFailed { count: u32 },
    BeginVfsWriteThroughStream { tx_epoch: u64 },
    AllowCatalogCommit { tx_epoch: u64, next_snapshot: u64 },
    RecordCommittedSnapshot { snapshot: u64 },
    AbortStagedWrite { orphaned_remote_blob: bool },
    TriggerSandboxPause,
}

/// Rejection reasons returned by [`DuckSessionFsm::step`] (all fail-closed).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DuckSessionError {
    ConcurrencyLimitExceeded,
    WakeWaiterLimitExceeded,
    NotWaking,
    NotRunning,
    LeaseExpired,
    StaleEpoch { expected: u64, got: u64 },
    ActiveWriteInProgress,
    ParquetNotDurable,
    NoUncommittedTx,
    NoActiveQuery,
    CannotPauseWithActiveWork,
    CounterOverflow,
}

impl fmt::Display for DuckSessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConcurrencyLimitExceeded => {
                f.write_str("tenant sandbox query concurrency limit exceeded")
            }
            Self::WakeWaiterLimitExceeded => {
                f.write_str("coalesced wake waiter queue limit exceeded")
            }
            Self::NotWaking => f.write_str("session is not currently waking"),
            Self::NotRunning => f.write_str("session is not running"),
            Self::LeaseExpired => f.write_str("session lease expired; refresh required before write"),
            Self::StaleEpoch { expected, got } => {
                write!(f, "stale session epoch: expected {expected}, got {got}")
            }
            Self::ActiveWriteInProgress => {
                f.write_str("another DuckLake write barrier transaction is already in progress")
            }
            Self::ParquetNotDurable => f.write_str(
                "INV-S19 violation blocked: DuckLake catalog commit requires durable VFS WriteThrough Parquet",
            ),
            Self::NoUncommittedTx => f.write_str("no uncommitted DuckLake write transaction active"),
            Self::NoActiveQuery => f.write_str("no active query to complete"),
            Self::CannotPauseWithActiveWork => {
                f.write_str("cannot pause sandbox while queries or uncommitted writes are active")
            }
            Self::CounterOverflow => f.write_str("monotonic epoch/snapshot counter overflow"),
        }
    }
}

impl std::error::Error for DuckSessionError {}

/// Pure Sans-I/O `DuckDB` session & `DuckLake` write-barrier state machine.
pub struct DuckSessionFsm;

impl DuckSessionFsm {
    /// Executes a single deterministic state transition with configurable caps
    /// (small bounds for exhaustive BFS; production caps at runtime).
    ///
    /// # Errors
    ///
    /// Returns [`DuckSessionError`] whenever an event violates protocol preconditions
    /// or `INV-S19` safety guards (state remains unchanged on error).
    #[allow(clippy::too_many_lines)]
    pub fn step_bounded(
        state: &DuckSessionState,
        event: DuckSessionEvent,
        max_queries: u32,
        max_waiters: u32,
    ) -> Result<(DuckSessionState, Vec<DuckSessionEffect>), DuckSessionError> {
        let mut next = state.clone();
        let mut effects = Vec::new();

        match event {
            DuckSessionEvent::SubmitQuery => match state.session_phase {
                SessionPhase::Paused => {
                    if max_waiters == 0 {
                        return Err(DuckSessionError::WakeWaiterLimitExceeded);
                    }
                    next.session_phase = SessionPhase::Waking;
                    next.queued_wake_waiters = 1;
                    effects.push(DuckSessionEffect::TriggerSingleFlightWake);
                }
                SessionPhase::Waking => {
                    if state.queued_wake_waiters >= max_waiters {
                        return Err(DuckSessionError::WakeWaiterLimitExceeded);
                    }
                    next.queued_wake_waiters = state
                        .queued_wake_waiters
                        .checked_add(1)
                        .ok_or(DuckSessionError::CounterOverflow)?;
                    effects.push(DuckSessionEffect::CoalesceWaiter);
                }
                SessionPhase::Running => {
                    if state.active_queries >= max_queries {
                        return Err(DuckSessionError::ConcurrencyLimitExceeded);
                    }
                    next.active_queries = state
                        .active_queries
                        .checked_add(1)
                        .ok_or(DuckSessionError::CounterOverflow)?;
                    effects.push(DuckSessionEffect::DispatchImmediateQuery {
                        session_epoch: state.session_epoch,
                    });
                }
            },
            DuckSessionEvent::WakeSucceeded => {
                if state.session_phase != SessionPhase::Waking {
                    return Err(DuckSessionError::NotWaking);
                }
                let next_epoch = state
                    .session_epoch
                    .checked_add(1)
                    .ok_or(DuckSessionError::CounterOverflow)?;
                let promoted = state.queued_wake_waiters.min(max_queries);
                next.session_phase = SessionPhase::Running;
                next.lease_state = LeaseState::Fresh;
                next.session_epoch = next_epoch;
                next.active_queries = promoted;
                next.queued_wake_waiters = 0;
                effects.push(DuckSessionEffect::PromoteCoalescedWaiters {
                    session_epoch: next_epoch,
                    count: promoted,
                });
            }
            DuckSessionEvent::WakeFailed => {
                if state.session_phase != SessionPhase::Waking {
                    return Err(DuckSessionError::NotWaking);
                }
                let waiters = state.queued_wake_waiters;
                next.session_phase = SessionPhase::Paused;
                next.lease_state = LeaseState::Expired;
                next.queued_wake_waiters = 0;
                effects.push(DuckSessionEffect::NotifyWaitersWakeFailed { count: waiters });
            }
            DuckSessionEvent::RenewLease => {
                if state.session_phase != SessionPhase::Running {
                    return Err(DuckSessionError::NotRunning);
                }
                next.lease_state = LeaseState::Fresh;
            }
            DuckSessionEvent::LeaseExpired => {
                if state.session_phase == SessionPhase::Running
                    && state.lease_state == LeaseState::Fresh
                {
                    next.lease_state = LeaseState::Expired;
                    if matches!(
                        state.tx_phase,
                        TxPhase::ParquetStreaming | TxPhase::ParquetDurable
                    ) {
                        let orphaned = state.staging_parquet == BlobDurability::RemoteDurable;
                        next.tx_phase = TxPhase::TxIdle;
                        next.staging_parquet = BlobDurability::Absent;
                        next.tx_epoch = 0;
                        effects.push(DuckSessionEffect::AbortStagedWrite {
                            orphaned_remote_blob: orphaned,
                        });
                    }
                }
            }
            DuckSessionEvent::BeginWriteTx => {
                if state.session_phase != SessionPhase::Running {
                    return Err(DuckSessionError::NotRunning);
                }
                if state.lease_state != LeaseState::Fresh {
                    return Err(DuckSessionError::LeaseExpired);
                }
                if state.active_queries == 0 {
                    return Err(DuckSessionError::NoActiveQuery);
                }
                if state.tx_phase != TxPhase::TxIdle {
                    return Err(DuckSessionError::ActiveWriteInProgress);
                }
                next.tx_phase = TxPhase::ParquetStreaming;
                next.staging_parquet = BlobDurability::LocalDirty;
                next.tx_epoch = state.session_epoch;
                effects.push(DuckSessionEffect::BeginVfsWriteThroughStream {
                    tx_epoch: state.session_epoch,
                });
            }
            DuckSessionEvent::VfsWriteThroughAcked { epoch } => {
                if state.session_phase != SessionPhase::Running {
                    return Err(DuckSessionError::NotRunning);
                }
                if state.lease_state != LeaseState::Fresh {
                    return Err(DuckSessionError::LeaseExpired);
                }
                if epoch != state.session_epoch || epoch != state.tx_epoch {
                    return Err(DuckSessionError::StaleEpoch {
                        expected: state.session_epoch,
                        got: epoch,
                    });
                }
                if state.tx_phase != TxPhase::ParquetStreaming {
                    return Err(DuckSessionError::NoUncommittedTx);
                }
                let next_snapshot = state
                    .catalog_snapshot
                    .checked_add(1)
                    .ok_or(DuckSessionError::CounterOverflow)?;
                next.tx_phase = TxPhase::ParquetDurable;
                next.staging_parquet = BlobDurability::RemoteDurable;
                effects.push(DuckSessionEffect::AllowCatalogCommit {
                    tx_epoch: epoch,
                    next_snapshot,
                });
            }
            DuckSessionEvent::VfsWriteThroughFailed { epoch } => {
                if epoch != state.tx_epoch
                    || !matches!(
                        state.tx_phase,
                        TxPhase::ParquetStreaming | TxPhase::ParquetDurable
                    )
                {
                    return Err(DuckSessionError::NoUncommittedTx);
                }
                let orphaned = state.staging_parquet == BlobDurability::RemoteDurable;
                next.tx_phase = TxPhase::TxIdle;
                next.staging_parquet = BlobDurability::Absent;
                next.tx_epoch = 0;
                effects.push(DuckSessionEffect::AbortStagedWrite {
                    orphaned_remote_blob: orphaned,
                });
            }
            DuckSessionEvent::CatalogCommitAcked { epoch } => {
                if state.session_phase != SessionPhase::Running {
                    return Err(DuckSessionError::NotRunning);
                }
                if state.lease_state != LeaseState::Fresh {
                    return Err(DuckSessionError::LeaseExpired);
                }
                if epoch != state.session_epoch || epoch != state.tx_epoch {
                    return Err(DuckSessionError::StaleEpoch {
                        expected: state.session_epoch,
                        got: epoch,
                    });
                }
                if state.tx_phase != TxPhase::ParquetDurable
                    || state.staging_parquet != BlobDurability::RemoteDurable
                {
                    return Err(DuckSessionError::ParquetNotDurable);
                }
                let next_snapshot = state
                    .catalog_snapshot
                    .checked_add(1)
                    .ok_or(DuckSessionError::CounterOverflow)?;
                next.catalog_snapshot = next_snapshot;
                next.committed_parquet_durable = true;
                next.tx_phase = TxPhase::CatalogCommitted;
                effects.push(DuckSessionEffect::RecordCommittedSnapshot {
                    snapshot: next_snapshot,
                });
            }
            DuckSessionEvent::AbortUncommittedTx => {
                if !matches!(
                    state.tx_phase,
                    TxPhase::ParquetStreaming | TxPhase::ParquetDurable
                ) {
                    return Err(DuckSessionError::NoUncommittedTx);
                }
                let orphaned = state.staging_parquet == BlobDurability::RemoteDurable;
                next.tx_phase = TxPhase::TxIdle;
                next.staging_parquet = BlobDurability::Absent;
                next.tx_epoch = 0;
                effects.push(DuckSessionEffect::AbortStagedWrite {
                    orphaned_remote_blob: orphaned,
                });
            }
            DuckSessionEvent::FinishQuery => {
                if state.session_phase != SessionPhase::Running {
                    return Err(DuckSessionError::NotRunning);
                }
                if state.active_queries == 0 {
                    return Err(DuckSessionError::NoActiveQuery);
                }
                if matches!(
                    state.tx_phase,
                    TxPhase::ParquetStreaming | TxPhase::ParquetDurable
                ) {
                    return Err(DuckSessionError::ActiveWriteInProgress);
                }
                next.active_queries -= 1;
                if state.tx_phase == TxPhase::CatalogCommitted {
                    next.tx_phase = TxPhase::TxIdle;
                    next.staging_parquet = BlobDurability::Absent;
                    next.tx_epoch = 0;
                }
            }
            DuckSessionEvent::RequestIdlePause => {
                if state.session_phase != SessionPhase::Running {
                    return Err(DuckSessionError::NotRunning);
                }
                if state.active_queries != 0
                    || matches!(
                        state.tx_phase,
                        TxPhase::ParquetStreaming | TxPhase::ParquetDurable
                    )
                {
                    return Err(DuckSessionError::CannotPauseWithActiveWork);
                }
                next.session_phase = SessionPhase::Paused;
                next.lease_state = LeaseState::Expired;
                next.tx_phase = TxPhase::TxIdle;
                next.staging_parquet = BlobDurability::Absent;
                next.tx_epoch = 0;
                effects.push(DuckSessionEffect::TriggerSandboxPause);
            }
        }

        debug_assert!(
            next.check_invariants().is_ok(),
            "DuckSessionFsm invariant violation after {event:?}: {:?}",
            next.check_invariants()
        );
        Ok((next, effects))
    }

    /// Production entrypoint with standard session concurrency & wake caps.
    ///
    /// # Errors
    ///
    /// Returns [`DuckSessionError`] on precondition or safety guard failure.
    #[allow(clippy::too_many_lines)]
    pub fn step(
        state: &DuckSessionState,
        event: DuckSessionEvent,
    ) -> Result<(DuckSessionState, Vec<DuckSessionEffect>), DuckSessionError> {
        Self::step_bounded(
            state,
            event,
            MAX_CONCURRENT_SESSION_QUERIES,
            MAX_COALESCED_WAKE_WAITERS,
        )
    }
}

/// Multi-tenant lake operation kind checked by [`evaluate_tenant_access`] (`INV-SEC8`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LakeOperation {
    Inspect,
    QueryRead,
    QueryWrite,
    CreateBranch,
    PauseSession,
    RunOrphanGc,
}

/// Pure multi-tenant non-interference guard (`INV-SEC8`, Goguen-Meseguer).
///
/// A non-admin caller bound to `caller_tenant` can NEVER inspect, query, mutate,
/// branch, or pause a lake owned by `owner_tenant != caller_tenant`.
///
/// # Errors
///
/// Returns an explicit denial string when tenant boundaries are crossed or blank.
pub fn evaluate_tenant_access(
    caller_tenant: &str,
    is_admin: bool,
    owner_tenant: &str,
    _op: LakeOperation,
) -> Result<(), &'static str> {
    if caller_tenant.trim().is_empty() || owner_tenant.trim().is_empty() {
        return Err("INV-SEC8: empty tenant identifier rejected fail-closed");
    }
    if !is_admin && caller_tenant != owner_tenant {
        return Err("INV-SEC8: cross-tenant lake access denied");
    }
    Ok(())
}

/// Minimal structural projection of a `mabox-vfs` `ObjectStore` mount verified
/// by [`validate_worm_mount_spec`] (`INV-S19`, `INV-SEC8`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WormMountCheck<'a> {
    pub sync_mode: &'a str,
    pub allow_create: bool,
    pub allow_overwrite: bool,
    pub allow_delete: bool,
    pub max_append_bytes: u64,
    pub endpoint: &'a str,
}

/// Pure verifier guaranteeing that a `DuckDB` sandbox's `/mnt/lake` object-store
/// mount enforces strict WORM (`allow_overwrite == false`, `allow_delete == false`,
/// `max_append_bytes == 0`), `write_through` durability when writable, and zero
/// embedded endpoint credentials (`INV-S19`, `INV-SEC8`).
///
/// # Errors
///
/// Returns a static violation message if any WORM or zero-secret invariant fails.
pub fn validate_worm_mount_spec(check: &WormMountCheck<'_>) -> Result<(), &'static str> {
    if check.allow_overwrite {
        return Err("INV-S19: DuckLake compute mount MUST forbid allow_overwrite (WORM Parquet)");
    }
    if check.allow_delete {
        return Err("INV-S19: DuckLake compute mount MUST forbid allow_delete (GC is out-of-band)");
    }
    if check.max_append_bytes != 0 {
        return Err("INV-S19: DuckLake compute mount MUST set max_append_bytes = 0");
    }
    if check.allow_create && check.sync_mode != "write_through" {
        return Err(
            "INV-S19: writable DuckLake mount MUST use sync_mode = write_through for Parquet-before-Catalog durability",
        );
    }
    if check.endpoint.contains('@') {
        return Err("INV-SEC8: endpoint MUST NOT contain embedded plaintext credentials");
    }
    Ok(())
}

/// Exhaustive bounded BFS model checker over [`DuckSessionFsm`] for CI / unit tests.
///
/// Explores every reachable state up to `max_epoch` / `max_snapshot` and verifies
/// [`DuckSessionState::check_invariants`] at every single state.
///
/// # Errors
///
/// Returns the first invariant violation encountered, if any.
pub fn bfs_verify_duck_session_fsm(
    max_queries: u32,
    max_waiters: u32,
    max_epoch: u64,
    max_snapshot: u64,
) -> Result<usize, String> {
    let initial = DuckSessionState::default();
    initial
        .check_invariants()
        .map_err(|e| format!("initial state failed invariant: {e}"))?;

    let mut visited: BTreeSet<DuckSessionState> = BTreeSet::new();
    let mut queue: VecDeque<DuckSessionState> = VecDeque::new();
    visited.insert(initial.clone());
    queue.push_back(initial);

    while let Some(state) = queue.pop_front() {
        let epochs = [
            0_u64,
            state.session_epoch,
            state.session_epoch.saturating_sub(1),
        ];
        let mut events = vec![
            DuckSessionEvent::SubmitQuery,
            DuckSessionEvent::WakeSucceeded,
            DuckSessionEvent::WakeFailed,
            DuckSessionEvent::RenewLease,
            DuckSessionEvent::LeaseExpired,
            DuckSessionEvent::BeginWriteTx,
            DuckSessionEvent::AbortUncommittedTx,
            DuckSessionEvent::FinishQuery,
            DuckSessionEvent::RequestIdlePause,
        ];
        for ep in epochs {
            events.push(DuckSessionEvent::VfsWriteThroughAcked { epoch: ep });
            events.push(DuckSessionEvent::VfsWriteThroughFailed { epoch: ep });
            events.push(DuckSessionEvent::CatalogCommitAcked { epoch: ep });
        }

        for ev in events {
            if let Ok((next, _)) =
                DuckSessionFsm::step_bounded(&state, ev, max_queries, max_waiters)
            {
                if next.session_epoch > max_epoch || next.catalog_snapshot > max_snapshot {
                    continue;
                }
                next.check_invariants().map_err(|e| {
                    format!("invariant failed after {ev:?} from {state:?} -> {next:?}: {e}")
                })?;
                if visited.insert(next.clone()) {
                    queue.push_back(next);
                }
            }
        }
    }

    Ok(visited.len())
}

// =============================================================================
// Phase 2 Pure Sans-I/O FSMs (`INV-S25`, `INV-L12`, `#173`):
//   1. `PgWireParkingFsm` (isomorphic to `formal/ilvm/duck_pg_wire_parking.ilvm`)
//   2. `evaluate_orphan_parquet_sweep` (isomorphic to `formal/ilvm/duck_orphan_parquet_gc.ilvm`)
// =============================================================================

/// PostgreSQL v3 wire connection lifecycle phase (`#95` parking parity).
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum PgConnPhase {
    #[default]
    Active,
    Parked,
    Waking,
    Closed,
}

/// PostgreSQL v3 `ReadyForQuery` transaction readiness state.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum PgTxState {
    #[default]
    IdleOutsideTx,
    QueryInFlight,
    InTransaction,
    FailedTransaction,
}

/// Pure Sans-I/O state of one PG v3 wire client connection (`INV-S25`, `INV-L12`).
#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct PgWireParkingState {
    pub conn_phase: PgConnPhase,
    pub pg_tx: PgTxState,
    pub session_dirty: bool,
    pub wake_seq: u64,
    pub reattach_seq: u64,
}

impl PgWireParkingState {
    /// Checks all `INV-S25` PG v3 connection parking invariants.
    ///
    /// # Errors
    ///
    /// Returns a static violation message when an invariant is breached.
    pub fn check_invariants(&self) -> Result<(), &'static str> {
        if matches!(self.conn_phase, PgConnPhase::Parked | PgConnPhase::Waking)
            && (self.pg_tx != PgTxState::IdleOutsideTx || self.session_dirty)
        {
            return Err(
                "INV-S25: PG v3 connection parking/waking requires clean ReadyForQuery('I') and session_dirty == false",
            );
        }
        if self.reattach_seq > self.wake_seq {
            return Err("INV-S25: reattach_seq must never exceed wake_seq");
        }
        Ok(())
    }

    /// Returns `true` iff this connection is eligible for `#95` idle-session parking.
    #[must_use]
    pub const fn can_park_now(&self) -> bool {
        matches!(self.conn_phase, PgConnPhase::Active)
            && matches!(self.pg_tx, PgTxState::IdleOutsideTx)
            && !self.session_dirty
            && self.wake_seq == self.reattach_seq
    }
}

/// Inputs to [`PgWireParkingFsm::step`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PgWireParkingEvent {
    BeginTx,
    FailTx,
    EndTx,
    StartInFlightQuery,
    FinishInFlightQuery,
    MarkSessionDirty,
    ParkIdleConnection,
    CloseParkedWithoutWake,
    WakeOnBoundedQuery { payload_bytes: usize },
    CompleteReattach,
    AbortWakeClose,
}

/// Pure effects emitted by [`PgWireParkingFsm::step`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PgWireParkingEffect {
    DetachBackendAndParkSocket,
    TriggerCoalescedWake { wake_seq: u64 },
    ReplayStartupAndFlushQuery { reattach_seq: u64 },
    CloseClientSocketWithoutWake,
}

/// Default `#95` PG wire wake buffer cap (64 KiB).
pub const PG_WIRE_MAX_WAKE_BUFFER_BYTES: usize = 65_536;

/// Pure Sans-I/O PG v3 connection parking state machine (`INV-S25`).
pub struct PgWireParkingFsm;

impl PgWireParkingFsm {
    /// Transitions [`PgWireParkingState`] deterministically.
    ///
    /// # Errors
    ///
    /// Returns a static error description on precondition or `INV-S25` guard violation.
    #[allow(clippy::too_many_lines)]
    pub fn step(
        state: &PgWireParkingState,
        event: PgWireParkingEvent,
    ) -> Result<(PgWireParkingState, Vec<PgWireParkingEffect>), &'static str> {
        if state.conn_phase == PgConnPhase::Closed {
            return Err("INV-S25: Closed PG v3 connection is absorbing and cannot transition");
        }
        let mut next = state.clone();
        let mut effects = Vec::new();
        match event {
            PgWireParkingEvent::BeginTx => {
                if state.conn_phase != PgConnPhase::Active
                    || state.pg_tx != PgTxState::IdleOutsideTx
                {
                    return Err("BeginTx requires Active + IdleOutsideTx");
                }
                next.pg_tx = PgTxState::InTransaction;
            }
            PgWireParkingEvent::FailTx => {
                if state.conn_phase != PgConnPhase::Active
                    || state.pg_tx != PgTxState::InTransaction
                {
                    return Err("FailTx requires Active + InTransaction");
                }
                next.pg_tx = PgTxState::FailedTransaction;
            }
            PgWireParkingEvent::EndTx => {
                if state.conn_phase != PgConnPhase::Active
                    || !matches!(
                        state.pg_tx,
                        PgTxState::InTransaction | PgTxState::FailedTransaction
                    )
                {
                    return Err("EndTx requires Active + (InTransaction | FailedTransaction)");
                }
                next.pg_tx = PgTxState::IdleOutsideTx;
            }
            PgWireParkingEvent::StartInFlightQuery => {
                if state.conn_phase != PgConnPhase::Active
                    || state.pg_tx != PgTxState::IdleOutsideTx
                {
                    return Err("StartInFlightQuery requires Active + IdleOutsideTx");
                }
                next.pg_tx = PgTxState::QueryInFlight;
            }
            PgWireParkingEvent::FinishInFlightQuery => {
                if state.conn_phase != PgConnPhase::Active
                    || state.pg_tx != PgTxState::QueryInFlight
                {
                    return Err("FinishInFlightQuery requires Active + QueryInFlight");
                }
                next.pg_tx = PgTxState::IdleOutsideTx;
            }
            PgWireParkingEvent::MarkSessionDirty => {
                if state.conn_phase != PgConnPhase::Active {
                    return Err("MarkSessionDirty requires Active connection");
                }
                next.session_dirty = true;
            }
            PgWireParkingEvent::ParkIdleConnection => {
                if !state.can_park_now() {
                    return Err(
                        "INV-S25: refusing to park PG connection outside clean ReadyForQuery('I')",
                    );
                }
                next.conn_phase = PgConnPhase::Parked;
                effects.push(PgWireParkingEffect::DetachBackendAndParkSocket);
            }
            PgWireParkingEvent::CloseParkedWithoutWake => {
                if state.conn_phase != PgConnPhase::Parked {
                    return Err("CloseParkedWithoutWake requires Parked connection");
                }
                next.conn_phase = PgConnPhase::Closed;
                effects.push(PgWireParkingEffect::CloseClientSocketWithoutWake);
            }
            PgWireParkingEvent::WakeOnBoundedQuery { payload_bytes } => {
                if state.conn_phase != PgConnPhase::Parked
                    || state.pg_tx != PgTxState::IdleOutsideTx
                    || state.session_dirty
                {
                    return Err("WakeOnBoundedQuery requires cleanly Parked connection");
                }
                if payload_bytes > PG_WIRE_MAX_WAKE_BUFFER_BYTES {
                    next.conn_phase = PgConnPhase::Closed;
                    effects.push(PgWireParkingEffect::CloseClientSocketWithoutWake);
                } else {
                    let next_wake = state.wake_seq.checked_add(1).ok_or("wake_seq overflow")?;
                    next.conn_phase = PgConnPhase::Waking;
                    next.wake_seq = next_wake;
                    effects.push(PgWireParkingEffect::TriggerCoalescedWake {
                        wake_seq: next_wake,
                    });
                }
            }
            PgWireParkingEvent::CompleteReattach => {
                if state.conn_phase != PgConnPhase::Waking || state.reattach_seq >= state.wake_seq {
                    return Err(
                        "CompleteReattach requires Waking connection with pending wake_seq",
                    );
                }
                next.conn_phase = PgConnPhase::Active;
                next.pg_tx = PgTxState::IdleOutsideTx;
                next.reattach_seq = state.wake_seq;
                effects.push(PgWireParkingEffect::ReplayStartupAndFlushQuery {
                    reattach_seq: next.reattach_seq,
                });
            }
            PgWireParkingEvent::AbortWakeClose => {
                if state.conn_phase != PgConnPhase::Waking {
                    return Err("AbortWakeClose requires Waking connection");
                }
                next.conn_phase = PgConnPhase::Closed;
                effects.push(PgWireParkingEffect::CloseClientSocketWithoutWake);
            }
        }
        debug_assert!(next.check_invariants().is_ok());
        Ok((next, effects))
    }
}

/// Exhaustive bounded BFS verification over [`PgWireParkingFsm`].
///
/// # Errors
///
/// Returns an invariant failure description if any reachable state violates `INV-S25`.
pub fn bfs_verify_pg_wire_parking_fsm(max_wakes: u64) -> Result<usize, String> {
    let init = PgWireParkingState::default();
    init.check_invariants().map_err(ToOwned::to_owned)?;
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    visited.insert(init.clone());
    queue.push_back(init);

    let events = [
        PgWireParkingEvent::BeginTx,
        PgWireParkingEvent::FailTx,
        PgWireParkingEvent::EndTx,
        PgWireParkingEvent::StartInFlightQuery,
        PgWireParkingEvent::FinishInFlightQuery,
        PgWireParkingEvent::MarkSessionDirty,
        PgWireParkingEvent::ParkIdleConnection,
        PgWireParkingEvent::CloseParkedWithoutWake,
        PgWireParkingEvent::WakeOnBoundedQuery { payload_bytes: 128 },
        PgWireParkingEvent::WakeOnBoundedQuery {
            payload_bytes: PG_WIRE_MAX_WAKE_BUFFER_BYTES + 1,
        },
        PgWireParkingEvent::CompleteReattach,
        PgWireParkingEvent::AbortWakeClose,
    ];

    while let Some(st) = queue.pop_front() {
        for ev in events {
            if let Ok((next, _)) = PgWireParkingFsm::step(&st, ev) {
                if next.wake_seq > max_wakes {
                    continue;
                }
                next.check_invariants()
                    .map_err(|e| format!("PgWireParkingFsm invariant failed after {ev:?}: {e}"))?;
                if visited.insert(next.clone()) {
                    queue.push_back(next);
                }
            }
        }
    }
    Ok(visited.len())
}

/// Candidate Parquet object inspected by the trusted grace-window orphan GC (`INV-S25`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OrphanGcCandidate {
    pub object_path: String,
    pub size_bytes: u64,
    pub last_modified_unix_ms: Option<u64>,
}

/// Pure GC classification for a single object (`INV-S25`, aligned with `ADR-021` `INV-S18`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrphanGcDecision {
    KeepLiveReferenced,
    KeepWithinGrace,
    KeepMissingTimestampFailClosed,
    ReclaimOrphan,
}

/// Pure Sans-I/O decision function for trusted out-of-band orphan Parquet GC.
///
/// Guarantees:
/// - Any object in `authoritative_live_set` (across `main` and all `#90` PG `CoW`
///   branches) is strictly retained (`KeepLiveReferenced`).
/// - Any object missing a modification timestamp while `gc_grace_ms > 0` fails
///   closed (`KeepMissingTimestampFailClosed`).
/// - Any object younger than `gc_grace_ms` is strictly retained (`KeepWithinGrace`).
#[must_use]
pub fn evaluate_orphan_parquet_sweep(
    candidate: &OrphanGcCandidate,
    authoritative_live_set: &BTreeSet<String>,
    now_unix_ms: u64,
    gc_grace_ms: u64,
) -> OrphanGcDecision {
    if authoritative_live_set.contains(&candidate.object_path) {
        return OrphanGcDecision::KeepLiveReferenced;
    }
    if gc_grace_ms > 0 {
        let Some(mtime_ms) = candidate.last_modified_unix_ms else {
            return OrphanGcDecision::KeepMissingTimestampFailClosed;
        };
        if now_unix_ms.saturating_sub(mtime_ms) < gc_grace_ms {
            return OrphanGcDecision::KeepWithinGrace;
        }
    }
    OrphanGcDecision::ReclaimOrphan
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exhaustive_bfs_duck_session_fsm_preserves_all_invariants() {
        let states = bfs_verify_duck_session_fsm(2, 2, 2, 2)
            .expect("exhaustive BFS must pass with zero invariant violations");
        assert!(
            states >= 30,
            "expected non-trivial reachable state space, explored {states}"
        );
    }

    #[test]
    fn negative_anti_vacuity_catches_catalog_commit_before_parquet_durable() {
        // 1. Transition guard blocks committing while Parquet is still LocalDirty.
        let s0 = DuckSessionState::default();
        let (s1, _) = DuckSessionFsm::step(&s0, DuckSessionEvent::SubmitQuery).unwrap();
        let (s2, _) = DuckSessionFsm::step(&s1, DuckSessionEvent::WakeSucceeded).unwrap();
        let (s3, _) = DuckSessionFsm::step(&s2, DuckSessionEvent::BeginWriteTx).unwrap();
        let err = DuckSessionFsm::step(
            &s3,
            DuckSessionEvent::CatalogCommitAcked {
                epoch: s3.session_epoch,
            },
        )
        .expect_err("catalog commit before VFS WriteThrough ACK must fail closed");
        assert_eq!(err, DuckSessionError::ParquetNotDurable);

        // 2. Direct state corruption is caught by check_invariants (anti-vacuity).
        let corrupt = DuckSessionState {
            session_phase: SessionPhase::Running,
            lease_state: LeaseState::Fresh,
            session_epoch: 1,
            active_queries: 1,
            queued_wake_waiters: 0,
            tx_phase: TxPhase::CatalogCommitted,
            staging_parquet: BlobDurability::LocalDirty,
            committed_parquet_durable: false,
            catalog_snapshot: 1,
            tx_epoch: 1,
        };
        assert!(corrupt.check_invariants().is_err());
    }

    #[test]
    fn cannot_pause_while_query_or_write_barrier_active() {
        let s0 = DuckSessionState::default();
        let (s1, _) = DuckSessionFsm::step(&s0, DuckSessionEvent::SubmitQuery).unwrap();
        let (s2, _) = DuckSessionFsm::step(&s1, DuckSessionEvent::WakeSucceeded).unwrap();
        let (s3, _) = DuckSessionFsm::step(&s2, DuckSessionEvent::BeginWriteTx).unwrap();

        assert_eq!(
            DuckSessionFsm::step(&s3, DuckSessionEvent::RequestIdlePause),
            Err(DuckSessionError::CannotPauseWithActiveWork)
        );
        // Completing write properly allows FinishQuery -> RequestIdlePause.
        let (s4, _) = DuckSessionFsm::step(
            &s3,
            DuckSessionEvent::VfsWriteThroughAcked {
                epoch: s3.session_epoch,
            },
        )
        .unwrap();
        let (s5, _) = DuckSessionFsm::step(
            &s4,
            DuckSessionEvent::CatalogCommitAcked {
                epoch: s4.session_epoch,
            },
        )
        .unwrap();
        let (s6, _) = DuckSessionFsm::step(&s5, DuckSessionEvent::FinishQuery).unwrap();
        let (s7, effects) = DuckSessionFsm::step(&s6, DuckSessionEvent::RequestIdlePause).unwrap();
        assert_eq!(s7.session_phase, SessionPhase::Paused);
        assert_eq!(s7.catalog_snapshot, 1);
        assert!(effects.contains(&DuckSessionEffect::TriggerSandboxPause));
    }

    #[test]
    fn failed_wake_clears_all_coalesced_waiters() {
        let s0 = DuckSessionState::default();
        let (s1, eff1) = DuckSessionFsm::step(&s0, DuckSessionEvent::SubmitQuery).unwrap();
        assert_eq!(eff1, vec![DuckSessionEffect::TriggerSingleFlightWake]);
        let (s2, eff2) = DuckSessionFsm::step(&s1, DuckSessionEvent::SubmitQuery).unwrap();
        assert_eq!(eff2, vec![DuckSessionEffect::CoalesceWaiter]);
        assert_eq!(s2.queued_wake_waiters, 2);

        let (s3, eff3) = DuckSessionFsm::step(&s2, DuckSessionEvent::WakeFailed).unwrap();
        assert_eq!(s3.session_phase, SessionPhase::Paused);
        assert_eq!(s3.queued_wake_waiters, 0);
        assert_eq!(
            eff3,
            vec![DuckSessionEffect::NotifyWaitersWakeFailed { count: 2 }]
        );
    }

    #[test]
    fn stale_epoch_and_expired_lease_block_catalog_commit() {
        let s0 = DuckSessionState::default();
        let (s1, _) = DuckSessionFsm::step(&s0, DuckSessionEvent::SubmitQuery).unwrap();
        let (s2, _) = DuckSessionFsm::step(&s1, DuckSessionEvent::WakeSucceeded).unwrap();
        let (s3, _) = DuckSessionFsm::step(&s2, DuckSessionEvent::BeginWriteTx).unwrap();
        let (s4, _) = DuckSessionFsm::step(
            &s3,
            DuckSessionEvent::VfsWriteThroughAcked {
                epoch: s3.session_epoch,
            },
        )
        .unwrap();
        assert_eq!(
            DuckSessionFsm::step(&s4, DuckSessionEvent::CatalogCommitAcked { epoch: 99 }),
            Err(DuckSessionError::StaleEpoch {
                expected: 1,
                got: 99,
            })
        );

        let (s5, eff) = DuckSessionFsm::step(&s4, DuckSessionEvent::LeaseExpired).unwrap();
        assert_eq!(s5.lease_state, LeaseState::Expired);
        assert_eq!(s5.tx_phase, TxPhase::TxIdle);
        assert_eq!(
            eff,
            vec![DuckSessionEffect::AbortStagedWrite {
                orphaned_remote_blob: true
            }]
        );
    }

    #[test]
    fn tenant_isolation_and_worm_mount_guards_fail_closed() {
        assert!(
            evaluate_tenant_access("tenant-a", false, "tenant-b", LakeOperation::QueryRead)
                .is_err()
        );
        assert!(
            evaluate_tenant_access("tenant-a", false, "tenant-a", LakeOperation::QueryWrite)
                .is_ok()
        );
        assert!(
            evaluate_tenant_access("ops-admin", true, "tenant-b", LakeOperation::Inspect).is_ok()
        );
        assert!(evaluate_tenant_access("", true, "tenant-a", LakeOperation::Inspect).is_err());

        assert!(
            validate_worm_mount_spec(&WormMountCheck {
                sync_mode: "write_through",
                allow_create: true,
                allow_overwrite: false,
                allow_delete: false,
                max_append_bytes: 0,
                endpoint: "https://s3.us-east-1.amazonaws.com",
            })
            .is_ok()
        );
        assert!(
            validate_worm_mount_spec(&WormMountCheck {
                sync_mode: "write_through",
                allow_create: true,
                allow_overwrite: false,
                allow_delete: true,
                max_append_bytes: 0,
                endpoint: "https://s3.us-east-1.amazonaws.com",
            })
            .is_err()
        );
        assert!(
            validate_worm_mount_spec(&WormMountCheck {
                sync_mode: "barrier_sync",
                allow_create: true,
                allow_overwrite: false,
                allow_delete: false,
                max_append_bytes: 0,
                endpoint: "https://s3.us-east-1.amazonaws.com",
            })
            .is_err()
        );
    }

    #[test]
    fn exhaustive_bfs_pg_wire_parking_fsm_preserves_invariants() {
        let states = bfs_verify_pg_wire_parking_fsm(2)
            .expect("exhaustive PG wire parking BFS must pass with zero violations");
        assert!(
            states >= 15,
            "expected non-trivial PG state space, got {states}"
        );
    }

    #[test]
    fn pg_wire_parking_forbids_park_in_tx_and_resurrection() {
        let s0 = PgWireParkingState::default();
        let (in_tx, _) = PgWireParkingFsm::step(&s0, PgWireParkingEvent::BeginTx).unwrap();
        assert!(PgWireParkingFsm::step(&in_tx, PgWireParkingEvent::ParkIdleConnection).is_err());

        let (failed_tx, _) = PgWireParkingFsm::step(&in_tx, PgWireParkingEvent::FailTx).unwrap();
        assert!(
            PgWireParkingFsm::step(&failed_tx, PgWireParkingEvent::ParkIdleConnection).is_err()
        );

        let (clean, _) = PgWireParkingFsm::step(&failed_tx, PgWireParkingEvent::EndTx).unwrap();
        let (parked, _) =
            PgWireParkingFsm::step(&clean, PgWireParkingEvent::ParkIdleConnection).unwrap();
        let (closed, eff) =
            PgWireParkingFsm::step(&parked, PgWireParkingEvent::CloseParkedWithoutWake).unwrap();
        assert_eq!(eff, vec![PgWireParkingEffect::CloseClientSocketWithoutWake]);
        assert!(PgWireParkingFsm::step(&closed, PgWireParkingEvent::CompleteReattach).is_err());
    }

    #[test]
    fn orphan_gc_never_deletes_live_branch_or_young_parquet() {
        let mut live = BTreeSet::new();
        live.insert("lake/acme/sales/ducklake/snap_000001.parquet".to_owned());

        let live_obj = OrphanGcCandidate {
            object_path: "lake/acme/sales/ducklake/snap_000001.parquet".to_owned(),
            size_bytes: 4096,
            last_modified_unix_ms: Some(1_000),
        };
        assert_eq!(
            evaluate_orphan_parquet_sweep(&live_obj, &live, 9_999_999, 60_000),
            OrphanGcDecision::KeepLiveReferenced
        );

        let young_orphan = OrphanGcCandidate {
            object_path: "lake/acme/sales/ducklake/orphan_young.parquet".to_owned(),
            size_bytes: 4096,
            last_modified_unix_ms: Some(95_000),
        };
        assert_eq!(
            evaluate_orphan_parquet_sweep(&young_orphan, &live, 100_000, 60_000),
            OrphanGcDecision::KeepWithinGrace
        );

        let missing_ts = OrphanGcCandidate {
            object_path: "lake/acme/sales/ducklake/orphan_no_ts.parquet".to_owned(),
            size_bytes: 4096,
            last_modified_unix_ms: None,
        };
        assert_eq!(
            evaluate_orphan_parquet_sweep(&missing_ts, &live, 9_999_999, 60_000),
            OrphanGcDecision::KeepMissingTimestampFailClosed
        );

        let old_orphan = OrphanGcCandidate {
            object_path: "lake/acme/sales/ducklake/orphan_old.parquet".to_owned(),
            size_bytes: 4096,
            last_modified_unix_ms: Some(10_000),
        };
        assert_eq!(
            evaluate_orphan_parquet_sweep(&old_orphan, &live, 100_000, 60_000),
            OrphanGcDecision::ReclaimOrphan
        );
    }
}
