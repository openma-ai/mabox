//! Declarative Managed HA PostgreSQL orchestration layered cleanly over
//! `mabox`'s DB-agnostic sandbox kernel (Issue #90).
//!
//! Covers four orthogonal building blocks without leaking database logic into
//! the core sandbox runtime:
//! 1. **3-AZ Durable Patroni Cluster Plans** ([`build_durable_pg_replica_plans`]):
//!    generates standard [`SandboxPolicy`] specs pinned with
//!    [`AntiAffinityPolicy::hard_az`], `failsafe_mode: true`,
//!    `synchronous_mode: true`, `use_pg_rewind: true`, `WAL-G` continuous
//!    archiving, and `DisruptionPolicy::NeverForcePause`.
//! 2. **Rolling `standby.signal` Compactor** ([`build_compactor_sandbox_plan`],
//!    [`PgCompactorOrchestrator`]): boots a short-lived archive-standby sandbox
//!    from `Base_{N-1}`, replays recent `WAL-G` segments while staying strictly
//!    on the primary timeline (no promote), flushes a clean restartpoint,
//!    publishes compact `Base_N` into `mabox` OSS CAS, and terminates to zero
//!    with **zero primary I/O impact**.
//! 3. **Instant `CoW` Fork & PITR Time Machine** ([`build_cow_fork_sandbox_plan`]):
//!    boots ephemeral preview/agent/PITR branches lazily mounting `Base_N` +
//!    tail `WAL-G` replay onto a fresh timeline with warm base cache affinity
//!    and automatic idle `autopause` scale-to-zero.
//! 4. **Linearizable 5-Step Branch-to-Production Promotion**
//!    ([`PgPromotionOrchestrator`]): executes every planned switchover step
//!    strictly via the verified pure Sans-I/O [`PgPromotionFsm`] (`INV-S14`),
//!    guaranteeing zero dual-writes, zero lost commits (`replayed_lsn >= final_lsn`),
//!    atomic route generation bump, and fail-closed pre-commit rollback.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;

use mabox_core::fsm::PureStateMachine;
use mabox_core::fsm::postgres_ha::{
    PgPromotionEffect, PgPromotionError, PgPromotionEvent, PgPromotionFsm, PgPromotionPhase,
    PgPromotionState, PromotionAbortReason,
};
use mabox_core::{AntiAffinityPolicy, SandboxId};
pub use mabox_protocol::{
    DEFAULT_COW_FORK_AUTOPAUSE_IDLE_MS, DEFAULT_DURABLE_PG_REPLICAS,
    DEFAULT_PATRONI_LOOP_WAIT_SECS, DEFAULT_PATRONI_TTL_SECS, DEFAULT_PROMOTION_MAX_REPLAY_POLLS,
    PgBaselineRef, PgCompactorSpec, PgCowForkSpec, PgDurableClusterSpec, PgPitrTarget,
    PgPromotionPlan, PgPromotionReceipt, PgWalArchiveConfig, validate_cas_sha256,
};

use crate::{
    AutopausePolicy, CheckpointDurability, ControlError, DisruptionPolicy, PersistedSpec,
    RestoreMode, SandboxKey, SandboxPolicy, normalize_pool_id,
};

/// Boxed future alias matching [`crate::repository::RepoFuture`].
pub type PgHaFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Standard DB-agnostic sandbox creation inputs synthesized for a Managed PG
/// replica, rolling compactor, or `CoW` Fork / PITR branch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PgSandboxLaunchPlan {
    pub key: SandboxKey,
    pub spec: PersistedSpec,
    pub policy: SandboxPolicy,
}

fn apply_walg_env(env: &mut BTreeMap<String, String>, wal: &PgWalArchiveConfig) {
    env.insert("WALG_S3_PREFIX".to_owned(), wal.walg_s3_prefix());
    env.insert("AWS_ENDPOINT".to_owned(), wal.endpoint.trim().to_owned());
    if let Some(region) = wal
        .region
        .as_deref()
        .map(str::trim)
        .filter(|r| !r.is_empty())
    {
        env.insert("AWS_REGION".to_owned(), region.to_owned());
    }
    env.insert(
        "MABOX_PG_ARCHIVE_COMMAND".to_owned(),
        "wal-g wal-push %p".to_owned(),
    );
    env.insert(
        "MABOX_PG_RESTORE_COMMAND".to_owned(),
        "wal-g wal-fetch %f %p".to_owned(),
    );
}

/// Builds `spec.replica_count` cross-AZ anti-affinity sandbox launch plans for
/// a Durable HA PostgreSQL cluster managed by Patroni over `mabox-dcs`.
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] or [`ControlError::InvalidIdentity`]
/// when `spec` fails validation.
pub fn build_durable_pg_replica_plans(
    spec: &PgDurableClusterSpec,
) -> Result<Vec<PgSandboxLaunchPlan>, ControlError> {
    spec.validate().map_err(ControlError::InvalidSpec)?;
    let aa_key = spec.effective_anti_affinity_key();
    let dcs_csv = spec
        .dcs_endpoints
        .iter()
        .map(|s| s.trim())
        .collect::<Vec<_>>()
        .join(",");
    let pool = normalize_pool_id(&spec.pool).to_owned();

    let mut plans = Vec::with_capacity(usize::from(spec.replica_count));
    for idx in 1..=spec.replica_count {
        let sandbox_name = format!("pg-{}-r{idx}", spec.cluster_id.trim());
        let sandbox_id = SandboxId::new(sandbox_name)
            .map_err(|err| ControlError::InvalidIdentity(err.to_string()))?;
        let key = SandboxKey::new(spec.tenant.trim(), sandbox_id)?;

        let mut env = BTreeMap::new();
        env.insert("MABOX_PG_MODE".to_owned(), "patroni_ha".to_owned());
        env.insert(
            "PATRONI_SCOPE".to_owned(),
            spec.cluster_id.trim().to_owned(),
        );
        env.insert("PATRONI_NAME".to_owned(), key.sandbox.as_str().to_owned());
        env.insert("MABOX_DCS_ENDPOINTS".to_owned(), dcs_csv.clone());
        env.insert("PATRONI_FAILSAFE_MODE".to_owned(), "true".to_owned());
        env.insert("PATRONI_SYNCHRONOUS_MODE".to_owned(), "true".to_owned());
        env.insert("PATRONI_USE_PG_REWIND".to_owned(), "true".to_owned());
        env.insert(
            "PATRONI_LOOP_WAIT".to_owned(),
            DEFAULT_PATRONI_LOOP_WAIT_SECS.to_string(),
        );
        env.insert(
            "PATRONI_TTL".to_owned(),
            DEFAULT_PATRONI_TTL_SECS.to_string(),
        );
        apply_walg_env(&mut env, &spec.wal_archive);

        let mut labels = BTreeMap::new();
        labels.insert("mabox.pg.role".to_owned(), "durable_replica".to_owned());
        labels.insert(
            "mabox.pg.cluster".to_owned(),
            spec.cluster_id.trim().to_owned(),
        );
        labels.insert("mabox.pg.ordinal".to_owned(), idx.to_string());

        let policy = SandboxPolicy {
            pool: pool.clone(),
            autopause: AutopausePolicy::default(),
            template_env: env,
            disk_size_mib: spec.disk_size_mib,
            disruption: DisruptionPolicy::WaitUntilExpiry,
            ephemeral: false,
            checkpoint_durability: CheckpointDurability::Remote,
            restore_mode: RestoreMode::Disk,
            anti_affinity: Some(AntiAffinityPolicy::hard_az(aa_key.clone())),
            labels,
            ..SandboxPolicy::default()
        };
        policy.validate()?;

        let persisted_spec = PersistedSpec {
            image_ref: spec.image_ref.trim().to_owned(),
            vcpu_count: spec.vcpu_count,
            memory_mib: spec.memory_mib,
            hard_ttl_ms: None,
            lease_ttl_ms: None,
            renewal_window_ms: 10_000,
        };
        plans.push(PgSandboxLaunchPlan {
            key,
            spec: persisted_spec,
            policy,
        });
    }
    Ok(plans)
}

/// Builds a short-lived archive-standby (`standby.signal`, no promote) sandbox
/// plan for rolling `Base_{N-1} + recent WAL-G -> Base_N` with zero primary I/O.
///
/// # Errors
///
/// Returns [`ControlError`] if `spec` fails validation.
pub fn build_compactor_sandbox_plan(
    spec: &PgCompactorSpec,
) -> Result<PgSandboxLaunchPlan, ControlError> {
    spec.validate().map_err(ControlError::InvalidSpec)?;
    let sandbox_name = format!(
        "pg-compact-{}-{}",
        spec.cluster_id.trim(),
        spec.next_base_id.trim()
    );
    let sandbox_id = SandboxId::new(sandbox_name)
        .map_err(|err| ControlError::InvalidIdentity(err.to_string()))?;
    let key = SandboxKey::new(spec.tenant.trim(), sandbox_id)?;

    let mut env = BTreeMap::new();
    env.insert("MABOX_PG_MODE".to_owned(), "archive_standby".to_owned());
    env.insert("MABOX_PG_STANDBY_SIGNAL".to_owned(), "1".to_owned());
    env.insert("MABOX_PG_PROMOTE".to_owned(), "0".to_owned());
    env.insert(
        "MABOX_PG_BASE_CAS_DIGEST".to_owned(),
        spec.previous_base.cas_digest.trim().to_ascii_lowercase(),
    );
    env.insert(
        "MABOX_PG_EXPECTED_TIMELINE".to_owned(),
        spec.previous_base.timeline_id.to_string(),
    );
    env.insert(
        "MABOX_PG_PREV_RESTARTPOINT_LSN".to_owned(),
        spec.previous_base.restartpoint_lsn.to_string(),
    );
    apply_walg_env(&mut env, &spec.wal_archive);

    let mut labels = BTreeMap::new();
    labels.insert("mabox.pg.role".to_owned(), "compactor".to_owned());
    labels.insert(
        "mabox.pg.cluster".to_owned(),
        spec.cluster_id.trim().to_owned(),
    );
    labels.insert(
        "mabox.pg.base_from".to_owned(),
        spec.previous_base.base_id.trim().to_owned(),
    );
    labels.insert(
        "mabox.pg.base_to".to_owned(),
        spec.next_base_id.trim().to_owned(),
    );

    let policy = SandboxPolicy {
        pool: normalize_pool_id(&spec.pool).to_owned(),
        autopause: AutopausePolicy::default(),
        template_env: env,
        disk_size_mib: spec.disk_size_mib,
        disruption: DisruptionPolicy::DestroyOnShutdown,
        ephemeral: true,
        checkpoint_durability: CheckpointDurability::Remote,
        restore_mode: RestoreMode::Disk,
        affinity_key: Some(format!(
            "pg-base:{}",
            spec.previous_base.cas_digest.trim().to_ascii_lowercase()
        )),
        labels,
        ..SandboxPolicy::default()
    };
    policy.validate()?;

    let persisted_spec = PersistedSpec {
        image_ref: spec.previous_base.cas_image_ref(),
        vcpu_count: spec.vcpu_count,
        memory_mib: spec.memory_mib,
        hard_ttl_ms: None,
        lease_ttl_ms: None,
        renewal_window_ms: 10_000,
    };
    Ok(PgSandboxLaunchPlan {
        key,
        spec: persisted_spec,
        policy,
    })
}

/// Builds an instant `CoW` Fork / PITR Time Machine sandbox plan lazily mounting
/// `Base_N` + tail `WAL-G` replay onto a fresh branch timeline with idle
/// `autopause` enabled and warm `Base_N` cache affinity.
///
/// # Errors
///
/// Returns [`ControlError`] if `spec` fails validation.
pub fn build_cow_fork_sandbox_plan(
    spec: &PgCowForkSpec,
) -> Result<PgSandboxLaunchPlan, ControlError> {
    spec.validate().map_err(ControlError::InvalidSpec)?;
    let sandbox_name = format!(
        "pg-branch-{}-{}",
        spec.source_cluster_id.trim(),
        spec.branch_id.trim()
    );
    let sandbox_id = SandboxId::new(sandbox_name)
        .map_err(|err| ControlError::InvalidIdentity(err.to_string()))?;
    let key = SandboxKey::new(spec.tenant.trim(), sandbox_id)?;

    let mut env = BTreeMap::new();
    env.insert("MABOX_PG_MODE".to_owned(), "cow_fork_pitr".to_owned());
    env.insert("MABOX_PG_RECOVERY_SIGNAL".to_owned(), "1".to_owned());
    env.insert(
        "MABOX_PG_RECOVERY_TARGET_ACTION".to_owned(),
        "promote".to_owned(),
    );
    env.insert(
        "MABOX_PG_RECOVERY_TARGET_TIMELINE".to_owned(),
        "latest".to_owned(),
    );
    env.insert(
        "MABOX_PG_BASE_CAS_DIGEST".to_owned(),
        spec.base.cas_digest.trim().to_ascii_lowercase(),
    );
    match &spec.pitr_target {
        PgPitrTarget::Latest => {
            env.insert("MABOX_PG_PITR_MODE".to_owned(), "latest".to_owned());
        }
        PgPitrTarget::TimestampIso8601 { timestamp } => {
            env.insert("MABOX_PG_PITR_MODE".to_owned(), "timestamp".to_owned());
            env.insert(
                "MABOX_PG_RECOVERY_TARGET_TIME".to_owned(),
                timestamp.trim().to_owned(),
            );
        }
        PgPitrTarget::TargetLsn { lsn } => {
            env.insert("MABOX_PG_PITR_MODE".to_owned(), "lsn".to_owned());
            env.insert("MABOX_PG_RECOVERY_TARGET_LSN".to_owned(), lsn.to_string());
        }
    }
    apply_walg_env(&mut env, &spec.wal_archive);

    let mut labels = BTreeMap::new();
    labels.insert("mabox.pg.role".to_owned(), "cow_branch".to_owned());
    labels.insert(
        "mabox.pg.source_cluster".to_owned(),
        spec.source_cluster_id.trim().to_owned(),
    );
    labels.insert(
        "mabox.pg.branch".to_owned(),
        spec.branch_id.trim().to_owned(),
    );
    labels.insert(
        "mabox.pg.base_id".to_owned(),
        spec.base.base_id.trim().to_owned(),
    );

    let policy = SandboxPolicy {
        pool: normalize_pool_id(&spec.pool).to_owned(),
        autopause: AutopausePolicy {
            enabled: true,
            idle_ttl_ms: spec.autopause_idle_ttl_ms,
            ..AutopausePolicy::default()
        },
        template_env: env,
        disk_size_mib: spec.disk_size_mib,
        disruption: DisruptionPolicy::MigrateWhenIdle,
        ephemeral: false,
        checkpoint_durability: CheckpointDurability::Remote,
        restore_mode: RestoreMode::Disk,
        affinity_key: Some(format!(
            "pg-base:{}",
            spec.base.cas_digest.trim().to_ascii_lowercase()
        )),
        labels,
        ..SandboxPolicy::default()
    };
    policy.validate()?;

    let persisted_spec = PersistedSpec {
        image_ref: spec.base.cas_image_ref(),
        vcpu_count: spec.vcpu_count,
        memory_mib: spec.memory_mib,
        hard_ttl_ms: None,
        lease_ttl_ms: None,
        renewal_window_ms: 10_000,
    };
    Ok(PgSandboxLaunchPlan {
        key,
        spec: persisted_spec,
        policy,
    })
}

/// Replay result returned by [`PgCompactorExecutor::replay_wal_and_clean_stop`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompactorReplayResult {
    /// Timeline observed after clean restartpoint flush (MUST match `previous_base.timeline_id`).
    pub timeline_id: u32,
    /// Clean restartpoint WAL LSN flushed during archive-standby shutdown.
    pub restartpoint_lsn: u64,
    /// Number of archived `WAL-G` segments replayed into the baseline.
    pub segments_replayed: u64,
}

/// Injectable execution boundary for [`PgCompactorOrchestrator`] so compactor
/// workflows can be tested deterministically without live PostgreSQL binaries.
pub trait PgCompactorExecutor: Send + Sync {
    /// Boots the short-lived archive-standby sandbox and returns its live sandbox ID.
    fn boot_standby<'a>(
        &'a self,
        plan: &'a PgSandboxLaunchPlan,
    ) -> PgHaFuture<'a, Result<String, ControlError>>;

    /// Replays archived `WAL-G` segments in `standby.signal` mode (no promote)
    /// and cleanly stops PostgreSQL so a restartpoint is flushed to disk.
    fn replay_wal_and_clean_stop<'a>(
        &'a self,
        sandbox_id: &'a str,
        previous_base: &'a PgBaselineRef,
    ) -> PgHaFuture<'a, Result<CompactorReplayResult, ControlError>>;

    /// Publishes the compacted `DiskDeltaRef` into `mabox` OSS CAS and returns
    /// its 64-character lowercase hex SHA-256 digest.
    fn publish_base_snapshot<'a>(
        &'a self,
        sandbox_id: &'a str,
        next_base_id: &'a str,
    ) -> PgHaFuture<'a, Result<String, ControlError>>;

    /// Terminates and cleans up the compactor sandbox back to zero compute.
    fn terminate_compactor<'a>(
        &'a self,
        sandbox_id: &'a str,
    ) -> PgHaFuture<'a, Result<(), ControlError>>;
}

/// Stateless orchestrator driving rolling `standby.signal` base compaction
/// (`Base_{N-1} + WAL-G -> Base_N`) with guaranteed scale-to-zero cleanup.
pub struct PgCompactorOrchestrator;

impl PgCompactorOrchestrator {
    /// Executes one full compaction round, verifying primary-timeline retention
    /// and monotonic restartpoint LSN advancement, and ALWAYS terminating the
    /// temporary compactor sandbox on both success and error.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] if validation fails, the compactor accidentally
    /// switches timelines, `restartpoint_lsn` regresses, or CAS publication fails.
    pub async fn run_round<E: PgCompactorExecutor>(
        spec: &PgCompactorSpec,
        executor: &E,
        now_unix_ms: u64,
    ) -> Result<PgBaselineRef, ControlError> {
        let plan = build_compactor_sandbox_plan(spec)?;
        let sandbox_id = executor.boot_standby(&plan).await?;

        let result: Result<PgBaselineRef, ControlError> = async {
            let replay = executor
                .replay_wal_and_clean_stop(&sandbox_id, &spec.previous_base)
                .await?;
            if replay.timeline_id != spec.previous_base.timeline_id {
                return Err(ControlError::InvalidNodeState(format!(
                    "compactor sandbox {sandbox_id} diverged from timeline {} to {} (must stay standby.signal without promote)",
                    spec.previous_base.timeline_id, replay.timeline_id
                )));
            }
            if replay.restartpoint_lsn < spec.previous_base.restartpoint_lsn {
                return Err(ControlError::InvalidNodeState(format!(
                    "compactor restartpoint_lsn {} regressed behind previous base LSN {}",
                    replay.restartpoint_lsn, spec.previous_base.restartpoint_lsn
                )));
            }
            let raw_digest = executor
                .publish_base_snapshot(&sandbox_id, &spec.next_base_id)
                .await?;
            let cas_digest = validate_cas_sha256("published Base_N digest", &raw_digest)
                .map_err(ControlError::InvalidSpec)?;
            let next_base = PgBaselineRef {
                base_id: spec.next_base_id.trim().to_owned(),
                cas_digest,
                timeline_id: replay.timeline_id,
                restartpoint_lsn: replay.restartpoint_lsn,
                created_unix_ms: now_unix_ms,
            };
            next_base.validate().map_err(ControlError::InvalidSpec)?;
            Ok(next_base)
        }
        .await;

        let terminate_res = executor.terminate_compactor(&sandbox_id).await;
        match (result, terminate_res) {
            (Ok(base), Ok(())) => Ok(base),
            (Err(err), _) => Err(err),
            (Ok(_), Err(term_err)) => Err(term_err),
        }
    }
}

/// Injectable step executor for the linearizable 5-step promotion workflow
/// (`PgPromotionOrchestrator`), enabling deterministic chaos & concurrency tests.
pub trait PgPromotionExecutor: Send + Sync {
    /// Step 1: pause/queue new client traffic at `PgBouncer` / `mabox-edge-proxy`.
    fn pause_proxy<'a>(
        &'a self,
        plan: &'a PgPromotionPlan,
    ) -> PgHaFuture<'a, Result<(), ControlError>>;

    /// Step 2: terminate business connections, cleanly stop old primary
    /// (`pg_ctl stop -m fast`), and apply `mabox` host egress fence, returning
    /// the authoritative `final_lsn` (`> 0`).
    fn stop_and_fence_old_primary<'a>(
        &'a self,
        plan: &'a PgPromotionPlan,
    ) -> PgHaFuture<'a, Result<u64, ControlError>>;

    /// Step 3: query `pg_last_wal_replay_lsn()` on the target durable replica.
    fn poll_replica_replay_lsn<'a>(
        &'a self,
        plan: &'a PgPromotionPlan,
        min_lsn: u64,
        attempt: u32,
    ) -> PgHaFuture<'a, Result<u64, ControlError>>;

    /// Step 4: promote target durable replica (`pg_promote(wait => true)`) and
    /// atomically commit `next_route_generation`.
    fn promote_replica_and_bump_route<'a>(
        &'a self,
        plan: &'a PgPromotionPlan,
        next_route_generation: u64,
    ) -> PgHaFuture<'a, Result<(), ControlError>>;

    /// Step 5: resume proxy traffic targeting the promoted primary at `route_generation`.
    fn resume_proxy_to_new_primary<'a>(
        &'a self,
        plan: &'a PgPromotionPlan,
        route_generation: u64,
    ) -> PgHaFuture<'a, Result<(), ControlError>>;

    /// Rollback hook (only invoked strictly before promotion commit): lift host
    /// egress fence and restart old primary.
    fn unfence_and_restart_old_primary<'a>(
        &'a self,
        plan: &'a PgPromotionPlan,
    ) -> PgHaFuture<'a, Result<(), ControlError>>;

    /// Rollback hook (only invoked strictly before promotion commit): resume
    /// proxy traffic to the original primary at `base_route_generation`.
    fn resume_proxy_to_old_primary<'a>(
        &'a self,
        plan: &'a PgPromotionPlan,
        route_generation: u64,
    ) -> PgHaFuture<'a, Result<(), ControlError>>;
}

/// Complete audit output of one [`PgPromotionOrchestrator::execute`] run.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PgPromotionExecution {
    pub final_state: PgPromotionState,
    pub receipt: PgPromotionReceipt,
    pub trace: Vec<PgPromotionPhase>,
}

fn map_fsm_err(err: PgPromotionError) -> ControlError {
    ControlError::InvalidNodeState(format!("pg promotion FSM rejected transition: {err:?}"))
}

fn step_fsm(
    state: &mut PgPromotionState,
    trace: &mut Vec<PgPromotionPhase>,
    event: PgPromotionEvent,
) -> Result<Vec<PgPromotionEffect>, ControlError> {
    let outcome = PgPromotionFsm::transition(state, &event).map_err(map_fsm_err)?;
    mabox_core::invariant!(
        PgPromotionFsm::check_invariants(&outcome.state).is_ok(),
        "PgPromotionFsm invariant violated after {:?}",
        event
    );
    *state = outcome.state;
    trace.push(state.phase);
    Ok(outcome.effects)
}

async fn run_rollback<E: PgPromotionExecutor>(
    plan: &PgPromotionPlan,
    executor: &E,
    state: &mut PgPromotionState,
    trace: &mut Vec<PgPromotionPhase>,
    reason: PromotionAbortReason,
    detail: String,
) -> Result<PgPromotionExecution, ControlError> {
    let effects = step_fsm(state, trace, PgPromotionEvent::Rollback { reason })?;
    for eff in effects {
        match eff {
            PgPromotionEffect::UnfenceAndRestartOldPrimary => {
                executor.unfence_and_restart_old_primary(plan).await?;
            }
            PgPromotionEffect::ResumeProxyToOldPrimary { route_generation } => {
                executor
                    .resume_proxy_to_old_primary(plan, route_generation)
                    .await?;
            }
            _ => {}
        }
    }
    Ok(PgPromotionExecution {
        final_state: *state,
        receipt: PgPromotionReceipt::RolledBack {
            reason: detail,
            route_generation: state.active_route_generation,
        },
        trace: trace.clone(),
    })
}

/// Linearizable 5-step PostgreSQL Branch-to-Production Promotion orchestrator
/// driven strictly by [`PgPromotionFsm`] (`INV-S14`).
pub struct PgPromotionOrchestrator;

impl PgPromotionOrchestrator {
    /// Executes the 5-step planned switchover strictly along the verified
    /// [`PgPromotionFsm`] transition graph, rolling back fail-closed if any
    /// step before promotion commit fails or if replica replay lags `final_lsn`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] if `plan` is invalid, a rollback hook itself
    /// fails, or post-commit proxy resumption fails.
    #[allow(clippy::too_many_lines)]
    pub async fn execute<E: PgPromotionExecutor>(
        plan: &PgPromotionPlan,
        executor: &E,
    ) -> Result<PgPromotionExecution, ControlError> {
        plan.validate().map_err(ControlError::InvalidSpec)?;

        let mut state = PgPromotionState::new(plan.base_route_generation);
        mabox_core::invariant!(PgPromotionFsm::check_invariants(&state).is_ok());
        let mut trace = vec![state.phase];

        // Step 1: Pause/queue proxy traffic.
        let step1_effects = step_fsm(&mut state, &mut trace, PgPromotionEvent::BeginPauseProxy)?;
        for eff in &step1_effects {
            if *eff == PgPromotionEffect::PauseProxyTraffic
                && let Err(err) = executor.pause_proxy(plan).await
            {
                return run_rollback(
                    plan,
                    executor,
                    &mut state,
                    &mut trace,
                    PromotionAbortReason::ProxyPauseFailed,
                    format!("pause_proxy failed: {err}"),
                )
                .await;
            }
        }

        // Step 2: Cleanly stop + egress-fence old primary and capture final_lsn.
        let final_lsn = match executor.stop_and_fence_old_primary(plan).await {
            Ok(lsn) if lsn > 0 => lsn,
            Ok(_) => {
                return run_rollback(
                    plan,
                    executor,
                    &mut state,
                    &mut trace,
                    PromotionAbortReason::OldPrimaryFenceFailed,
                    "old primary returned invalid final_lsn=0".to_owned(),
                )
                .await;
            }
            Err(err) => {
                return run_rollback(
                    plan,
                    executor,
                    &mut state,
                    &mut trace,
                    PromotionAbortReason::OldPrimaryFenceFailed,
                    format!("stop_and_fence_old_primary failed: {err}"),
                )
                .await;
            }
        };
        let step2_effects = step_fsm(
            &mut state,
            &mut trace,
            PgPromotionEvent::ConfirmOldPrimaryFenced { final_lsn },
        )?;
        let required_lsn = step2_effects
            .iter()
            .find_map(|eff| match *eff {
                PgPromotionEffect::VerifyReplicaReplay { min_lsn } => Some(min_lsn),
                _ => None,
            })
            .unwrap_or(final_lsn);

        // Step 3: Verify durable replica has replayed replayed_lsn >= final_lsn.
        let mut caught_up: Option<(u64, u64)> = None;
        let mut last_observed_lsn = 0_u64;
        for attempt in 1..=plan.max_replay_polls {
            let observed = match executor
                .poll_replica_replay_lsn(plan, required_lsn, attempt)
                .await
            {
                Ok(lsn) => lsn,
                Err(err) => {
                    return run_rollback(
                        plan,
                        executor,
                        &mut state,
                        &mut trace,
                        PromotionAbortReason::ReplicaCatchupTimeout,
                        format!("poll_replica_replay_lsn failed on attempt {attempt}: {err}"),
                    )
                    .await;
                }
            };
            last_observed_lsn = observed;
            match PgPromotionFsm::transition(
                &state,
                &PgPromotionEvent::ConfirmReplicaCaughtUp {
                    replayed_lsn: observed,
                },
            ) {
                Ok(outcome) => {
                    mabox_core::invariant!(
                        PgPromotionFsm::check_invariants(&outcome.state).is_ok()
                    );
                    state = outcome.state;
                    trace.push(state.phase);
                    let next_gen = outcome
                        .effects
                        .iter()
                        .find_map(|eff| match *eff {
                            PgPromotionEffect::PromoteReplicaAndBumpRoute {
                                next_route_generation,
                            } => Some(next_route_generation),
                            _ => None,
                        })
                        .ok_or_else(|| {
                            ControlError::InvalidNodeState(
                                "missing PromoteReplicaAndBumpRoute effect".into(),
                            )
                        })?;
                    caught_up = Some((observed, next_gen));
                    break;
                }
                Err(PgPromotionError::ReplicaBehindFinalLsn { .. }) => {}
                Err(err) => return Err(map_fsm_err(err)),
            }
        }

        let Some((replayed_lsn, next_route_generation)) = caught_up else {
            return run_rollback(
                plan,
                executor,
                &mut state,
                &mut trace,
                PromotionAbortReason::ReplicaCatchupTimeout,
                format!(
                    "target replica lagged behind final_lsn {final_lsn} (last replayed_lsn {last_observed_lsn}) after {} poll(s)",
                    plan.max_replay_polls
                ),
            )
            .await;
        };

        // Step 4: Promote target durable replica & atomically bump route generation.
        if let Err(err) = executor
            .promote_replica_and_bump_route(plan, next_route_generation)
            .await
        {
            return run_rollback(
                plan,
                executor,
                &mut state,
                &mut trace,
                PromotionAbortReason::PromoteFailedBeforeCommit,
                format!("promote_replica_and_bump_route failed: {err}"),
            )
            .await;
        }
        let step4_effects = step_fsm(
            &mut state,
            &mut trace,
            PgPromotionEvent::ConfirmPromoted {
                new_route_generation: next_route_generation,
            },
        )?;
        let resume_gen = step4_effects
            .iter()
            .find_map(|eff| match *eff {
                PgPromotionEffect::ResumeProxyToNewPrimary { route_generation } => {
                    Some(route_generation)
                }
                _ => None,
            })
            .unwrap_or(next_route_generation);

        // Step 5: Resume proxy traffic strictly to the promoted durable primary.
        // Note: past Step 4, rollback is strictly forbidden by `PgPromotionFsm`.
        executor
            .resume_proxy_to_new_primary(plan, resume_gen)
            .await?;
        let _ = step_fsm(
            &mut state,
            &mut trace,
            PgPromotionEvent::ConfirmProxyResumed {
                route_generation: resume_gen,
            },
        )?;

        Ok(PgPromotionExecution {
            final_state: state,
            receipt: PgPromotionReceipt::Resumed {
                final_lsn,
                replayed_lsn,
                route_generation: resume_gen,
            },
            trace,
        })
    }
}
