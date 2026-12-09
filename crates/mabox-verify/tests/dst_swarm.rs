//! Slot 5: High-Seed Deterministic Simulation + Swarm Testing (DST + Swarm)
//! across ALL pure Sans-I/O FVDD FSMs in `mabox-core::fsm`.
//!
//! - In PR fast CI (`cargo test --locked -p mabox-verify`), runs 32 Swarm seeds
//!   x 200 steps (~25ms total).
//! - In nightly deep CI (`.github/workflows/fvdd-deep.yml`), runs 2,000 Swarm
//!   seeds x 400 steps = 800,000+ deterministic transitions per run.
//! - Any failure prints the exact `(seed, swarm_mask, step, fsm, event)` and
//!   can be replayed deterministically via `MABOX_DST_REPLAY_SEED=<seed>`.

use std::collections::{BTreeMap, VecDeque};

use mabox_core::fsm::checkpoint::{
    CheckpointDurabilityKind, CheckpointEvent, CheckpointFsm, CheckpointGcState,
    CheckpointLifecycleStatus, InFlightFetchEvent, InFlightFetchFsm, InFlightFetchPhase,
    PureCheckpointEntry, UploadQueueEvent, UploadQueueFsm, UploadQueueState,
};
use mabox_core::fsm::guest_vfs::{
    GuestServiceProcessEvent, GuestServiceProcessFsm, GuestServiceProcessState,
    GuestVfsBridgeEvent, GuestVfsBridgeFsm, GuestVfsBridgeState, NodeSupervisorEvent,
    NodeSupervisorFsm, NodeSupervisorState,
};
use mabox_core::fsm::node::{
    CachefilesDaemonPhase, CachefilesDemandEvent, CachefilesDemandFsm, CachefilesDemandState,
    CheckpointImageStatus, CompletedOpCacheFsm, CompletedOpCacheState, CompletedOpEvent,
    DormantLifecycleEvent, DormantLifecycleFsm, DormantLifecycleState, EgressQuarantineMode,
    ErofsDomainLeaseEvent, ErofsDomainLeaseFsm, ErofsDomainLeaseState, GpuCheckpointEvent,
    GpuCheckpointFsm, GpuCheckpointPhase, GpuCheckpointState, GroupedResourcePoolEvent,
    GroupedResourcePoolFsm, GroupedResourcePoolState, NetworkSlotPoolEvent, NetworkSlotPoolFsm,
    NetworkSlotPoolState, PreemptionLatchEvent, PreemptionLatchFsm, PreemptionLatchState,
    PreemptionSeverity, PureDormantBacking, RuntimeInstanceEvent, RuntimeInstanceLifecycleFsm,
    RuntimeInstancePhase, TapSlotSecurityEvent, TapSlotSecurityFsm, TapSlotSecurityPhase,
    VzSlotCoordinatorFsm, VzSlotEvent, VzSlotTableState,
};
use mabox_core::fsm::persistence::{
    CommitWaiterEvent, CommitWaiterFsm, CommitWaiterPhase, SchemaLedgerEvent, SchemaLedgerFsm,
    SchemaLedgerState,
};
use mabox_core::fsm::postgres_ha::{
    AntiAffinityGroupEvent, AntiAffinityGroupFsm, AntiAffinityGroupState, AntiAffinityPolicy,
    PgPromotionEvent, PgPromotionFsm, PgPromotionPhase, PgPromotionState, PlacementNodeRole,
    PromotionAbortReason,
};
use mabox_core::fsm::rollout::{
    AutoscalerLeaseEvent, AutoscalerLeaseFsm, AutoscalerLeaseState, PureNodeState, PureRolloutNode,
    PureTemplateStatus, RolloutClusterState, RolloutEvent, RolloutFsm, RolloutLifecycleStatus,
    TemplateBuildFsm, TemplateBuildFsmEvent, TemplateBuildState,
};
use mabox_core::fsm::sandbox::{
    IdemSlotEvent, IdemSlotFsm, IdemSlotState, SandboxClusterState, SandboxEvent, SandboxFsm,
};
use mabox_core::fsm::service::{
    KeepAlivePoolKey, LiveExecStreamBudgetState, LiveExecStreamEvent, LiveExecStreamFsm,
    ObservedReplicaSandbox, RelaySlotEvent, RelaySlotFsm, RelaySlotPhase, ServiceControlEvent,
    ServiceControlFsm, ServiceControlState, TenantKeepAlivePoolEvent, TenantKeepAlivePoolFsm,
    TenantKeepAlivePoolState, TokenBucketEvent, TokenBucketFsm, TokenBucketState,
};
use mabox_core::fsm::shim::{
    PureShimState, ShimLifecycleEvent, ShimLifecycleFsm, ShimLifecycleState,
};
use mabox_core::fsm::tunnel::{
    DrainBarrierEvent, DrainBarrierFsm, DrainBarrierState, EdgeOpenPhase, EdgeStreamOpenEvent,
    EdgeStreamOpenFsm, EdgeStreamOpenState, MuxStreamFlowEvent, MuxStreamFlowFsm,
    MuxStreamFlowState, PgParkingEvent, PgParkingFsm, PgParkingPhase, PgParkingState,
    PgTxReadiness, TunnelReplicaEvent, TunnelReplicaFsm, TunnelReplicaState, WsParkingEvent,
    WsParkingFsm, WsParkingPhase, WsParkingState,
};
use mabox_core::fsm::ublk_uffd::{
    UblkGraphLeaseEvent, UblkGraphLeaseFsm, UblkGraphLeaseState, UffdFaultEvent, UffdFaultFsm,
    UffdFaultState,
};
use mabox_core::fsm::vfs::{
    TenantChunkLruEvent, TenantChunkLruFsm, TenantChunkLruState, VfsBarrierState, VfsEvent, VfsFsm,
    VfsStagingEvent, VfsStagingFsm, VfsStagingState, WriteHandleEvent, WriteHandleFsm,
    WriteHandlePhase,
};
use mabox_core::fsm::workspace::{
    OciContainmentEvent, OciContainmentState, OciPathContainmentFsm, OciPathStep, PatchHunkEvent,
    PatchHunkFsm, PatchHunkState, WorkspaceLifecycleEvent, WorkspaceLifecycleFsm,
    WorkspaceLifecycleState,
};
use mabox_core::fsm::{FenceStamp, PureStateMachine, StepOutcome};

/// Zero-dependency deterministic `SplitMix64` PRNG for bit-exact replay.
#[derive(Clone, Copy)]
struct SplitMix64(u64);

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self(seed.wrapping_add(0x9E37_79B9_7F4A_7C15))
    }

    const fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    const fn usize_range(&mut self, upper: usize) -> usize {
        if upper == 0 {
            return 0;
        }
        #[allow(clippy::cast_possible_truncation)]
        {
            (self.next_u64() % (upper as u64)) as usize
        }
    }

    const fn one_in(&mut self, denom: u64) -> bool {
        self.next_u64().is_multiple_of(denom)
    }

    const fn bool_with_bit(&mut self, swarm_mask: u64, bit: u32) -> bool {
        ((swarm_mask >> (bit % 64)) & 1) == 1 || self.one_in(8)
    }
}

/// Checks pure determinism and safety invariants after every transition.
fn drive_step<M: PureStateMachine>(
    fsm_name: &str,
    seed: u64,
    swarm_mask: u64,
    step_idx: usize,
    state: &mut M::State,
    event: &M::Event,
) {
    let outcome = M::step(state, event);
    let replay = M::step(state, event);
    assert_eq!(
        outcome, replay,
        "[DST determinism violation] fsm={fsm_name} seed={seed} swarm={swarm_mask:#x} step={step_idx} event={event:?}"
    );
    if let Ok(StepOutcome {
        state: next_state,
        effects: _,
    }) = outcome
    {
        if let Err(inv) = M::check_invariants(&next_state) {
            panic!(
                "[DST invariant violation] fsm={fsm_name} invariant={inv} seed={seed} swarm={swarm_mask:#x} step={step_idx} event={event:?} next_state={next_state:?}"
            );
        }
        *state = next_state;
    }
}

#[allow(clippy::too_many_lines)]
fn run_swarm_seed(seed: u64, steps_per_seed: usize) {
    let mut rng = SplitMix64::new(seed);
    // Swarm testing (Groce et al.): each seed activates a distinct random subset
    // of fault/feature toggles so rare event combinations get deep exploration.
    let swarm_mask = rng.next_u64() | 0x0001;

    // 1. SandboxClusterState
    let mut sb_state = SandboxClusterState::default();
    sb_state.volumes.insert(1, (1, None));
    sb_state.volumes.insert(2, (2, None));
    assert!(SandboxFsm::check_invariants(&sb_state).is_ok());

    // 2. CheckpointGcState
    let mut cp_state = CheckpointGcState {
        has_remote: true,
        ..CheckpointGcState::default()
    };
    cp_state.local_blobs.insert(1);
    cp_state.local_blobs.insert(2);
    cp_state.remote_blobs.insert(2);
    cp_state.upload_pins.insert(1, 1);
    cp_state.golden_pins.insert(10, 1);
    cp_state.checkpoints.insert(
        1,
        PureCheckpointEntry {
            status: CheckpointLifecycleStatus::Active,
            durability: CheckpointDurabilityKind::LocalOnly,
            confirmed_durable: false,
            blob_id: 1,
        },
    );
    cp_state.checkpoints.insert(
        2,
        PureCheckpointEntry {
            status: CheckpointLifecycleStatus::Active,
            durability: CheckpointDurabilityKind::Durable,
            confirmed_durable: true,
            blob_id: 2,
        },
    );
    assert!(CheckpointFsm::check_invariants(&cp_state).is_ok());

    // 3. RolloutClusterState + AutoscalerLeaseState + TemplateBuildState
    let mut rollout_nodes = BTreeMap::new();
    for nid in 1..=3 {
        rollout_nodes.insert(
            nid,
            PureRolloutNode {
                is_old_release: nid <= 2,
                state: PureNodeState::Active,
                has_blocking_sandbox: nid == 1,
            },
        );
    }
    let mut rollout_state = RolloutClusterState {
        rollout_status: RolloutLifecycleStatus::InProgress,
        wave_percent: 50,
        nodes: rollout_nodes,
    };
    let mut lease_state = AutoscalerLeaseState {
        now: 1_000,
        idle_timers_preserved: true,
        ..AutoscalerLeaseState::default()
    };
    let mut tmpl_state = TemplateBuildState {
        version: 1,
        status: PureTemplateStatus::Pending,
        assigned_builder: None,
    };

    // 4. ServiceControlState
    let mut svc_state = ServiceControlState::initial(1, 2, 2);

    // 5. VfsBarrierState
    let mut vfs_state = VfsBarrierState::default();

    // 6. TunnelReplicaState + EdgeStreamOpenState
    let mut tunnel_state = TunnelReplicaState::new(2, 1);
    let mut stream_open_state = EdgeStreamOpenState::allocated();

    // 7. GuestVfsBridgeState + NodeSupervisorState
    let mut gvfs_state = GuestVfsBridgeState::new(3);
    let mut sup_state = NodeSupervisorState::initial_running();

    // 8. UblkGraphLeaseState + UffdFaultState
    let mut ublk_state = UblkGraphLeaseState::idle();
    let mut uffd_state = UffdFaultState::new(3, 5, 2);

    // 9. VzSlotTableState<u8> + CompletedOpCacheState<u8>
    let mut vz_state = VzSlotTableState::<u8>::new(2);
    let mut op_cache_state = CompletedOpCacheState::<u8>::new(3);

    // 10. TenantChunkLruState<u8>
    let mut vfs_lru_state = TenantChunkLruState::<u8>::new(12);

    // 11. PatchHunkState + WorkspaceLifecycleState + OciContainmentState<u8>
    let mut hunk_state = PatchHunkState::outside();
    let mut wt_state = WorkspaceLifecycleState::staged(1);
    let mut oci_state = OciContainmentState::new(
        VecDeque::from([OciPathStep::Normal(1_u8), OciPathStep::Normal(2_u8)]),
        3,
    );

    // 12. IdemSlotState + InFlightFetchPhase
    let mut idem_state = IdemSlotState::Pending;
    let mut fetch_state = InFlightFetchPhase::Pending;

    // 13. Wave 6 FSMs: UploadQueue, VfsStaging + WriteHandle, Resource/Net/TapSecurity,
    //     DormantLifecycle, ShimLifecycle, LiveExecStream + RelaySlot, GuestServiceProcess.
    let mut upload_q_state = UploadQueueState::<u8>::new(12, 3);
    upload_q_state.set_workers_alive(true);
    let mut staging_state = VfsStagingState::<u8, u8>::new(16, 3);
    let mut write_handle_state = WriteHandlePhase::Open;
    let mut grp_pool_state =
        GroupedResourcePoolState::from_entries([(0_u8, 0_u8), (1, 0), (2, 1), (3, 1)]);
    let mut net_pool_state = NetworkSlotPoolState::new(3);
    let mut tap_sec_state = TapSlotSecurityPhase::CleanReady;
    let mut dormant_state = DormantLifecycleState::new_dormant(PureDormantBacking::Ext4Image, 1);
    let mut shim_state = ShimLifecycleState::new(PureShimState::Running, FenceStamp::new(1, 1));
    let mut live_exec_state = LiveExecStreamBudgetState::new(16);
    let mut relay_slot_state = RelaySlotPhase::QueuedOnNode;
    let mut guest_svc_state = GuestServiceProcessState::NotStarted;
    let mut rt_inst_state = RuntimeInstancePhase::RunningOpen;
    let mut preempt_state = PreemptionLatchState::new(10);
    // 14. Wave 9 FSMs: CommitWaiter, SchemaLedger, TokenBucket, TenantKeepAlivePool,
    //     MuxStreamFlow, DrainBarrier.
    let mut commit_waiter_state = CommitWaiterPhase::Pending;
    let mut schema_ledger_state = SchemaLedgerState::new(1, 4);
    let mut rate_limit_state = TokenBucketState::new(10, Some(3), 0);
    let mut ka_pool_state = TenantKeepAlivePoolState::<u8, u8>::new(2, 10);
    let mut mux_flow_state = MuxStreamFlowState::new(8, 16);
    let mut drain_barrier_state = DrainBarrierState::new();
    let mut ws_parking_state = WsParkingState::new(16, true);
    let mut pg_parking_state = PgParkingState::new(16, false);
    let mut gpu_cp_state = GpuCheckpointState::new_running(1, false).expect("valid gpu state");
    // 15. Issue #90 HA PostgreSQL FSMs: AntiAffinityGroupFsm, PgPromotionFsm.
    let mut anti_affinity_state =
        AntiAffinityGroupState::new(AntiAffinityPolicy::hard_az("pg-dst"));
    let mut pg_promo_state = PgPromotionState::new(1);
    // 16. Issue #91 EROFS FSMs: ErofsDomainLeaseFsm + CachefilesDemandFsm.
    let mut erofs_lease_state = ErofsDomainLeaseState::idle();
    let mut cachefiles_state = CachefilesDemandState::detached();

    let mut next_stream_id = 1_u32;

    for step in 0..steps_per_seed {
        // Choose which FSM domain to step on this tick (weighted across all 43 FSMs).
        match rng.usize_range(41) {
            0 => {
                // SandboxFsm
                let tenant = u8::try_from(1 + rng.usize_range(2)).unwrap_or(1);
                let sb_id = u8::try_from(1 + rng.usize_range(2)).unwrap_or(1);
                let node_id = u8::try_from(1 + rng.usize_range(2)).unwrap_or(1);
                let cur_fence = sb_state
                    .sandboxes
                    .get(&sb_id)
                    .map_or(FenceStamp::new(0, 0), |r| r.fence);
                let fence = if rng.bool_with_bit(swarm_mask, 1) && rng.one_in(4) {
                    FenceStamp::new(cur_fence.generation.saturating_sub(1), 0)
                } else {
                    cur_fence
                };
                let ev = match rng.usize_range(10) {
                    0 => SandboxEvent::Create {
                        caller_tenant: tenant,
                        sandbox_id: sb_id,
                        volume_id: if (rng.next_u64() & 1) == 0 {
                            Some(tenant)
                        } else {
                            None
                        },
                    },
                    1 => SandboxEvent::Assign {
                        caller_tenant: tenant,
                        sandbox_id: sb_id,
                        node_id,
                    },
                    2 => SandboxEvent::NodeStarted {
                        sandbox_id: sb_id,
                        node_id,
                        fence,
                    },
                    3 => SandboxEvent::Pause {
                        caller_tenant: tenant,
                        sandbox_id: sb_id,
                        node_id,
                        fence,
                    },
                    4 => SandboxEvent::EnterDormant {
                        caller_tenant: tenant,
                        sandbox_id: sb_id,
                        node_id,
                        fence,
                    },
                    5 => SandboxEvent::DormantWrite {
                        caller_tenant: tenant,
                        sandbox_id: sb_id,
                    },
                    6 => SandboxEvent::DormantFlushAndWake {
                        caller_tenant: tenant,
                        sandbox_id: sb_id,
                        node_id,
                        flush_succeeded: (rng.next_u64() & 1) == 0,
                    },
                    7 => SandboxEvent::EmergencyCheckpoint {
                        sandbox_id: sb_id,
                        node_id,
                        fence,
                    },
                    8 => SandboxEvent::NodeRestart { node_id },
                    _ => SandboxEvent::Destroy {
                        caller_tenant: tenant,
                        sandbox_id: sb_id,
                    },
                };
                drive_step::<SandboxFsm>("SandboxFsm", seed, swarm_mask, step, &mut sb_state, &ev);
            }
            1 => {
                // CheckpointFsm
                let cp_id = u8::try_from(1 + rng.usize_range(2)).unwrap_or(1);
                let ev = match rng.usize_range(6) {
                    0 => CheckpointEvent::DurabilityUpdate {
                        cp_id,
                        incoming: match rng.usize_range(4) {
                            0 => CheckpointDurabilityKind::LocalOnly,
                            1 => CheckpointDurabilityKind::Uploading,
                            2 => CheckpointDurabilityKind::Durable,
                            _ => CheckpointDurabilityKind::Failed,
                        },
                    },
                    1 => CheckpointEvent::RequestDelete { cp_id },
                    2 => CheckpointEvent::CompleteDelete {
                        cp_id,
                        deleted: (rng.next_u64() & 1) == 0,
                    },
                    3 => CheckpointEvent::UnpinCompatTemplate { compat_id: 10 },
                    4 => CheckpointEvent::FinishUpload {
                        cp_id,
                        succeeded: (rng.next_u64() & 1) == 0,
                    },
                    _ => CheckpointEvent::EvictLocalBlob { blob_id: cp_id },
                };
                drive_step::<CheckpointFsm>(
                    "CheckpointFsm",
                    seed,
                    swarm_mask,
                    step,
                    &mut cp_state,
                    &ev,
                );
            }
            2 => {
                // RolloutFsm
                let nid = u8::try_from(1 + rng.usize_range(3)).unwrap_or(1);
                let ev = match rng.usize_range(8) {
                    0 => RolloutEvent::AdvanceWave {
                        target_percent: [25, 50, 100][rng.usize_range(3)],
                    },
                    1 => RolloutEvent::DrainOneOldNode,
                    2 => RolloutEvent::FinishNodeDrain { node_id: nid },
                    3 => RolloutEvent::ClearBlockingSandbox { node_id: nid },
                    4 => RolloutEvent::DeleteDrainedOldNode { node_id: nid },
                    5 => RolloutEvent::PauseRollout,
                    6 if rng.bool_with_bit(swarm_mask, 2) => RolloutEvent::Rollback,
                    _ => RolloutEvent::CompleteRollback,
                };
                drive_step::<RolloutFsm>(
                    "RolloutFsm",
                    seed,
                    swarm_mask,
                    step,
                    &mut rollout_state,
                    &ev,
                );
            }
            3 => {
                // AutoscalerLeaseFsm + TemplateBuildFsm
                let caller = u8::try_from(1 + rng.usize_range(2)).unwrap_or(1);
                let lease_ev = match rng.usize_range(3) {
                    0 => AutoscalerLeaseEvent::Acquire {
                        candidate: caller,
                        ttl: 500,
                    },
                    1 => AutoscalerLeaseEvent::Commit {
                        caller,
                        release_lease: (rng.next_u64() & 1) == 0,
                        preserve_timers: true,
                    },
                    _ => AutoscalerLeaseEvent::AdvanceTime { delta: 300 },
                };
                drive_step::<AutoscalerLeaseFsm>(
                    "AutoscalerLeaseFsm",
                    seed,
                    swarm_mask,
                    step,
                    &mut lease_state,
                    &lease_ev,
                );

                let tmpl_ev = if rng.one_in(8) {
                    TemplateBuildFsmEvent::RequestDelete
                } else {
                    TemplateBuildFsmEvent::ApplyBuildReport {
                        version: u64::try_from(1 + rng.usize_range(2)).unwrap_or(1),
                        status: [
                            PureTemplateStatus::Pending,
                            PureTemplateStatus::Building,
                            PureTemplateStatus::Ready,
                            PureTemplateStatus::Failed,
                            PureTemplateStatus::Deleting,
                        ][rng.usize_range(5)],
                        node_id: u8::try_from(rng.usize_range(3)).unwrap_or(0),
                    }
                };
                drive_step::<TemplateBuildFsm>(
                    "TemplateBuildFsm",
                    seed,
                    swarm_mask,
                    step,
                    &mut tmpl_state,
                    &tmpl_ev,
                );
            }
            4 => {
                // ServiceControlFsm
                let ev = match rng.usize_range(10) {
                    0 => ServiceControlEvent::UpsertReplica {
                        caller_tenant: u8::try_from(1 + rng.usize_range(2)).unwrap_or(1),
                    },
                    1 => ServiceControlEvent::SandboxObservedChanged {
                        observed: [
                            ObservedReplicaSandbox::Running,
                            ObservedReplicaSandbox::Paused,
                            ObservedReplicaSandbox::Dormant,
                            ObservedReplicaSandbox::Failed,
                            ObservedReplicaSandbox::Stopped,
                        ][rng.usize_range(5)],
                    },
                    2 => ServiceControlEvent::ReconcilePass1SyncHealth,
                    3 => ServiceControlEvent::ReapUnhealthyReplica,
                    4 => ServiceControlEvent::StartReconcileScaleUp,
                    5 => ServiceControlEvent::FinishReconcileScaleUp,
                    6 => ServiceControlEvent::RouteRequestAdmit,
                    7 => ServiceControlEvent::RouteRequestComplete,
                    8 => ServiceControlEvent::EvaluateEdgeAuth {
                        mode_raw: ["public", "bearer_token", "hmac_preview", "unknown_v9"]
                            [rng.usize_range(4)],
                        credential_valid: (rng.next_u64() & 1) == 0,
                    },
                    _ if rng.bool_with_bit(swarm_mask, 3) => ServiceControlEvent::DeleteService,
                    _ => ServiceControlEvent::ReconcilePass1SyncHealth,
                };
                drive_step::<ServiceControlFsm>(
                    "ServiceControlFsm",
                    seed,
                    swarm_mask,
                    step,
                    &mut svc_state,
                    &ev,
                );
            }
            5 => {
                // VfsFsm
                let file_key = u8::try_from(1 + rng.usize_range(2)).unwrap_or(1);
                let cur = vfs_state.active_fence;
                let fence = if rng.one_in(4) {
                    cur.saturating_sub(1)
                } else {
                    cur
                };
                let ev = match rng.usize_range(6) {
                    0 => VfsEvent::StageWrite {
                        file_key,
                        value: u8::try_from(1 + rng.usize_range(10)).unwrap_or(1),
                        fence,
                    },
                    1 => VfsEvent::StartFlush { file_key, fence },
                    2 => VfsEvent::CommitInflightFlush,
                    3 => VfsEvent::UpdateFence {
                        new_fence: cur.saturating_add(1),
                    },
                    4 => VfsEvent::MutateMetadata { file_key, fence },
                    _ if rng.bool_with_bit(swarm_mask, 4) => VfsEvent::FenceOut,
                    _ => VfsEvent::CommitInflightFlush,
                };
                drive_step::<VfsFsm>("VfsFsm", seed, swarm_mask, step, &mut vfs_state, &ev);
            }
            6 => {
                // TunnelReplicaFsm + EdgeStreamOpenFsm
                let ev = match rng.usize_range(6) {
                    0 => {
                        let sid = next_stream_id;
                        next_stream_id = next_stream_id.saturating_add(1);
                        TunnelReplicaEvent::BeginOpen {
                            stream_id: sid,
                            guest_port: if rng.one_in(4) { 0 } else { 8080 },
                            is_browser_preview: (rng.next_u64() & 1) == 0,
                            fence: u64::from(!rng.one_in(4)),
                        }
                    }
                    1 => {
                        let sid = tunnel_state
                            .pending_opens
                            .iter()
                            .next()
                            .copied()
                            .unwrap_or(1);
                        TunnelReplicaEvent::AckOpen { stream_id: sid }
                    }
                    2 => {
                        let sid = tunnel_state
                            .pending_opens
                            .iter()
                            .next()
                            .copied()
                            .unwrap_or(1);
                        TunnelReplicaEvent::CancelOpen { stream_id: sid }
                    }
                    3 => {
                        let sid = tunnel_state
                            .active_streams
                            .iter()
                            .next()
                            .copied()
                            .unwrap_or(1);
                        TunnelReplicaEvent::CloseStream { stream_id: sid }
                    }
                    4 if rng.bool_with_bit(swarm_mask, 5) => TunnelReplicaEvent::BeginDrain,
                    _ => TunnelReplicaEvent::FinishDrain,
                };
                drive_step::<TunnelReplicaFsm>(
                    "TunnelReplicaFsm",
                    seed,
                    swarm_mask,
                    step,
                    &mut tunnel_state,
                    &ev,
                );

                let open_ev = [
                    EdgeStreamOpenEvent::OpenFrameQueued,
                    EdgeStreamOpenEvent::ReceiveOpenOk,
                    EdgeStreamOpenEvent::ReceiveOpenErrOrTunnelClosed,
                    EdgeStreamOpenEvent::DropGuard,
                ][rng.usize_range(4)];
                drive_step::<EdgeStreamOpenFsm>(
                    "EdgeStreamOpenFsm",
                    seed,
                    swarm_mask,
                    step,
                    &mut stream_open_state,
                    &open_ev,
                );
                if matches!(stream_open_state.phase, EdgeOpenPhase::Closed) {
                    stream_open_state = EdgeStreamOpenState::allocated();
                }
            }
            7 => {
                // GuestVfsBridgeFsm
                let cur_gen = gvfs_state.fence.generation;
                let cur_tok = gvfs_state.fence.fence_token;
                let ev = match rng.usize_range(11) {
                    0 => GuestVfsBridgeEvent::HostTransportConnected,
                    1 => GuestVfsBridgeEvent::HostConnect {
                        generation: cur_gen,
                        fence_token: cur_tok.saturating_add(1),
                    },
                    2 => GuestVfsBridgeEvent::MountAttach {
                        mount_id: u32::try_from(1 + rng.usize_range(2)).unwrap_or(1),
                    },
                    3 => GuestVfsBridgeEvent::MountDetach {
                        mount_id: u32::try_from(1 + rng.usize_range(2)).unwrap_or(1),
                    },
                    4 => GuestVfsBridgeEvent::BeginFuseRequest,
                    5 => GuestVfsBridgeEvent::CompleteFuseRequest,
                    6 => GuestVfsBridgeEvent::QuiesceReq {
                        fence_token: cur_tok,
                    },
                    7 => GuestVfsBridgeEvent::QuiesceDrainDeadlineExpired,
                    8 => GuestVfsBridgeEvent::HostDisconnect,
                    9 => GuestVfsBridgeEvent::WatchdogExpired {
                        expected_epoch: gvfs_state.disconnect_epoch,
                    },
                    _ => GuestVfsBridgeEvent::ResumeAfterRestore {
                        generation: cur_gen.saturating_add(1),
                        fence_token: cur_tok.saturating_add(1),
                    },
                };
                drive_step::<GuestVfsBridgeFsm>(
                    "GuestVfsBridgeFsm",
                    seed,
                    swarm_mask,
                    step,
                    &mut gvfs_state,
                    &ev,
                );
            }
            8 => {
                // NodeSupervisorFsm
                let ev = match rng.usize_range(8) {
                    0 => NodeSupervisorEvent::DrainingCountUpdated {
                        remaining_draining: sup_state.draining_count.saturating_sub(1),
                    },
                    1 => NodeSupervisorEvent::HandoverVerified {
                        is_same_release: (rng.next_u64() & 1) == 0,
                    },
                    2 => NodeSupervisorEvent::HandoverSucceeded {
                        draining_count: sup_state.draining_count.saturating_add(1).min(3),
                    },
                    3 => NodeSupervisorEvent::HandoverSpawnFailed {
                        active_still_alive: (rng.next_u64() & 1) == 0,
                        draining_count: sup_state.draining_count.saturating_add(1).min(3),
                    },
                    4 => NodeSupervisorEvent::ActiveAgentExited { exit_code: 42 },
                    5 => NodeSupervisorEvent::RollbackSpawnOutcome {
                        succeeded: (rng.next_u64() & 1) == 0,
                    },
                    6 => NodeSupervisorEvent::EvaluateExit,
                    _ if rng.bool_with_bit(swarm_mask, 6) => NodeSupervisorEvent::TerminateSignal,
                    _ => NodeSupervisorEvent::EvaluateExit,
                };
                drive_step::<NodeSupervisorFsm>(
                    "NodeSupervisorFsm",
                    seed,
                    swarm_mask,
                    step,
                    &mut sup_state,
                    &ev,
                );
                if sup_state.exited_code.is_some() {
                    sup_state = NodeSupervisorState::initial_running();
                }
            }
            9 => {
                // UblkGraphLeaseFsm
                let ev = [
                    UblkGraphLeaseEvent::AcquireReuse,
                    UblkGraphLeaseEvent::AcquireCommitted,
                    UblkGraphLeaseEvent::ReleaseLease,
                    UblkGraphLeaseEvent::ForceShutdownAll,
                ][rng.usize_range(4)];
                drive_step::<UblkGraphLeaseFsm>(
                    "UblkGraphLeaseFsm",
                    seed,
                    swarm_mask,
                    step,
                    &mut ublk_state,
                    &ev,
                );
            }
            10 => {
                // UffdFaultFsm
                let ev = match rng.usize_range(6) {
                    0 => UffdFaultEvent::Resolved,
                    1 => UffdFaultEvent::ProcessExited,
                    2 => UffdFaultEvent::RetryPendingEvents {
                        control_events_drained: rng.usize_range(2),
                    },
                    3 => UffdFaultEvent::IoError {
                        transient: (rng.next_u64() & 1) == 0,
                    },
                    4 => UffdFaultEvent::UnrecoverableError,
                    _ => UffdFaultEvent::RetryPendingEvents {
                        control_events_drained: 0,
                    },
                };
                drive_step::<UffdFaultFsm>(
                    "UffdFaultFsm",
                    seed,
                    swarm_mask,
                    step,
                    &mut uffd_state,
                    &ev,
                );
                if uffd_state.status != mabox_core::fsm::ublk_uffd::UffdFaultStatus::Pending {
                    uffd_state = UffdFaultState::new(3, 5, 2);
                }
            }
            11 => {
                // VzSlotCoordinatorFsm
                let id = u8::try_from(1 + rng.usize_range(3)).unwrap_or(1);
                let ev = match rng.usize_range(6) {
                    0 => VzSlotEvent::Reserve { id },
                    1 => VzSlotEvent::FinishEviction {
                        victim_id: id,
                        succeeded: (rng.next_u64() & 1) == 0,
                    },
                    2 => VzSlotEvent::Commit {
                        id,
                        is_swap_in: (rng.next_u64() & 1) == 0,
                    },
                    3 => VzSlotEvent::Release { id },
                    4 => VzSlotEvent::AcquireExec { id },
                    _ => VzSlotEvent::ReleaseExec { id },
                };
                drive_step::<VzSlotCoordinatorFsm>(
                    "VzSlotCoordinatorFsm",
                    seed,
                    swarm_mask,
                    step,
                    &mut vz_state,
                    &ev,
                );
            }
            12 => {
                // PatchHunkFsm
                let ev = match rng.usize_range(8) {
                    0 => PatchHunkEvent::EnterHunk {
                        old_len: rng.usize_range(3),
                        new_len: rng.usize_range(3),
                    },
                    1 => PatchHunkEvent::HunkNoNewlineMarker,
                    2 => PatchHunkEvent::HunkAddedLine,
                    3 => PatchHunkEvent::HunkDeletedLine,
                    4 => PatchHunkEvent::HunkContextLine,
                    5 => PatchHunkEvent::HunkMalformedLine,
                    6 => PatchHunkEvent::ResetForBinaryPatch,
                    _ => PatchHunkEvent::EndOfPatch,
                };
                drive_step::<PatchHunkFsm>(
                    "PatchHunkFsm",
                    seed,
                    swarm_mask,
                    step,
                    &mut hunk_state,
                    &ev,
                );
            }
            13 => {
                // CompletedOpCacheFsm
                let op_id = u8::try_from(1 + rng.usize_range(6)).unwrap_or(1);
                let ev = CompletedOpEvent::Record(op_id);
                drive_step::<CompletedOpCacheFsm<u8>>(
                    "CompletedOpCacheFsm",
                    seed,
                    swarm_mask,
                    step,
                    &mut op_cache_state,
                    &ev,
                );
            }
            14 => {
                // TenantChunkLruFsm
                let key = u8::try_from(1 + rng.usize_range(4)).unwrap_or(1);
                let ev = match rng.usize_range(4) {
                    0 | 1 => TenantChunkLruEvent::Put {
                        key,
                        size_bytes: 2 + (rng.next_u64() % 7),
                    },
                    2 => TenantChunkLruEvent::Touch(key),
                    _ => TenantChunkLruEvent::Remove(key),
                };
                drive_step::<TenantChunkLruFsm<u8>>(
                    "TenantChunkLruFsm",
                    seed,
                    swarm_mask,
                    step,
                    &mut vfs_lru_state,
                    &ev,
                );
            }
            15 => {
                // WorkspaceLifecycleFsm
                let ev = match rng.usize_range(8) {
                    0 => WorkspaceLifecycleEvent::Materialize,
                    1 => WorkspaceLifecycleEvent::SyncCommit {
                        next_rev: wt_state
                            .base_commit_rev
                            .saturating_add(u64::from((rng.next_u64() & 1) == 0)),
                    },
                    2 => WorkspaceLifecycleEvent::Publish,
                    3 => WorkspaceLifecycleEvent::RollbackStaged,
                    4 => WorkspaceLifecycleEvent::BeginMergeSnapshot,
                    5 => WorkspaceLifecycleEvent::ApplyMergePatch {
                        succeeded: (rng.next_u64() & 1) == 0,
                        verify: (rng.next_u64() & 2) == 0,
                    },
                    6 => WorkspaceLifecycleEvent::FinishMergeVerify { passed: true },
                    _ => WorkspaceLifecycleEvent::FinishMergeVerify { passed: false },
                };
                drive_step::<WorkspaceLifecycleFsm>(
                    "WorkspaceLifecycleFsm",
                    seed,
                    swarm_mask,
                    step,
                    &mut wt_state,
                    &ev,
                );
            }
            16 => {
                // OciPathContainmentFsm
                let ev = match rng.usize_range(5) {
                    0 => OciContainmentEvent::Advance,
                    1 => OciContainmentEvent::ProbeNotSymlink,
                    2 => OciContainmentEvent::ProbeSymlink {
                        is_absolute: rng.bool_with_bit(swarm_mask, 16) && rng.one_in(2),
                        target_steps: vec![OciPathStep::Parent, OciPathStep::Normal(3)],
                    },
                    3 => OciContainmentEvent::ProbeSymlink {
                        is_absolute: false,
                        target_steps: vec![OciPathStep::Normal(4)],
                    },
                    _ => OciContainmentEvent::ProbeSymlink {
                        is_absolute: false,
                        target_steps: vec![],
                    },
                };
                drive_step::<OciPathContainmentFsm<u8>>(
                    "OciPathContainmentFsm",
                    seed,
                    swarm_mask,
                    step,
                    &mut oci_state,
                    &ev,
                );
                if oci_state.finished {
                    oci_state = OciContainmentState::new(
                        VecDeque::from([OciPathStep::Normal(1_u8), OciPathStep::Normal(2_u8)]),
                        3,
                    );
                }
            }
            17 => {
                // IdemSlotFsm + InFlightFetchFsm
                let idem_ev = if (rng.next_u64() & 1) == 0 {
                    IdemSlotEvent::Commit
                } else {
                    IdemSlotEvent::DropGuard
                };
                drive_step::<IdemSlotFsm>(
                    "IdemSlotFsm",
                    seed,
                    swarm_mask,
                    step,
                    &mut idem_state,
                    &idem_ev,
                );
                if idem_state.is_settled() {
                    idem_state = IdemSlotState::Pending;
                }

                let fetch_ev = if (rng.next_u64() & 1) == 0 {
                    InFlightFetchEvent::SetReady
                } else {
                    InFlightFetchEvent::DropLeader
                };
                drive_step::<InFlightFetchFsm>(
                    "InFlightFetchFsm",
                    seed,
                    swarm_mask,
                    step,
                    &mut fetch_state,
                    &fetch_ev,
                );
                if matches!(
                    fetch_state,
                    InFlightFetchPhase::SettledReady | InFlightFetchPhase::SettledFailed
                ) {
                    fetch_state = InFlightFetchPhase::Pending;
                }
            }
            18 => {
                // UploadQueueFsm
                let key = u8::try_from(1 + rng.usize_range(3)).unwrap_or(1);
                let now_ms = u64::try_from(step).unwrap_or(0) * 10;
                let ev = match rng.usize_range(6) {
                    0 => UploadQueueEvent::Admit {
                        now_ms,
                        bytes: 4,
                        ttl_ms: 20,
                    },
                    1 => UploadQueueEvent::Enqueue {
                        now_ms,
                        key,
                        bytes: 4,
                    },
                    2 => UploadQueueEvent::ClaimNext,
                    3 => UploadQueueEvent::Complete {
                        key,
                        succeeded: (rng.next_u64() & 1) == 0,
                    },
                    4 => UploadQueueEvent::SetWorkersAlive((rng.next_u64() & 1) == 0),
                    _ => UploadQueueEvent::RequestShutdown,
                };
                drive_step::<UploadQueueFsm>(
                    "UploadQueueFsm",
                    seed,
                    swarm_mask,
                    step,
                    &mut upload_q_state,
                    &ev,
                );
                if upload_q_state.phase == mabox_core::fsm::checkpoint::UploadQueuePhase::ShutDown {
                    upload_q_state = UploadQueueState::new(12, 3);
                    upload_q_state.set_workers_alive(true);
                }
            }
            19 => {
                // VfsStagingFsm + WriteHandleFsm
                let p1 = u8::try_from(1 + rng.usize_range(3)).unwrap_or(1);
                let p2 = u8::try_from(1 + rng.usize_range(3)).unwrap_or(2);
                let ev = match rng.usize_range(6) {
                    0 => VfsStagingEvent::CommitWrite {
                        path: p1,
                        size_bytes: u64::try_from(2 + rng.usize_range(6)).unwrap_or(4),
                        created_in_session: (rng.next_u64() & 1) == 0,
                    },
                    1 => VfsStagingEvent::DiscardOrDelete { path: p1 },
                    2 => VfsStagingEvent::RenameStaged {
                        src: p1,
                        dst: p2,
                        dst_remote_exists: (rng.next_u64() & 1) == 0,
                    },
                    3 => VfsStagingEvent::RenameRemote {
                        src: p1,
                        dst: p2,
                        size_bytes: 4,
                        dst_remote_exists: (rng.next_u64() & 1) == 0,
                    },
                    4 => VfsStagingEvent::AckFlushed {
                        path: p1,
                        captured_seq: staging_state.next_mutation_seq.saturating_sub(1),
                    },
                    _ => VfsStagingEvent::Rollback,
                };
                drive_step::<VfsStagingFsm>(
                    "VfsStagingFsm",
                    seed,
                    swarm_mask,
                    step,
                    &mut staging_state,
                    &ev,
                );
                let wh_ev = match rng.usize_range(4) {
                    0 => WriteHandleEvent::Write,
                    1 => WriteHandleEvent::MarkFailed,
                    2 => WriteHandleEvent::Finalize {
                        is_fenced_out: false,
                    },
                    _ => WriteHandleEvent::Finalize {
                        is_fenced_out: true,
                    },
                };
                drive_step::<WriteHandleFsm>(
                    "WriteHandleFsm",
                    seed,
                    swarm_mask,
                    step,
                    &mut write_handle_state,
                    &wh_ev,
                );
                if matches!(
                    write_handle_state,
                    WriteHandlePhase::Finalized | WriteHandlePhase::Aborted
                ) {
                    write_handle_state = WriteHandlePhase::Open;
                }
            }
            20 => {
                // GroupedResourcePoolFsm
                let ev = if (rng.next_u64() & 1) == 0 {
                    GroupedResourcePoolEvent::Allocate(1 + rng.usize_range(3))
                } else {
                    GroupedResourcePoolEvent::Release(vec![
                        u8::try_from(rng.usize_range(4)).unwrap_or(0),
                    ])
                };
                drive_step::<GroupedResourcePoolFsm>(
                    "GroupedResourcePoolFsm",
                    seed,
                    swarm_mask,
                    step,
                    &mut grp_pool_state,
                    &ev,
                );
            }
            21 => {
                // NetworkSlotPoolFsm + TapSlotSecurityFsm
                let slot = u32::try_from(1 + rng.usize_range(3)).unwrap_or(1);
                let ev = match rng.usize_range(9) {
                    0 => NetworkSlotPoolEvent::ReserveReattached(slot),
                    1 => NetworkSlotPoolEvent::PopReady,
                    2 => NetworkSlotPoolEvent::AllocateCold,
                    3 => NetworkSlotPoolEvent::ReleaseDirect(slot),
                    4 => NetworkSlotPoolEvent::ReleaseToRecycle {
                        slot,
                        keep_for_pool: (rng.next_u64() & 1) == 0,
                    },
                    5 => NetworkSlotPoolEvent::BeginRecycle,
                    6 => NetworkSlotPoolEvent::FinishRecycle {
                        slot,
                        ok: (rng.next_u64() & 1) == 0,
                        below_target: (rng.next_u64() & 2) == 0,
                    },
                    7 => NetworkSlotPoolEvent::BeginPrewarm { target: 2 },
                    _ => NetworkSlotPoolEvent::FinishPrewarm {
                        slot,
                        ok: (rng.next_u64() & 1) == 0,
                    },
                };
                drive_step::<NetworkSlotPoolFsm>(
                    "NetworkSlotPoolFsm",
                    seed,
                    swarm_mask,
                    step,
                    &mut net_pool_state,
                    &ev,
                );

                let sec_ev = match rng.usize_range(8) {
                    0 => TapSlotSecurityEvent::BeginAcquire,
                    1 => TapSlotSecurityEvent::MarkCustomFirewall,
                    2 => TapSlotSecurityEvent::MarkFenced {
                        uses_netns_host_table: (rng.next_u64() & 1) == 0,
                    },
                    3 => TapSlotSecurityEvent::MarkUnfenced {
                        custom_firewall: (rng.next_u64() & 1) == 0,
                    },
                    4 => TapSlotSecurityEvent::ReleaseForSanitize,
                    5 => TapSlotSecurityEvent::CompleteFirewallReset {
                        ok: (rng.next_u64() & 1) == 0,
                    },
                    6 => TapSlotSecurityEvent::CompleteUnfence {
                        ok: (rng.next_u64() & 1) == 0,
                    },
                    _ => TapSlotSecurityEvent::FinishSanitize {
                        kernel_healthy: (rng.next_u64() & 1) == 0,
                        can_recycle_into_pool: (rng.next_u64() & 2) == 0,
                    },
                };
                drive_step::<TapSlotSecurityFsm>(
                    "TapSlotSecurityFsm",
                    seed,
                    swarm_mask,
                    step,
                    &mut tap_sec_state,
                    &sec_ev,
                );
                if tap_sec_state == TapSlotSecurityPhase::Destroyed {
                    tap_sec_state = TapSlotSecurityPhase::CleanReady;
                }
            }
            22 => {
                // DormantLifecycleFsm
                let cur = dormant_state.fence_token;
                let ev = match rng.usize_range(7) {
                    0 => DormantLifecycleEvent::CheckAccess { fence_token: cur },
                    1 => DormantLifecycleEvent::BeginWake {
                        expected_fence_token: cur,
                    },
                    2 => DormantLifecycleEvent::FinishWake {
                        new_fence_token: cur.saturating_add(1),
                    },
                    3 => DormantLifecycleEvent::AbortWake,
                    4 => DormantLifecycleEvent::MarkPaused,
                    5 => DormantLifecycleEvent::MarkResumed {
                        new_fence_token: cur.saturating_add(1),
                    },
                    _ => DormantLifecycleEvent::EnterDormant {
                        new_fence_token: cur.saturating_add(u64::from((rng.next_u64() & 1) == 0)),
                        has_background_processes: (rng.next_u64() & 2) == 0,
                    },
                };
                drive_step::<DormantLifecycleFsm>(
                    "DormantLifecycleFsm",
                    seed,
                    swarm_mask,
                    step,
                    &mut dormant_state,
                    &ev,
                );
            }
            23 => {
                // ShimLifecycleFsm
                let cur = shim_state.fence;
                let ev = match rng.usize_range(6) {
                    0 => ShimLifecycleEvent::Handshake {
                        sandbox_matches: (rng.next_u64() & 1) == 0,
                        expected_generation: cur.generation,
                        expected_fence_token: cur.fence_token,
                    },
                    1 => ShimLifecycleEvent::UpdateFence {
                        generation: cur.generation.saturating_add(u64::from(rng.one_in(2))),
                        fence_token: cur.fence_token.saturating_add(1),
                        next_phase: if (rng.next_u64() & 1) == 0 {
                            PureShimState::Running
                        } else {
                            PureShimState::Paused
                        },
                    },
                    2 => ShimLifecycleEvent::Pause,
                    3 => ShimLifecycleEvent::Resume,
                    4 => ShimLifecycleEvent::Detach,
                    _ => ShimLifecycleEvent::Destroy,
                };
                drive_step::<ShimLifecycleFsm>(
                    "ShimLifecycleFsm",
                    seed,
                    swarm_mask,
                    step,
                    &mut shim_state,
                    &ev,
                );
                if shim_state.phase == PureShimState::Stopped {
                    shim_state = ShimLifecycleState::new(
                        PureShimState::Running,
                        FenceStamp::new(cur.generation.saturating_add(1), 1),
                    );
                }
            }
            24 => {
                // LiveExecStreamFsm + RelaySlotFsm
                let exec_ev = if rng.one_in(4) {
                    LiveExecStreamEvent::MarkFinished
                } else {
                    LiveExecStreamEvent::PushChunk {
                        len: 1 + rng.usize_range(6),
                    }
                };
                drive_step::<LiveExecStreamFsm>(
                    "LiveExecStreamFsm",
                    seed,
                    swarm_mask,
                    step,
                    &mut live_exec_state,
                    &exec_ev,
                );
                if live_exec_state.is_completed() {
                    live_exec_state = LiveExecStreamBudgetState::new(16);
                }

                let relay_ev = match rng.usize_range(3) {
                    0 => RelaySlotEvent::DrainByWorker,
                    1 => RelaySlotEvent::Complete,
                    _ => RelaySlotEvent::CancelOrTimeout,
                };
                drive_step::<RelaySlotFsm>(
                    "RelaySlotFsm",
                    seed,
                    swarm_mask,
                    step,
                    &mut relay_slot_state,
                    &relay_ev,
                );
                if matches!(
                    relay_slot_state,
                    RelaySlotPhase::Completed | RelaySlotPhase::Cancelled
                ) {
                    relay_slot_state = RelaySlotPhase::QueuedOnNode;
                }
            }
            25 => {
                // GuestServiceProcessFsm
                let pid = u32::try_from(1 + rng.usize_range(3)).unwrap_or(1);
                let ev = match rng.usize_range(5) {
                    0 => GuestServiceProcessEvent::BeginStart,
                    1 => GuestServiceProcessEvent::AbortStart,
                    2 => GuestServiceProcessEvent::MarkStarted {
                        pid,
                        started_unix_ms: u64::try_from(step).unwrap_or(0),
                    },
                    3 => GuestServiceProcessEvent::RequestStop,
                    _ => GuestServiceProcessEvent::RecordExit {
                        pid,
                        exit_code: if (rng.next_u64() & 1) == 0 {
                            Some(137)
                        } else {
                            Some(0)
                        },
                        exited_unix_ms: u64::try_from(step).unwrap_or(0) + 1,
                    },
                };
                drive_step::<GuestServiceProcessFsm>(
                    "GuestServiceProcessFsm",
                    seed,
                    swarm_mask,
                    step,
                    &mut guest_svc_state,
                    &ev,
                );
            }
            26 => {
                // RuntimeInstanceLifecycleFsm
                let ev = match rng.usize_range(4) {
                    0 => RuntimeInstanceEvent::FenceEgress {
                        host_fence_ok: (rng.next_u64() & 1) == 0,
                    },
                    1 => RuntimeInstanceEvent::Pause {
                        host_fence_ok: (rng.next_u64() & 1) == 0,
                        runtime_pause_ok: (rng.next_u64() & 2) == 0,
                    },
                    2 => RuntimeInstanceEvent::Resume {
                        runtime_resume_ok: (rng.next_u64() & 1) == 0,
                        host_unfence_ok: (rng.next_u64() & 2) == 0,
                    },
                    _ => RuntimeInstanceEvent::Destroy,
                };
                drive_step::<RuntimeInstanceLifecycleFsm>(
                    "RuntimeInstanceLifecycleFsm",
                    seed,
                    swarm_mask,
                    step,
                    &mut rt_inst_state,
                    &ev,
                );
                if rt_inst_state.is_destroyed() {
                    rt_inst_state = RuntimeInstancePhase::RunningOpen;
                }
            }
            27 => {
                // PreemptionLatchFsm
                let prev = preempt_state;
                let now_ms = u64::try_from(step * 3).unwrap_or(0);
                let ev = match rng.usize_range(3) {
                    0 => PreemptionLatchEvent::BeginPoll { now_ms },
                    1 => PreemptionLatchEvent::ObserveSignal {
                        severity: match rng.usize_range(3) {
                            0 => PreemptionSeverity::None,
                            1 => PreemptionSeverity::RebalanceRecommended,
                            _ => PreemptionSeverity::Imminent,
                        },
                    },
                    _ => PreemptionLatchEvent::CompleteNetworkSweep { now_ms },
                };
                drive_step::<PreemptionLatchFsm>(
                    "PreemptionLatchFsm",
                    seed,
                    swarm_mask,
                    step,
                    &mut preempt_state,
                    &ev,
                );
                assert!(
                    preempt_state.severity >= prev.severity,
                    "PreemptionLatchFsm severity regressed at seed={seed} step={step}"
                );
                assert!(
                    preempt_state.last_network_poll_ms >= prev.last_network_poll_ms,
                    "PreemptionLatchFsm network poll timestamp regressed at seed={seed} step={step}"
                );
                if prev.severity == PreemptionSeverity::Imminent {
                    assert_eq!(
                        preempt_state, prev,
                        "PreemptionLatchFsm Imminent must be strictly absorbing"
                    );
                    if rng.one_in(4) {
                        preempt_state = PreemptionLatchState::new(10);
                    }
                }
            }
            28 => {
                // CommitWaiterFsm
                let ev = match rng.usize_range(3) {
                    0 => CommitWaiterEvent::CompleteOk,
                    1 => CommitWaiterEvent::CompleteErr,
                    _ => CommitWaiterEvent::AbortOnShutdownOrDrop,
                };
                drive_step::<CommitWaiterFsm>(
                    "CommitWaiterFsm",
                    seed,
                    swarm_mask,
                    step,
                    &mut commit_waiter_state,
                    &ev,
                );
                if commit_waiter_state.is_settled() && rng.one_in(3) {
                    commit_waiter_state = CommitWaiterPhase::Pending;
                }
            }
            29 => {
                // SchemaLedgerFsm
                let version = u32::try_from(rng.usize_range(6)).unwrap_or(0);
                let ev = if (rng.next_u64() & 1) == 0 {
                    SchemaLedgerEvent::ObserveApplied {
                        version,
                        known_in_catalog: (rng.next_u64() & 2) == 0,
                        checksum_matches: (rng.next_u64() & 4) == 0,
                    }
                } else {
                    SchemaLedgerEvent::ApplyPending { version }
                };
                drive_step::<SchemaLedgerFsm>(
                    "SchemaLedgerFsm",
                    seed,
                    swarm_mask,
                    step,
                    &mut schema_ledger_state,
                    &ev,
                );
                if schema_ledger_state.max_applied == 4 && rng.one_in(4) {
                    schema_ledger_state = SchemaLedgerState::new(1, 4);
                }
            }
            30 => {
                // TokenBucketFsm (verify monotonic last_ms across jittered timestamps; Bug #30)
                let prev = rate_limit_state;
                let now_ms = u64::try_from(step * 40).unwrap_or(0);
                let jittered = if rng.one_in(4) {
                    now_ms.saturating_sub(5)
                } else {
                    now_ms
                };
                let ev = TokenBucketEvent::Consume { now_ms: jittered };
                drive_step::<TokenBucketFsm>(
                    "TokenBucketFsm",
                    seed,
                    swarm_mask,
                    step,
                    &mut rate_limit_state,
                    &ev,
                );
                assert!(
                    rate_limit_state.last_ms >= prev.last_ms,
                    "TokenBucketFsm last_ms regressed at seed={seed} step={step}"
                );
            }
            31 => {
                // TenantKeepAlivePoolFsm
                let tenant = u8::try_from(1 + rng.usize_range(2)).unwrap_or(1);
                let sb = u8::try_from(1 + rng.usize_range(2)).unwrap_or(1);
                let key = KeepAlivePoolKey::new(tenant, 1_u8, sb);
                let now_ms = u64::try_from(step * 3).unwrap_or(0);
                let conn_id = u8::try_from((step % 250) + 1).unwrap_or(1);
                let ev = match rng.usize_range(5) {
                    0 => TenantKeepAlivePoolEvent::Checkin {
                        key,
                        conn_id,
                        now_ms,
                    },
                    1 => TenantKeepAlivePoolEvent::Checkout { key, now_ms },
                    2 => TenantKeepAlivePoolEvent::MarkDraining { sandbox_id: sb },
                    3 => TenantKeepAlivePoolEvent::ClearDraining { sandbox_id: sb },
                    _ => TenantKeepAlivePoolEvent::EvictSandbox { sandbox_id: sb },
                };
                drive_step::<TenantKeepAlivePoolFsm<u8, u8>>(
                    "TenantKeepAlivePoolFsm",
                    seed,
                    swarm_mask,
                    step,
                    &mut ka_pool_state,
                    &ev,
                );
            }
            32 => {
                // MuxStreamFlowFsm
                let ev = match rng.usize_range(6) {
                    0 => MuxStreamFlowEvent::InboundData {
                        len: u32::try_from(1 + rng.usize_range(10)).unwrap_or(1),
                    },
                    1 => MuxStreamFlowEvent::InboundDelivered {
                        len: u32::try_from(rng.usize_range(6)).unwrap_or(0),
                        threshold: 4,
                    },
                    2 => MuxStreamFlowEvent::PeerWindowUpdate {
                        delta: u32::try_from(rng.usize_range(20)).unwrap_or(0),
                    },
                    3 => MuxStreamFlowEvent::TakeSendCredit {
                        wanted: u32::try_from(1 + rng.usize_range(8)).unwrap_or(1),
                        max_payload: 4,
                    },
                    4 => MuxStreamFlowEvent::MarkClosed,
                    _ => MuxStreamFlowEvent::CloseHalf,
                };
                drive_step::<MuxStreamFlowFsm>(
                    "MuxStreamFlowFsm",
                    seed,
                    swarm_mask,
                    step,
                    &mut mux_flow_state,
                    &ev,
                );
                if mux_flow_state.active_halves == 0 && rng.one_in(2) {
                    mux_flow_state = MuxStreamFlowState::new(8, 16);
                }
            }
            33 => {
                // DrainBarrierFsm
                let prev = drain_barrier_state;
                let ev = match rng.usize_range(3) {
                    0 => DrainBarrierEvent::Enter,
                    1 => DrainBarrierEvent::Leave,
                    _ => DrainBarrierEvent::BeginDrain,
                };
                drive_step::<DrainBarrierFsm>(
                    "DrainBarrierFsm",
                    seed,
                    swarm_mask,
                    step,
                    &mut drain_barrier_state,
                    &ev,
                );
                if prev.draining {
                    assert!(
                        drain_barrier_state.draining,
                        "DrainBarrierFsm draining bit must be monotonic"
                    );
                    if drain_barrier_state.is_drained() && rng.one_in(3) {
                        drain_barrier_state = DrainBarrierState::new();
                    }
                }
            }
            34 => {
                // WsParkingFsm
                let ev = match rng.usize_range(12) {
                    0 => WsParkingEvent::ClientDataFrame {
                        raw_bytes: 4,
                        fin: true,
                    },
                    1 => WsParkingEvent::ClientDataFrame {
                        raw_bytes: 4,
                        fin: false,
                    },
                    2 => WsParkingEvent::ClientDataFrame {
                        raw_bytes: 32,
                        fin: true,
                    },
                    3 => WsParkingEvent::ClientContinuation {
                        raw_bytes: 4,
                        fin: true,
                    },
                    4 => WsParkingEvent::ServerDataFrame { fin: false },
                    5 => WsParkingEvent::ServerContinuation { fin: true },
                    6 => WsParkingEvent::ClientPing { raw_bytes: 4 },
                    7 => WsParkingEvent::IdleTimeoutElapsed,
                    8 => WsParkingEvent::UpstreamReattached,
                    9 => WsParkingEvent::WakeFailedOrTimeout,
                    10 => WsParkingEvent::ClientClose,
                    _ => WsParkingEvent::ClientDisconnect,
                };
                drive_step::<WsParkingFsm>(
                    "WsParkingFsm",
                    seed,
                    swarm_mask,
                    step,
                    &mut ws_parking_state,
                    &ev,
                );
                if ws_parking_state.phase == WsParkingPhase::Closed && rng.one_in(2) {
                    ws_parking_state = WsParkingState::new(16, (rng.next_u64() & 1) == 0);
                }
            }
            35 => {
                // PgParkingFsm
                let ev = match rng.usize_range(11) {
                    0 => PgParkingEvent::BackendReadyForQuery(PgTxReadiness::IdleOutsideTx),
                    1 => PgParkingEvent::BackendReadyForQuery(PgTxReadiness::InTransaction),
                    2 => PgParkingEvent::BackendReadyForQuery(PgTxReadiness::FailedTransaction),
                    3 => PgParkingEvent::FrontendQuery {
                        raw_bytes: 6,
                        marks_dirty: false,
                    },
                    4 => PgParkingEvent::FrontendQuery {
                        raw_bytes: 32,
                        marks_dirty: false,
                    },
                    5 => PgParkingEvent::FrontendParse {
                        raw_bytes: 6,
                        named_statement: (rng.next_u64() & 1) == 0,
                    },
                    6 => PgParkingEvent::IdleTimeoutElapsed,
                    7 => PgParkingEvent::UpstreamReattached,
                    8 => PgParkingEvent::WakeFailedOrTimeout,
                    9 => PgParkingEvent::FrontendTerminate,
                    _ => PgParkingEvent::ClientDisconnect,
                };
                drive_step::<PgParkingFsm>(
                    "PgParkingFsm",
                    seed,
                    swarm_mask,
                    step,
                    &mut pg_parking_state,
                    &ev,
                );
                if pg_parking_state.phase == PgParkingPhase::Closed && rng.one_in(2) {
                    pg_parking_state = PgParkingState::new(16, (rng.next_u64() & 1) == 0);
                }
            }
            36 => {
                // GpuCheckpointFsm (#93)
                let ev = match rng.usize_range(16) {
                    0 => GpuCheckpointEvent::QuarantineEgress,
                    1 => GpuCheckpointEvent::BeginPause,
                    2 => GpuCheckpointEvent::FenceFailed,
                    3 => GpuCheckpointEvent::CudaLockSucceeded,
                    4 => GpuCheckpointEvent::CudaLockFailed,
                    5 => GpuCheckpointEvent::CudaCheckpointSucceeded,
                    6 => GpuCheckpointEvent::CudaCheckpointFailed,
                    7 => GpuCheckpointEvent::ContainerCheckpointSucceeded,
                    8 => GpuCheckpointEvent::ContainerCheckpointFailed,
                    9 => GpuCheckpointEvent::GpuSlotsReleased,
                    10 => GpuCheckpointEvent::BeginRestore {
                        compat_ok: rng.bool_with_bit(swarm_mask, 4),
                        gpu_slots_available: rng.bool_with_bit(swarm_mask, 5),
                    },
                    11 => GpuCheckpointEvent::RunscRestoreSucceeded,
                    12 => GpuCheckpointEvent::RunscRestoreFailed,
                    13 => GpuCheckpointEvent::CudaRestoreSucceeded,
                    14 => GpuCheckpointEvent::CudaUnlockSucceeded,
                    _ => GpuCheckpointEvent::Destroy,
                };
                drive_step::<GpuCheckpointFsm>(
                    "GpuCheckpointFsm",
                    seed,
                    swarm_mask,
                    step,
                    &mut gpu_cp_state,
                    &ev,
                );
                if gpu_cp_state.phase == GpuCheckpointPhase::Destroyed && rng.one_in(2) {
                    let slots = u8::try_from(1 + rng.usize_range(2)).unwrap_or(1);
                    gpu_cp_state = GpuCheckpointState::new_running(slots, false)
                        .expect("reinit gpu checkpoint state");
                }
            }
            37 => {
                // AntiAffinityGroupFsm
                let replicas = ["r1", "r2", "r3", "r4"];
                let nodes: [(&str, Option<&str>, PlacementNodeRole); 5] = [
                    ("n1", Some("az-a"), PlacementNodeRole::Compute),
                    ("n2", Some("az-a"), PlacementNodeRole::Compute),
                    ("n3", Some("az-b"), PlacementNodeRole::Compute),
                    ("n4", Some("az-c"), PlacementNodeRole::Compute),
                    ("c1", Some("az-c"), PlacementNodeRole::CacheOnly),
                ];
                let rep = replicas[rng.usize_range(replicas.len())];
                let ev = if rng.one_in(3) {
                    AntiAffinityGroupEvent::RemoveReplica {
                        replica_id: rep.to_owned(),
                    }
                } else {
                    let (nid, az, role) = nodes[rng.usize_range(nodes.len())];
                    AntiAffinityGroupEvent::PlaceReplica {
                        replica_id: rep.to_owned(),
                        node_id: nid.to_owned(),
                        availability_zone: az.map(str::to_owned),
                        role,
                    }
                };
                drive_step::<AntiAffinityGroupFsm>(
                    "AntiAffinityGroupFsm",
                    seed,
                    swarm_mask,
                    step,
                    &mut anti_affinity_state,
                    &ev,
                );
            }
            38 => {
                // PgPromotionFsm
                let base_gen = pg_promo_state.base_route_generation;
                let ev = match rng.usize_range(8) {
                    0 => PgPromotionEvent::BeginPauseProxy,
                    1 => PgPromotionEvent::ConfirmOldPrimaryFenced {
                        final_lsn: if rng.one_in(5) { 0 } else { 100 },
                    },
                    2 => PgPromotionEvent::ConfirmReplicaCaughtUp {
                        replayed_lsn: if rng.one_in(3) { 90 } else { 120 },
                    },
                    3 => PgPromotionEvent::ConfirmPromoted {
                        new_route_generation: if rng.one_in(4) {
                            base_gen
                        } else {
                            base_gen.saturating_add(1)
                        },
                    },
                    4 => PgPromotionEvent::ConfirmProxyResumed {
                        route_generation: base_gen.saturating_add(1),
                    },
                    5 => PgPromotionEvent::Rollback {
                        reason: PromotionAbortReason::ReplicaCatchupTimeout,
                    },
                    _ => PgPromotionEvent::Rollback {
                        reason: PromotionAbortReason::OperatorCancelled,
                    },
                };
                drive_step::<PgPromotionFsm>(
                    "PgPromotionFsm",
                    seed,
                    swarm_mask,
                    step,
                    &mut pg_promo_state,
                    &ev,
                );
                if matches!(
                    pg_promo_state.phase,
                    PgPromotionPhase::Resumed { .. } | PgPromotionPhase::RolledBack { .. }
                ) && rng.one_in(2)
                {
                    pg_promo_state = PgPromotionState::new(pg_promo_state.active_route_generation);
                }
            }
            39 => {
                // ErofsDomainLeaseFsm
                let ev = match rng.usize_range(4) {
                    0 => ErofsDomainLeaseEvent::AcquireReuse,
                    1 => ErofsDomainLeaseEvent::AcquireCommitted,
                    2 => ErofsDomainLeaseEvent::ReleaseLease,
                    _ => ErofsDomainLeaseEvent::ForceUnmountAll,
                };
                drive_step::<ErofsDomainLeaseFsm>(
                    "ErofsDomainLeaseFsm",
                    seed,
                    swarm_mask,
                    step,
                    &mut erofs_lease_state,
                    &ev,
                );
            }
            _ => {
                // CachefilesDemandFsm
                let obj_id = u32::try_from(1 + rng.usize_range(2)).unwrap_or(1);
                let msg_id = u32::try_from(1 + rng.usize_range(6)).unwrap_or(1);
                let ev = match rng.usize_range(9) {
                    0 => CachefilesDemandEvent::BindDaemon,
                    1 => CachefilesDemandEvent::KernelOpen {
                        msg_id,
                        object_id: obj_id,
                        anon_fd: 10 + obj_id,
                        known_backing: rng.one_in(2),
                    },
                    2 => CachefilesDemandEvent::CompleteOpen {
                        msg_id,
                        size_bytes: if rng.one_in(4) { 0 } else { 8192 },
                    },
                    3 => CachefilesDemandEvent::RejectOpen { msg_id },
                    4 => CachefilesDemandEvent::KernelRead {
                        msg_id: 20 + msg_id,
                        object_id: obj_id,
                        offset: if rng.one_in(4) { 8192 } else { 0 },
                        len: 4096,
                    },
                    5 => CachefilesDemandEvent::CompleteRead {
                        msg_id: 20 + msg_id,
                    },
                    6 => CachefilesDemandEvent::FailRead {
                        msg_id: 20 + msg_id,
                    },
                    7 => CachefilesDemandEvent::KernelClose { object_id: obj_id },
                    _ => CachefilesDemandEvent::ShutdownDaemon,
                };
                drive_step::<CachefilesDemandFsm>(
                    "CachefilesDemandFsm",
                    seed,
                    swarm_mask,
                    step,
                    &mut cachefiles_state,
                    &ev,
                );
                if cachefiles_state.phase == CachefilesDaemonPhase::Closed && rng.one_in(2) {
                    cachefiles_state = CachefilesDemandState::detached();
                }
            }
        }
    }
}

#[test]
fn dst_swarm_all_core_fsms_preserve_invariants_across_seeds() {
    let steps_per_seed: usize = std::env::var("MABOX_DST_STEPS_PER_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(200);

    if let Ok(replay_raw) = std::env::var("MABOX_DST_REPLAY_SEED")
        && let Ok(seed) = replay_raw.parse::<u64>()
    {
        run_swarm_seed(seed, steps_per_seed);
        return;
    }

    let seed_count: u64 = std::env::var("MABOX_DST_SEEDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(32);

    for seed in 1..=seed_count {
        run_swarm_seed(seed, steps_per_seed);
    }
}

#[test]
fn dst_swarm_negative_fault_injection_detects_corrupted_state() {
    // Anti-vacuity: injecting a broken physical slot cap or leaked draining PID-1
    // exit MUST trip the DST invariant oracle.
    let mut bad_vz = VzSlotTableState::<u8>::new(1);
    bad_vz.commit_slot(1, false);
    bad_vz.commit_slot(2, false);
    assert_eq!(
        VzSlotCoordinatorFsm::check_invariants(&bad_vz),
        Err("PhysicalSlotLimitRespected")
    );

    let mut bad_sup = NodeSupervisorState::initial_running();
    bad_sup.draining_count = 1;
    bad_sup.active_running = false;
    bad_sup.exited_code = Some(1);
    assert_eq!(
        NodeSupervisorFsm::check_invariants(&bad_sup),
        Err("SupervisorNeverKillsDrainingPod")
    );

    let mut bad_lru = TenantChunkLruState::<u8>::new(10);
    let _ = bad_lru.put(1, 6);
    bad_lru.lru.push_back(99);
    assert_eq!(
        TenantChunkLruFsm::check_invariants(&bad_lru),
        Err("LruLengthMatchesChunks")
    );

    let mut bad_oci = OciContainmentState::<u8>::new(VecDeque::new(), 1);
    bad_oci.depth = 2;
    assert_eq!(
        OciPathContainmentFsm::check_invariants(&bad_oci),
        Err("SymlinkDepthBounded")
    );

    let mut bad_uq = UploadQueueState::<u8>::new(10, 2);
    bad_uq.reserved_bytes = 5;
    assert_eq!(
        UploadQueueFsm::check_invariants(&bad_uq),
        Err("ExactReservationAccounting")
    );

    let mut bad_stage = VfsStagingState::<u8, u8>::new(10, 2);
    bad_stage.staged_bytes = 7;
    assert_eq!(
        VfsStagingFsm::check_invariants(&bad_stage),
        Err("ExactStagedBytesAccounting")
    );

    let mut bad_net = NetworkSlotPoolState::new(2);
    bad_net
        .slots
        .insert(9, mabox_core::fsm::node::NetworkSlotPhase::InUse);
    assert_eq!(
        NetworkSlotPoolFsm::check_invariants(&bad_net),
        Err("SlotBoundsRespected")
    );

    assert_eq!(
        GuestServiceProcessFsm::check_invariants(&GuestServiceProcessState::Running {
            pid: 0,
            started_unix_ms: 1,
            stop_requested: false,
        }),
        Err("NonZeroServicePid")
    );

    assert_eq!(
        ErofsDomainLeaseFsm::check_invariants(&ErofsDomainLeaseState {
            active_sandboxes: 1,
            mounted: false,
            cas_pinned: true,
        }),
        Err("ActiveErofsMountPinnedAndMounted")
    );

    let mut bad_cf = CachefilesDemandState::detached();
    bad_cf.phase = CachefilesDaemonPhase::Closed;
    bad_cf.objects.insert(
        1,
        mabox_core::fsm::node::CachefilesObjectState::Open {
            anon_fd: 11,
            size_bytes: 4096,
            hydrated_reads: 0,
        },
    );
    assert_eq!(
        CachefilesDemandFsm::check_invariants(&bad_cf),
        Err("InactiveDaemonHasZeroObjectsOrReads")
    );
    assert!(
        GpuCheckpointFsm::check_invariants(&GpuCheckpointState {
            phase: GpuCheckpointPhase::PausedGpuReleased,
            required_gpu_slots: 1,
            held_gpu_slots: 1,
            quarantine: EgressQuarantineMode::Open,
            checkpoint_image: CheckpointImageStatus::Committed,
        })
        .is_err()
    );
}
