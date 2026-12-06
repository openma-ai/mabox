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
    PureCheckpointEntry,
};
use mabox_core::fsm::guest_vfs::{
    GuestVfsBridgeEvent, GuestVfsBridgeFsm, GuestVfsBridgeState, NodeSupervisorEvent,
    NodeSupervisorFsm, NodeSupervisorState,
};
use mabox_core::fsm::node::{
    CompletedOpCacheFsm, CompletedOpCacheState, CompletedOpEvent, VzSlotCoordinatorFsm,
    VzSlotEvent, VzSlotTableState,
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
    ObservedReplicaSandbox, ServiceControlEvent, ServiceControlFsm, ServiceControlState,
};
use mabox_core::fsm::tunnel::{
    EdgeOpenPhase, EdgeStreamOpenEvent, EdgeStreamOpenFsm, EdgeStreamOpenState, TunnelReplicaEvent,
    TunnelReplicaFsm, TunnelReplicaState,
};
use mabox_core::fsm::ublk_uffd::{
    UblkGraphLeaseEvent, UblkGraphLeaseFsm, UblkGraphLeaseState, UffdFaultEvent, UffdFaultFsm,
    UffdFaultState,
};
use mabox_core::fsm::vfs::{
    TenantChunkLruEvent, TenantChunkLruFsm, TenantChunkLruState, VfsBarrierState, VfsEvent, VfsFsm,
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

    let mut next_stream_id = 1_u32;

    for step in 0..steps_per_seed {
        // Choose which FSM domain to step on this tick (weighted across all 18 FSMs).
        match rng.usize_range(18) {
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
            _ => {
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
}
