//! Pure Sans-I/O Unified Domain-Agnostic Workload `Evacuate <-> Hydrate` Migration FSM
//! (`INV-S33`, `INV-L20`, `formal/ilvm/evacuate_hydrate.ilvm`, Issue #232).
//!
//! Unifies four workload migration scenarios under one 4-step control-plane lifecycle
//! with zero LLM/RL/PyTorch business logic inside `mabox-control`:
//! - `Active -> Quiescing -> DrainingState -> ReleasingCompute -> Suspended(manifest_ref)`
//! - `Suspended(manifest_ref) -> Hydrating(target_node) -> Active`
//!
//! Enforces:
//! - `INV-S33 (Zero Compute Held When Suspended)`: `Suspended` and `Failed` ALWAYS hold
//!   `held_gpu == 0 && held_cpu == 0 && active_nodes == 0`, and `Suspended` requires a
//!   durably committed `manifest_ref`.
//! - `INV-S33 (Monotonic Lease Epoch & Zero Split-Brain)`: `active_nodes <= 1` at all times;
//!   every `Hydrate` commit advances `lease_epoch` strictly monotonically and fences stale epochs.
//! - `INV-S33 (Fail-Safe Rollback)`: Any timeout or failure during `Quiescing` or `DrainingState`
//!   cleanly rolls back to `Active` retaining compute slots without leaking GPUs or corrupting
//!   `manifest_ref`; any failure during `Hydrating` releases target compute slots and returns
//!   cleanly to `Suspended`.
//! - `INV-S33 (Gang & RDMA Mutual Exclusion)`: Refuses evacuation fail-closed for an individual
//!   rank inside an active Multi-Node Gang or when `RdmaPassthrough` is active on a GPU workload.

use crate::fsm::{PureStateMachine, StepOutcome};

/// Target state storage tier for `Evacuate -> DrainState`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum PureEvacuationTier {
    /// Host RAM (`Tier-1` Pinned DMA slab or Unpinned elastic pool).
    #[default]
    Tier1Ram,
    /// Local / AZ `NVMe` (`Tier-2` `VolatileCache` or `WriteBack` ring).
    Tier2Nvme,
    /// Object Storage (`Tier-3` OSS / R2 / S3 / GCS).
    Tier3Oss,
}

/// Phase of the unified 4-step `Evacuate <-> Hydrate` lifecycle.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum EvacuateHydratePhase {
    #[default]
    Active,
    Quiescing,
    DrainingState,
    ReleasingCompute,
    Suspended,
    Hydrating,
    Failed,
}

/// Pure Sans-I/O state mirroring `formal/ilvm/evacuate_hydrate.ilvm`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[allow(clippy::struct_excessive_bools)]
pub struct EvacuateHydrateState {
    pub phase: EvacuateHydratePhase,
    pub required_gpu: u8,
    pub required_cpu: u8,
    pub held_gpu: u8,
    pub held_cpu: u8,
    pub active_nodes: u8,
    pub owner_node: u32,
    pub last_owner_node: u32,
    pub lease_epoch: u64,
    pub manifest_committed: bool,
    pub manifest_tier: Option<PureEvacuationTier>,
    pub target_tier: Option<PureEvacuationTier>,
    pub hydrating_target_node: Option<u32>,
    pub in_active_gang: bool,
    pub rdma_passthrough: bool,
    pub cross_node_hydrate: bool,
}

impl EvacuateHydrateState {
    /// Creates an initial `Active` workload state owned by `owner_node` (`>= 1`).
    #[must_use]
    #[allow(clippy::similar_names)]
    pub const fn new_active(
        owner_node: u32,
        required_gpu: u8,
        required_cpu: u8,
        cross_node_hydrate: bool,
    ) -> Self {
        let node = if owner_node == 0 { 1 } else { owner_node };
        let cpu = if required_cpu == 0 { 1 } else { required_cpu };
        Self {
            phase: EvacuateHydratePhase::Active,
            required_gpu,
            required_cpu: cpu,
            held_gpu: required_gpu,
            held_cpu: cpu,
            active_nodes: 1,
            owner_node: node,
            last_owner_node: node,
            lease_epoch: 1,
            manifest_committed: false,
            manifest_tier: None,
            target_tier: None,
            hydrating_target_node: None,
            in_active_gang: false,
            rdma_passthrough: false,
            cross_node_hydrate,
        }
    }
}

/// Events driving [`EvacuateHydrateFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum EvacuateHydrateEvent {
    /// Start Step 1 (`Quiesce`) toward `target_tier` under `expected_epoch`.
    BeginEvacuate {
        expected_epoch: u64,
        target_tier: PureEvacuationTier,
        tier_supported: bool,
    },
    /// Step 1 (`Quiesce`) completed: ingress drained, ready for `DrainState`.
    QuiesceSucceeded { expected_epoch: u64 },
    /// Step 1 (`Quiesce`) failed or timed out: fail-safe rollback to `Active`.
    QuiesceFailed { expected_epoch: u64 },
    /// Step 2 (`DrainState`) committed `manifest_ref` to `target_tier`.
    DrainSucceeded { expected_epoch: u64 },
    /// Step 2 (`DrainState`) failed or exceeded `drain_budget_ms`: fail-safe rollback to `Active`.
    DrainFailed { expected_epoch: u64 },
    /// Step 3 (`ReleaseCompute`) verified `held_gpu == 0 && held_cpu == 0` -> `Suspended`.
    ReleaseComputeSucceeded { expected_epoch: u64 },
    /// Step 3 (`ReleaseCompute`) hit an unrecoverable host failure -> fail closed to `Failed`.
    ReleaseComputeFailed { expected_epoch: u64 },
    /// Begin Step 4 (`Hydrate`) onto `target_node` (`>= 1`) under `expected_epoch`.
    BeginHydrate {
        expected_epoch: u64,
        target_node: u32,
    },
    /// Step 4 (`Hydrate`) restored state and re-attached ingress -> `Active` at `lease_epoch + 1`.
    HydrateSucceeded { expected_epoch: u64 },
    /// Step 4 (`Hydrate`) failed or timed out -> release target slots and return to `Suspended`.
    HydrateFailed { expected_epoch: u64 },
}

/// Side-effect intents emitted by [`EvacuateHydrateFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EvacuateHydrateEffect {
    StartQuiesce {
        target_tier: PureEvacuationTier,
    },
    StartDrainState {
        target_tier: PureEvacuationTier,
    },
    RollbackToActive,
    ReleaseComputeSlots {
        manifest_tier: PureEvacuationTier,
    },
    MarkSuspended {
        manifest_tier: PureEvacuationTier,
    },
    MarkFailedZeroCompute,
    StartHydrate {
        target_node: u32,
        manifest_tier: PureEvacuationTier,
    },
    ActivateHydrated {
        owner_node: u32,
        new_lease_epoch: u64,
    },
    RollbackHydrateToSuspended,
}

/// Pure admission guard for starting `Evacuate` (`INV-S33`).
///
/// Fails closed on non-`Active` phase, stale epoch, individual rank in an active Multi-Node Gang,
/// `RdmaPassthrough` mutual exclusion on GPU workloads, or unsupported target tier.
///
/// # Errors
///
/// Returns a static rejection reason when evacuation is forbidden in `state`.
pub const fn evaluate_evacuation_admission(
    state: &EvacuateHydrateState,
    expected_epoch: u64,
    tier_supported: bool,
) -> Result<(), &'static str> {
    if state.phase as u8 != EvacuateHydratePhase::Active as u8 {
        return Err("evacuate_requires_active_phase");
    }
    if expected_epoch != state.lease_epoch {
        return Err("stale_lease_epoch");
    }
    if state.in_active_gang {
        return Err("evacuate_forbidden_for_active_gang_rank");
    }
    if state.rdma_passthrough && state.required_gpu > 0 {
        return Err("rdma_passthrough_gpu_checkpoint_mutual_exclusion");
    }
    if !tier_supported {
        return Err("evacuation_target_tier_unsupported");
    }
    Ok(())
}

/// Pure admission guard for starting `Hydrate` (`INV-S33`).
///
/// Fails closed on non-`Suspended` phase, stale epoch, missing manifest, invalid `target_node == 0`,
/// or cross-node target when `cross_node_hydrate == false`.
///
/// # Errors
///
/// Returns a static rejection reason when hydration is forbidden in `state`.
pub const fn evaluate_hydrate_admission(
    state: &EvacuateHydrateState,
    expected_epoch: u64,
    target_node: u32,
) -> Result<(), &'static str> {
    if state.phase as u8 != EvacuateHydratePhase::Suspended as u8 {
        return Err("hydrate_requires_suspended_phase");
    }
    if expected_epoch != state.lease_epoch {
        return Err("stale_lease_epoch");
    }
    if !state.manifest_committed || state.manifest_tier.is_none() {
        return Err("hydrate_requires_committed_manifest");
    }
    if target_node == 0 {
        return Err("hydrate_requires_valid_target_node");
    }
    if !state.cross_node_hydrate && target_node != state.last_owner_node {
        return Err("cross_node_hydrate_disallowed_by_profile");
    }
    Ok(())
}

/// Pure Sans-I/O unified `Evacuate <-> Hydrate` state machine (`INV-S33`, `INV-L20`).
pub struct EvacuateHydrateFsm;

impl PureStateMachine for EvacuateHydrateFsm {
    type State = EvacuateHydrateState;
    type Event = EvacuateHydrateEvent;
    type Effect = EvacuateHydrateEffect;
    type Error = &'static str;

    #[allow(clippy::too_many_lines)]
    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = *state;
        let effect = match *event {
            EvacuateHydrateEvent::BeginEvacuate {
                expected_epoch,
                target_tier,
                tier_supported,
            } => {
                evaluate_evacuation_admission(state, expected_epoch, tier_supported)?;
                next.phase = EvacuateHydratePhase::Quiescing;
                next.target_tier = Some(target_tier);
                EvacuateHydrateEffect::StartQuiesce { target_tier }
            }
            EvacuateHydrateEvent::QuiesceSucceeded { expected_epoch } => {
                if state.phase != EvacuateHydratePhase::Quiescing {
                    return Err("quiesce_succeeded_requires_quiescing");
                }
                if expected_epoch != state.lease_epoch {
                    return Err("stale_lease_epoch");
                }
                let Some(target_tier) = state.target_tier else {
                    return Err("missing_target_tier");
                };
                next.active_nodes = 0;
                next.phase = EvacuateHydratePhase::DrainingState;
                EvacuateHydrateEffect::StartDrainState { target_tier }
            }
            EvacuateHydrateEvent::QuiesceFailed { expected_epoch } => {
                if state.phase != EvacuateHydratePhase::Quiescing {
                    return Err("quiesce_failed_requires_quiescing");
                }
                if expected_epoch != state.lease_epoch {
                    return Err("stale_lease_epoch");
                }
                next.phase = EvacuateHydratePhase::Active;
                next.active_nodes = 1;
                next.target_tier = None;
                EvacuateHydrateEffect::RollbackToActive
            }
            EvacuateHydrateEvent::DrainSucceeded { expected_epoch } => {
                if state.phase != EvacuateHydratePhase::DrainingState {
                    return Err("drain_succeeded_requires_draining_state");
                }
                if expected_epoch != state.lease_epoch {
                    return Err("stale_lease_epoch");
                }
                let Some(tier) = state.target_tier else {
                    return Err("missing_target_tier");
                };
                next.manifest_committed = true;
                next.manifest_tier = Some(tier);
                next.phase = EvacuateHydratePhase::ReleasingCompute;
                EvacuateHydrateEffect::ReleaseComputeSlots {
                    manifest_tier: tier,
                }
            }
            EvacuateHydrateEvent::DrainFailed { expected_epoch } => {
                if state.phase != EvacuateHydratePhase::DrainingState {
                    return Err("drain_failed_requires_draining_state");
                }
                if expected_epoch != state.lease_epoch {
                    return Err("stale_lease_epoch");
                }
                next.phase = EvacuateHydratePhase::Active;
                next.active_nodes = 1;
                next.target_tier = None;
                EvacuateHydrateEffect::RollbackToActive
            }
            EvacuateHydrateEvent::ReleaseComputeSucceeded { expected_epoch } => {
                if state.phase != EvacuateHydratePhase::ReleasingCompute {
                    return Err("release_succeeded_requires_releasing_compute");
                }
                if expected_epoch != state.lease_epoch {
                    return Err("stale_lease_epoch");
                }
                let Some(tier) = state.manifest_tier else {
                    return Err("release_requires_committed_manifest");
                };
                next.held_gpu = 0;
                next.held_cpu = 0;
                next.active_nodes = 0;
                next.last_owner_node = state.owner_node;
                next.owner_node = 0;
                next.target_tier = None;
                next.phase = EvacuateHydratePhase::Suspended;
                EvacuateHydrateEffect::MarkSuspended {
                    manifest_tier: tier,
                }
            }
            EvacuateHydrateEvent::ReleaseComputeFailed { expected_epoch } => {
                if state.phase != EvacuateHydratePhase::ReleasingCompute {
                    return Err("release_failed_requires_releasing_compute");
                }
                if expected_epoch != state.lease_epoch {
                    return Err("stale_lease_epoch");
                }
                next.held_gpu = 0;
                next.held_cpu = 0;
                next.active_nodes = 0;
                next.owner_node = 0;
                next.target_tier = None;
                next.phase = EvacuateHydratePhase::Failed;
                EvacuateHydrateEffect::MarkFailedZeroCompute
            }
            EvacuateHydrateEvent::BeginHydrate {
                expected_epoch,
                target_node,
            } => {
                evaluate_hydrate_admission(state, expected_epoch, target_node)?;
                let Some(manifest_tier) = state.manifest_tier else {
                    return Err("hydrate_requires_committed_manifest");
                };
                next.phase = EvacuateHydratePhase::Hydrating;
                next.hydrating_target_node = Some(target_node);
                EvacuateHydrateEffect::StartHydrate {
                    target_node,
                    manifest_tier,
                }
            }
            EvacuateHydrateEvent::HydrateSucceeded { expected_epoch } => {
                if state.phase != EvacuateHydratePhase::Hydrating {
                    return Err("hydrate_succeeded_requires_hydrating");
                }
                if expected_epoch != state.lease_epoch {
                    return Err("stale_lease_epoch");
                }
                let Some(target_node) = state.hydrating_target_node else {
                    return Err("missing_hydrating_target_node");
                };
                let Some(next_epoch) = state.lease_epoch.checked_add(1) else {
                    return Err("lease_epoch_overflow");
                };
                next.lease_epoch = next_epoch;
                next.held_gpu = state.required_gpu;
                next.held_cpu = state.required_cpu;
                next.owner_node = target_node;
                next.last_owner_node = target_node;
                next.active_nodes = 1;
                next.hydrating_target_node = None;
                next.phase = EvacuateHydratePhase::Active;
                EvacuateHydrateEffect::ActivateHydrated {
                    owner_node: target_node,
                    new_lease_epoch: next_epoch,
                }
            }
            EvacuateHydrateEvent::HydrateFailed { expected_epoch } => {
                if state.phase != EvacuateHydratePhase::Hydrating {
                    return Err("hydrate_failed_requires_hydrating");
                }
                if expected_epoch != state.lease_epoch {
                    return Err("stale_lease_epoch");
                }
                next.held_gpu = 0;
                next.held_cpu = 0;
                next.active_nodes = 0;
                next.owner_node = 0;
                next.hydrating_target_node = None;
                next.phase = EvacuateHydratePhase::Suspended;
                EvacuateHydrateEffect::RollbackHydrateToSuspended
            }
        };

        Self::check_invariants(&next)?;
        Ok(StepOutcome {
            state: next,
            effects: vec![effect],
        })
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        if state.lease_epoch == 0 {
            return Err("INV-S33: lease_epoch must be >= 1");
        }
        if state.active_nodes > 1 {
            return Err("INV-S33: split-brain active_nodes > 1");
        }
        if state.held_gpu > state.required_gpu || state.held_cpu > state.required_cpu {
            return Err("INV-S33: held compute exceeds required allocation");
        }
        match state.phase {
            EvacuateHydratePhase::Active => {
                if state.active_nodes != 1
                    || state.held_gpu != state.required_gpu
                    || state.held_cpu != state.required_cpu
                    || state.owner_node == 0
                {
                    return Err("INV-S33: Active workload must hold compute on valid owner_node");
                }
            }
            EvacuateHydratePhase::Quiescing => {
                if state.active_nodes != 1
                    || state.held_gpu != state.required_gpu
                    || state.held_cpu != state.required_cpu
                    || state.owner_node == 0
                    || state.target_tier.is_none()
                {
                    return Err("INV-S33: Quiescing state corrupted");
                }
            }
            EvacuateHydratePhase::DrainingState => {
                if state.active_nodes != 0
                    || state.held_gpu != state.required_gpu
                    || state.held_cpu != state.required_cpu
                    || state.owner_node == 0
                    || state.target_tier.is_none()
                {
                    return Err("INV-S33: DrainingState must be quiesced with compute held");
                }
            }
            EvacuateHydratePhase::ReleasingCompute => {
                if state.active_nodes != 0
                    || !state.manifest_committed
                    || state.manifest_tier.is_none()
                    || state.held_gpu != state.required_gpu
                    || state.held_cpu != state.required_cpu
                {
                    return Err("INV-S33: ReleasingCompute requires committed manifest");
                }
            }
            EvacuateHydratePhase::Suspended => {
                if state.held_gpu != 0
                    || state.held_cpu != 0
                    || state.active_nodes != 0
                    || state.owner_node != 0
                    || !state.manifest_committed
                    || state.manifest_tier.is_none()
                {
                    return Err(
                        "INV-S33: Suspended workload must hold 0 GPU/CPU with committed manifest",
                    );
                }
            }
            EvacuateHydratePhase::Hydrating => {
                if state.active_nodes != 0
                    || !state.manifest_committed
                    || state.manifest_tier.is_none()
                    || state.hydrating_target_node.is_none()
                {
                    return Err("INV-S33: Hydrating requires committed manifest and target node");
                }
            }
            EvacuateHydratePhase::Failed => {
                if state.held_gpu != 0
                    || state.held_cpu != 0
                    || state.active_nodes != 0
                    || state.owner_node != 0
                {
                    return Err("INV-S33: Failed workload must release all GPU/CPU slots");
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsm::bfs_verify;

    #[test]
    fn bfs_exhaustively_verifies_evacuate_hydrate_invariants() {
        let initial = EvacuateHydrateState::new_active(1, 1, 2, true);
        let stats = bfs_verify::<EvacuateHydrateFsm, _>(
            initial,
            |s| {
                let mut evs = vec![
                    EvacuateHydrateEvent::BeginEvacuate {
                        expected_epoch: s.lease_epoch,
                        target_tier: PureEvacuationTier::Tier1Ram,
                        tier_supported: true,
                    },
                    EvacuateHydrateEvent::BeginEvacuate {
                        expected_epoch: s.lease_epoch,
                        target_tier: PureEvacuationTier::Tier2Nvme,
                        tier_supported: true,
                    },
                    EvacuateHydrateEvent::QuiesceSucceeded {
                        expected_epoch: s.lease_epoch,
                    },
                    EvacuateHydrateEvent::QuiesceFailed {
                        expected_epoch: s.lease_epoch,
                    },
                    EvacuateHydrateEvent::DrainSucceeded {
                        expected_epoch: s.lease_epoch,
                    },
                    EvacuateHydrateEvent::DrainFailed {
                        expected_epoch: s.lease_epoch,
                    },
                    EvacuateHydrateEvent::ReleaseComputeSucceeded {
                        expected_epoch: s.lease_epoch,
                    },
                    EvacuateHydrateEvent::ReleaseComputeFailed {
                        expected_epoch: s.lease_epoch,
                    },
                    EvacuateHydrateEvent::HydrateFailed {
                        expected_epoch: s.lease_epoch,
                    },
                ];
                if s.lease_epoch < 2 {
                    evs.push(EvacuateHydrateEvent::BeginHydrate {
                        expected_epoch: s.lease_epoch,
                        target_node: 2,
                    });
                    evs.push(EvacuateHydrateEvent::HydrateSucceeded {
                        expected_epoch: s.lease_epoch,
                    });
                }
                evs
            },
            50_000,
        )
        .expect("exhaustive BFS must uphold all INV-S33 invariants");
        assert!(!stats.truncated);
        assert!(stats.states_explored >= 15);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn evacuate_hydrate_happy_path_rollbacks_and_security_fences() {
        let mut st = EvacuateHydrateState::new_active(0, 1, 0, true);
        assert_eq!(st.owner_node, 1);
        assert_eq!(st.required_cpu, 1);

        // Gang rank & RdmaPassthrough fail closed.
        let mut gang = st;
        gang.in_active_gang = true;
        assert_eq!(
            evaluate_evacuation_admission(&gang, 1, true),
            Err("evacuate_forbidden_for_active_gang_rank")
        );
        let mut rdma = st;
        rdma.rdma_passthrough = true;
        assert_eq!(
            evaluate_evacuation_admission(&rdma, 1, true),
            Err("rdma_passthrough_gpu_checkpoint_mutual_exclusion")
        );
        assert_eq!(
            evaluate_evacuation_admission(&st, 1, false),
            Err("evacuation_target_tier_unsupported")
        );
        assert_eq!(
            evaluate_evacuation_admission(&st, 99, true),
            Err("stale_lease_epoch")
        );

        // Quiesce rollback returns cleanly to Active.
        let out = EvacuateHydrateFsm::step(
            &st,
            &EvacuateHydrateEvent::BeginEvacuate {
                expected_epoch: 1,
                target_tier: PureEvacuationTier::Tier1Ram,
                tier_supported: true,
            },
        )
        .expect("begin");
        assert_eq!(
            out.effects,
            vec![EvacuateHydrateEffect::StartQuiesce {
                target_tier: PureEvacuationTier::Tier1Ram,
            }]
        );
        let rolled = EvacuateHydrateFsm::step(
            &out.state,
            &EvacuateHydrateEvent::QuiesceFailed { expected_epoch: 1 },
        )
        .expect("quiesce rollback");
        assert_eq!(rolled.state.phase, EvacuateHydratePhase::Active);
        assert_eq!(rolled.state.held_gpu, 1);

        // Drain rollback returns cleanly to Active.
        let q = EvacuateHydrateFsm::step(
            &st,
            &EvacuateHydrateEvent::BeginEvacuate {
                expected_epoch: 1,
                target_tier: PureEvacuationTier::Tier2Nvme,
                tier_supported: true,
            },
        )
        .expect("begin 2")
        .state;
        let d = EvacuateHydrateFsm::step(
            &q,
            &EvacuateHydrateEvent::QuiesceSucceeded { expected_epoch: 1 },
        )
        .expect("quiesce ok")
        .state;
        let d_roll =
            EvacuateHydrateFsm::step(&d, &EvacuateHydrateEvent::DrainFailed { expected_epoch: 1 })
                .expect("drain rollback");
        assert_eq!(d_roll.state.phase, EvacuateHydratePhase::Active);
        assert!(!d_roll.state.manifest_committed);

        // Full Evacuate -> Suspended -> Hydrate rollback -> Hydrate cross-node success.
        let r = EvacuateHydrateFsm::step(
            &d,
            &EvacuateHydrateEvent::DrainSucceeded { expected_epoch: 1 },
        )
        .expect("drain ok")
        .state;
        let failed_rel = EvacuateHydrateFsm::step(
            &r,
            &EvacuateHydrateEvent::ReleaseComputeFailed { expected_epoch: 1 },
        )
        .expect("release failed closed");
        assert_eq!(failed_rel.state.phase, EvacuateHydratePhase::Failed);
        assert_eq!(failed_rel.state.held_gpu, 0);
        assert_eq!(failed_rel.state.held_cpu, 0);

        st = EvacuateHydrateFsm::step(
            &r,
            &EvacuateHydrateEvent::ReleaseComputeSucceeded { expected_epoch: 1 },
        )
        .expect("suspended")
        .state;
        assert_eq!(st.phase, EvacuateHydratePhase::Suspended);
        assert_eq!(st.held_gpu, 0);
        assert_eq!(st.held_cpu, 0);
        assert_eq!(st.owner_node, 0);

        // Disallowed cross-node hydrate fails closed when cross_node_hydrate == false.
        let mut local_only = st;
        local_only.cross_node_hydrate = false;
        assert_eq!(
            evaluate_hydrate_admission(&local_only, 1, 2),
            Err("cross_node_hydrate_disallowed_by_profile")
        );
        assert_eq!(
            evaluate_hydrate_admission(&st, 1, 0),
            Err("hydrate_requires_valid_target_node")
        );
        assert_eq!(
            evaluate_hydrate_admission(&st, 99, 2),
            Err("stale_lease_epoch")
        );

        // Hydrate failure rolls back to Suspended with 0 held compute.
        let hyd = EvacuateHydrateFsm::step(
            &st,
            &EvacuateHydrateEvent::BeginHydrate {
                expected_epoch: 1,
                target_node: 2,
            },
        )
        .expect("begin hydrate")
        .state;
        let hyd_roll = EvacuateHydrateFsm::step(
            &hyd,
            &EvacuateHydrateEvent::HydrateFailed { expected_epoch: 1 },
        )
        .expect("hydrate rollback");
        assert_eq!(hyd_roll.state.phase, EvacuateHydratePhase::Suspended);
        assert_eq!(hyd_roll.state.held_gpu, 0);

        // Hydrate succeeds on node 2 and bumps monotonic lease_epoch 1 -> 2.
        let active2 = EvacuateHydrateFsm::step(
            &hyd,
            &EvacuateHydrateEvent::HydrateSucceeded { expected_epoch: 1 },
        )
        .expect("hydrate ok");
        assert_eq!(
            active2.effects,
            vec![EvacuateHydrateEffect::ActivateHydrated {
                owner_node: 2,
                new_lease_epoch: 2,
            }]
        );
        assert_eq!(active2.state.owner_node, 2);
        assert_eq!(active2.state.lease_epoch, 2);
        assert_eq!(active2.state.held_gpu, 1);
        assert_eq!(active2.state.active_nodes, 1);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn exhaustive_admission_step_and_invariant_branch_coverage() {
        // Non-zero constructor preservation.
        let active = EvacuateHydrateState::new_active(3, 1, 4, true);
        assert_eq!(active.owner_node, 3);
        assert_eq!(active.last_owner_node, 3);
        assert_eq!(active.required_cpu, 4);
        assert_eq!(active.held_cpu, 4);
        assert!(evaluate_evacuation_admission(&active, 1, true).is_ok());

        // CPU-only workload with rdma_passthrough is still allowed to evacuate (rdma && required_gpu > 0).
        let mut cpu_only_rdma = EvacuateHydrateState::new_active(3, 0, 2, true);
        cpu_only_rdma.rdma_passthrough = true;
        assert!(evaluate_evacuation_admission(&cpu_only_rdma, 1, true).is_ok());

        // Non-Active evacuation admission fails closed; non-Suspended hydrate admission fails closed.
        assert_eq!(
            evaluate_hydrate_admission(&active, 1, 3),
            Err("hydrate_requires_suspended_phase")
        );

        // Step transitions + wrong-phase + stale-epoch + missing-option guards.
        let q_out = EvacuateHydrateFsm::step(
            &active,
            &EvacuateHydrateEvent::BeginEvacuate {
                expected_epoch: 1,
                target_tier: PureEvacuationTier::Tier2Nvme,
                tier_supported: true,
            },
        )
        .expect("begin");
        let q = q_out.state;
        assert_eq!(
            evaluate_evacuation_admission(&q, 1, true),
            Err("evacuate_requires_active_phase")
        );
        assert_eq!(
            EvacuateHydrateFsm::step(
                &active,
                &EvacuateHydrateEvent::QuiesceSucceeded { expected_epoch: 1 },
            ),
            Err("quiesce_succeeded_requires_quiescing")
        );
        assert_eq!(
            EvacuateHydrateFsm::step(
                &q,
                &EvacuateHydrateEvent::QuiesceSucceeded { expected_epoch: 9 },
            ),
            Err("stale_lease_epoch")
        );
        let mut q_no_tier = q;
        q_no_tier.target_tier = None;
        assert_eq!(
            EvacuateHydrateFsm::step(
                &q_no_tier,
                &EvacuateHydrateEvent::QuiesceSucceeded { expected_epoch: 1 },
            ),
            Err("missing_target_tier")
        );
        assert_eq!(
            EvacuateHydrateFsm::step(
                &active,
                &EvacuateHydrateEvent::QuiesceFailed { expected_epoch: 1 },
            ),
            Err("quiesce_failed_requires_quiescing")
        );
        assert_eq!(
            EvacuateHydrateFsm::step(
                &q,
                &EvacuateHydrateEvent::QuiesceFailed { expected_epoch: 9 },
            ),
            Err("stale_lease_epoch")
        );

        let d_out = EvacuateHydrateFsm::step(
            &q,
            &EvacuateHydrateEvent::QuiesceSucceeded { expected_epoch: 1 },
        )
        .expect("quiesce ok");
        assert_eq!(
            d_out.effects,
            vec![EvacuateHydrateEffect::StartDrainState {
                target_tier: PureEvacuationTier::Tier2Nvme,
            }]
        );
        let d = d_out.state;
        assert_eq!(
            EvacuateHydrateFsm::step(
                &active,
                &EvacuateHydrateEvent::DrainSucceeded { expected_epoch: 1 },
            ),
            Err("drain_succeeded_requires_draining_state")
        );
        assert_eq!(
            EvacuateHydrateFsm::step(
                &d,
                &EvacuateHydrateEvent::DrainSucceeded { expected_epoch: 9 },
            ),
            Err("stale_lease_epoch")
        );
        let mut d_no_tier = d;
        d_no_tier.target_tier = None;
        assert_eq!(
            EvacuateHydrateFsm::step(
                &d_no_tier,
                &EvacuateHydrateEvent::DrainSucceeded { expected_epoch: 1 },
            ),
            Err("missing_target_tier")
        );
        assert_eq!(
            EvacuateHydrateFsm::step(
                &active,
                &EvacuateHydrateEvent::DrainFailed { expected_epoch: 1 },
            ),
            Err("drain_failed_requires_draining_state")
        );
        assert_eq!(
            EvacuateHydrateFsm::step(&d, &EvacuateHydrateEvent::DrainFailed { expected_epoch: 9 }),
            Err("stale_lease_epoch")
        );
        let d_roll =
            EvacuateHydrateFsm::step(&d, &EvacuateHydrateEvent::DrainFailed { expected_epoch: 1 })
                .expect("drain rollback");
        assert_eq!(
            d_roll.effects,
            vec![EvacuateHydrateEffect::RollbackToActive]
        );

        let r_out = EvacuateHydrateFsm::step(
            &d,
            &EvacuateHydrateEvent::DrainSucceeded { expected_epoch: 1 },
        )
        .expect("drain ok");
        assert_eq!(
            r_out.effects,
            vec![EvacuateHydrateEffect::ReleaseComputeSlots {
                manifest_tier: PureEvacuationTier::Tier2Nvme,
            }]
        );
        let r = r_out.state;
        assert_eq!(
            EvacuateHydrateFsm::step(
                &active,
                &EvacuateHydrateEvent::ReleaseComputeSucceeded { expected_epoch: 1 },
            ),
            Err("release_succeeded_requires_releasing_compute")
        );
        assert_eq!(
            EvacuateHydrateFsm::step(
                &r,
                &EvacuateHydrateEvent::ReleaseComputeSucceeded { expected_epoch: 9 },
            ),
            Err("stale_lease_epoch")
        );
        let mut r_no_manifest = r;
        r_no_manifest.manifest_tier = None;
        assert_eq!(
            EvacuateHydrateFsm::step(
                &r_no_manifest,
                &EvacuateHydrateEvent::ReleaseComputeSucceeded { expected_epoch: 1 },
            ),
            Err("release_requires_committed_manifest")
        );
        assert_eq!(
            EvacuateHydrateFsm::step(
                &active,
                &EvacuateHydrateEvent::ReleaseComputeFailed { expected_epoch: 1 },
            ),
            Err("release_failed_requires_releasing_compute")
        );
        assert_eq!(
            EvacuateHydrateFsm::step(
                &r,
                &EvacuateHydrateEvent::ReleaseComputeFailed { expected_epoch: 9 },
            ),
            Err("stale_lease_epoch")
        );
        let fail_out = EvacuateHydrateFsm::step(
            &r,
            &EvacuateHydrateEvent::ReleaseComputeFailed { expected_epoch: 1 },
        )
        .expect("release failed");
        assert_eq!(
            fail_out.effects,
            vec![EvacuateHydrateEffect::MarkFailedZeroCompute]
        );

        let susp_out = EvacuateHydrateFsm::step(
            &r,
            &EvacuateHydrateEvent::ReleaseComputeSucceeded { expected_epoch: 1 },
        )
        .expect("suspend ok");
        assert_eq!(
            susp_out.effects,
            vec![EvacuateHydrateEffect::MarkSuspended {
                manifest_tier: PureEvacuationTier::Tier2Nvme,
            }]
        );
        let susp = susp_out.state;
        assert_eq!(susp.last_owner_node, 3);

        // Isolated hydrate admission checks.
        assert!(evaluate_hydrate_admission(&susp, 1, 7).is_ok());
        let mut local_only = susp;
        local_only.cross_node_hydrate = false;
        assert!(evaluate_hydrate_admission(&local_only, 1, 3).is_ok());
        let mut no_commit = susp;
        no_commit.manifest_committed = false;
        assert_eq!(
            evaluate_hydrate_admission(&no_commit, 1, 3),
            Err("hydrate_requires_committed_manifest")
        );
        let mut no_tier = susp;
        no_tier.manifest_tier = None;
        assert_eq!(
            evaluate_hydrate_admission(&no_tier, 1, 3),
            Err("hydrate_requires_committed_manifest")
        );

        let hyd_out = EvacuateHydrateFsm::step(
            &susp,
            &EvacuateHydrateEvent::BeginHydrate {
                expected_epoch: 1,
                target_node: 7,
            },
        )
        .expect("begin hydrate");
        assert_eq!(
            hyd_out.effects,
            vec![EvacuateHydrateEffect::StartHydrate {
                target_node: 7,
                manifest_tier: PureEvacuationTier::Tier2Nvme,
            }]
        );
        let hyd = hyd_out.state;
        assert_eq!(
            EvacuateHydrateFsm::step(
                &susp,
                &EvacuateHydrateEvent::HydrateSucceeded { expected_epoch: 1 },
            ),
            Err("hydrate_succeeded_requires_hydrating")
        );
        assert_eq!(
            EvacuateHydrateFsm::step(
                &hyd,
                &EvacuateHydrateEvent::HydrateSucceeded { expected_epoch: 9 },
            ),
            Err("stale_lease_epoch")
        );
        let mut hyd_no_target = hyd;
        hyd_no_target.hydrating_target_node = None;
        assert_eq!(
            EvacuateHydrateFsm::step(
                &hyd_no_target,
                &EvacuateHydrateEvent::HydrateSucceeded { expected_epoch: 1 },
            ),
            Err("missing_hydrating_target_node")
        );
        let mut hyd_max_epoch = hyd;
        hyd_max_epoch.lease_epoch = u64::MAX;
        assert_eq!(
            EvacuateHydrateFsm::step(
                &hyd_max_epoch,
                &EvacuateHydrateEvent::HydrateSucceeded {
                    expected_epoch: u64::MAX,
                },
            ),
            Err("lease_epoch_overflow")
        );
        assert_eq!(
            EvacuateHydrateFsm::step(
                &susp,
                &EvacuateHydrateEvent::HydrateFailed { expected_epoch: 1 },
            ),
            Err("hydrate_failed_requires_hydrating")
        );
        assert_eq!(
            EvacuateHydrateFsm::step(
                &hyd,
                &EvacuateHydrateEvent::HydrateFailed { expected_epoch: 9 },
            ),
            Err("stale_lease_epoch")
        );
        let hyd_roll = EvacuateHydrateFsm::step(
            &hyd,
            &EvacuateHydrateEvent::HydrateFailed { expected_epoch: 1 },
        )
        .expect("hydrate rollback");
        assert_eq!(
            hyd_roll.effects,
            vec![EvacuateHydrateEffect::RollbackHydrateToSuspended]
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn negative_anti_vacuity_rejects_corrupted_evacuate_hydrate_states() {
        let base = EvacuateHydrateState::new_active(1, 1, 2, true);
        assert!(EvacuateHydrateFsm::check_invariants(&base).is_ok());

        let mut bad_epoch = base;
        bad_epoch.lease_epoch = 0;
        assert!(EvacuateHydrateFsm::check_invariants(&bad_epoch).is_err());

        let mut split_brain = base;
        split_brain.active_nodes = 2;
        assert!(EvacuateHydrateFsm::check_invariants(&split_brain).is_err());

        let mut over_gpu = base;
        over_gpu.held_gpu = 2;
        assert_eq!(
            EvacuateHydrateFsm::check_invariants(&over_gpu),
            Err("INV-S33: held compute exceeds required allocation")
        );

        let mut excess_cpu_state = base;
        excess_cpu_state.held_cpu = 3;
        assert_eq!(
            EvacuateHydrateFsm::check_invariants(&excess_cpu_state),
            Err("INV-S33: held compute exceeds required allocation")
        );

        // Active single-field corruptions.
        for mutate in [
            (|s: &mut EvacuateHydrateState| s.active_nodes = 0) as fn(&mut EvacuateHydrateState),
            |s| s.held_gpu = 0,
            |s| s.held_cpu = 1,
            |s| s.owner_node = 0,
        ] {
            let mut st = base;
            mutate(&mut st);
            assert!(EvacuateHydrateFsm::check_invariants(&st).is_err());
        }

        // Quiescing valid + single-field corruptions.
        let mut quiescing = base;
        quiescing.phase = EvacuateHydratePhase::Quiescing;
        quiescing.target_tier = Some(PureEvacuationTier::Tier1Ram);
        assert!(EvacuateHydrateFsm::check_invariants(&quiescing).is_ok());
        for mutate in [
            (|s: &mut EvacuateHydrateState| s.active_nodes = 0) as fn(&mut EvacuateHydrateState),
            |s| s.held_gpu = 0,
            |s| s.held_cpu = 1,
            |s| s.owner_node = 0,
            |s| s.target_tier = None,
        ] {
            let mut st = quiescing;
            mutate(&mut st);
            assert!(EvacuateHydrateFsm::check_invariants(&st).is_err());
        }

        // DrainingState valid + single-field corruptions.
        let mut draining = quiescing;
        draining.phase = EvacuateHydratePhase::DrainingState;
        draining.active_nodes = 0;
        assert!(EvacuateHydrateFsm::check_invariants(&draining).is_ok());
        for mutate in [
            (|s: &mut EvacuateHydrateState| s.active_nodes = 1) as fn(&mut EvacuateHydrateState),
            |s| s.held_gpu = 0,
            |s| s.held_cpu = 1,
            |s| s.owner_node = 0,
            |s| s.target_tier = None,
        ] {
            let mut st = draining;
            mutate(&mut st);
            assert!(EvacuateHydrateFsm::check_invariants(&st).is_err());
        }

        // ReleasingCompute valid + single-field corruptions.
        let mut releasing = draining;
        releasing.phase = EvacuateHydratePhase::ReleasingCompute;
        releasing.manifest_committed = true;
        releasing.manifest_tier = Some(PureEvacuationTier::Tier1Ram);
        assert!(EvacuateHydrateFsm::check_invariants(&releasing).is_ok());
        for mutate in [
            (|s: &mut EvacuateHydrateState| s.active_nodes = 1) as fn(&mut EvacuateHydrateState),
            |s| s.manifest_committed = false,
            |s| s.manifest_tier = None,
            |s| s.held_gpu = 0,
            |s| s.held_cpu = 1,
        ] {
            let mut st = releasing;
            mutate(&mut st);
            assert!(EvacuateHydrateFsm::check_invariants(&st).is_err());
        }

        // Suspended valid + single-field corruptions.
        let mut suspended = releasing;
        suspended.phase = EvacuateHydratePhase::Suspended;
        suspended.held_gpu = 0;
        suspended.held_cpu = 0;
        suspended.owner_node = 0;
        suspended.target_tier = None;
        assert!(EvacuateHydrateFsm::check_invariants(&suspended).is_ok());
        for mutate in [
            (|s: &mut EvacuateHydrateState| s.held_gpu = 1) as fn(&mut EvacuateHydrateState),
            |s| s.held_cpu = 1,
            |s| s.active_nodes = 1,
            |s| s.owner_node = 1,
            |s| s.manifest_committed = false,
            |s| s.manifest_tier = None,
        ] {
            let mut st = suspended;
            mutate(&mut st);
            assert!(EvacuateHydrateFsm::check_invariants(&st).is_err());
        }

        // Hydrating valid + single-field corruptions.
        let mut hydrating = suspended;
        hydrating.phase = EvacuateHydratePhase::Hydrating;
        hydrating.hydrating_target_node = Some(2);
        assert!(EvacuateHydrateFsm::check_invariants(&hydrating).is_ok());
        for mutate in [
            (|s: &mut EvacuateHydrateState| s.active_nodes = 1) as fn(&mut EvacuateHydrateState),
            |s| s.manifest_committed = false,
            |s| s.manifest_tier = None,
            |s| s.hydrating_target_node = None,
        ] {
            let mut st = hydrating;
            mutate(&mut st);
            assert!(EvacuateHydrateFsm::check_invariants(&st).is_err());
        }

        // Failed valid + single-field corruptions.
        let mut failed = suspended;
        failed.phase = EvacuateHydratePhase::Failed;
        assert!(EvacuateHydrateFsm::check_invariants(&failed).is_ok());
        for mutate in [
            (|s: &mut EvacuateHydrateState| s.held_gpu = 1) as fn(&mut EvacuateHydrateState),
            |s| s.held_cpu = 1,
            |s| s.active_nodes = 1,
            |s| s.owner_node = 1,
        ] {
            let mut st = failed;
            mutate(&mut st);
            assert!(EvacuateHydrateFsm::check_invariants(&st).is_err());
        }
    }
}
