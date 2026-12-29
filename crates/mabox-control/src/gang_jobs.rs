//! Multi-Node Gang (`LeaderWorkerSet`) atomic topology-domain placement and
//! `Preemptible Batch Job` control-plane hub (`INV-S44`, `INV-L31`, Issue #234).
//!
//! Strictly delegates every placement, rendezvous, evacuation, coupled-failure,
//! and atomic multi-rank manifest barrier transition to the pure Sans-I/O core
//! in [`mabox_core::fsm::gang_job`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{PoisonError, RwLock};

use mabox_core::IsolationClass;
use mabox_core::RuntimeCapability;
use mabox_core::fsm::PureStateMachine;
use mabox_core::fsm::gang_job::{
    AtomicGangReservationPlan, BatchJobPhase, CheckpointStorageTier, GangBatchJobError,
    GangBatchJobEvent, GangBatchJobFsm, GangBatchJobState, GangEvacuationTrigger,
    GangManifestBarrier, GangPlacementError, GangPlacementNode, GangPlacementSpec, GangRdmaPolicy,
    GangTopologyPolicy, NodeGangEligibility, RankCheckpointShard, build_gang_rendezvous_env,
    plan_atomic_gang_placement,
};
use mabox_protocol::{
    BatchJobRecordWire, BatchJobSpecWire, GangCheckpointManifestWire, GangCheckpointShardWire,
    GangMemberStateWire, GangMemberWire, GangTopologyModeWire,
};
use serde::{Deserialize, Serialize};

use crate::{ControlError, NodeCapacityView, NodeLifecycleState, normalize_pool_id};

/// Per-rank deterministic rendezvous environment map (`rank -> env key/value`).
pub type GangRankEnvs = BTreeMap<u32, BTreeMap<String, String>>;

/// Reservation & rendezvous result returned by atomic Multi-Node Gang scheduling
/// or cross-node `Hydrate`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GangScheduleOutcome {
    pub job: BatchJobRecordWire,
    pub plan: AtomicGangReservationPlan,
    /// Per-rank generic rendezvous environment (`NODE_RANK`, `WORLD_SIZE`,
    /// `MASTER_ADDR`, `MASTER_PORT`, `GANG_ROLE`) when `master_addr` is known.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub rank_envs: GangRankEnvs,
}

/// Result returned when any rank dies or loses heartbeat beyond `heartbeat_grace_ms`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GangCoupledFailureOutcome {
    pub job: BatchJobRecordWire,
    /// Surviving sibling sandbox IDs that must be torn down immediately
    /// (coupled failure semantics: zero orphaned active workers).
    pub teardown_sandbox_ids: Vec<String>,
    pub requeued_for_retry: bool,
}

/// Result returned after recording one rank's checkpoint shard during whole-Gang
/// evacuation; `manifest_committed == true` iff all `K` ranks committed and the
/// job atomically advanced `step_N.manifest.json` and entered `Suspended`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GangShardCommitOutcome {
    pub job: BatchJobRecordWire,
    pub staged_ranks: usize,
    pub world_size: u32,
    pub manifest_committed: bool,
}

/// Planned whole-Gang Spot preemption evacuation candidate.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SpotJobEvacuationPlan {
    pub tenant: String,
    pub job_id: String,
    pub priority: u8,
    pub drain_budget_ms: u64,
    pub affected_nodes: Vec<String>,
    pub member_sandbox_ids: Vec<String>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct NodeReservationHold {
    gpus: u32,
    cpu_millicores: u64,
    memory_mib: u64,
}

#[derive(Clone, Debug)]
struct ManagedBatchJob {
    spec: BatchJobSpecWire,
    fsm: GangBatchJobState,
    topology_domain: Option<String>,
    master_addr: Option<String>,
    members: Vec<GangMemberWire>,
    evacuation_reason: Option<String>,
    created_unix_ms: u64,
    updated_unix_ms: u64,
    finished_unix_ms: Option<u64>,
}

impl ManagedBatchJob {
    fn to_wire(&self) -> BatchJobRecordWire {
        BatchJobRecordWire {
            spec: self.spec.clone(),
            phase: phase_to_str(self.fsm.phase).to_owned(),
            epoch: self.fsm.epoch,
            attempt: self.fsm.attempt,
            topology_domain: self.topology_domain.clone(),
            master_addr: self.master_addr.clone(),
            members: self.members.clone(),
            committed_manifest: self.fsm.committed_manifest.as_ref().map(manifest_to_wire),
            evacuation_reason: self.evacuation_reason.clone(),
            created_unix_ms: self.created_unix_ms,
            updated_unix_ms: self.updated_unix_ms,
            finished_unix_ms: self.finished_unix_ms,
        }
    }

    fn compute_rank_envs(&self) -> GangRankEnvs {
        let Some(addr) = self.master_addr.as_deref() else {
            return BTreeMap::new();
        };
        let mut out = BTreeMap::new();
        for rank in 0..self.spec.gang.world_size {
            if let Ok(mut env) = build_gang_rendezvous_env(
                rank,
                self.spec.gang.world_size,
                addr,
                self.spec.gang.master_port,
            ) {
                for (k, v) in &self.spec.env {
                    env.entry(k.clone()).or_insert_with(|| v.clone());
                }
                out.insert(rank, env);
            }
        }
        out
    }
}

#[derive(Default)]
struct GangJobStore {
    jobs: BTreeMap<(String, String), ManagedBatchJob>,
    node_holds: BTreeMap<String, NodeReservationHold>,
}

impl GangJobStore {
    fn apply_holds(&mut self, nodes: &BTreeMap<u32, String>, spec: &BatchJobSpecWire) {
        let cpu_mc = u64::from(spec.vcpu_count).saturating_mul(1_000);
        for node_id in nodes.values() {
            let entry = self.node_holds.entry(node_id.clone()).or_default();
            entry.gpus = entry.gpus.saturating_add(spec.gpu_count);
            entry.cpu_millicores = entry.cpu_millicores.saturating_add(cpu_mc);
            entry.memory_mib = entry.memory_mib.saturating_add(spec.memory_mib);
        }
    }

    fn release_holds(&mut self, nodes: &BTreeMap<u32, String>, spec: &BatchJobSpecWire) {
        let cpu_mc = u64::from(spec.vcpu_count).saturating_mul(1_000);
        for node_id in nodes.values() {
            if let Some(entry) = self.node_holds.get_mut(node_id) {
                entry.gpus = entry.gpus.saturating_sub(spec.gpu_count);
                entry.cpu_millicores = entry.cpu_millicores.saturating_sub(cpu_mc);
                entry.memory_mib = entry.memory_mib.saturating_sub(spec.memory_mib);
                // Every validated job reserves `memory_mib > 0`, so `memory_mib == 0`
                // uniquely identifies a node with zero remaining active holds.
                if entry.memory_mib == 0 {
                    self.node_holds.remove(node_id);
                }
            }
        }
    }

    fn project_candidates(&self, nodes: &[NodeCapacityView]) -> Vec<GangPlacementNode> {
        nodes
            .iter()
            .map(|n| {
                let hold = self.node_holds.get(&n.id).copied().unwrap_or_default();
                let eligibility = if n.preempting {
                    NodeGangEligibility::Preempting
                } else if !n.schedulable || n.lifecycle_state != NodeLifecycleState::Active {
                    NodeGangEligibility::Unschedulable
                } else {
                    let has_rdma = n.capabilities.contains(&RuntimeCapability::RdmaPassthrough);
                    NodeGangEligibility::Ready { has_rdma }
                };
                let peer_ip = extract_peer_ip(
                    n.mesh_advertise_addr.as_deref(),
                    n.peer_advertise_addr.as_deref(),
                );
                GangPlacementNode {
                    node_id: n.id.clone(),
                    pool: normalize_pool_id(&n.pool).to_owned(),
                    rdma_topology_domain: n.rdma_topology_domain.clone(),
                    availability_zone: n.availability_zone.clone(),
                    available_gpus: n.available_gpus.saturating_sub(hold.gpus),
                    available_cpu_millicores: n
                        .available_cpu_millicores
                        .saturating_sub(hold.cpu_millicores),
                    available_memory_mib: n.available_memory_mib.saturating_sub(hold.memory_mib),
                    eligibility,
                    peer_ip,
                }
            })
            .collect()
    }
}

/// Thread-safe control-plane hub coordinating Multi-Node Gang atomic placement
/// and `Preemptible Batch Job` lifecycle transitions (`INV-S44`, `INV-L31`).
#[derive(Default)]
pub struct GangJobHub {
    inner: RwLock<GangJobStore>,
}

impl GangJobHub {
    /// Creates an empty [`GangJobHub`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Submits and queues a new `Preemptible Batch Job` (single-node or Multi-Node Gang).
    ///
    /// # Errors
    ///
    /// Fails closed on invalid specs or duplicate `(tenant, job_id)`.
    pub fn submit_job(
        &self,
        mut spec: BatchJobSpecWire,
        now_unix_ms: u64,
    ) -> Result<BatchJobRecordWire, ControlError> {
        let normalized_pool = normalize_pool_id(&spec.pool).to_owned();
        spec.pool = normalized_pool;
        spec.validate().map_err(ControlError::InvalidSpec)?;
        let key = (spec.tenant.clone(), spec.job_id.clone());
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        if guard.jobs.contains_key(&key) {
            return Err(ControlError::JobConflict(format!(
                "batch job {} already exists for tenant {}",
                spec.job_id, spec.tenant
            )));
        }
        let fsm = GangBatchJobState::new_queued(
            spec.gang.world_size,
            spec.gpu_count,
            spec.max_retries,
            spec.drain_budget_ms,
        );
        let job = ManagedBatchJob {
            spec,
            fsm,
            topology_domain: None,
            master_addr: None,
            members: Vec::new(),
            evacuation_reason: None,
            created_unix_ms: now_unix_ms,
            updated_unix_ms: now_unix_ms,
            finished_unix_ms: None,
        };
        let wire = job.to_wire();
        guard.jobs.insert(key, job);
        Ok(wire)
    }

    /// Fetches a single tenant-scoped Batch Job record.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::NotFound`] when `(tenant, job_id)` does not exist.
    pub fn get_job(&self, tenant: &str, job_id: &str) -> Result<BatchJobRecordWire, ControlError> {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        guard
            .jobs
            .get(&(tenant.to_owned(), job_id.to_owned()))
            .map(ManagedBatchJob::to_wire)
            .ok_or_else(|| ControlError::JobNotFound {
                tenant: tenant.to_owned(),
                job_id: job_id.to_owned(),
            })
    }

    /// Lists Batch Jobs filtered to `tenant` (or all tenants for cluster admin).
    #[must_use]
    pub fn list_jobs(&self, tenant: Option<&str>) -> Vec<BatchJobRecordWire> {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        guard
            .jobs
            .values()
            .filter(|j| tenant.is_none_or(|t| j.spec.tenant == t))
            .map(ManagedBatchJob::to_wire)
            .collect()
    }

    /// Returns currently held GPU count on `node_id` across all active Gang reservations.
    #[must_use]
    pub fn held_gpus_on_node(&self, node_id: &str) -> u32 {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        guard.node_holds.get(node_id).map_or(0, |h| h.gpus)
    }

    /// Atomically reserves all `K` nodes within one RDMA topology domain for a
    /// `Queued` Batch Job using canonical lock ordering (`INV-S44`).
    ///
    /// All-or-nothing: if fewer than `K` qualifying nodes remain after deducting
    /// active concurrent Gang holds, fails closed with ZERO leaked GPU slots.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::NotFound`], [`ControlError::Conflict`], or
    /// [`ControlError::InvalidSpec`] when placement or FSM admission fails.
    pub fn schedule_atomic_gang(
        &self,
        tenant: &str,
        job_id: &str,
        nodes: &[NodeCapacityView],
        now_unix_ms: u64,
    ) -> Result<GangScheduleOutcome, ControlError> {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let key = (tenant.to_owned(), job_id.to_owned());
        let (spec, fsm) = {
            let job = guard
                .jobs
                .get(&key)
                .ok_or_else(|| ControlError::JobNotFound {
                    tenant: tenant.to_owned(),
                    job_id: job_id.to_owned(),
                })?;
            (job.spec.clone(), job.fsm.clone())
        };
        let candidates = guard.project_candidates(nodes);
        let placement_spec = to_placement_spec(&spec);
        let plan = plan_atomic_gang_placement(&placement_spec, &candidates)
            .map_err(|err| map_placement_err(&err))?;

        let assigned_nodes: BTreeMap<u32, String> = plan
            .ranks
            .iter()
            .map(|r| (r.rank, r.node_id.clone()))
            .collect();
        let outcome = GangBatchJobFsm::step(
            &fsm,
            &GangBatchJobEvent::ScheduleAtomic {
                assigned_nodes: assigned_nodes.clone(),
            },
        )
        .map_err(map_fsm_err)?;

        guard.apply_holds(&assigned_nodes, &spec);
        let leader_ip = plan.ranks.first().and_then(|r| r.peer_ip.clone());
        let members = build_gang_members(&spec.job_id, outcome.state.epoch, &plan);
        let job = guard
            .jobs
            .get_mut(&key)
            .ok_or_else(|| ControlError::JobNotFound {
                tenant: tenant.to_owned(),
                job_id: job_id.to_owned(),
            })?;
        job.fsm = outcome.state;
        job.topology_domain.clone_from(&plan.topology_domain);
        job.master_addr = leader_ip;
        job.members = members;
        job.evacuation_reason = None;
        job.updated_unix_ms = now_unix_ms;
        let rank_envs = job.compute_rank_envs();
        let wire = job.to_wire();
        Ok(GangScheduleOutcome {
            job: wire,
            plan,
            rank_envs,
        })
    }

    /// Rolls back a `Scheduled` Gang reservation cleanly (e.g. partial launch timeout)
    /// releasing 100% of held GPU/CPU/RAM slots back to `Queued` (`INV-S44`).
    ///
    /// # Errors
    ///
    /// Fails if the job does not exist or is not in `Scheduled`.
    pub fn rollback_reservation(
        &self,
        tenant: &str,
        job_id: &str,
        now_unix_ms: u64,
    ) -> Result<BatchJobRecordWire, ControlError> {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let key = (tenant.to_owned(), job_id.to_owned());
        let (spec, prev_nodes, next_fsm) = {
            let job = guard
                .jobs
                .get(&key)
                .ok_or_else(|| ControlError::JobNotFound {
                    tenant: tenant.to_owned(),
                    job_id: job_id.to_owned(),
                })?;
            let out =
                GangBatchJobFsm::step(&job.fsm, &GangBatchJobEvent::ReservationFailedRollback)
                    .map_err(map_fsm_err)?;
            (job.spec.clone(), job.fsm.reserved_nodes.clone(), out.state)
        };
        guard.release_holds(&prev_nodes, &spec);
        let job = guard
            .jobs
            .get_mut(&key)
            .ok_or_else(|| ControlError::JobNotFound {
                tenant: tenant.to_owned(),
                job_id: job_id.to_owned(),
            })?;
        job.fsm = next_fsm;
        job.topology_domain = None;
        job.master_addr = None;
        job.members.clear();
        job.updated_unix_ms = now_unix_ms;
        Ok(job.to_wire())
    }

    /// Marks all `K` members of a `Scheduled` Gang as `Running`, binds Leader
    /// (`rank=0`) `MASTER_ADDR`, and returns deterministic rendezvous env vars for
    /// all `0..K` ranks.
    ///
    /// # Errors
    ///
    /// Fails if the job is not `Scheduled` or if `leader_bind_addr` is missing
    /// when no peer IP was advertised during scheduling.
    pub fn mark_running(
        &self,
        tenant: &str,
        job_id: &str,
        leader_bind_addr: Option<String>,
        now_unix_ms: u64,
    ) -> Result<(BatchJobRecordWire, GangRankEnvs), ControlError> {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let key = (tenant.to_owned(), job_id.to_owned());
        let job = guard
            .jobs
            .get_mut(&key)
            .ok_or_else(|| ControlError::JobNotFound {
                tenant: tenant.to_owned(),
                job_id: job_id.to_owned(),
            })?;
        let resolved_addr = leader_bind_addr
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .or_else(|| job.master_addr.clone())
            .ok_or_else(|| {
                ControlError::InvalidSpec(
                    "leader rank=0 bind_addr is required to inject MASTER_ADDR".to_owned(),
                )
            })?;
        let out = GangBatchJobFsm::step(&job.fsm, &GangBatchJobEvent::AllRanksStarted)
            .map_err(map_fsm_err)?;
        job.fsm = out.state;
        job.master_addr = Some(resolved_addr.clone());
        for member in &mut job.members {
            member.state = GangMemberStateWire::Running;
            if member.rank == 0 {
                member.bind_addr = Some(resolved_addr.clone());
            }
        }
        job.updated_unix_ms = now_unix_ms;
        let envs = job.compute_rank_envs();
        Ok((job.to_wire(), envs))
    }

    /// Handles coupled Gang failure (single-rank SIGKILL or heartbeat loss beyond
    /// `heartbeat_grace_ms`): tears down ALL surviving siblings, releases ALL
    /// held GPUs, preserves any previously committed `step_{N-1}.manifest.json`,
    /// and transitions to `Queued`/`Suspended` (retry) or terminal `Failed`.
    ///
    /// # Errors
    ///
    /// Fails if the job is not in `Running`/`Evacuating` or `rank >= world_size`.
    pub fn report_rank_failure(
        &self,
        tenant: &str,
        job_id: &str,
        failed_rank: u32,
        reason: &str,
        now_unix_ms: u64,
    ) -> Result<GangCoupledFailureOutcome, ControlError> {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let key = (tenant.to_owned(), job_id.to_owned());
        let (spec, prev_nodes, next_fsm, teardown_sandbox_ids) = {
            let job = guard
                .jobs
                .get(&key)
                .ok_or_else(|| ControlError::JobNotFound {
                    tenant: tenant.to_owned(),
                    job_id: job_id.to_owned(),
                })?;
            let out =
                GangBatchJobFsm::step(&job.fsm, &GangBatchJobEvent::RankDied { rank: failed_rank })
                    .map_err(map_fsm_err)?;
            let siblings: Vec<String> = job
                .members
                .iter()
                .filter(|m| m.rank != failed_rank)
                .map(|m| m.sandbox_id.clone())
                .collect();
            (
                job.spec.clone(),
                job.fsm.reserved_nodes.clone(),
                out.state,
                siblings,
            )
        };
        guard.release_holds(&prev_nodes, &spec);
        let job = guard
            .jobs
            .get_mut(&key)
            .ok_or_else(|| ControlError::JobNotFound {
                tenant: tenant.to_owned(),
                job_id: job_id.to_owned(),
            })?;
        let requeued_for_retry = next_fsm.phase != BatchJobPhase::Failed;
        for member in &mut job.members {
            member.state = if member.rank == failed_rank {
                GangMemberStateWire::Failed
            } else {
                GangMemberStateWire::Terminated
            };
        }
        job.fsm = next_fsm;
        job.evacuation_reason = Some(format!("rank_{failed_rank}_failed:{reason}"));
        job.updated_unix_ms = now_unix_ms;
        if job.fsm.phase == BatchJobPhase::Failed {
            job.finished_unix_ms = Some(now_unix_ms);
        }
        Ok(GangCoupledFailureOutcome {
            job: job.to_wire(),
            teardown_sandbox_ids,
            requeued_for_retry,
        })
    }

    /// Initiates whole-Gang `Evacuate` within `drain_budget_ms` (Spot 30s preemption,
    /// higher-priority Service preemption, or whole-Gang idle-window flip).
    ///
    /// Strictly rejects partial-rank Gang splits mid-step (`INV-S44`).
    ///
    /// # Errors
    ///
    /// Fails closed if `target_ranks` omits any rank, if `HigherPriorityService`
    /// targets a non-preemptible job, or if `WholeGangIdleFlip` violates
    /// `T_idle >= min_idle_flip_ratio * T_switch`.
    pub fn begin_evacuation(
        &self,
        tenant: &str,
        job_id: &str,
        trigger: GangEvacuationTrigger,
        target_ranks: Vec<u32>,
        reason: String,
        now_unix_ms: u64,
    ) -> Result<BatchJobRecordWire, ControlError> {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let key = (tenant.to_owned(), job_id.to_owned());
        let job = guard
            .jobs
            .get_mut(&key)
            .ok_or_else(|| ControlError::JobNotFound {
                tenant: tenant.to_owned(),
                job_id: job_id.to_owned(),
            })?;
        if matches!(trigger, GangEvacuationTrigger::HigherPriorityService) && !job.spec.preemptible
        {
            return Err(ControlError::JobConflict(format!(
                "batch job {} is non-preemptible and cannot be preempted by service demand",
                job.spec.job_id
            )));
        }
        let out = GangBatchJobFsm::step(
            &job.fsm,
            &GangBatchJobEvent::BeginEvacuate {
                trigger,
                min_idle_flip_ratio: job.spec.gang.min_idle_flip_ratio,
                target_ranks,
            },
        )
        .map_err(map_fsm_err)?;
        job.fsm = out.state;
        for member in &mut job.members {
            member.state = GangMemberStateWire::Evacuating;
        }
        job.evacuation_reason = Some(reason);
        job.updated_unix_ms = now_unix_ms;
        Ok(job.to_wire())
    }

    /// Records one rank's verified checkpoint shard during whole-Gang evacuation.
    ///
    /// Once ALL `K` ranks (`0..world_size`) stage verified shards for `step`,
    /// atomically commits `step_N.manifest.json`, releases ALL GPU/CPU/RAM holds,
    /// and transitions the job to `Suspended`.
    ///
    /// # Errors
    ///
    /// Fails closed on invalid shard metadata, non-monotonic step, or wrong phase.
    pub fn record_checkpoint_shard(
        &self,
        tenant: &str,
        job_id: &str,
        step: u64,
        shard: GangCheckpointShardWire,
        storage_tier: CheckpointStorageTier,
        now_unix_ms: u64,
    ) -> Result<GangShardCommitOutcome, ControlError> {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let key = (tenant.to_owned(), job_id.to_owned());
        let (spec, prev_nodes, next_fsm, manifest_committed) = {
            let job = guard
                .jobs
                .get(&key)
                .ok_or_else(|| ControlError::JobNotFound {
                    tenant: tenant.to_owned(),
                    job_id: job_id.to_owned(),
                })?;
            let core_shard = RankCheckpointShard {
                rank: shard.rank,
                digest_sha256: shard.digest_sha256,
                size_bytes: shard.size_bytes,
                uri: shard.uri,
            };
            let staged = GangBatchJobFsm::step(
                &job.fsm,
                &GangBatchJobEvent::StageRankShard { shard: core_shard },
            )
            .map_err(map_fsm_err)?;
            let expected = usize::try_from(job.spec.gang.world_size).unwrap_or(usize::MAX);
            if staged.state.staged_shards.len() == expected {
                let committed = GangBatchJobFsm::step(
                    &staged.state,
                    &GangBatchJobEvent::CommitManifestAndSuspend {
                        job_id: job.spec.job_id.clone(),
                        next_step: step,
                        storage_tier,
                        committed_unix_ms: now_unix_ms,
                        expected_epoch: staged.state.epoch,
                    },
                )
                .map_err(map_fsm_err)?;
                (
                    job.spec.clone(),
                    job.fsm.reserved_nodes.clone(),
                    committed.state,
                    true,
                )
            } else {
                (job.spec.clone(), BTreeMap::new(), staged.state, false)
            }
        };
        if manifest_committed {
            guard.release_holds(&prev_nodes, &spec);
        }
        let job = guard
            .jobs
            .get_mut(&key)
            .ok_or_else(|| ControlError::JobNotFound {
                tenant: tenant.to_owned(),
                job_id: job_id.to_owned(),
            })?;
        job.fsm = next_fsm;
        if manifest_committed {
            for member in &mut job.members {
                member.state = GangMemberStateWire::Paused;
            }
        }
        job.updated_unix_ms = now_unix_ms;
        let staged_ranks = if manifest_committed {
            usize::try_from(job.spec.gang.world_size).unwrap_or(usize::MAX)
        } else {
            job.fsm.staged_shards.len()
        };
        Ok(GangShardCommitOutcome {
            job: job.to_wire(),
            staged_ranks,
            world_size: job.spec.gang.world_size,
            manifest_committed,
        })
    }

    /// Aborts an interrupted evacuation cleanly, discarding partial staged shards
    /// and leaving the previous committed `step_{N-1}.manifest.json` intact.
    ///
    /// # Errors
    ///
    /// Fails if the job is not in `Evacuating` or `expected_epoch` is stale.
    pub fn abort_evacuation(
        &self,
        tenant: &str,
        job_id: &str,
        expected_epoch: u64,
        now_unix_ms: u64,
    ) -> Result<BatchJobRecordWire, ControlError> {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let key = (tenant.to_owned(), job_id.to_owned());
        let job = guard
            .jobs
            .get_mut(&key)
            .ok_or_else(|| ControlError::JobNotFound {
                tenant: tenant.to_owned(),
                job_id: job_id.to_owned(),
            })?;
        let out = GangBatchJobFsm::step(
            &job.fsm,
            &GangBatchJobEvent::AbortEvacuation { expected_epoch },
        )
        .map_err(map_fsm_err)?;
        job.fsm = out.state;
        for member in &mut job.members {
            member.state = GangMemberStateWire::Running;
        }
        job.evacuation_reason = None;
        job.updated_unix_ms = now_unix_ms;
        Ok(job.to_wire())
    }

    /// Atomically places a `Suspended` Batch Job onto `K` healthy target nodes
    /// in a single RDMA topology domain for cross-node `Hydrate` from its latest
    /// committed `step_N.manifest.json`.
    ///
    /// # Errors
    ///
    /// Fails closed if the job is not `Suspended`, lacks a committed manifest,
    /// or no topology domain has sufficient healthy GPUs/CPU/RAM.
    pub fn begin_hydrate(
        &self,
        tenant: &str,
        job_id: &str,
        nodes: &[NodeCapacityView],
        now_unix_ms: u64,
    ) -> Result<GangScheduleOutcome, ControlError> {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let key = (tenant.to_owned(), job_id.to_owned());
        let (spec, fsm) = {
            let job = guard
                .jobs
                .get(&key)
                .ok_or_else(|| ControlError::JobNotFound {
                    tenant: tenant.to_owned(),
                    job_id: job_id.to_owned(),
                })?;
            (job.spec.clone(), job.fsm.clone())
        };
        let candidates = guard.project_candidates(nodes);
        let plan = plan_atomic_gang_placement(&to_placement_spec(&spec), &candidates)
            .map_err(|err| map_placement_err(&err))?;
        let assigned_nodes: BTreeMap<u32, String> = plan
            .ranks
            .iter()
            .map(|r| (r.rank, r.node_id.clone()))
            .collect();
        let out = GangBatchJobFsm::step(
            &fsm,
            &GangBatchJobEvent::BeginHydrate {
                assigned_nodes: assigned_nodes.clone(),
                expected_epoch: fsm.epoch,
            },
        )
        .map_err(map_fsm_err)?;
        guard.apply_holds(&assigned_nodes, &spec);
        let next_epoch = out.state.epoch.saturating_add(1);
        let leader_ip = plan.ranks.first().and_then(|r| r.peer_ip.clone());
        let members = build_gang_members(&spec.job_id, next_epoch, &plan);
        let job = guard
            .jobs
            .get_mut(&key)
            .ok_or_else(|| ControlError::JobNotFound {
                tenant: tenant.to_owned(),
                job_id: job_id.to_owned(),
            })?;
        job.fsm = out.state;
        job.topology_domain.clone_from(&plan.topology_domain);
        job.master_addr = leader_ip;
        job.members = members;
        job.updated_unix_ms = now_unix_ms;
        let rank_envs = job.compute_rank_envs();
        let wire = job.to_wire();
        Ok(GangScheduleOutcome {
            job: wire,
            plan,
            rank_envs,
        })
    }

    /// Completes cross-node `Hydrate`, advancing monotonic `epoch += 1`, marking
    /// all ranks `Running`, and injecting fresh rendezvous env vars.
    ///
    /// # Errors
    ///
    /// Fails if the job is not in `Hydrating` or `expected_epoch` is stale.
    pub fn complete_hydrate(
        &self,
        tenant: &str,
        job_id: &str,
        expected_epoch: u64,
        leader_bind_addr: Option<String>,
        now_unix_ms: u64,
    ) -> Result<(BatchJobRecordWire, GangRankEnvs), ControlError> {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let key = (tenant.to_owned(), job_id.to_owned());
        let job = guard
            .jobs
            .get_mut(&key)
            .ok_or_else(|| ControlError::JobNotFound {
                tenant: tenant.to_owned(),
                job_id: job_id.to_owned(),
            })?;
        let resolved_addr = leader_bind_addr
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .or_else(|| job.master_addr.clone())
            .ok_or_else(|| {
                ControlError::InvalidSpec(
                    "leader rank=0 bind_addr is required to activate hydrated Gang".to_owned(),
                )
            })?;
        let out = GangBatchJobFsm::step(
            &job.fsm,
            &GangBatchJobEvent::CompleteHydrate { expected_epoch },
        )
        .map_err(map_fsm_err)?;
        job.fsm = out.state;
        job.master_addr = Some(resolved_addr.clone());
        job.evacuation_reason = None;
        for member in &mut job.members {
            member.state = GangMemberStateWire::Running;
            if member.rank == 0 {
                member.bind_addr = Some(resolved_addr.clone());
            }
        }
        job.updated_unix_ms = now_unix_ms;
        let envs = job.compute_rank_envs();
        Ok((job.to_wire(), envs))
    }

    /// Rolls back a failed cross-node `Hydrate` cleanly to `Suspended` with zero
    /// leaked target GPUs, keeping `committed_manifest` intact.
    ///
    /// # Errors
    ///
    /// Fails if the job is not in `Hydrating` or `expected_epoch` is stale.
    pub fn abort_hydrate(
        &self,
        tenant: &str,
        job_id: &str,
        expected_epoch: u64,
        now_unix_ms: u64,
    ) -> Result<BatchJobRecordWire, ControlError> {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let key = (tenant.to_owned(), job_id.to_owned());
        let (spec, prev_nodes, next_fsm) = {
            let job = guard
                .jobs
                .get(&key)
                .ok_or_else(|| ControlError::JobNotFound {
                    tenant: tenant.to_owned(),
                    job_id: job_id.to_owned(),
                })?;
            let out = GangBatchJobFsm::step(
                &job.fsm,
                &GangBatchJobEvent::AbortHydrate { expected_epoch },
            )
            .map_err(map_fsm_err)?;
            (job.spec.clone(), job.fsm.reserved_nodes.clone(), out.state)
        };
        guard.release_holds(&prev_nodes, &spec);
        let job = guard
            .jobs
            .get_mut(&key)
            .ok_or_else(|| ControlError::JobNotFound {
                tenant: tenant.to_owned(),
                job_id: job_id.to_owned(),
            })?;
        job.fsm = next_fsm;
        for member in &mut job.members {
            member.state = GangMemberStateWire::Paused;
        }
        job.updated_unix_ms = now_unix_ms;
        Ok(job.to_wire())
    }

    /// Marks a `Running` Batch Job cleanly completed (`Succeeded`), releasing all
    /// held GPUs/CPU/RAM across all `K` nodes.
    ///
    /// # Errors
    ///
    /// Fails if the job is not currently `Running`.
    pub fn complete_job_succeeded(
        &self,
        tenant: &str,
        job_id: &str,
        now_unix_ms: u64,
    ) -> Result<BatchJobRecordWire, ControlError> {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let key = (tenant.to_owned(), job_id.to_owned());
        let (spec, prev_nodes, next_fsm) = {
            let job = guard
                .jobs
                .get(&key)
                .ok_or_else(|| ControlError::JobNotFound {
                    tenant: tenant.to_owned(),
                    job_id: job_id.to_owned(),
                })?;
            let out = GangBatchJobFsm::step(&job.fsm, &GangBatchJobEvent::AllRanksSucceeded)
                .map_err(map_fsm_err)?;
            (job.spec.clone(), job.fsm.reserved_nodes.clone(), out.state)
        };
        guard.release_holds(&prev_nodes, &spec);
        let job = guard
            .jobs
            .get_mut(&key)
            .ok_or_else(|| ControlError::JobNotFound {
                tenant: tenant.to_owned(),
                job_id: job_id.to_owned(),
            })?;
        job.fsm = next_fsm;
        for member in &mut job.members {
            member.state = GangMemberStateWire::Succeeded;
        }
        job.updated_unix_ms = now_unix_ms;
        job.finished_unix_ms = Some(now_unix_ms);
        Ok(job.to_wire())
    }

    /// Cancels any non-terminal Batch Job, releasing 100% of held GPU/CPU/RAM slots.
    ///
    /// # Errors
    ///
    /// Fails if the job does not exist or is already terminal.
    pub fn cancel_job(
        &self,
        tenant: &str,
        job_id: &str,
        now_unix_ms: u64,
    ) -> Result<BatchJobRecordWire, ControlError> {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let key = (tenant.to_owned(), job_id.to_owned());
        let (spec, prev_nodes, next_fsm) = {
            let job = guard
                .jobs
                .get(&key)
                .ok_or_else(|| ControlError::JobNotFound {
                    tenant: tenant.to_owned(),
                    job_id: job_id.to_owned(),
                })?;
            let out =
                GangBatchJobFsm::step(&job.fsm, &GangBatchJobEvent::Cancel).map_err(map_fsm_err)?;
            (job.spec.clone(), job.fsm.reserved_nodes.clone(), out.state)
        };
        guard.release_holds(&prev_nodes, &spec);
        let job = guard
            .jobs
            .get_mut(&key)
            .ok_or_else(|| ControlError::JobNotFound {
                tenant: tenant.to_owned(),
                job_id: job_id.to_owned(),
            })?;
        job.fsm = next_fsm;
        for member in &mut job.members {
            member.state = GangMemberStateWire::Terminated;
        }
        job.updated_unix_ms = now_unix_ms;
        job.finished_unix_ms = Some(now_unix_ms);
        Ok(job.to_wire())
    }

    /// Scans active `Running` Batch Jobs with any rank hosted on a Spot-preempting
    /// node and returns deterministic whole-Gang evacuation plans ordered by
    /// ascending priority (lowest priority preempted first).
    #[must_use]
    pub fn plan_spot_preemption_evacuations(
        &self,
        preempting_nodes: &BTreeSet<String>,
    ) -> Vec<SpotJobEvacuationPlan> {
        if preempting_nodes.is_empty() {
            return Vec::new();
        }
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        let mut plans = Vec::new();
        for job in guard.jobs.values() {
            if job.fsm.phase != BatchJobPhase::Running {
                continue;
            }
            let affected: Vec<String> = job
                .fsm
                .reserved_nodes
                .values()
                .filter(|n| preempting_nodes.contains(*n))
                .cloned()
                .collect();
            if affected.is_empty() {
                continue;
            }
            plans.push(SpotJobEvacuationPlan {
                tenant: job.spec.tenant.clone(),
                job_id: job.spec.job_id.clone(),
                priority: job.spec.priority,
                drain_budget_ms: job.spec.drain_budget_ms,
                affected_nodes: affected,
                member_sandbox_ids: job.members.iter().map(|m| m.sandbox_id.clone()).collect(),
            });
        }
        plans.sort_by(|a, b| {
            a.priority
                .cmp(&b.priority)
                .then_with(|| a.tenant.cmp(&b.tenant))
                .then_with(|| a.job_id.cmp(&b.job_id))
        });
        plans
    }

    /// Triggers automatic whole-Gang Spot 30s evacuation for every `Running` Batch
    /// Job with at least one member hosted on `preempting_node_id`.
    #[must_use]
    pub fn trigger_spot_preemption_for_node(
        &self,
        preempting_node_id: &str,
        now_unix_ms: u64,
    ) -> Vec<BatchJobRecordWire> {
        let mut set = BTreeSet::new();
        set.insert(preempting_node_id.to_owned());
        let plans = self.plan_spot_preemption_evacuations(&set);
        let mut evacuated = Vec::new();
        for plan in plans {
            let world_size = u32::try_from(plan.member_sandbox_ids.len()).unwrap_or(1);
            let all_ranks: Vec<u32> = (0..world_size).collect();
            if let Ok(rec) = self.begin_evacuation(
                &plan.tenant,
                &plan.job_id,
                GangEvacuationTrigger::SpotPreemption,
                all_ranks,
                format!("spot_preemption:{preempting_node_id}"),
                now_unix_ms,
            ) {
                evacuated.push(rec);
            }
        }
        evacuated
    }

    /// Creates a Gang-aware [`crate::ServiceReplica`] bound to a specific Gang rank
    /// (`rank = 0` Leader receives external `ServiceRouter` ingress; worker ranks
    /// `rank > 0` are excluded from external ingress routing).
    #[must_use]
    pub fn build_service_replica_for_rank(
        tenant: &str,
        service_id: &str,
        revision_id: &str,
        member: &GangMemberWire,
        isolation_class: IsolationClass,
        now_unix_ms: u64,
    ) -> crate::ServiceReplica {
        crate::ServiceReplica {
            tenant: tenant.to_owned(),
            service_id: service_id.to_owned(),
            revision_id: revision_id.to_owned(),
            sandbox_id: member.sandbox_id.clone(),
            node_id: Some(member.node_id.clone()),
            isolation_class,
            health_state: crate::ReplicaHealthState::Ready,
            created_unix_ms: now_unix_ms,
            last_active_unix_ms: now_unix_ms,
            gang_rank: Some(member.rank),
        }
    }
}

fn to_placement_spec(spec: &BatchJobSpecWire) -> GangPlacementSpec {
    let topology_policy = match spec.gang.topology_mode {
        GangTopologyModeWire::SameRdmaDomainRequired => GangTopologyPolicy::SameRdmaDomainRequired,
        GangTopologyModeWire::BestEffortSameDomain => GangTopologyPolicy::BestEffortSameDomain,
    };
    let rdma_policy = if spec.gang.rdma_required {
        GangRdmaPolicy::Required
    } else {
        GangRdmaPolicy::Optional
    };
    GangPlacementSpec {
        world_size: spec.gang.world_size,
        gpus_per_node: spec.gpu_count,
        cpu_millicores_per_node: spec.vcpu_count.saturating_mul(1_000),
        memory_mib_per_node: spec.memory_mib,
        pool: normalize_pool_id(&spec.pool).to_owned(),
        topology_policy,
        rdma_policy,
        master_port: spec.gang.master_port,
    }
}

fn build_gang_members(
    job_id: &str,
    epoch: u64,
    plan: &AtomicGangReservationPlan,
) -> Vec<GangMemberWire> {
    plan.ranks
        .iter()
        .map(|r| GangMemberWire {
            rank: r.rank,
            sandbox_id: format!("job-{job_id}-e{epoch}-r{}", r.rank),
            node_id: r.node_id.clone(),
            bind_addr: r.peer_ip.clone(),
            state: GangMemberStateWire::Pending,
        })
        .collect()
}

fn extract_peer_ip(mesh_addr: Option<&str>, peer_addr: Option<&str>) -> Option<String> {
    let strip_addr = |raw: &str| -> Option<String> {
        let trimmed = raw.trim();
        let no_scheme = trimmed
            .strip_prefix("https://")
            .or_else(|| trimmed.strip_prefix("http://"))
            .unwrap_or(trimmed);
        let authority = no_scheme.split('/').next().unwrap_or("");
        let host = if let Some(rest) = authority.strip_prefix('[') {
            rest.split(']').next().unwrap_or("")
        } else {
            authority.split(':').next().unwrap_or("")
        };
        let host = host.trim();
        if host.is_empty() {
            None
        } else {
            Some(host.to_owned())
        }
    };
    mesh_addr
        .and_then(strip_addr)
        .or_else(|| peer_addr.and_then(strip_addr))
}

const fn phase_to_str(phase: BatchJobPhase) -> &'static str {
    match phase {
        BatchJobPhase::Queued => "queued",
        BatchJobPhase::Scheduled => "scheduled",
        BatchJobPhase::Running => "running",
        BatchJobPhase::Evacuating => "evacuating",
        BatchJobPhase::Suspended => "suspended",
        BatchJobPhase::Hydrating => "hydrating",
        BatchJobPhase::Succeeded => "succeeded",
        BatchJobPhase::Failed => "failed",
        BatchJobPhase::Cancelled => "cancelled",
    }
}

const fn storage_tier_to_str(tier: CheckpointStorageTier) -> &'static str {
    match tier {
        CheckpointStorageTier::Tier2WriteBackNvme => "tier2_write_back_nvme",
        CheckpointStorageTier::Tier3Oss => "tier3_oss",
    }
}

fn manifest_to_wire(manifest: &GangManifestBarrier) -> GangCheckpointManifestWire {
    let shards = manifest
        .shards
        .iter()
        .map(|(&rank, s)| {
            (
                rank,
                GangCheckpointShardWire {
                    rank: s.rank,
                    digest_sha256: s.digest_sha256.clone(),
                    size_bytes: s.size_bytes,
                    uri: s.uri.clone(),
                },
            )
        })
        .collect();
    GangCheckpointManifestWire {
        job_id: manifest.job_id.clone(),
        step: manifest.step,
        world_size: manifest.world_size,
        epoch: manifest.epoch,
        storage_tier: storage_tier_to_str(manifest.storage_tier).to_owned(),
        shards,
        committed_unix_ms: manifest.committed_unix_ms,
    }
}

fn map_placement_err(err: &GangPlacementError) -> ControlError {
    match err {
        GangPlacementError::InsufficientSameDomainCapacity { .. }
        | GangPlacementError::InsufficientPoolCapacity { .. } => {
            ControlError::JobConflict(err.to_string())
        }
        GangPlacementError::InvalidWorldSize
        | GangPlacementError::InvalidResourceSpec
        | GangPlacementError::InvalidMasterAddress
        | GangPlacementError::InvalidMasterPort
        | GangPlacementError::RankOutOfBounds => ControlError::InvalidSpec(err.to_string()),
    }
}

fn map_fsm_err(err: GangBatchJobError) -> ControlError {
    match err {
        GangBatchJobError::InvalidPhase { phase } => ControlError::JobConflict(format!(
            "batch job action invalid in phase {}",
            phase_to_str(phase)
        )),
        GangBatchJobError::StaleEpoch { expected, current } => ControlError::JobConflict(format!(
            "stale batch job epoch: expected {expected}, current {current}"
        )),
        GangBatchJobError::MissingCommittedManifest => ControlError::JobConflict(
            "cannot hydrate without a committed manifest barrier".to_owned(),
        ),
        GangBatchJobError::EvacuationRejected(e) => ControlError::JobConflict(e.to_string()),
        GangBatchJobError::ManifestRejected(e) => ControlError::InvalidSpec(e.to_string()),
        GangBatchJobError::InvalidNodeAssignment => {
            ControlError::InvalidSpec("invalid Gang node assignment".to_owned())
        }
        GangBatchJobError::RankOutOfBounds { rank } => {
            ControlError::InvalidSpec(format!("gang rank {rank} out of bounds"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mabox_protocol::{GangSpecWire, NodeRole};

    fn hex64(ch: char) -> String {
        std::iter::repeat_n(ch, 64).collect()
    }

    fn mk_gpu_node(
        id: &str,
        domain: &str,
        gpus: u32,
        ip: &str,
        preempting: bool,
    ) -> NodeCapacityView {
        NodeCapacityView {
            id: id.to_owned(),
            pool: "gpu-pool".to_owned(),
            availability_zone: Some("us-central1-a".to_owned()),
            rdma_topology_domain: Some(domain.to_owned()),
            role: NodeRole::Compute,
            last_heartbeat_unix_ms: 10_000,
            capacity_cpu: 64,
            capacity_memory_mib: 512_000,
            physical_cpu: 64,
            physical_memory_mib: 512_000,
            host_memory_used_pct: 10,
            host_cpu_used_pct: 5,
            preempting,
            active_ingress_count: 0,
            allocated_cpu: 0,
            allocated_memory_mib: 0,
            available_cpu: 64,
            available_memory_mib: 512_000,
            active_sandboxes: 0,
            overcommitted: false,
            schedulable: true,
            cached_artifacts: Vec::new(),
            peer_advertise_addr: Some(format!("http://{ip}:9191")),
            mesh_advertise_addr: Some(format!("{ip}:9292")),
            release_id: "0.1.0".to_owned(),
            agent_version: "0.1.0".to_owned(),
            supported_compat_classes: Vec::new(),
            lifecycle_state: NodeLifecycleState::Active,
            drain_reason: None,
            drain_deadline_unix_ms: None,
            reattach_capable: false,
            isolation_classes: vec![IsolationClass::MicroVm],
            capabilities: vec![RuntimeCapability::RdmaPassthrough],
            capacity_cpu_millicores: 64_000,
            allocated_cpu_millicores: 0,
            available_cpu_millicores: 64_000,
            capacity_gpus: gpus,
            allocated_gpus: 0,
            available_gpus: gpus,
            capacity_gpu_vram_mib: u64::from(gpus).saturating_mul(81_920),
            allocated_gpu_vram_mib: 0,
            available_gpu_vram_mib: u64::from(gpus).saturating_mul(81_920),
            gpu_model: Some("nvidia-h100".to_owned()),
            gpu_vram_mib: 81_920,
            cuda_driver_version: Some("550.54.15".to_owned()),
            gpu_arch: Some("sm_90".to_owned()),
            cuda_checkpoint_available: false,
            trusted_tenant_scope: None,
            host_zram: None,
            surplus_telemetry: None,
            allocated_surplus_cpu_millicores: 0,
            allocated_surplus_memory_mib: 0,
            attestation_public_key: None,
        }
    }

    fn mk_job_spec(job_id: &str, world_size: u32, gpus: u32) -> BatchJobSpecWire {
        BatchJobSpecWire {
            job_id: job_id.to_owned(),
            tenant: "acme".to_owned(),
            image_ref: "/mnt/nvme/trainer.ext4".to_owned(),
            command: vec!["/usr/bin/train".to_owned()],
            vcpu_count: 8,
            memory_mib: 32_768,
            gpu_count: gpus,
            pool: "gpu-pool".to_owned(),
            gang: GangSpecWire {
                world_size,
                topology_mode: GangTopologyModeWire::SameRdmaDomainRequired,
                rdma_required: true,
                master_port: 29_500,
                heartbeat_grace_ms: 15_000,
                min_idle_flip_ratio: 2,
            },
            priority: 50,
            preemptible: true,
            drain_budget_ms: 25_000,
            max_retries: 2,
            env: BTreeMap::from([("RUN_TAG".to_owned(), "sft-v1".to_owned())]),
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn gang_chaos_2node_and_4node_contention_sigkill_spot_evacuate_and_cross_node_hydrate() {
        let hub = GangJobHub::new();
        // Domain A: 4 nodes x 8 GPUs; Domain B: 4 nodes x 8 GPUs (for cross-node Hydrate!).
        let mut nodes = vec![
            mk_gpu_node("a-n0", "ib-dom-a", 8, "10.10.0.1", false),
            mk_gpu_node("a-n1", "ib-dom-a", 8, "10.10.0.2", false),
            mk_gpu_node("a-n2", "ib-dom-a", 8, "10.10.0.3", false),
            mk_gpu_node("a-n3", "ib-dom-a", 8, "10.10.0.4", false),
            mk_gpu_node("b-n0", "ib-dom-b", 8, "10.20.0.1", false),
            mk_gpu_node("b-n1", "ib-dom-b", 8, "10.20.0.2", false),
            mk_gpu_node("b-n2", "ib-dom-b", 8, "10.20.0.3", false),
            mk_gpu_node("b-n3", "ib-dom-b", 8, "10.20.0.4", false),
        ];

        // 1. Submit competing 4-node Gang jobs and verify deadlock-free atomic placement & zero leaks.
        hub.submit_job(mk_job_spec("train-4n", 4, 8), 1_000)
            .expect("submit train-4n");
        hub.submit_job(mk_job_spec("eval-4n", 4, 8), 1_001)
            .expect("submit eval-4n");
        hub.submit_job(mk_job_spec("overflow-4n", 4, 8), 1_002)
            .expect("submit overflow-4n");

        let sched1 = hub
            .schedule_atomic_gang("acme", "train-4n", &nodes, 1_100)
            .expect("schedule train-4n on dom-a");
        assert_eq!(sched1.plan.topology_domain.as_deref(), Some("ib-dom-a"));
        assert_eq!(
            sched1.plan.canonical_lock_order,
            vec!["a-n0", "a-n1", "a-n2", "a-n3"]
        );
        assert_eq!(sched1.rank_envs.len(), 4);
        assert_eq!(
            sched1.rank_envs[&0].get("MASTER_ADDR").map(String::as_str),
            Some("10.10.0.1")
        );
        assert_eq!(
            sched1.rank_envs[&3].get("NODE_RANK").map(String::as_str),
            Some("3")
        );
        assert_eq!(
            sched1.rank_envs[&3].get("WORLD_SIZE").map(String::as_str),
            Some("4")
        );
        assert_eq!(hub.held_gpus_on_node("a-n0"), 8);

        let sched2 = hub
            .schedule_atomic_gang("acme", "eval-4n", &nodes, 1_110)
            .expect("schedule eval-4n on dom-b");
        assert_eq!(sched2.plan.topology_domain.as_deref(), Some("ib-dom-b"));

        // Third competing 4-node Gang fails atomically with ZERO leaked GPUs.
        assert!(
            hub.schedule_atomic_gang("acme", "overflow-4n", &nodes, 1_120)
                .is_err()
        );
        assert_eq!(hub.get_job("acme", "overflow-4n").unwrap().phase, "queued");

        // Rollback eval-4n releases all 4 nodes in dom-b cleanly!
        let rolled = hub
            .rollback_reservation("acme", "eval-4n", 1_150)
            .expect("rollback eval-4n");
        assert_eq!(rolled.phase, "queued");
        assert_eq!(hub.held_gpus_on_node("b-n0"), 0);

        // 2. Start train-4n -> simulate single-rank SIGKILL -> coupled teardown kills 3 siblings & releases GPUs!
        let (running, envs) = hub
            .mark_running("acme", "train-4n", Some("  10.10.0.99  ".to_owned()), 1_200)
            .expect("start train-4n");
        assert_eq!(running.phase, "running");
        assert_eq!(envs.len(), 4);
        assert_eq!(
            envs[&0].get("MASTER_ADDR").map(String::as_str),
            Some("10.10.0.99")
        );
        assert_eq!(running.members[0].bind_addr.as_deref(), Some("10.10.0.99"));
        assert_eq!(running.members[1].bind_addr.as_deref(), Some("10.10.0.2"));
        let failure = hub
            .report_rank_failure("acme", "train-4n", 2, "SIGKILL", 1_300)
            .expect("coupled SIGKILL failure");
        assert_eq!(failure.teardown_sandbox_ids.len(), 3);
        assert!(failure.requeued_for_retry);
        assert_eq!(failure.job.phase, "queued");
        assert_eq!(failure.job.finished_unix_ms, None);
        assert_eq!(failure.job.members[2].state, GangMemberStateWire::Failed);
        assert_eq!(
            failure.job.members[0].state,
            GangMemberStateWire::Terminated
        );
        assert_eq!(hub.held_gpus_on_node("a-n0"), 0);
        assert_eq!(hub.held_gpus_on_node("a-n3"), 0);

        // 3. Re-schedule & run train-4n -> forbid partial split -> Spot 30s preemption -> commit step_1.manifest.json!
        hub.schedule_atomic_gang("acme", "train-4n", &nodes, 1_400)
            .expect("reschedule train-4n");
        hub.mark_running("acme", "train-4n", None, 1_450)
            .expect("restart train-4n");
        // Hard Trainer Safety Invariant: partial rank split is strictly rejected.
        assert!(
            hub.begin_evacuation(
                "acme",
                "train-4n",
                GangEvacuationTrigger::SpotPreemption,
                vec![0, 1],
                "illegal partial split".to_owned(),
                1_500
            )
            .is_err()
        );
        // Spot preemption notice on a-n1 triggers whole-Gang evacuation automatically.
        nodes[1].preempting = true;
        let auto_evac = hub.trigger_spot_preemption_for_node("a-n1", 1_550);
        assert_eq!(auto_evac.len(), 1);
        assert_eq!(auto_evac[0].phase, "evacuating");

        // Flush all 4 shards into Tier-2 WriteBack NVMe Ring -> atomic step_1.manifest.json commit!
        for rank in 0..4u32 {
            let res = hub
                .record_checkpoint_shard(
                    "acme",
                    "train-4n",
                    1,
                    GangCheckpointShardWire {
                        rank,
                        digest_sha256: hex64(char::from_digit(rank + 1, 16).unwrap()),
                        size_bytes: 512 * 1024 * 1024,
                        uri: format!("tier2://ring/train-4n/step-1/rank-{rank}.bin"),
                    },
                    CheckpointStorageTier::Tier2WriteBackNvme,
                    1_600 + u64::from(rank) * 10,
                )
                .expect("stage rank shard");
            assert_eq!(res.manifest_committed, rank == 3);
        }
        let suspended = hub.get_job("acme", "train-4n").unwrap();
        assert_eq!(suspended.phase, "suspended");
        assert_eq!(
            suspended.committed_manifest.as_ref().map(|m| m.step),
            Some(1)
        );
        assert_eq!(
            suspended
                .committed_manifest
                .as_ref()
                .map(|m| m.storage_tier.as_str()),
            Some("tier2_write_back_nvme")
        );
        assert_eq!(
            storage_tier_to_str(CheckpointStorageTier::Tier2WriteBackNvme),
            "tier2_write_back_nvme"
        );
        assert_eq!(
            storage_tier_to_str(CheckpointStorageTier::Tier3Oss),
            "tier3_oss"
        );
        assert_eq!(hub.held_gpus_on_node("a-n0"), 0);

        // 4. Cross-node Hydrate onto healthy Domain B (since a-n1 is preempting!), advance epoch -> Succeeded!
        let hyd = hub
            .begin_hydrate("acme", "train-4n", &nodes, 1_800)
            .expect("hydrate onto dom-b");
        assert_eq!(hyd.plan.topology_domain.as_deref(), Some("ib-dom-b"));
        assert_eq!(hub.held_gpus_on_node("b-n0"), 8);
        let (resumed, resumed_envs) = hub
            .complete_hydrate(
                "acme",
                "train-4n",
                1,
                Some("  10.20.0.99  ".to_owned()),
                1_900,
            )
            .expect("complete hydrate");
        assert_eq!(resumed.phase, "running");
        assert_eq!(resumed.epoch, 2);
        assert_eq!(
            resumed_envs[&0].get("MASTER_ADDR").map(String::as_str),
            Some("10.20.0.99")
        );
        assert_eq!(resumed.members[0].bind_addr.as_deref(), Some("10.20.0.99"));
        assert_eq!(resumed.members[1].bind_addr.as_deref(), Some("10.20.0.2"));
        assert_eq!(resumed.committed_manifest.as_ref().map(|m| m.step), Some(1));

        // Simulate mid-checkpoint abort during step 2 -> step 1 remains intact!
        hub.begin_evacuation(
            "acme",
            "train-4n",
            GangEvacuationTrigger::WholeGangIdleFlip {
                idle_window_ms: 40_000,
                switch_cost_ms: 10_000,
            },
            vec![0, 1, 2, 3],
            "colocated_rl_idle_flip".to_owned(),
            2_000,
        )
        .expect("whole-gang idle flip");
        hub.record_checkpoint_shard(
            "acme",
            "train-4n",
            2,
            GangCheckpointShardWire {
                rank: 0,
                digest_sha256: hex64('e'),
                size_bytes: 1024,
                uri: "tier2://ring/train-4n/step-2/rank-0.bin".to_owned(),
            },
            CheckpointStorageTier::Tier2WriteBackNvme,
            2_010,
        )
        .expect("partial shard 0");
        let aborted = hub
            .abort_evacuation("acme", "train-4n", 2, 2_050)
            .expect("abort step 2");
        assert_eq!(aborted.phase, "running");
        assert_eq!(aborted.committed_manifest.as_ref().map(|m| m.step), Some(1));

        // Finish with Succeeded -> zero leaked GPUs!
        let done = hub
            .complete_job_succeeded("acme", "train-4n", 2_200)
            .expect("complete succeeded");
        assert_eq!(done.phase, "succeeded");
        assert_eq!(done.finished_unix_ms, Some(2_200));
        assert_eq!(hub.held_gpus_on_node("b-n0"), 0);
        assert_eq!(hub.held_gpus_on_node("b-n3"), 0);

        // Cancel remaining queued job cleanly.
        let cancelled = hub
            .cancel_job("acme", "overflow-4n", 2_300)
            .expect("cancel overflow");
        assert_eq!(cancelled.phase, "cancelled");
        assert_eq!(hub.list_jobs(Some("acme")).len(), 3);
        assert_eq!(hub.list_jobs(None).len(), 3);
        assert_eq!(hub.list_jobs(Some("other-tenant")).len(), 0);

        // Additional boundary & helper coverage: duplicate submit, non-preemptible reject,
        // abort_hydrate, priority-ordered Spot plans, build_service_replica_for_rank, extract_peer_ip.
        assert!(
            hub.submit_job(mk_job_spec("train-4n", 4, 8), 2_400)
                .is_err()
        );
        let mut non_preempt = mk_job_spec("pinned-2n", 2, 4);
        non_preempt.preemptible = false;
        non_preempt.priority = 90;
        hub.submit_job(non_preempt, 2_410).expect("submit pinned");
        let mut low_prio = mk_job_spec("low-2n", 2, 4);
        low_prio.priority = 10;
        hub.submit_job(low_prio, 2_415).expect("submit low");
        let two_b_nodes = &nodes[4..6];
        hub.schedule_atomic_gang("acme", "pinned-2n", two_b_nodes, 2_420)
            .expect("sched pinned");
        hub.mark_running("acme", "pinned-2n", None, 2_430)
            .expect("start pinned");
        assert!(
            hub.begin_evacuation(
                "acme",
                "pinned-2n",
                GangEvacuationTrigger::HigherPriorityService,
                vec![0, 1],
                "service_preempt".to_owned(),
                2_440
            )
            .is_err()
        );
        hub.schedule_atomic_gang("acme", "low-2n", two_b_nodes, 2_450)
            .expect("sched low");
        hub.mark_running("acme", "low-2n", None, 2_460)
            .expect("start low");
        assert_eq!(hub.held_gpus_on_node("b-n0"), 8);
        assert_eq!(
            hub.plan_spot_preemption_evacuations(&BTreeSet::new()).len(),
            0
        );
        let mut preempt_set = BTreeSet::new();
        preempt_set.insert("b-n0".to_owned());
        let spot_plans = hub.plan_spot_preemption_evacuations(&preempt_set);
        assert_eq!(spot_plans.len(), 2);
        assert_eq!(spot_plans[0].job_id, "low-2n");
        assert_eq!(spot_plans[1].job_id, "pinned-2n");

        // Evacuate preemptible low-2n via HigherPriorityService, begin hydrate, then abort_hydrate -> GPUs released back to 4 (pinned-2n only).
        hub.begin_evacuation(
            "acme",
            "low-2n",
            GangEvacuationTrigger::HigherPriorityService,
            vec![0, 1],
            "service_burst".to_owned(),
            2_470,
        )
        .expect("evac preemptible low via HigherPriorityService");
        for rank in 0..2u32 {
            hub.record_checkpoint_shard(
                "acme",
                "low-2n",
                1,
                GangCheckpointShardWire {
                    rank,
                    digest_sha256: hex64('c'),
                    size_bytes: 4096,
                    uri: format!("tier3://oss/low-2n/r{rank}"),
                },
                CheckpointStorageTier::Tier3Oss,
                2_480,
            )
            .expect("shard low");
        }
        assert_eq!(hub.held_gpus_on_node("b-n0"), 4);
        hub.begin_hydrate("acme", "low-2n", &nodes, 2_490)
            .expect("begin hyd low");
        let ab_hyd = hub
            .abort_hydrate("acme", "low-2n", 1, 2_500)
            .expect("abort hyd low");
        assert_eq!(ab_hyd.phase, "suspended");
        assert_eq!(hub.held_gpus_on_node("b-n0"), 4);

        // Non-preemptible pinned-2n STILL evacuates on hardware SpotPreemption (cannot opt out of Spot termination).
        let spot_pinned = hub
            .begin_evacuation(
                "acme",
                "pinned-2n",
                GangEvacuationTrigger::SpotPreemption,
                vec![0, 1],
                "hw_spot".to_owned(),
                2_502,
            )
            .expect("non-preemptible job still evacuates on SpotPreemption");
        assert_eq!(spot_pinned.phase, "evacuating");

        // Zero-retry job transitions to terminal Failed with finished_unix_ms set on rank failure.
        let mut no_retry = mk_job_spec("no-retry-2n", 2, 4);
        no_retry.max_retries = 0;
        hub.submit_job(no_retry, 2_503).expect("submit no-retry");
        // Verify project_candidates rejects both (!schedulable && Active) and (schedulable && Draining).
        let mut unsched_active = two_b_nodes.to_vec();
        unsched_active[0].schedulable = false;
        assert!(
            hub.schedule_atomic_gang("acme", "no-retry-2n", &unsched_active, 2_504)
                .is_err()
        );
        let mut sched_draining = two_b_nodes.to_vec();
        sched_draining[0].lifecycle_state = NodeLifecycleState::Draining;
        assert!(
            hub.schedule_atomic_gang("acme", "no-retry-2n", &sched_draining, 2_505)
                .is_err()
        );
        hub.schedule_atomic_gang("acme", "no-retry-2n", two_b_nodes, 2_506)
            .expect("sched no-retry");
        hub.mark_running("acme", "no-retry-2n", None, 2_507)
            .expect("start no-retry");
        let term_fail = hub
            .report_rank_failure("acme", "no-retry-2n", 0, "OOM", 2_508)
            .expect("terminal rank failure");
        assert!(!term_fail.requeued_for_retry);
        assert_eq!(term_fail.job.phase, "failed");
        assert_eq!(term_fail.job.finished_unix_ms, Some(2_508));
        assert_eq!(term_fail.job.members[0].state, GangMemberStateWire::Failed);
        assert_eq!(
            term_fail.job.members[1].state,
            GangMemberStateWire::Terminated
        );

        let leader_member = &hub.get_job("acme", "pinned-2n").unwrap().members[0];
        let replica = GangJobHub::build_service_replica_for_rank(
            "acme",
            "svc-1",
            "rev-1",
            leader_member,
            IsolationClass::MicroVm,
            2_510,
        );
        assert_eq!(replica.gang_rank, Some(0));
        assert_eq!(replica.sandbox_id, leader_member.sandbox_id);

        assert_eq!(
            extract_peer_ip(Some("10.0.0.1:9292"), None).as_deref(),
            Some("10.0.0.1")
        );
        assert_eq!(
            extract_peer_ip(None, Some("http://10.0.0.2:9191/v1")).as_deref(),
            Some("10.0.0.2")
        );
        assert_eq!(
            extract_peer_ip(None, Some("https://[2001:db8::1]:443/x")).as_deref(),
            Some("2001:db8::1")
        );
        assert_eq!(extract_peer_ip(Some("  "), Some("")), None);
        assert_eq!(
            crate::normalize_rdma_topology_domain(Some("  ib-1 ".to_owned())).as_deref(),
            Some("ib-1")
        );
        assert_eq!(
            crate::normalize_rdma_topology_domain(Some("   ".to_owned())),
            None
        );
        assert_eq!(crate::normalize_rdma_topology_domain(None), None);

        // Verify rdma_topology_domain persistence & preservation across MemoryStore, ControlPlane<FileStore>, and LsmStore.
        let mut mem_store = crate::MemoryStore::default();
        let node_id = crate::NodeId::new("rdma-n0").expect("node id");
        let metrics_with = crate::NodeHeartbeatMetrics {
            capacity_cpu: 16,
            capacity_memory_mib: 32_768,
            rdma_topology_domain: Some("  ib-fabric-1 ".to_owned()),
            ..crate::NodeHeartbeatMetrics::default()
        };
        let metrics_empty = crate::NodeHeartbeatMetrics {
            capacity_cpu: 16,
            capacity_memory_mib: 32_768,
            rdma_topology_domain: Some("   ".to_owned()),
            ..crate::NodeHeartbeatMetrics::default()
        };
        crate::ControlStore::try_heartbeat_with_metrics(
            &mut mem_store,
            &node_id,
            metrics_with.clone(),
            100,
        )
        .expect("mem heartbeat 1");
        assert_eq!(
            crate::ControlStore::load(&mem_store)
                .expect("mem load 1")
                .node_capacities()[0]
                .rdma_topology_domain
                .as_deref(),
            Some("ib-fabric-1")
        );
        crate::ControlStore::try_heartbeat_with_metrics(
            &mut mem_store,
            &node_id,
            metrics_empty.clone(),
            200,
        )
        .expect("mem heartbeat 2");
        assert_eq!(
            crate::ControlStore::load(&mem_store)
                .expect("mem load 2")
                .node_capacities()[0]
                .rdma_topology_domain
                .as_deref(),
            Some("ib-fabric-1")
        );

        let cp_file = std::env::temp_dir().join(format!(
            "mabox-gang-cp-rdma-domain-{}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&cp_file);
        let mut cp = crate::ControlPlane::new(crate::FileStore::new(&cp_file));
        cp.heartbeat_with_metrics(node_id.clone(), metrics_with.clone(), 100)
            .expect("cp heartbeat 1");
        assert_eq!(
            crate::ControlStore::load(&crate::FileStore::new(&cp_file))
                .expect("cp load 1")
                .node_capacities()[0]
                .rdma_topology_domain
                .as_deref(),
            Some("ib-fabric-1")
        );
        cp.heartbeat_with_metrics(node_id.clone(), metrics_empty.clone(), 200)
            .expect("cp heartbeat 2");
        assert_eq!(
            crate::ControlStore::load(&crate::FileStore::new(&cp_file))
                .expect("cp load 2")
                .node_capacities()[0]
                .rdma_topology_domain
                .as_deref(),
            Some("ib-fabric-1")
        );
        let _ = std::fs::remove_file(&cp_file);

        let lsm_dir =
            std::env::temp_dir().join(format!("mabox-gang-lsm-rdma-domain-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&lsm_dir);
        let lsm = crate::LsmStore::open(&lsm_dir).expect("open lsm");
        lsm.heartbeat_with_metrics(&node_id, metrics_with, 100)
            .expect("lsm poll 1");
        assert_eq!(
            lsm.node_capacities()[0].rdma_topology_domain.as_deref(),
            Some("ib-fabric-1")
        );
        lsm.heartbeat_with_metrics(&node_id, metrics_empty, 200)
            .expect("lsm poll 2");
        assert_eq!(
            lsm.node_capacities()[0].rdma_topology_domain.as_deref(),
            Some("ib-fabric-1")
        );
        let _ = std::fs::remove_dir_all(&lsm_dir);
    }
}
