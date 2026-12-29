//! Pure Sans-I/O Multi-Node Gang (`LeaderWorkerSet`) atomic placement,
//! coupled failure semantics, and `Preemptible Batch Job` Spot 30s evacuation
//! FSM (`INV-S44`, `INV-L31`, `formal/ilvm/gang_placement_and_batch_job.ilvm`,
//! Issue #234).
//!
//! Strictly generic & domain-agnostic: zero PyTorch/Megatron/DeepSpeed/Slurm
//! coupling, zero I/O, zero wall clock, zero RNG, and canonical `BTreeMap` /
//! `BTreeSet` collections only.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use super::{PureStateMachine, StepOutcome};

/// Default rendezvous port injected as `MASTER_PORT` for Multi-Node Gangs.
pub const DEFAULT_GANG_MASTER_PORT: u16 = 29_500;
/// Default Spot preemption evacuation budget (`25 s` inside a 30 s cloud Spot window).
pub const DEFAULT_BATCH_JOB_DRAIN_BUDGET_MS: u64 = 25_000;
/// Default minimum `T_idle / T_switch` ratio required before flipping an active
/// Trainer Gang during an idle window (`T_idle >> T_switch`, Issue #234).
pub const DEFAULT_MIN_IDLE_FLIP_RATIO: u32 = 2;

/// Role of a rank within a Multi-Node Gang (`LeaderWorkerSet`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GangRole {
    /// Rank `0`: receives external `ServiceRouter` ingress and advertises `MASTER_ADDR`.
    Leader,
    /// Ranks `1..world_size`: internal sibling workers excluded from external service ingress.
    Worker,
}

impl GangRole {
    /// Returns the canonical lowercase string label (`"leader"` or `"worker"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Leader => "leader",
            Self::Worker => "worker",
        }
    }
}

/// Finite lifecycle phase of a `Preemptible Batch Job` (single-node or Multi-Node Gang).
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum BatchJobPhase {
    #[default]
    Queued,
    Scheduled,
    Running,
    Evacuating,
    Suspended,
    Hydrating,
    Succeeded,
    Failed,
    Cancelled,
}

impl BatchJobPhase {
    /// Returns whether this phase is an absorbing terminal state.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Succeeded | Self::Failed | Self::Cancelled)
    }

    /// Returns whether the job holds reserved GPU/CPU compute slots in this phase.
    #[must_use]
    pub const fn holds_compute(self) -> bool {
        matches!(
            self,
            Self::Scheduled | Self::Running | Self::Evacuating | Self::Hydrating
        )
    }
}

/// Durable storage tier backing a committed multi-rank `step_N.manifest.json` barrier.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum CheckpointStorageTier {
    /// Fast Tier-2 `NVMe` `WriteBack` Ring with async spillover to Tier-3 OSS (default ON path).
    #[default]
    Tier2WriteBackNvme,
    /// Direct Tier-3 object-store upload (baseline OFF path or post-spillover archival).
    Tier3Oss,
}

/// Scheduling eligibility of a host node for atomic Multi-Node Gang placement.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeGangEligibility {
    /// Node is healthy, schedulable, and not preempting.
    Ready { has_rdma: bool },
    /// Node is cordoned, draining, or otherwise unschedulable.
    Unschedulable,
    /// Node received a cloud Spot preemption / termination notice.
    Preempting,
}

/// Topology-domain co-location policy for Multi-Node Gang placement.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum GangTopologyPolicy {
    /// All `K` nodes must belong to the same non-empty RDMA / switch topology domain (fail-closed).
    #[default]
    SameRdmaDomainRequired,
    /// Prefer a single topology domain when capacity permits; otherwise span pool nodes.
    BestEffortSameDomain,
}

/// RDMA capability requirement for Multi-Node Gang placement.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum GangRdmaPolicy {
    #[default]
    Optional,
    Required,
}

/// Minimal pure projection of a cluster node used by [`plan_atomic_gang_placement`].
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct GangPlacementNode {
    pub node_id: String,
    pub pool: String,
    pub rdma_topology_domain: Option<String>,
    pub availability_zone: Option<String>,
    pub available_gpus: u32,
    pub available_cpu_millicores: u64,
    pub available_memory_mib: u64,
    pub eligibility: NodeGangEligibility,
    pub peer_ip: Option<String>,
}

/// Atomic placement specification for a `world_size`-node Gang.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct GangPlacementSpec {
    pub world_size: u32,
    pub gpus_per_node: u32,
    pub cpu_millicores_per_node: u32,
    pub memory_mib_per_node: u64,
    pub pool: String,
    pub topology_policy: GangTopologyPolicy,
    pub rdma_policy: GangRdmaPolicy,
    pub master_port: u16,
}

/// Deterministic rank-to-node assignment produced by [`plan_atomic_gang_placement`].
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct GangRankAssignment {
    pub rank: u32,
    pub role: GangRole,
    pub node_id: String,
    pub peer_ip: Option<String>,
}

/// All-or-nothing atomic Multi-Node Gang reservation plan.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct AtomicGangReservationPlan {
    /// Selected shared RDMA / switch topology domain (if co-located in one domain).
    pub topology_domain: Option<String>,
    /// Strictly ascending canonical `node_id` lock acquisition order preventing
    /// circular-wait deadlocks across concurrent Gang reservation requests.
    pub canonical_lock_order: Vec<String>,
    /// Ordered rank assignments (`rank = 0..world_size`, with `rank = 0` as Leader).
    pub ranks: Vec<GangRankAssignment>,
    /// Rendezvous port injected as `MASTER_PORT`.
    pub master_port: u16,
}

/// Errors returned by [`plan_atomic_gang_placement`] and [`build_gang_rendezvous_env`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GangPlacementError {
    InvalidWorldSize,
    InvalidResourceSpec,
    InvalidMasterAddress,
    InvalidMasterPort,
    RankOutOfBounds,
    InsufficientSameDomainCapacity {
        required_nodes: u32,
        best_domain_nodes: usize,
    },
    InsufficientPoolCapacity {
        required_nodes: u32,
        eligible_nodes: usize,
    },
}

impl fmt::Display for GangPlacementError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWorldSize => f.write_str("gang world_size must be >= 1"),
            Self::InvalidResourceSpec => {
                f.write_str("per-node cpu_millicores and memory_mib must be > 0")
            }
            Self::InvalidMasterAddress => f.write_str("leader master_addr must be non-empty"),
            Self::InvalidMasterPort => f.write_str("leader master_port must be > 0"),
            Self::RankOutOfBounds => f.write_str("rank must be strictly less than world_size"),
            Self::InsufficientSameDomainCapacity {
                required_nodes,
                best_domain_nodes,
            } => write!(
                f,
                "no single RDMA topology domain has {required_nodes} eligible nodes (best={best_domain_nodes})"
            ),
            Self::InsufficientPoolCapacity {
                required_nodes,
                eligible_nodes,
            } => write!(
                f,
                "pool has only {eligible_nodes} eligible nodes for world_size={required_nodes}"
            ),
        }
    }
}

impl std::error::Error for GangPlacementError {}

/// Trigger initiating a whole-Gang `Evacuate` transition.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GangEvacuationTrigger {
    /// Cloud Spot 30s preemption / termination notice on any member host.
    SpotPreemption,
    /// Higher-priority `Service` workload preempting a preemptible Batch Job.
    HigherPriorityService,
    /// Colocated RL whole-Gang idle-window flip (`T_idle >> T_switch`).
    WholeGangIdleFlip {
        idle_window_ms: u64,
        switch_cost_ms: u64,
    },
}

/// Errors returned by [`validate_gang_evacuation_request`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GangEvacuationError {
    InvalidWorldSize,
    /// Attempted to evict a strict subset (or duplicate/out-of-range set) of an
    /// active Gang — violates the Hard Trainer Safety Invariant (never split mid-step).
    PartialGangSplitForbidden,
    /// Whole-Gang idle-window flip rejected because `T_idle < min_ratio * T_switch`.
    IdleWindowTooShortForWholeGangFlip,
}

impl fmt::Display for GangEvacuationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWorldSize => f.write_str("gang world_size must be >= 1"),
            Self::PartialGangSplitForbidden => {
                f.write_str("cannot split an active Gang mid-step; evacuate all ranks atomically")
            }
            Self::IdleWindowTooShortForWholeGangFlip => f.write_str(
                "whole-Gang idle-window flip rejected: T_idle does not exceed min_ratio * T_switch",
            ),
        }
    }
}

impl std::error::Error for GangEvacuationError {}

/// Single rank's verified checkpoint shard committed into Tier-2 `WriteBack` `NVMe` Ring
/// or Tier-3 OSS prior to the atomic multi-rank `step_N.manifest.json` barrier.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct RankCheckpointShard {
    pub rank: u32,
    pub digest_sha256: String,
    pub size_bytes: u64,
    pub uri: String,
}

/// Atomic multi-rank checkpoint barrier (`step_N.manifest.json`, Issue #234).
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct GangManifestBarrier {
    pub job_id: String,
    pub step: u64,
    pub world_size: u32,
    pub epoch: u64,
    pub storage_tier: CheckpointStorageTier,
    pub shards: BTreeMap<u32, RankCheckpointShard>,
    pub committed_unix_ms: u64,
}

/// Errors returned by [`commit_gang_manifest_barrier`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ManifestBarrierError {
    InvalidJobId,
    InvalidWorldSize,
    NonMonotonicStep {
        previous_step: u64,
        proposed_step: u64,
    },
    IncompleteRankShards {
        expected_world_size: u32,
        staged_count: usize,
    },
    InvalidShard {
        rank: u32,
        reason: &'static str,
    },
}

impl fmt::Display for ManifestBarrierError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidJobId => f.write_str("manifest job_id must be non-empty"),
            Self::InvalidWorldSize => f.write_str("manifest world_size must be >= 1"),
            Self::NonMonotonicStep {
                previous_step,
                proposed_step,
            } => write!(
                f,
                "manifest step {proposed_step} must be strictly greater than committed step {previous_step}"
            ),
            Self::IncompleteRankShards {
                expected_world_size,
                staged_count,
            } => write!(
                f,
                "cannot commit manifest barrier: expected {expected_world_size} rank shards, got {staged_count}"
            ),
            Self::InvalidShard { rank, reason } => {
                write!(f, "invalid checkpoint shard for rank {rank}: {reason}")
            }
        }
    }
}

impl std::error::Error for ManifestBarrierError {}

/// Resolves a node's canonical topology domain, preferring explicit
/// `rdma_topology_domain` and falling back to `availability_zone`.
#[must_use]
pub fn canonical_topology_domain(
    rdma_topology_domain: Option<&str>,
    availability_zone: Option<&str>,
) -> Option<String> {
    let pick = |raw: Option<&str>| {
        raw.map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
    };
    pick(rdma_topology_domain).or_else(|| pick(availability_zone))
}

/// Returns `true` iff `raw` is a canonical 64-character lowercase SHA-256 hex digest.
#[must_use]
pub fn is_valid_sha256_hex(raw: &str) -> bool {
    raw.len() == 64
        && raw
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

fn node_matches_spec(spec: &GangPlacementSpec, node: &GangPlacementNode) -> bool {
    let rdma_ok = match node.eligibility {
        NodeGangEligibility::Ready { has_rdma } => {
            spec.rdma_policy == GangRdmaPolicy::Optional || has_rdma
        }
        NodeGangEligibility::Unschedulable | NodeGangEligibility::Preempting => false,
    };
    rdma_ok
        && node.pool == spec.pool
        && node.available_gpus >= spec.gpus_per_node
        && node.available_cpu_millicores >= u64::from(spec.cpu_millicores_per_node)
        && node.available_memory_mib >= spec.memory_mib_per_node
}

fn build_plan_from_selected(
    topology_domain: Option<String>,
    mut selected: Vec<&GangPlacementNode>,
    master_port: u16,
) -> AtomicGangReservationPlan {
    // Strictly sort selected nodes by canonical ascending `node_id` so every
    // concurrent Gang acquires locks in the identical global total order
    // (eliminating circular-wait deadlock across competing Gang requests).
    selected.sort_by(|a, b| a.node_id.cmp(&b.node_id));
    let canonical_lock_order = selected.iter().map(|n| n.node_id.clone()).collect();
    let ranks = selected
        .iter()
        .enumerate()
        .map(|(idx, node)| {
            let rank = u32::try_from(idx).unwrap_or(u32::MAX);
            GangRankAssignment {
                rank,
                role: if rank == 0 {
                    GangRole::Leader
                } else {
                    GangRole::Worker
                },
                node_id: node.node_id.clone(),
                peer_ip: node.peer_ip.clone(),
            }
        })
        .collect();
    AtomicGangReservationPlan {
        topology_domain,
        canonical_lock_order,
        ranks,
        master_port,
    }
}

/// Computes a deterministic, deadlock-free, topology-aware atomic Multi-Node
/// Gang reservation plan (`INV-S44`).
///
/// # Errors
///
/// Fails closed if `spec` is invalid or if no valid topology domain / pool has
/// enough distinct healthy nodes to satisfy all `world_size` ranks atomically.
#[allow(clippy::too_many_lines)]
pub fn plan_atomic_gang_placement(
    spec: &GangPlacementSpec,
    nodes: &[GangPlacementNode],
) -> Result<AtomicGangReservationPlan, GangPlacementError> {
    if spec.world_size == 0 {
        return Err(GangPlacementError::InvalidWorldSize);
    }
    if spec.cpu_millicores_per_node == 0 || spec.memory_mib_per_node == 0 {
        return Err(GangPlacementError::InvalidResourceSpec);
    }
    if spec.master_port == 0 {
        return Err(GangPlacementError::InvalidMasterPort);
    }

    let required = usize::try_from(spec.world_size).unwrap_or(usize::MAX);
    // Deduplicate by `node_id` (first matching healthy view wins deterministically).
    let mut eligible_by_id: BTreeMap<&str, &GangPlacementNode> = BTreeMap::new();
    for node in nodes {
        if node_matches_spec(spec, node) && !node.node_id.trim().is_empty() {
            eligible_by_id.entry(node.node_id.as_str()).or_insert(node);
        }
    }
    let eligible: Vec<&GangPlacementNode> = eligible_by_id.into_values().collect();

    if spec.world_size == 1 {
        let best = eligible.into_iter().min_by_key(|n| {
            (
                Reverse(n.available_gpus),
                Reverse(n.available_memory_mib),
                n.node_id.as_str(),
            )
        });
        let Some(node) = best else {
            return Err(GangPlacementError::InsufficientPoolCapacity {
                required_nodes: 1,
                eligible_nodes: 0,
            });
        };
        let domain = canonical_topology_domain(
            node.rdma_topology_domain.as_deref(),
            node.availability_zone.as_deref(),
        );
        return Ok(build_plan_from_selected(
            domain,
            vec![node],
            spec.master_port,
        ));
    }

    let mut by_domain: BTreeMap<String, Vec<&GangPlacementNode>> = BTreeMap::new();
    for &node in &eligible {
        if let Some(domain) = canonical_topology_domain(
            node.rdma_topology_domain.as_deref(),
            node.availability_zone.as_deref(),
        ) {
            by_domain.entry(domain).or_default().push(node);
        }
    }

    let mut best_domain: Option<(String, Vec<&GangPlacementNode>, u64)> = None;
    let mut best_domain_nodes = 0usize;
    for (domain, mut members) in by_domain {
        best_domain_nodes = best_domain_nodes.max(members.len());
        if members.len() < required {
            continue;
        }
        members.sort_by_key(|n| {
            (
                Reverse(n.available_gpus),
                Reverse(n.available_memory_mib),
                n.node_id.as_str(),
            )
        });
        members.truncate(required);
        let gpu_sum: u64 = members.iter().map(|n| u64::from(n.available_gpus)).sum();
        // `by_domain` is a `BTreeMap`, so domains arrive in ascending lexicographical
        // order; strict `>` keeps the lexicographically smallest domain on a tie.
        let better = match &best_domain {
            None => true,
            Some((_, _, prev_sum)) => gpu_sum > *prev_sum,
        };
        if better {
            best_domain = Some((domain, members, gpu_sum));
        }
    }

    if let Some((domain, members, _)) = best_domain {
        return Ok(build_plan_from_selected(
            Some(domain),
            members,
            spec.master_port,
        ));
    }

    if spec.topology_policy == GangTopologyPolicy::SameRdmaDomainRequired {
        return Err(GangPlacementError::InsufficientSameDomainCapacity {
            required_nodes: spec.world_size,
            best_domain_nodes,
        });
    }

    if eligible.len() < required {
        return Err(GangPlacementError::InsufficientPoolCapacity {
            required_nodes: spec.world_size,
            eligible_nodes: eligible.len(),
        });
    }
    let mut fallback = eligible;
    fallback.sort_by_key(|n| {
        (
            Reverse(n.available_gpus),
            Reverse(n.available_memory_mib),
            n.node_id.as_str(),
        )
    });
    fallback.truncate(required);
    Ok(build_plan_from_selected(None, fallback, spec.master_port))
}

/// Builds the generic, deterministic rendezvous environment variables injected
/// into every Gang member once the Leader (`rank=0`) binds (`NODE_RANK`,
/// `WORLD_SIZE`, `MASTER_ADDR`, `MASTER_PORT`, `GANG_ROLE`).
///
/// # Errors
///
/// Rejects invalid `world_size`, out-of-range `rank`, empty `master_addr`, or
/// zero `master_port`.
pub fn build_gang_rendezvous_env(
    rank: u32,
    world_size: u32,
    master_addr: &str,
    master_port: u16,
) -> Result<BTreeMap<String, String>, GangPlacementError> {
    if world_size == 0 {
        return Err(GangPlacementError::InvalidWorldSize);
    }
    if rank >= world_size {
        return Err(GangPlacementError::RankOutOfBounds);
    }
    let addr = master_addr.trim();
    if addr.is_empty() {
        return Err(GangPlacementError::InvalidMasterAddress);
    }
    if master_port == 0 {
        return Err(GangPlacementError::InvalidMasterPort);
    }
    let role = if rank == 0 {
        GangRole::Leader
    } else {
        GangRole::Worker
    };
    let mut env = BTreeMap::new();
    env.insert("NODE_RANK".to_owned(), rank.to_string());
    env.insert("WORLD_SIZE".to_owned(), world_size.to_string());
    env.insert("MASTER_ADDR".to_owned(), addr.to_owned());
    env.insert("MASTER_PORT".to_owned(), master_port.to_string());
    env.insert("GANG_ROLE".to_owned(), role.as_str().to_owned());
    Ok(env)
}

/// Enforces the Hard Trainer Safety Invariant (`INV-S44`):
/// - NEVER split an active Gang mid-step (`target_ranks` must cover exact `0..world_size`).
/// - Whole-Gang idle-window flipping is admitted strictly when
///   `idle_window_ms >= min_idle_flip_ratio * switch_cost_ms` (`T_idle >> T_switch`).
///
/// # Errors
///
/// Returns [`GangEvacuationError`] if any rank is omitted/duplicated/out-of-range
/// or if an idle-window flip fails the `T_idle >> T_switch` bound.
pub fn validate_gang_evacuation_request(
    target_ranks: &[u32],
    world_size: u32,
    trigger: GangEvacuationTrigger,
    min_idle_flip_ratio: u32,
) -> Result<(), GangEvacuationError> {
    if world_size == 0 {
        return Err(GangEvacuationError::InvalidWorldSize);
    }
    let expected_len = usize::try_from(world_size).unwrap_or(usize::MAX);
    if target_ranks.len() != expected_len {
        return Err(GangEvacuationError::PartialGangSplitForbidden);
    }
    let unique: BTreeSet<u32> = target_ranks.iter().copied().collect();
    if unique.len() != expected_len || (0..world_size).any(|r| !unique.contains(&r)) {
        return Err(GangEvacuationError::PartialGangSplitForbidden);
    }
    if let GangEvacuationTrigger::WholeGangIdleFlip {
        idle_window_ms,
        switch_cost_ms,
    } = trigger
    {
        let ratio = u64::from(min_idle_flip_ratio.max(DEFAULT_MIN_IDLE_FLIP_RATIO));
        let threshold = switch_cost_ms.saturating_mul(ratio);
        if switch_cost_ms == 0 || idle_window_ms < threshold {
            return Err(GangEvacuationError::IdleWindowTooShortForWholeGangFlip);
        }
    }
    Ok(())
}

/// Atomically validates and constructs a `step_N.manifest.json` barrier strictly
/// after all `0..world_size` ranks stage verified SHA-256 shards (`INV-S44`).
///
/// # Errors
///
/// Fails closed without mutating `previous` if any rank shard is missing,
/// out-of-range, zero-sized, has an invalid SHA-256 digest, or has a
/// non-monotonic step number.
#[allow(clippy::too_many_arguments)]
pub fn commit_gang_manifest_barrier(
    job_id: &str,
    world_size: u32,
    epoch: u64,
    next_step: u64,
    storage_tier: CheckpointStorageTier,
    committed_unix_ms: u64,
    staged_shards: &BTreeMap<u32, RankCheckpointShard>,
    previous: Option<&GangManifestBarrier>,
) -> Result<GangManifestBarrier, ManifestBarrierError> {
    if job_id.trim().is_empty() {
        return Err(ManifestBarrierError::InvalidJobId);
    }
    if world_size == 0 {
        return Err(ManifestBarrierError::InvalidWorldSize);
    }
    let prev_step = previous.map_or(0, |m| m.step);
    if next_step <= prev_step {
        return Err(ManifestBarrierError::NonMonotonicStep {
            previous_step: prev_step,
            proposed_step: next_step,
        });
    }
    let expected = usize::try_from(world_size).unwrap_or(usize::MAX);
    if staged_shards.len() != expected {
        return Err(ManifestBarrierError::IncompleteRankShards {
            expected_world_size: world_size,
            staged_count: staged_shards.len(),
        });
    }
    let mut shards = BTreeMap::new();
    for rank in 0..world_size {
        let Some(shard) = staged_shards.get(&rank) else {
            return Err(ManifestBarrierError::IncompleteRankShards {
                expected_world_size: world_size,
                staged_count: staged_shards.len(),
            });
        };
        if shard.rank != rank {
            return Err(ManifestBarrierError::InvalidShard {
                rank,
                reason: "shard rank field does not match map key",
            });
        }
        if !is_valid_sha256_hex(&shard.digest_sha256) {
            return Err(ManifestBarrierError::InvalidShard {
                rank,
                reason: "digest_sha256 must be 64 lowercase hex characters",
            });
        }
        if shard.size_bytes == 0 {
            return Err(ManifestBarrierError::InvalidShard {
                rank,
                reason: "size_bytes must be > 0",
            });
        }
        if shard.uri.trim().is_empty() {
            return Err(ManifestBarrierError::InvalidShard {
                rank,
                reason: "uri must be non-empty",
            });
        }
        shards.insert(rank, shard.clone());
    }
    Ok(GangManifestBarrier {
        job_id: job_id.to_owned(),
        step: next_step,
        world_size,
        epoch,
        storage_tier,
        shards,
        committed_unix_ms,
    })
}

/// Pure Sans-I/O state of a single-node or Multi-Node Gang `Preemptible Batch Job`
/// mirroring `formal/ilvm/gang_placement_and_batch_job.ilvm` (`INV-S44`, `INV-L31`).
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct GangBatchJobState {
    pub world_size: u32,
    pub gpus_per_node: u32,
    pub max_retries: u32,
    pub drain_budget_ms: u64,
    pub phase: BatchJobPhase,
    pub epoch: u64,
    pub attempt: u32,
    pub reserved_nodes: BTreeMap<u32, String>,
    pub live_ranks: BTreeSet<u32>,
    pub staged_shards: BTreeMap<u32, RankCheckpointShard>,
    pub committed_manifest: Option<GangManifestBarrier>,
    pub held_gpus: u32,
}

impl GangBatchJobState {
    /// Creates a newly queued Batch Job state with zero held compute and epoch `1`.
    #[must_use]
    pub fn new_queued(
        world_size: u32,
        gpus_per_node: u32,
        max_retries: u32,
        drain_budget_ms: u64,
    ) -> Self {
        Self {
            world_size: world_size.max(1),
            gpus_per_node,
            max_retries,
            drain_budget_ms: drain_budget_ms.max(1_000),
            phase: BatchJobPhase::Queued,
            epoch: 1,
            attempt: 0,
            reserved_nodes: BTreeMap::new(),
            live_ranks: BTreeSet::new(),
            staged_shards: BTreeMap::new(),
            committed_manifest: None,
            held_gpus: 0,
        }
    }

    /// Total GPUs required atomically across all `world_size` ranks when active.
    #[must_use]
    pub const fn total_gang_gpus(&self) -> u32 {
        self.world_size.saturating_mul(self.gpus_per_node)
    }
}

/// Events driving [`GangBatchJobFsm`].
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum GangBatchJobEvent {
    ScheduleAtomic {
        assigned_nodes: BTreeMap<u32, String>,
    },
    ReservationFailedRollback,
    AllRanksStarted,
    RankDied {
        rank: u32,
    },
    BeginEvacuate {
        trigger: GangEvacuationTrigger,
        min_idle_flip_ratio: u32,
        target_ranks: Vec<u32>,
    },
    StageRankShard {
        shard: RankCheckpointShard,
    },
    CommitManifestAndSuspend {
        job_id: String,
        next_step: u64,
        storage_tier: CheckpointStorageTier,
        committed_unix_ms: u64,
        expected_epoch: u64,
    },
    AbortEvacuation {
        expected_epoch: u64,
    },
    BeginHydrate {
        assigned_nodes: BTreeMap<u32, String>,
        expected_epoch: u64,
    },
    CompleteHydrate {
        expected_epoch: u64,
    },
    AbortHydrate {
        expected_epoch: u64,
    },
    AllRanksSucceeded,
    Cancel,
}

/// Declarative side-effect intents emitted by [`GangBatchJobFsm`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GangBatchJobEffect {
    ReserveGangMembers {
        nodes: BTreeMap<u32, String>,
        epoch: u64,
    },
    ReleaseAllComputeSlots {
        nodes: BTreeMap<u32, String>,
    },
    TeardownAllRanks {
        ranks: Vec<u32>,
        requeue_for_retry: bool,
    },
    StartWholeGangEvacuation {
        drain_budget_ms: u64,
        epoch: u64,
    },
    PersistAtomicManifestBarrier {
        manifest: GangManifestBarrier,
    },
    StartWholeGangHydrate {
        nodes: BTreeMap<u32, String>,
        manifest_step: u64,
        epoch: u64,
    },
    MarkJobTerminal {
        phase: BatchJobPhase,
    },
}

/// Deterministic rejection errors returned by [`GangBatchJobFsm::step`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GangBatchJobError {
    InvalidPhase { phase: BatchJobPhase },
    InvalidNodeAssignment,
    RankOutOfBounds { rank: u32 },
    StaleEpoch { expected: u64, current: u64 },
    MissingCommittedManifest,
    EvacuationRejected(GangEvacuationError),
    ManifestRejected(ManifestBarrierError),
}

fn validate_assigned_nodes(world_size: u32, assigned_nodes: &BTreeMap<u32, String>) -> bool {
    let expected = usize::try_from(world_size).unwrap_or(usize::MAX);
    if assigned_nodes.len() != expected {
        return false;
    }
    let mut distinct_nodes = BTreeSet::new();
    for rank in 0..world_size {
        let Some(node_id) = assigned_nodes.get(&rank) else {
            return false;
        };
        let trimmed = node_id.trim();
        if trimmed.is_empty() || !distinct_nodes.insert(trimmed) {
            return false;
        }
    }
    true
}

/// Pure Sans-I/O Multi-Node Gang & `Preemptible Batch Job` FSM (`INV-S44`, `INV-L31`).
pub struct GangBatchJobFsm;

impl PureStateMachine for GangBatchJobFsm {
    type State = GangBatchJobState;
    type Event = GangBatchJobEvent;
    type Effect = GangBatchJobEffect;
    type Error = GangBatchJobError;

    #[allow(clippy::too_many_lines)]
    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = state.clone();
        let mut effects = Vec::new();

        match event {
            GangBatchJobEvent::ScheduleAtomic { assigned_nodes } => {
                if state.phase != BatchJobPhase::Queued {
                    return Err(GangBatchJobError::InvalidPhase { phase: state.phase });
                }
                if !validate_assigned_nodes(state.world_size, assigned_nodes) {
                    return Err(GangBatchJobError::InvalidNodeAssignment);
                }
                next.phase = BatchJobPhase::Scheduled;
                next.reserved_nodes = assigned_nodes.clone();
                next.held_gpus = state.total_gang_gpus();
                effects.push(GangBatchJobEffect::ReserveGangMembers {
                    nodes: assigned_nodes.clone(),
                    epoch: next.epoch,
                });
            }
            GangBatchJobEvent::ReservationFailedRollback => {
                if state.phase != BatchJobPhase::Scheduled {
                    return Err(GangBatchJobError::InvalidPhase { phase: state.phase });
                }
                let prev_nodes = state.reserved_nodes.clone();
                next.phase = BatchJobPhase::Queued;
                next.reserved_nodes.clear();
                next.held_gpus = 0;
                effects.push(GangBatchJobEffect::ReleaseAllComputeSlots { nodes: prev_nodes });
            }
            GangBatchJobEvent::AllRanksStarted => {
                if state.phase != BatchJobPhase::Scheduled {
                    return Err(GangBatchJobError::InvalidPhase { phase: state.phase });
                }
                next.phase = BatchJobPhase::Running;
                next.live_ranks = (0..state.world_size).collect();
            }
            GangBatchJobEvent::RankDied { rank } => {
                if !matches!(
                    state.phase,
                    BatchJobPhase::Running | BatchJobPhase::Evacuating
                ) {
                    return Err(GangBatchJobError::InvalidPhase { phase: state.phase });
                }
                if *rank >= state.world_size {
                    return Err(GangBatchJobError::RankOutOfBounds { rank: *rank });
                }
                // Coupled failure: immediately tear down every surviving sibling rank
                // and release ALL GPUs cleanly; never leave orphaned active workers.
                let surviving: Vec<u32> = state
                    .live_ranks
                    .iter()
                    .copied()
                    .filter(|r| r != rank)
                    .collect();
                let prev_nodes = state.reserved_nodes.clone();
                next.live_ranks.clear();
                next.reserved_nodes.clear();
                next.staged_shards.clear();
                next.held_gpus = 0;
                let next_attempt = state.attempt.saturating_add(1);
                next.attempt = next_attempt;
                let can_retry = next_attempt <= state.max_retries;
                next.phase = if can_retry {
                    if next.committed_manifest.is_some() {
                        BatchJobPhase::Suspended
                    } else {
                        BatchJobPhase::Queued
                    }
                } else {
                    BatchJobPhase::Failed
                };
                effects.push(GangBatchJobEffect::TeardownAllRanks {
                    ranks: surviving,
                    requeue_for_retry: can_retry,
                });
                effects.push(GangBatchJobEffect::ReleaseAllComputeSlots { nodes: prev_nodes });
                if next.phase == BatchJobPhase::Failed {
                    effects.push(GangBatchJobEffect::MarkJobTerminal {
                        phase: BatchJobPhase::Failed,
                    });
                }
            }
            GangBatchJobEvent::BeginEvacuate {
                trigger,
                min_idle_flip_ratio,
                target_ranks,
            } => {
                if state.phase != BatchJobPhase::Running {
                    return Err(GangBatchJobError::InvalidPhase { phase: state.phase });
                }
                validate_gang_evacuation_request(
                    target_ranks,
                    state.world_size,
                    *trigger,
                    *min_idle_flip_ratio,
                )
                .map_err(GangBatchJobError::EvacuationRejected)?;
                next.phase = BatchJobPhase::Evacuating;
                next.staged_shards.clear();
                effects.push(GangBatchJobEffect::StartWholeGangEvacuation {
                    drain_budget_ms: state.drain_budget_ms,
                    epoch: state.epoch,
                });
            }
            GangBatchJobEvent::StageRankShard { shard } => {
                if state.phase != BatchJobPhase::Evacuating {
                    return Err(GangBatchJobError::InvalidPhase { phase: state.phase });
                }
                if shard.rank >= state.world_size {
                    return Err(GangBatchJobError::RankOutOfBounds { rank: shard.rank });
                }
                if !is_valid_sha256_hex(&shard.digest_sha256)
                    || shard.size_bytes == 0
                    || shard.uri.trim().is_empty()
                {
                    return Err(GangBatchJobError::ManifestRejected(
                        ManifestBarrierError::InvalidShard {
                            rank: shard.rank,
                            reason: "staged shard failed digest/size/uri validation",
                        },
                    ));
                }
                next.staged_shards.insert(shard.rank, shard.clone());
            }
            GangBatchJobEvent::CommitManifestAndSuspend {
                job_id,
                next_step,
                storage_tier,
                committed_unix_ms,
                expected_epoch,
            } => {
                if state.phase != BatchJobPhase::Evacuating {
                    return Err(GangBatchJobError::InvalidPhase { phase: state.phase });
                }
                if *expected_epoch != state.epoch {
                    return Err(GangBatchJobError::StaleEpoch {
                        expected: *expected_epoch,
                        current: state.epoch,
                    });
                }
                let manifest = commit_gang_manifest_barrier(
                    job_id,
                    state.world_size,
                    state.epoch,
                    *next_step,
                    *storage_tier,
                    *committed_unix_ms,
                    &state.staged_shards,
                    state.committed_manifest.as_ref(),
                )
                .map_err(GangBatchJobError::ManifestRejected)?;
                let prev_nodes = state.reserved_nodes.clone();
                next.committed_manifest = Some(manifest.clone());
                next.staged_shards.clear();
                next.live_ranks.clear();
                next.reserved_nodes.clear();
                next.held_gpus = 0;
                next.phase = BatchJobPhase::Suspended;
                effects.push(GangBatchJobEffect::PersistAtomicManifestBarrier { manifest });
                effects.push(GangBatchJobEffect::ReleaseAllComputeSlots { nodes: prev_nodes });
            }
            GangBatchJobEvent::AbortEvacuation { expected_epoch } => {
                if state.phase != BatchJobPhase::Evacuating {
                    return Err(GangBatchJobError::InvalidPhase { phase: state.phase });
                }
                if *expected_epoch != state.epoch {
                    return Err(GangBatchJobError::StaleEpoch {
                        expected: *expected_epoch,
                        current: state.epoch,
                    });
                }
                // Discard partial shards cleanly; committed_manifest (step_{N-1}) stays intact.
                next.staged_shards.clear();
                next.phase = BatchJobPhase::Running;
            }
            GangBatchJobEvent::BeginHydrate {
                assigned_nodes,
                expected_epoch,
            } => {
                if state.phase != BatchJobPhase::Suspended {
                    return Err(GangBatchJobError::InvalidPhase { phase: state.phase });
                }
                if *expected_epoch != state.epoch {
                    return Err(GangBatchJobError::StaleEpoch {
                        expected: *expected_epoch,
                        current: state.epoch,
                    });
                }
                let Some(manifest) = &state.committed_manifest else {
                    return Err(GangBatchJobError::MissingCommittedManifest);
                };
                if !validate_assigned_nodes(state.world_size, assigned_nodes) {
                    return Err(GangBatchJobError::InvalidNodeAssignment);
                }
                next.phase = BatchJobPhase::Hydrating;
                next.reserved_nodes = assigned_nodes.clone();
                next.held_gpus = state.total_gang_gpus();
                effects.push(GangBatchJobEffect::StartWholeGangHydrate {
                    nodes: assigned_nodes.clone(),
                    manifest_step: manifest.step,
                    epoch: state.epoch,
                });
            }
            GangBatchJobEvent::CompleteHydrate { expected_epoch } => {
                if state.phase != BatchJobPhase::Hydrating {
                    return Err(GangBatchJobError::InvalidPhase { phase: state.phase });
                }
                if *expected_epoch != state.epoch {
                    return Err(GangBatchJobError::StaleEpoch {
                        expected: *expected_epoch,
                        current: state.epoch,
                    });
                }
                next.epoch = state.epoch.saturating_add(1);
                next.live_ranks = (0..state.world_size).collect();
                next.phase = BatchJobPhase::Running;
            }
            GangBatchJobEvent::AbortHydrate { expected_epoch } => {
                if state.phase != BatchJobPhase::Hydrating {
                    return Err(GangBatchJobError::InvalidPhase { phase: state.phase });
                }
                if *expected_epoch != state.epoch {
                    return Err(GangBatchJobError::StaleEpoch {
                        expected: *expected_epoch,
                        current: state.epoch,
                    });
                }
                let prev_nodes = state.reserved_nodes.clone();
                next.reserved_nodes.clear();
                next.held_gpus = 0;
                next.phase = BatchJobPhase::Suspended;
                effects.push(GangBatchJobEffect::ReleaseAllComputeSlots { nodes: prev_nodes });
            }
            GangBatchJobEvent::AllRanksSucceeded => {
                if state.phase != BatchJobPhase::Running {
                    return Err(GangBatchJobError::InvalidPhase { phase: state.phase });
                }
                let prev_nodes = state.reserved_nodes.clone();
                next.live_ranks.clear();
                next.reserved_nodes.clear();
                next.held_gpus = 0;
                next.phase = BatchJobPhase::Succeeded;
                effects.push(GangBatchJobEffect::ReleaseAllComputeSlots { nodes: prev_nodes });
                effects.push(GangBatchJobEffect::MarkJobTerminal {
                    phase: BatchJobPhase::Succeeded,
                });
            }
            GangBatchJobEvent::Cancel => {
                if state.phase.is_terminal() {
                    return Err(GangBatchJobError::InvalidPhase { phase: state.phase });
                }
                let prev_nodes = state.reserved_nodes.clone();
                let ranks: Vec<u32> = state.live_ranks.iter().copied().collect();
                next.live_ranks.clear();
                next.reserved_nodes.clear();
                next.staged_shards.clear();
                next.held_gpus = 0;
                next.phase = BatchJobPhase::Cancelled;
                if !ranks.is_empty() {
                    effects.push(GangBatchJobEffect::TeardownAllRanks {
                        ranks,
                        requeue_for_retry: false,
                    });
                }
                if !prev_nodes.is_empty() {
                    effects.push(GangBatchJobEffect::ReleaseAllComputeSlots { nodes: prev_nodes });
                }
                effects.push(GangBatchJobEffect::MarkJobTerminal {
                    phase: BatchJobPhase::Cancelled,
                });
            }
        }

        debug_assert!(Self::check_invariants(&next).is_ok());
        Ok(StepOutcome {
            state: next,
            effects,
        })
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        if state.world_size == 0 || state.epoch == 0 {
            return Err("INV_GANG_BASIC_BOUNDS");
        }
        let expected_gpus = if state.phase.holds_compute() {
            state.total_gang_gpus()
        } else {
            0
        };
        if state.held_gpus != expected_gpus {
            return Err("INV_GANG_ATOMIC_ZERO_LEAK:held_gpus_mismatch");
        }
        if state.phase.holds_compute() {
            if !validate_assigned_nodes(state.world_size, &state.reserved_nodes) {
                return Err("INV_GANG_ATOMIC_ZERO_LEAK:invalid_reserved_nodes");
            }
        } else if !state.reserved_nodes.is_empty() {
            return Err("INV_GANG_ATOMIC_ZERO_LEAK:leaked_reserved_nodes");
        }

        let all_ranks: BTreeSet<u32> = (0..state.world_size).collect();
        if matches!(
            state.phase,
            BatchJobPhase::Running | BatchJobPhase::Evacuating
        ) {
            if state.live_ranks != all_ranks {
                return Err("INV_COUPLED_FAILURE_NO_ORPHANS:partial_live_ranks");
            }
        } else if !state.live_ranks.is_empty() {
            return Err("INV_COUPLED_FAILURE_NO_ORPHANS:orphaned_live_ranks");
        }

        if state.phase != BatchJobPhase::Evacuating && !state.staged_shards.is_empty() {
            return Err("INV_ATOMIC_MANIFEST_BARRIER:dangling_staged_shards");
        }
        if matches!(
            state.phase,
            BatchJobPhase::Suspended | BatchJobPhase::Hydrating
        ) {
            let Some(manifest) = &state.committed_manifest else {
                return Err("INV_ATOMIC_MANIFEST_BARRIER:suspended_without_manifest");
            };
            let expected_len = usize::try_from(state.world_size).unwrap_or(usize::MAX);
            if manifest.step == 0
                || manifest.world_size != state.world_size
                || manifest.shards.len() != expected_len
            {
                return Err("INV_ATOMIC_MANIFEST_BARRIER:corrupt_committed_manifest");
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsm::bfs_verify;

    fn hex64(ch: char) -> String {
        std::iter::repeat_n(ch, 64).collect()
    }

    fn mk_node(
        id: &str,
        domain: Option<&str>,
        az: Option<&str>,
        gpus: u32,
        mem: u64,
        eligibility: NodeGangEligibility,
    ) -> GangPlacementNode {
        GangPlacementNode {
            node_id: id.to_owned(),
            pool: "gpu-pool".to_owned(),
            rdma_topology_domain: domain.map(ToOwned::to_owned),
            availability_zone: az.map(ToOwned::to_owned),
            available_gpus: gpus,
            available_cpu_millicores: 32_000,
            available_memory_mib: mem,
            eligibility,
            peer_ip: Some(format!(
                "10.0.0.{}",
                id.bytes().last().unwrap_or(b'1') % 250
            )),
        }
    }

    fn mk_shard(rank: u32, fill: char) -> RankCheckpointShard {
        RankCheckpointShard {
            rank,
            digest_sha256: hex64(fill),
            size_bytes: 1_048_576,
            uri: format!("tier2://ring/job-1/step-1/rank-{rank}.bin"),
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn atomic_gang_placement_respects_topology_domain_rdma_and_canonical_lock_order() {
        assert_eq!(GangRole::Leader.as_str(), "leader");
        assert_eq!(GangRole::Worker.as_str(), "worker");
        assert!(BatchJobPhase::Succeeded.is_terminal());
        assert!(BatchJobPhase::Failed.is_terminal());
        assert!(BatchJobPhase::Cancelled.is_terminal());
        assert!(!BatchJobPhase::Running.is_terminal());
        assert!(!BatchJobPhase::Suspended.is_terminal());
        assert!(!BatchJobPhase::Queued.holds_compute());
        assert!(BatchJobPhase::Scheduled.holds_compute());
        assert!(BatchJobPhase::Running.holds_compute());
        assert!(BatchJobPhase::Evacuating.holds_compute());
        assert!(!BatchJobPhase::Suspended.holds_compute());
        assert!(BatchJobPhase::Hydrating.holds_compute());
        assert!(!BatchJobPhase::Succeeded.holds_compute());
        assert!(!BatchJobPhase::Failed.holds_compute());
        assert!(!BatchJobPhase::Cancelled.holds_compute());
        assert_eq!(
            canonical_topology_domain(Some("  ib-pod-a "), Some("us-east-1a")),
            Some("ib-pod-a".to_owned())
        );
        assert_eq!(
            canonical_topology_domain(Some("   "), Some(" us-east-1a ")),
            Some("us-east-1a".to_owned())
        );
        assert_eq!(canonical_topology_domain(None, Some("   ")), None);
        assert!(is_valid_sha256_hex(&hex64('a')));
        assert!(is_valid_sha256_hex(&hex64('9')));
        assert!(!is_valid_sha256_hex(&hex64('A')));
        assert!(!is_valid_sha256_hex(&hex64('g')));
        assert!(!is_valid_sha256_hex("short"));

        let nodes = vec![
            mk_node(
                "node-d",
                Some("rdma-leaf-1"),
                Some("az-1"),
                8,
                512_000,
                NodeGangEligibility::Ready { has_rdma: true },
            ),
            mk_node(
                "node-b",
                Some("rdma-leaf-1"),
                Some("az-1"),
                8,
                512_000,
                NodeGangEligibility::Ready { has_rdma: true },
            ),
            mk_node(
                "node-a",
                Some("rdma-leaf-2"),
                Some("az-1"),
                4,
                256_000,
                NodeGangEligibility::Ready { has_rdma: true },
            ),
            mk_node(
                "node-c",
                Some("rdma-leaf-2"),
                Some("az-1"),
                4,
                256_000,
                NodeGangEligibility::Ready { has_rdma: true },
            ),
            mk_node(
                "node-preempt",
                Some("rdma-leaf-1"),
                Some("az-1"),
                8,
                512_000,
                NodeGangEligibility::Preempting,
            ),
            mk_node(
                "node-unsched",
                Some("rdma-leaf-1"),
                Some("az-1"),
                8,
                512_000,
                NodeGangEligibility::Unschedulable,
            ),
            mk_node(
                "node-no-rdma",
                Some("rdma-leaf-1"),
                Some("az-1"),
                8,
                512_000,
                NodeGangEligibility::Ready { has_rdma: false },
            ),
            mk_node(
                "node-no-domain",
                None,
                None,
                8,
                512_000,
                NodeGangEligibility::Ready { has_rdma: true },
            ),
        ];

        let spec = GangPlacementSpec {
            world_size: 2,
            gpus_per_node: 4,
            cpu_millicores_per_node: 8_000,
            memory_mib_per_node: 65_536,
            pool: "gpu-pool".to_owned(),
            topology_policy: GangTopologyPolicy::SameRdmaDomainRequired,
            rdma_policy: GangRdmaPolicy::Required,
            master_port: DEFAULT_GANG_MASTER_PORT,
        };
        let plan = plan_atomic_gang_placement(&spec, &nodes).expect("2-node RDMA gang");
        assert_eq!(plan.topology_domain.as_deref(), Some("rdma-leaf-1"));
        // Canonical ascending lock order eliminates circular-wait deadlocks.
        assert_eq!(plan.canonical_lock_order, vec!["node-b", "node-d"]);
        assert_eq!(plan.ranks.len(), 2);
        assert_eq!(plan.ranks[0].rank, 0);
        assert_eq!(plan.ranks[0].role, GangRole::Leader);
        assert_eq!(plan.ranks[0].node_id, "node-b");
        assert_eq!(plan.ranks[1].rank, 1);
        assert_eq!(plan.ranks[1].role, GangRole::Worker);
        assert_eq!(plan.ranks[1].node_id, "node-d");

        // Equal GPU sum across domains breaks ties deterministically by lexicographic domain name.
        let equal_domain_nodes = vec![
            mk_node(
                "n-z1",
                Some("dom-b"),
                None,
                4,
                65_536,
                NodeGangEligibility::Ready { has_rdma: true },
            ),
            mk_node(
                "n-z2",
                Some("dom-b"),
                None,
                4,
                65_536,
                NodeGangEligibility::Ready { has_rdma: true },
            ),
            mk_node(
                "n-a1",
                Some("dom-a"),
                None,
                4,
                65_536,
                NodeGangEligibility::Ready { has_rdma: true },
            ),
            mk_node(
                "n-a2",
                Some("dom-a"),
                None,
                4,
                65_536,
                NodeGangEligibility::Ready { has_rdma: true },
            ),
        ];
        let tie_plan =
            plan_atomic_gang_placement(&spec, &equal_domain_nodes).expect("tie break dom-a");
        assert_eq!(tie_plan.topology_domain.as_deref(), Some("dom-a"));

        // Fail closed when SameRdmaDomainRequired cannot fit 4 nodes in one domain.
        let spec_4 = GangPlacementSpec {
            world_size: 4,
            ..spec.clone()
        };
        let err = plan_atomic_gang_placement(&spec_4, &nodes).unwrap_err();
        assert_eq!(
            err,
            GangPlacementError::InsufficientSameDomainCapacity {
                required_nodes: 4,
                best_domain_nodes: 2
            }
        );
        assert!(err.to_string().contains("RDMA topology domain"));

        // BestEffortSameDomain falls back across pool when no single domain holds 4 nodes.
        let spec_4_best_effort = GangPlacementSpec {
            topology_policy: GangTopologyPolicy::BestEffortSameDomain,
            ..spec_4.clone()
        };
        let plan_4 = plan_atomic_gang_placement(&spec_4_best_effort, &nodes)
            .expect("best effort 4-node gang");
        assert_eq!(plan_4.topology_domain, None);
        assert_eq!(plan_4.ranks.len(), 4);
        assert_eq!(
            plan_4.canonical_lock_order,
            vec!["node-a", "node-b", "node-d", "node-no-domain"]
        );

        // Insufficient pool capacity even for BestEffortSameDomain.
        let spec_8 = GangPlacementSpec {
            world_size: 8,
            ..spec_4_best_effort
        };
        let err_pool = plan_atomic_gang_placement(&spec_8, &nodes).unwrap_err();
        assert_eq!(
            err_pool,
            GangPlacementError::InsufficientPoolCapacity {
                required_nodes: 8,
                eligible_nodes: 5
            }
        );
        assert!(err_pool.to_string().contains("eligible nodes"));

        // Single-node gang picks highest GPU/memory node; empty pool errors cleanly.
        let spec_1 = GangPlacementSpec {
            world_size: 1,
            rdma_policy: GangRdmaPolicy::Optional,
            ..spec.clone()
        };
        let plan_1 = plan_atomic_gang_placement(&spec_1, &nodes).expect("1-node job");
        assert_eq!(plan_1.ranks.len(), 1);
        assert_eq!(plan_1.ranks[0].role, GangRole::Leader);
        assert_eq!(plan_1.ranks[0].node_id, "node-b");
        assert!(matches!(
            plan_atomic_gang_placement(&spec_1, &[]),
            Err(GangPlacementError::InsufficientPoolCapacity {
                required_nodes: 1,
                eligible_nodes: 0
            })
        ));

        // Node pool/resource boundary & deduplication checks.
        let mut boundary_nodes = vec![
            mk_node(
                " ",
                Some("dom-x"),
                None,
                8,
                512_000,
                NodeGangEligibility::Ready { has_rdma: true },
            ),
            mk_node(
                "n-exact",
                Some("dom-x"),
                None,
                4,
                65_536,
                NodeGangEligibility::Ready { has_rdma: true },
            ),
            // Duplicate node_id must not double-count as 2 distinct nodes.
            mk_node(
                "n-exact",
                Some("dom-x"),
                None,
                4,
                65_536,
                NodeGangEligibility::Ready { has_rdma: true },
            ),
            mk_node(
                "n-low-gpu",
                Some("dom-x"),
                None,
                3,
                65_536,
                NodeGangEligibility::Ready { has_rdma: true },
            ),
            mk_node(
                "n-low-mem",
                Some("dom-x"),
                None,
                4,
                65_535,
                NodeGangEligibility::Ready { has_rdma: true },
            ),
        ];
        boundary_nodes[1].available_cpu_millicores = 8_000;
        let mut wrong_pool = mk_node(
            "n-wrong-pool",
            Some("dom-x"),
            None,
            8,
            512_000,
            NodeGangEligibility::Ready { has_rdma: true },
        );
        wrong_pool.pool = "other-pool".to_owned();
        boundary_nodes.push(wrong_pool);
        let mut low_cpu = mk_node(
            "n-low-cpu",
            Some("dom-x"),
            None,
            8,
            512_000,
            NodeGangEligibility::Ready { has_rdma: true },
        );
        low_cpu.available_cpu_millicores = 7_999;
        boundary_nodes.push(low_cpu);
        assert_eq!(
            plan_atomic_gang_placement(&spec, &boundary_nodes),
            Err(GangPlacementError::InsufficientSameDomainCapacity {
                required_nodes: 2,
                best_domain_nodes: 1
            })
        );
        let b1 = plan_atomic_gang_placement(
            &GangPlacementSpec {
                world_size: 1,
                ..spec.clone()
            },
            &boundary_nodes,
        )
        .expect("exact resource boundary accepted");
        assert_eq!(b1.ranks[0].node_id, "n-exact");

        // BestEffortSameDomain still prefers a single domain when one satisfies world_size,
        // and falls back across domains at exact `eligible.len() == required` boundary.
        let best_in_dom = plan_atomic_gang_placement(
            &GangPlacementSpec {
                topology_policy: GangTopologyPolicy::BestEffortSameDomain,
                ..spec.clone()
            },
            &nodes,
        )
        .expect("best effort prefers same domain");
        assert_eq!(best_in_dom.topology_domain.as_deref(), Some("rdma-leaf-1"));

        let tied_domains = vec![
            mk_node(
                "ta-0",
                Some("rdma-a"),
                Some("az-a"),
                8,
                65_536,
                NodeGangEligibility::Ready { has_rdma: true },
            ),
            mk_node(
                "ta-1",
                Some("rdma-a"),
                Some("az-a"),
                8,
                65_536,
                NodeGangEligibility::Ready { has_rdma: true },
            ),
            mk_node(
                "tb-0",
                Some("rdma-b"),
                Some("az-b"),
                8,
                65_536,
                NodeGangEligibility::Ready { has_rdma: true },
            ),
            mk_node(
                "tb-1",
                Some("rdma-b"),
                Some("az-b"),
                8,
                65_536,
                NodeGangEligibility::Ready { has_rdma: true },
            ),
        ];
        let lex_tie_plan = plan_atomic_gang_placement(
            &GangPlacementSpec {
                world_size: 2,
                ..spec.clone()
            },
            &tied_domains,
        )
        .expect("tied domains pick lexicographically first");
        assert_eq!(lex_tie_plan.topology_domain.as_deref(), Some("rdma-a"));

        let exact_cross_dom = vec![
            mk_node(
                "x-0",
                Some("rdma-x"),
                Some("az-x"),
                8,
                65_536,
                NodeGangEligibility::Ready { has_rdma: true },
            ),
            mk_node(
                "y-0",
                Some("rdma-y"),
                Some("az-y"),
                8,
                65_536,
                NodeGangEligibility::Ready { has_rdma: true },
            ),
        ];
        let fallback_exact = plan_atomic_gang_placement(
            &GangPlacementSpec {
                world_size: 2,
                topology_policy: GangTopologyPolicy::BestEffortSameDomain,
                ..spec.clone()
            },
            &exact_cross_dom,
        )
        .expect("exact cross-domain fallback accepted");
        assert_eq!(fallback_exact.topology_domain, None);
        assert_eq!(fallback_exact.ranks.len(), 2);

        // Invalid spec guards.
        assert_eq!(
            plan_atomic_gang_placement(
                &GangPlacementSpec {
                    world_size: 0,
                    ..spec.clone()
                },
                &nodes
            ),
            Err(GangPlacementError::InvalidWorldSize)
        );
        assert_eq!(
            plan_atomic_gang_placement(
                &GangPlacementSpec {
                    cpu_millicores_per_node: 0,
                    ..spec.clone()
                },
                &nodes
            ),
            Err(GangPlacementError::InvalidResourceSpec)
        );
        assert_eq!(
            plan_atomic_gang_placement(
                &GangPlacementSpec {
                    memory_mib_per_node: 0,
                    ..spec.clone()
                },
                &nodes
            ),
            Err(GangPlacementError::InvalidResourceSpec)
        );
        assert_eq!(
            plan_atomic_gang_placement(
                &GangPlacementSpec {
                    master_port: 0,
                    ..spec
                },
                &nodes
            ),
            Err(GangPlacementError::InvalidMasterPort)
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn rendezvous_env_evacuation_guard_and_manifest_barrier_enforce_boundaries() {
        let leader_env = build_gang_rendezvous_env(0, 4, "10.0.1.10", 29_500).expect("leader env");
        assert_eq!(leader_env.get("NODE_RANK").map(String::as_str), Some("0"));
        assert_eq!(leader_env.get("WORLD_SIZE").map(String::as_str), Some("4"));
        assert_eq!(
            leader_env.get("MASTER_ADDR").map(String::as_str),
            Some("10.0.1.10")
        );
        assert_eq!(
            leader_env.get("MASTER_PORT").map(String::as_str),
            Some("29500")
        );
        assert_eq!(
            leader_env.get("GANG_ROLE").map(String::as_str),
            Some("leader")
        );
        let worker_env = build_gang_rendezvous_env(2, 4, "10.0.1.10", 29_500).expect("worker env");
        assert_eq!(
            worker_env.get("GANG_ROLE").map(String::as_str),
            Some("worker")
        );
        assert_eq!(
            build_gang_rendezvous_env(0, 0, "10.0.1.10", 29_500),
            Err(GangPlacementError::InvalidWorldSize)
        );
        assert_eq!(
            build_gang_rendezvous_env(4, 4, "10.0.1.10", 29_500),
            Err(GangPlacementError::RankOutOfBounds)
        );
        assert_eq!(
            build_gang_rendezvous_env(0, 2, "  ", 29_500),
            Err(GangPlacementError::InvalidMasterAddress)
        );
        assert_eq!(
            build_gang_rendezvous_env(0, 2, "10.0.1.10", 0),
            Err(GangPlacementError::InvalidMasterPort)
        );

        // Trainer safety: partial Gang split forbidden; whole-Gang flip requires T_idle >= ratio * T_switch.
        assert_eq!(
            validate_gang_evacuation_request(&[0], 0, GangEvacuationTrigger::SpotPreemption, 2),
            Err(GangEvacuationError::InvalidWorldSize)
        );
        assert_eq!(
            validate_gang_evacuation_request(&[0], 2, GangEvacuationTrigger::SpotPreemption, 2),
            Err(GangEvacuationError::PartialGangSplitForbidden)
        );
        assert_eq!(
            validate_gang_evacuation_request(&[0, 0], 2, GangEvacuationTrigger::SpotPreemption, 2),
            Err(GangEvacuationError::PartialGangSplitForbidden)
        );
        assert_eq!(
            validate_gang_evacuation_request(&[0, 2], 2, GangEvacuationTrigger::SpotPreemption, 2),
            Err(GangEvacuationError::PartialGangSplitForbidden)
        );
        assert!(
            validate_gang_evacuation_request(
                &[0, 1],
                2,
                GangEvacuationTrigger::WholeGangIdleFlip {
                    idle_window_ms: 20_000,
                    switch_cost_ms: 10_000,
                },
                2
            )
            .is_ok()
        );
        assert_eq!(
            validate_gang_evacuation_request(
                &[0, 1],
                2,
                GangEvacuationTrigger::WholeGangIdleFlip {
                    idle_window_ms: 19_999,
                    switch_cost_ms: 10_000,
                },
                2
            ),
            Err(GangEvacuationError::IdleWindowTooShortForWholeGangFlip)
        );
        assert_eq!(
            validate_gang_evacuation_request(
                &[0, 1],
                2,
                GangEvacuationTrigger::WholeGangIdleFlip {
                    idle_window_ms: 10_000,
                    switch_cost_ms: 0,
                },
                2
            ),
            Err(GangEvacuationError::IdleWindowTooShortForWholeGangFlip)
        );
        // Clamp min_idle_flip_ratio < 2 to 2 and honor explicit ratio > 2.
        assert_eq!(
            validate_gang_evacuation_request(
                &[0, 1],
                2,
                GangEvacuationTrigger::WholeGangIdleFlip {
                    idle_window_ms: 1_999,
                    switch_cost_ms: 1_000,
                },
                1
            ),
            Err(GangEvacuationError::IdleWindowTooShortForWholeGangFlip)
        );
        assert!(
            validate_gang_evacuation_request(
                &[0, 1],
                2,
                GangEvacuationTrigger::WholeGangIdleFlip {
                    idle_window_ms: 3_000,
                    switch_cost_ms: 1_000,
                },
                3
            )
            .is_ok()
        );
        assert_eq!(
            validate_gang_evacuation_request(
                &[0, 1],
                2,
                GangEvacuationTrigger::WholeGangIdleFlip {
                    idle_window_ms: 2_999,
                    switch_cost_ms: 1_000,
                },
                3
            ),
            Err(GangEvacuationError::IdleWindowTooShortForWholeGangFlip)
        );

        // Atomic multi-rank manifest barrier.
        let mut shards = BTreeMap::new();
        shards.insert(0, mk_shard(0, 'a'));
        assert!(matches!(
            commit_gang_manifest_barrier(
                "job-1",
                2,
                1,
                1,
                CheckpointStorageTier::Tier2WriteBackNvme,
                1000,
                &shards,
                None
            ),
            Err(ManifestBarrierError::IncompleteRankShards {
                expected_world_size: 2,
                staged_count: 1
            })
        ));
        shards.insert(1, mk_shard(1, 'b'));
        let step1 = commit_gang_manifest_barrier(
            "job-1",
            2,
            1,
            1,
            CheckpointStorageTier::Tier2WriteBackNvme,
            1000,
            &shards,
            None,
        )
        .expect("step 1 commits");
        assert_eq!(step1.step, 1);
        assert_eq!(step1.shards.len(), 2);

        // Non-monotonic step rejected; step 1 remains intact.
        assert!(matches!(
            commit_gang_manifest_barrier(
                "job-1",
                2,
                1,
                1,
                CheckpointStorageTier::Tier2WriteBackNvme,
                2000,
                &shards,
                Some(&step1)
            ),
            Err(ManifestBarrierError::NonMonotonicStep {
                previous_step: 1,
                proposed_step: 1
            })
        ));
        // Invalid job id, world_size, rank mismatch, digest, size, uri all rejected.
        assert_eq!(
            commit_gang_manifest_barrier(
                " ",
                2,
                1,
                2,
                CheckpointStorageTier::Tier3Oss,
                2000,
                &shards,
                Some(&step1)
            ),
            Err(ManifestBarrierError::InvalidJobId)
        );
        assert_eq!(
            commit_gang_manifest_barrier(
                "job-1",
                0,
                1,
                2,
                CheckpointStorageTier::Tier3Oss,
                2000,
                &shards,
                Some(&step1)
            ),
            Err(ManifestBarrierError::InvalidWorldSize)
        );
        let mut bad_rank = shards.clone();
        bad_rank.get_mut(&1).expect("r1").rank = 0;
        assert!(matches!(
            commit_gang_manifest_barrier(
                "job-1",
                2,
                1,
                2,
                CheckpointStorageTier::Tier3Oss,
                2000,
                &bad_rank,
                Some(&step1)
            ),
            Err(ManifestBarrierError::InvalidShard { rank: 1, .. })
        ));
        let mut bad_digest = shards.clone();
        bad_digest.get_mut(&1).expect("r1").digest_sha256 = "not-hex".to_owned();
        assert!(matches!(
            commit_gang_manifest_barrier(
                "job-1",
                2,
                1,
                2,
                CheckpointStorageTier::Tier3Oss,
                2000,
                &bad_digest,
                Some(&step1)
            ),
            Err(ManifestBarrierError::InvalidShard { rank: 1, .. })
        ));
        let mut bad_size = shards.clone();
        bad_size.get_mut(&1).expect("r1").size_bytes = 0;
        assert!(matches!(
            commit_gang_manifest_barrier(
                "job-1",
                2,
                1,
                2,
                CheckpointStorageTier::Tier3Oss,
                2000,
                &bad_size,
                Some(&step1)
            ),
            Err(ManifestBarrierError::InvalidShard { rank: 1, .. })
        ));
        let mut bad_uri = shards.clone();
        bad_uri.get_mut(&1).expect("r1").uri = "   ".to_owned();
        assert!(matches!(
            commit_gang_manifest_barrier(
                "job-1",
                2,
                1,
                2,
                CheckpointStorageTier::Tier3Oss,
                2000,
                &bad_uri,
                Some(&step1)
            ),
            Err(ManifestBarrierError::InvalidShard { rank: 1, .. })
        ));
        // Right shard count but missing rank 1 (out-of-range key 2) fails closed.
        let mut missing_rank1 = BTreeMap::new();
        missing_rank1.insert(0, mk_shard(0, 'a'));
        missing_rank1.insert(2, mk_shard(2, 'c'));
        assert!(matches!(
            commit_gang_manifest_barrier(
                "job-1",
                2,
                1,
                2,
                CheckpointStorageTier::Tier3Oss,
                2000,
                &missing_rank1,
                Some(&step1)
            ),
            Err(ManifestBarrierError::IncompleteRankShards {
                expected_world_size: 2,
                staged_count: 2
            })
        ));
        // Step 0 rejected when previous is None.
        assert!(matches!(
            commit_gang_manifest_barrier(
                "job-1",
                2,
                1,
                0,
                CheckpointStorageTier::Tier3Oss,
                2000,
                &shards,
                None
            ),
            Err(ManifestBarrierError::NonMonotonicStep {
                previous_step: 0,
                proposed_step: 0
            })
        ));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn gang_batch_job_fsm_exhaustive_bfs_and_anti_vacuity() {
        let initial = GangBatchJobState::new_queued(2, 4, 1, DEFAULT_BATCH_JOB_DRAIN_BUDGET_MS);
        let mut nodes_a = BTreeMap::new();
        nodes_a.insert(0, "n0".to_owned());
        nodes_a.insert(1, "n1".to_owned());
        let mut nodes_b = BTreeMap::new();
        nodes_b.insert(0, "n2".to_owned());
        nodes_b.insert(1, "n3".to_owned());

        let report = bfs_verify::<GangBatchJobFsm, _>(
            initial.clone(),
            |s| {
                let mut evs = vec![
                    GangBatchJobEvent::ScheduleAtomic {
                        assigned_nodes: nodes_a.clone(),
                    },
                    GangBatchJobEvent::ReservationFailedRollback,
                    GangBatchJobEvent::AllRanksStarted,
                    GangBatchJobEvent::RankDied { rank: 0 },
                    GangBatchJobEvent::RankDied { rank: 1 },
                    GangBatchJobEvent::BeginEvacuate {
                        trigger: GangEvacuationTrigger::SpotPreemption,
                        min_idle_flip_ratio: 2,
                        target_ranks: vec![0, 1],
                    },
                    GangBatchJobEvent::StageRankShard {
                        shard: mk_shard(0, 'a'),
                    },
                    GangBatchJobEvent::StageRankShard {
                        shard: mk_shard(1, 'b'),
                    },
                    GangBatchJobEvent::AbortEvacuation {
                        expected_epoch: s.epoch,
                    },
                    GangBatchJobEvent::AbortHydrate {
                        expected_epoch: s.epoch,
                    },
                    GangBatchJobEvent::AllRanksSucceeded,
                    GangBatchJobEvent::Cancel,
                ];
                if s.committed_manifest.as_ref().map_or(0, |m| m.step) < 1 {
                    evs.push(GangBatchJobEvent::CommitManifestAndSuspend {
                        job_id: "job-1".to_owned(),
                        next_step: 1,
                        storage_tier: CheckpointStorageTier::Tier2WriteBackNvme,
                        committed_unix_ms: 1_000,
                        expected_epoch: s.epoch,
                    });
                }
                if s.epoch < 2 {
                    evs.push(GangBatchJobEvent::BeginHydrate {
                        assigned_nodes: nodes_b.clone(),
                        expected_epoch: s.epoch,
                    });
                    evs.push(GangBatchJobEvent::CompleteHydrate {
                        expected_epoch: s.epoch,
                    });
                }
                evs
            },
            10_000,
        )
        .expect("exhaustive BFS must hold all INV-S44 invariants");
        assert!(!report.truncated);
        assert!(report.states_explored >= 12);

        // Clamp zero world_size & small drain_budget_ms on constructor.
        let clamped = GangBatchJobState::new_queued(0, 2, 0, 500);
        assert_eq!(clamped.world_size, 1);
        assert_eq!(clamped.drain_budget_ms, 1_000);
        assert_eq!(clamped.total_gang_gpus(), 2);

        // ReservationFailedRollback releases nodes & emits ReleaseAllComputeSlots.
        let s1_out = GangBatchJobFsm::step(
            &initial,
            &GangBatchJobEvent::ScheduleAtomic {
                assigned_nodes: nodes_a.clone(),
            },
        )
        .expect("schedule");
        assert_eq!(
            s1_out.effects,
            vec![GangBatchJobEffect::ReserveGangMembers {
                nodes: nodes_a.clone(),
                epoch: 1
            }]
        );
        let rb_out =
            GangBatchJobFsm::step(&s1_out.state, &GangBatchJobEvent::ReservationFailedRollback)
                .expect("rollback");
        assert_eq!(rb_out.state.phase, BatchJobPhase::Queued);
        assert_eq!(rb_out.state.held_gpus, 0);
        assert!(rb_out.state.reserved_nodes.is_empty());
        assert_eq!(
            rb_out.effects,
            vec![GangBatchJobEffect::ReleaseAllComputeSlots {
                nodes: nodes_a.clone()
            }]
        );

        // Full happy path: Queued -> Scheduled -> Running -> Evacuating -> Suspended -> Hydrating -> Running -> Succeeded.
        let s1 = s1_out.state;
        assert_eq!(s1.held_gpus, 8);
        let s2 = GangBatchJobFsm::step(&s1, &GangBatchJobEvent::AllRanksStarted)
            .expect("start")
            .state;
        assert_eq!(s2.phase, BatchJobPhase::Running);
        let s3_out = GangBatchJobFsm::step(
            &s2,
            &GangBatchJobEvent::BeginEvacuate {
                trigger: GangEvacuationTrigger::HigherPriorityService,
                min_idle_flip_ratio: 2,
                target_ranks: vec![0, 1],
            },
        )
        .expect("begin evacuate");
        assert_eq!(
            s3_out.effects,
            vec![GangBatchJobEffect::StartWholeGangEvacuation {
                drain_budget_ms: DEFAULT_BATCH_JOB_DRAIN_BUDGET_MS,
                epoch: 1
            }]
        );
        let s3 = s3_out.state;
        let s4 = GangBatchJobFsm::step(
            &s3,
            &GangBatchJobEvent::StageRankShard {
                shard: mk_shard(0, 'a'),
            },
        )
        .expect("stage 0")
        .state;
        // AbortEvacuation rejects stale epoch and restores Running with cleared shards on valid epoch.
        assert_eq!(
            GangBatchJobFsm::step(
                &s4,
                &GangBatchJobEvent::AbortEvacuation { expected_epoch: 9 }
            ),
            Err(GangBatchJobError::StaleEpoch {
                expected: 9,
                current: 1
            })
        );
        let aborted_evac = GangBatchJobFsm::step(
            &s4,
            &GangBatchJobEvent::AbortEvacuation { expected_epoch: 1 },
        )
        .expect("abort evac");
        assert_eq!(aborted_evac.state.phase, BatchJobPhase::Running);
        assert!(aborted_evac.state.staged_shards.is_empty());
        // Mid-checkpoint crash of rank 1 discards partial shard0 and leaves no corrupt manifest.
        let crash_mid_ckpt = GangBatchJobFsm::step(&s4, &GangBatchJobEvent::RankDied { rank: 1 })
            .expect("rank 1 died mid-ckpt");
        assert_eq!(crash_mid_ckpt.state.phase, BatchJobPhase::Queued);
        assert_eq!(crash_mid_ckpt.state.held_gpus, 0);
        assert!(crash_mid_ckpt.state.staged_shards.is_empty());
        assert!(crash_mid_ckpt.state.committed_manifest.is_none());
        assert_eq!(
            crash_mid_ckpt.effects,
            vec![
                GangBatchJobEffect::TeardownAllRanks {
                    ranks: vec![0],
                    requeue_for_retry: true
                },
                GangBatchJobEffect::ReleaseAllComputeSlots {
                    nodes: nodes_a.clone()
                }
            ]
        );
        // Second failure exceeds max_retries (= 1) -> terminal Failed + MarkJobTerminal.
        let retry_sched = GangBatchJobFsm::step(
            &crash_mid_ckpt.state,
            &GangBatchJobEvent::ScheduleAtomic {
                assigned_nodes: nodes_a.clone(),
            },
        )
        .expect("re-schedule")
        .state;
        let retry_run = GangBatchJobFsm::step(&retry_sched, &GangBatchJobEvent::AllRanksStarted)
            .expect("re-start")
            .state;
        let exhausted = GangBatchJobFsm::step(&retry_run, &GangBatchJobEvent::RankDied { rank: 0 })
            .expect("exhaust retries");
        assert_eq!(exhausted.state.phase, BatchJobPhase::Failed);
        assert_eq!(exhausted.state.held_gpus, 0);
        assert_eq!(
            exhausted.effects,
            vec![
                GangBatchJobEffect::TeardownAllRanks {
                    ranks: vec![1],
                    requeue_for_retry: false
                },
                GangBatchJobEffect::ReleaseAllComputeSlots {
                    nodes: nodes_a.clone()
                },
                GangBatchJobEffect::MarkJobTerminal {
                    phase: BatchJobPhase::Failed
                }
            ]
        );

        // Cancel from Queued emits only MarkJobTerminal; Cancel from Running emits Teardown + Release + Terminal.
        let cancel_q =
            GangBatchJobFsm::step(&initial, &GangBatchJobEvent::Cancel).expect("cancel q");
        assert_eq!(
            cancel_q.effects,
            vec![GangBatchJobEffect::MarkJobTerminal {
                phase: BatchJobPhase::Cancelled
            }]
        );
        let cancel_r = GangBatchJobFsm::step(&s2, &GangBatchJobEvent::Cancel).expect("cancel r");
        assert_eq!(cancel_r.state.phase, BatchJobPhase::Cancelled);
        assert_eq!(cancel_r.state.held_gpus, 0);
        assert_eq!(
            cancel_r.effects,
            vec![
                GangBatchJobEffect::TeardownAllRanks {
                    ranks: vec![0, 1],
                    requeue_for_retry: false
                },
                GangBatchJobEffect::ReleaseAllComputeSlots {
                    nodes: nodes_a.clone()
                },
                GangBatchJobEffect::MarkJobTerminal {
                    phase: BatchJobPhase::Cancelled
                }
            ]
        );

        // Individual StageRankShard validation failures (bad digest, zero size, blank uri).
        let mut bad_digest_shard = mk_shard(1, 'b');
        bad_digest_shard.digest_sha256 = "not-hex".to_owned();
        assert!(matches!(
            GangBatchJobFsm::step(
                &s4,
                &GangBatchJobEvent::StageRankShard {
                    shard: bad_digest_shard
                }
            ),
            Err(GangBatchJobError::ManifestRejected(
                ManifestBarrierError::InvalidShard { rank: 1, .. }
            ))
        ));
        let mut zero_size_shard = mk_shard(1, 'b');
        zero_size_shard.size_bytes = 0;
        assert!(matches!(
            GangBatchJobFsm::step(
                &s4,
                &GangBatchJobEvent::StageRankShard {
                    shard: zero_size_shard
                }
            ),
            Err(GangBatchJobError::ManifestRejected(
                ManifestBarrierError::InvalidShard { rank: 1, .. }
            ))
        ));
        let mut blank_uri_shard = mk_shard(1, 'b');
        blank_uri_shard.uri = "   ".to_owned();
        assert!(matches!(
            GangBatchJobFsm::step(
                &s4,
                &GangBatchJobEvent::StageRankShard {
                    shard: blank_uri_shard
                }
            ),
            Err(GangBatchJobError::ManifestRejected(
                ManifestBarrierError::InvalidShard { rank: 1, .. }
            ))
        ));

        // Complete both shards and commit step_1.manifest.json (stale epoch rejected first).
        let s5 = GangBatchJobFsm::step(
            &s4,
            &GangBatchJobEvent::StageRankShard {
                shard: mk_shard(1, 'b'),
            },
        )
        .expect("stage 1")
        .state;
        assert_eq!(
            GangBatchJobFsm::step(
                &s5,
                &GangBatchJobEvent::CommitManifestAndSuspend {
                    job_id: "job-1".to_owned(),
                    next_step: 1,
                    storage_tier: CheckpointStorageTier::Tier2WriteBackNvme,
                    committed_unix_ms: 5_000,
                    expected_epoch: 2,
                }
            ),
            Err(GangBatchJobError::StaleEpoch {
                expected: 2,
                current: 1
            })
        );
        let s6_out = GangBatchJobFsm::step(
            &s5,
            &GangBatchJobEvent::CommitManifestAndSuspend {
                job_id: "job-1".to_owned(),
                next_step: 1,
                storage_tier: CheckpointStorageTier::Tier2WriteBackNvme,
                committed_unix_ms: 5_000,
                expected_epoch: 1,
            },
        )
        .expect("commit step 1");
        assert_eq!(s6_out.effects.len(), 2);
        let s6 = s6_out.state;
        assert_eq!(s6.phase, BatchJobPhase::Suspended);
        assert_eq!(s6.held_gpus, 0);
        assert_eq!(s6.committed_manifest.as_ref().map(|m| m.step), Some(1));

        // Stale epoch, missing manifest, and invalid nodes rejected on Hydrate.
        assert_eq!(
            GangBatchJobFsm::step(
                &s6,
                &GangBatchJobEvent::BeginHydrate {
                    assigned_nodes: nodes_b.clone(),
                    expected_epoch: 99,
                }
            ),
            Err(GangBatchJobError::StaleEpoch {
                expected: 99,
                current: 1
            })
        );
        let mut synthetic_no_manifest = s6.clone();
        synthetic_no_manifest.committed_manifest = None;
        assert_eq!(
            GangBatchJobFsm::step(
                &synthetic_no_manifest,
                &GangBatchJobEvent::BeginHydrate {
                    assigned_nodes: nodes_b.clone(),
                    expected_epoch: 1,
                }
            ),
            Err(GangBatchJobError::MissingCommittedManifest)
        );
        assert_eq!(
            GangBatchJobFsm::step(
                &s6,
                &GangBatchJobEvent::BeginHydrate {
                    assigned_nodes: BTreeMap::new(),
                    expected_epoch: 1,
                }
            ),
            Err(GangBatchJobError::InvalidNodeAssignment)
        );
        let s7_out = GangBatchJobFsm::step(
            &s6,
            &GangBatchJobEvent::BeginHydrate {
                assigned_nodes: nodes_b.clone(),
                expected_epoch: 1,
            },
        )
        .expect("begin hydrate");
        assert_eq!(
            s7_out.effects,
            vec![GangBatchJobEffect::StartWholeGangHydrate {
                nodes: nodes_b.clone(),
                manifest_step: 1,
                epoch: 1
            }]
        );
        let s7 = s7_out.state;
        // AbortHydrate checks stale epoch and rolls back cleanly to Suspended.
        assert_eq!(
            GangBatchJobFsm::step(&s7, &GangBatchJobEvent::AbortHydrate { expected_epoch: 7 }),
            Err(GangBatchJobError::StaleEpoch {
                expected: 7,
                current: 1
            })
        );
        let abort_hyd =
            GangBatchJobFsm::step(&s7, &GangBatchJobEvent::AbortHydrate { expected_epoch: 1 })
                .expect("abort hydrate");
        assert_eq!(abort_hyd.state.phase, BatchJobPhase::Suspended);
        assert_eq!(abort_hyd.state.held_gpus, 0);
        assert_eq!(
            abort_hyd.effects,
            vec![GangBatchJobEffect::ReleaseAllComputeSlots { nodes: nodes_b }]
        );
        assert_eq!(
            GangBatchJobFsm::step(
                &s7,
                &GangBatchJobEvent::CompleteHydrate { expected_epoch: 7 }
            ),
            Err(GangBatchJobError::StaleEpoch {
                expected: 7,
                current: 1
            })
        );
        let s8 = GangBatchJobFsm::step(
            &s7,
            &GangBatchJobEvent::CompleteHydrate { expected_epoch: 1 },
        )
        .expect("complete hydrate")
        .state;
        assert_eq!(s8.phase, BatchJobPhase::Running);
        assert_eq!(s8.epoch, 2);

        // Rank death when committed_manifest exists returns to Suspended (for retry from step 1)
        // until retries exhaust -> terminal Failed.
        let s_retry = GangBatchJobFsm::step(&s8, &GangBatchJobEvent::RankDied { rank: 0 })
            .expect("coupled teardown retry")
            .state;
        assert_eq!(s_retry.phase, BatchJobPhase::Suspended);
        assert_eq!(s_retry.held_gpus, 0);
        assert!(s_retry.live_ranks.is_empty());
        assert_eq!(s_retry.committed_manifest.as_ref().map(|m| m.step), Some(1));

        let s_done = GangBatchJobFsm::step(&s8, &GangBatchJobEvent::AllRanksSucceeded)
            .expect("succeed")
            .state;
        assert_eq!(s_done.phase, BatchJobPhase::Succeeded);
        assert_eq!(s_done.held_gpus, 0);
        assert_eq!(
            GangBatchJobFsm::step(&s_done, &GangBatchJobEvent::Cancel),
            Err(GangBatchJobError::InvalidPhase {
                phase: BatchJobPhase::Succeeded
            })
        );

        // Duplicate / invalid node assignment rejected.
        let mut dup_nodes = BTreeMap::new();
        dup_nodes.insert(0, "n0".to_owned());
        dup_nodes.insert(1, "n0".to_owned());
        assert_eq!(
            GangBatchJobFsm::step(
                &initial,
                &GangBatchJobEvent::ScheduleAtomic {
                    assigned_nodes: dup_nodes
                }
            ),
            Err(GangBatchJobError::InvalidNodeAssignment)
        );
        // Out-of-bounds rank death / shard rejected.
        assert_eq!(
            GangBatchJobFsm::step(&s2, &GangBatchJobEvent::RankDied { rank: 2 }),
            Err(GangBatchJobError::RankOutOfBounds { rank: 2 })
        );
        assert_eq!(
            GangBatchJobFsm::step(
                &s3,
                &GangBatchJobEvent::StageRankShard {
                    shard: mk_shard(2, 'c')
                }
            ),
            Err(GangBatchJobError::RankOutOfBounds { rank: 2 })
        );
        assert!(matches!(
            GangBatchJobFsm::step(
                &s3,
                &GangBatchJobEvent::StageRankShard {
                    shard: RankCheckpointShard {
                        rank: 0,
                        digest_sha256: "bad".to_owned(),
                        size_bytes: 1,
                        uri: "tier2://x".to_owned(),
                    }
                }
            ),
            Err(GangBatchJobError::ManifestRejected(_))
        ));

        // Negative anti-vacuity checks: intentionally corrupt state must be caught by check_invariants!
        let mut leaked_gpu = initial.clone();
        leaked_gpu.held_gpus = 4;
        assert!(GangBatchJobFsm::check_invariants(&leaked_gpu).is_err());

        let mut leaked_node = initial.clone();
        leaked_node.reserved_nodes.insert(0, "n0".to_owned());
        assert!(GangBatchJobFsm::check_invariants(&leaked_node).is_err());

        let mut orphan_worker = s2.clone();
        orphan_worker.live_ranks.remove(&0);
        assert!(GangBatchJobFsm::check_invariants(&orphan_worker).is_err());

        let mut orphan_in_queued = initial.clone();
        orphan_in_queued.live_ranks.insert(1);
        assert!(GangBatchJobFsm::check_invariants(&orphan_in_queued).is_err());

        let mut dangling_shard = s2;
        dangling_shard.staged_shards.insert(0, mk_shard(0, 'a'));
        assert!(GangBatchJobFsm::check_invariants(&dangling_shard).is_err());

        let mut suspended_no_manifest = s6.clone();
        suspended_no_manifest.committed_manifest = None;
        assert!(GangBatchJobFsm::check_invariants(&suspended_no_manifest).is_err());

        let mut corrupt_step_manifest = s6.clone();
        corrupt_step_manifest
            .committed_manifest
            .as_mut()
            .expect("m")
            .step = 0;
        assert!(GangBatchJobFsm::check_invariants(&corrupt_step_manifest).is_err());

        let mut corrupt_ws_manifest = s6.clone();
        corrupt_ws_manifest
            .committed_manifest
            .as_mut()
            .expect("m")
            .world_size = 9;
        assert!(GangBatchJobFsm::check_invariants(&corrupt_ws_manifest).is_err());

        let mut corrupt_shards_manifest = s6;
        corrupt_shards_manifest
            .committed_manifest
            .as_mut()
            .expect("m")
            .shards
            .remove(&1);
        assert!(GangBatchJobFsm::check_invariants(&corrupt_shards_manifest).is_err());

        let mut bad_sched_nodes = s1;
        bad_sched_nodes.reserved_nodes.insert(0, " ".to_owned());
        assert!(GangBatchJobFsm::check_invariants(&bad_sched_nodes).is_err());

        let mut zero_ws = initial.clone();
        zero_ws.world_size = 0;
        assert!(GangBatchJobFsm::check_invariants(&zero_ws).is_err());

        let mut zero_epoch = initial;
        zero_epoch.epoch = 0;
        assert!(GangBatchJobFsm::check_invariants(&zero_epoch).is_err());
    }
}
