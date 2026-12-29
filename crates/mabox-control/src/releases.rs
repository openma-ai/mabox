//! Native release manifests, progressive multi-plane rollouts, Golden Snapshot
//! ABI re-bake gates, and cohort-scoped SLO auto-rollback engine (ADR-012).

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::{
    ControlError, ControlState, NodeLifecycleState, OperationKind, OperationPhase, TemplateStatus,
    normalize_pool_id,
};

/// Default canary-to-fleet wave percentages (`Canary -> 25% -> 50% -> 100%`).
pub const DEFAULT_WAVE_PERCENTS: &[u8] = &[25, 50, 100];

/// Immutable artifact URL + SHA-256 digest pair verified fail-closed before
/// staging or executing any worker binary or microVM asset.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct VerifiedArtifactRef {
    pub url: String,
    pub sha256: String,
}

impl VerifiedArtifactRef {
    fn validate(&self, field: &str) -> Result<(), ControlError> {
        if self.url.trim().is_empty() && self.sha256.trim().is_empty() {
            return Ok(());
        }
        if self.url.trim().is_empty() {
            return Err(ControlError::InvalidSpec(format!(
                "release artifact {field}.url must not be empty when sha256 is set"
            )));
        }
        let hex = self.sha256.trim();
        if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ControlError::InvalidSpec(format!(
                "release artifact {field}.sha256 must be 64 hex characters"
            )));
        }
        Ok(())
    }
}

/// Content-addressed worker binaries & VMM assets belonging to a release.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ReleaseArtifacts {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_agent: Option<VerifiedArtifactRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vm_shim: Option<VerifiedArtifactRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firecracker: Option<VerifiedArtifactRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vmlinux: Option<VerifiedArtifactRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_agent: Option<VerifiedArtifactRef>,
}

/// Immutable container / VM image digest references for Cloud Run, GCE, and K8s.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ReleaseImages {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_server: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge_proxy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gce_worker_image: Option<String>,
}

/// Snapshot & hypervisor compatibility specification carried on a release.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ReleaseCompatSpec {
    #[serde(default)]
    pub compat_class_id: String,
    #[serde(default)]
    pub arch: String,
    #[serde(default)]
    pub hypervisor: String,
    #[serde(default)]
    pub hypervisor_version: String,
    #[serde(default)]
    pub snapshot_abi_version: String,
    #[serde(default)]
    pub cpu_template: String,
    #[serde(default)]
    pub kernel_digest: String,
    #[serde(default = "default_guest_protocol_version")]
    pub guest_protocol_version: u16,
}

const fn default_guest_protocol_version() -> u16 {
    1
}

const fn default_min_protocol() -> u16 {
    1
}

const fn default_max_protocol() -> u16 {
    2
}

/// Immutable, content-addressed release bundle registered with `mabox-control`
/// before starting any rollout (`POST /v1/releases`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ReleaseManifest {
    pub release_id: String,
    #[serde(default)]
    pub created_unix_ms: u64,
    #[serde(default)]
    pub git_sha: String,
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default = "default_min_protocol")]
    pub min_protocol_version: u16,
    #[serde(default = "default_max_protocol")]
    pub max_protocol_version: u16,
    #[serde(default)]
    pub artifacts: ReleaseArtifacts,
    #[serde(default)]
    pub images: ReleaseImages,
    #[serde(default)]
    pub runtime_compat: ReleaseCompatSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

const fn default_schema_version() -> u32 {
    crate::migrations::CURRENT_SCHEMA_VERSION
}

impl ReleaseManifest {
    /// Validates structural and cryptographic invariants of this manifest.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] when required identifiers,
    /// protocol ranges, or artifact SHA-256 digests are invalid.
    pub fn validate(&self) -> Result<(), ControlError> {
        let id = self.release_id.trim();
        if id.is_empty() || id.len() > 128 {
            return Err(ControlError::InvalidSpec(
                "release_id must be 1..=128 characters".to_owned(),
            ));
        }
        if !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(ControlError::InvalidSpec(
                "release_id may only contain ASCII letters, digits, '-', '_', '.'".to_owned(),
            ));
        }
        if self.min_protocol_version == 0 || self.min_protocol_version > self.max_protocol_version {
            return Err(ControlError::InvalidSpec(format!(
                "invalid protocol range [{}..={}]",
                self.min_protocol_version, self.max_protocol_version
            )));
        }
        if let Some(a) = &self.artifacts.node_agent {
            a.validate("node_agent")?;
        }
        if let Some(a) = &self.artifacts.vm_shim {
            a.validate("vm_shim")?;
        }
        if let Some(a) = &self.artifacts.firecracker {
            a.validate("firecracker")?;
        }
        if let Some(a) = &self.artifacts.vmlinux {
            a.validate("vmlinux")?;
        }
        if let Some(a) = &self.artifacts.guest_agent {
            a.validate("guest_agent")?;
        }
        Ok(())
    }

    /// Returns `true` when upgrading from `previous` to `self` changes only
    /// `mabox-node-agent` (leaving `firecracker`, `vmlinux`, `mabox-vm-shim`
    /// SHA-256 digests, `cpu_template`, `gce_worker_image`, and `compat_class_id`
    /// identical), enabling Track A zero-pause reattach even when artifacts are
    /// mirrored under release-prefixed URLs.
    #[must_use]
    pub fn can_hot_reattach_from(&self, previous: &Self) -> bool {
        fn same_digest(a: Option<&VerifiedArtifactRef>, b: Option<&VerifiedArtifactRef>) -> bool {
            a.map(|r| r.sha256.as_str()) == b.map(|r| r.sha256.as_str())
        }
        self.runtime_compat.compat_class_id == previous.runtime_compat.compat_class_id
            && self.runtime_compat.cpu_template == previous.runtime_compat.cpu_template
            && same_digest(
                self.artifacts.firecracker.as_ref(),
                previous.artifacts.firecracker.as_ref(),
            )
            && same_digest(
                self.artifacts.vmlinux.as_ref(),
                previous.artifacts.vmlinux.as_ref(),
            )
            && same_digest(
                self.artifacts.vm_shim.as_ref(),
                previous.artifacts.vm_shim.as_ref(),
            )
            && self.images.gce_worker_image == previous.images.gce_worker_image
    }
}

/// Worker upgrade strategy chosen for a rollout.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RolloutStrategy {
    /// Automatically selects `InPlaceReattach` (Track A) when only
    /// `mabox-node-agent` changed and workers advertise `reattach_capable`,
    /// otherwise selects `SurgeAndDrain` (Track B).
    #[default]
    Auto,
    /// Track A: zero-pause `mabox-vm-shim` UDS reattach + Side-by-Side stream drain.
    InPlaceReattach,
    /// Track B: immutable surge capacity -> cordon -> coordinated drain -> retire.
    SurgeAndDrain,
}

impl RolloutStrategy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::InPlaceReattach => "in_place_reattach",
            Self::SurgeAndDrain => "surge_and_drain",
        }
    }
}

/// Strict multi-plane dependency DAG phase of a rollout (ADR-012 Section 5.2).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RolloutPhase {
    /// Additive Expand DDL applied & verified.
    #[default]
    SchemaExpand,
    /// `mabox-control-server` rolling / traffic-split cutover.
    ControlPlane,
    /// Active-Active `mabox-edge-proxy` rolling drain cutover.
    EdgePlane,
    /// Canary `v_new` worker cohort + Golden Snapshot re-bake gate + smoke.
    CanaryWorker,
    /// Progressive worker fleet waves (`25% -> 50% -> 100%`).
    WorkerWaves,
    /// Finalized pool active release pointer.
    Finalize,
}

impl RolloutPhase {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SchemaExpand => "schema_expand",
            Self::ControlPlane => "control_plane",
            Self::EdgePlane => "edge_plane",
            Self::CanaryWorker => "canary_worker",
            Self::WorkerWaves => "worker_waves",
            Self::Finalize => "finalize",
        }
    }

    /// Returns the next phase in the strict multi-plane rollout DAG.
    #[must_use]
    pub const fn next(self) -> Option<Self> {
        match self {
            Self::SchemaExpand => Some(Self::ControlPlane),
            Self::ControlPlane => Some(Self::EdgePlane),
            Self::EdgePlane => Some(Self::CanaryWorker),
            Self::CanaryWorker => Some(Self::WorkerWaves),
            Self::WorkerWaves => Some(Self::Finalize),
            Self::Finalize => None,
        }
    }
}

/// Lifecycle status of a [`RolloutRecord`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RolloutStatus {
    #[default]
    Running,
    Paused,
    Succeeded,
    RollingBack,
    RolledBack,
    Failed,
}

impl RolloutStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Paused => "paused",
            Self::Succeeded => "succeeded",
            Self::RollingBack => "rolling_back",
            Self::RolledBack => "rolled_back",
            Self::Failed => "failed",
        }
    }

    #[must_use]
    pub const fn as_fsm_status(self) -> mabox_core::fsm::rollout::RolloutLifecycleStatus {
        match self {
            Self::Running => mabox_core::fsm::rollout::RolloutLifecycleStatus::InProgress,
            Self::Paused => mabox_core::fsm::rollout::RolloutLifecycleStatus::Paused,
            Self::Succeeded => mabox_core::fsm::rollout::RolloutLifecycleStatus::Succeeded,
            Self::RollingBack => mabox_core::fsm::rollout::RolloutLifecycleStatus::RollingBack,
            Self::RolledBack => mabox_core::fsm::rollout::RolloutLifecycleStatus::RolledBack,
            Self::Failed => mabox_core::fsm::rollout::RolloutLifecycleStatus::Failed,
        }
    }

    #[must_use]
    pub const fn is_terminal(self) -> bool {
        !self.as_fsm_status().is_active()
    }
}

/// One progressive worker fleet wave inside a rollout.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RolloutWave {
    pub name: String,
    pub target_percent: u8,
    #[serde(default)]
    pub min_nodes: usize,
    #[serde(default = "default_bake_window_secs")]
    pub bake_window_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_unix_ms: Option<u64>,
}

const fn default_bake_window_secs() -> u64 {
    60
}

/// Cohort-scoped SLO guardrail thresholds enforced before every wave promotion.
///
/// Error rates are expressed in integer basis points (`1 bps = 0.01%`, so
/// `50 bps = 0.50%` and `10_000 bps = 100.00%`) for exact deterministic gates.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SloGuardrails {
    /// Maximum tolerated `Start` / `Restore` operation failure rate in basis
    /// points on `v_new` (default `50` = `0.50%`).
    #[serde(default = "default_max_start_error_bps")]
    pub max_start_restore_error_bps: u32,
    /// Minimum operation sample size before percentage-based error gates trip.
    #[serde(default = "default_min_sample_ops")]
    pub min_sample_ops: u64,
    /// Maximum tolerated unexpected worker restart / fail-closed events on `v_new`.
    #[serde(default)]
    pub max_unexpected_restarts: u64,
    /// Require every `Ready` `bake_snapshot=true` template in the pool to have a
    /// Golden Snapshot baked for `target_release.runtime_compat.compat_class_id`
    /// before exiting `CanaryWorker`.
    #[serde(default = "default_true")]
    pub require_golden_rebake: bool,
}

const fn default_max_start_error_bps() -> u32 {
    50
}

const fn default_min_sample_ops() -> u64 {
    20
}

const fn default_true() -> bool {
    true
}

impl Default for SloGuardrails {
    fn default() -> Self {
        Self {
            max_start_restore_error_bps: default_max_start_error_bps(),
            min_sample_ops: default_min_sample_ops(),
            max_unexpected_restarts: 0,
            require_golden_rebake: true,
        }
    }
}

/// Real-time cohort-scoped SLI evaluation computed directly from durable
/// control-plane state (`nodes`, `operations`, `audit_events`, `templates`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SloEvaluationReport {
    pub evaluated_unix_ms: u64,
    pub v_new_node_count: usize,
    pub v_old_node_count: usize,
    pub v_new_ops_total: u64,
    pub v_new_ops_failed: u64,
    /// Failure rate in basis points (`0..=10_000`; `50` = `0.50%`).
    pub v_new_error_rate_bps: u32,
    pub v_new_unexpected_restarts: u64,
    pub pending_golden_rebakes: usize,
    pub failed_golden_rebakes: usize,
    pub healthy: bool,
    pub should_rollback: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub breaches: Vec<String>,
}

/// Durable rollout record persisted in `mabox_rollouts` across all 4 repository backends.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RolloutRecord {
    pub rollout_id: String,
    pub pool: String,
    pub from_release_id: String,
    pub target_release_id: String,
    pub requested_strategy: RolloutStrategy,
    pub effective_strategy: RolloutStrategy,
    pub phase: RolloutPhase,
    pub status: RolloutStatus,
    pub waves: Vec<RolloutWave>,
    pub current_wave_index: usize,
    #[serde(default)]
    pub slo_guardrails: SloGuardrails,
    #[serde(default = "default_true")]
    pub auto_promote: bool,
    #[serde(default = "default_true")]
    pub auto_rollback: bool,
    #[serde(default = "default_max_surge")]
    pub max_surge: usize,
    #[serde(default = "default_drain_deadline_ms")]
    pub drain_deadline_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_slo_report: Option<SloEvaluationReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback_reason: Option<String>,
    pub created_unix_ms: u64,
    pub updated_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_unix_ms: Option<u64>,
}

const fn default_max_surge() -> usize {
    1
}

const fn default_drain_deadline_ms() -> u64 {
    300_000
}

impl RolloutRecord {
    /// Builds the default wave schedule (`25% -> 50% -> 100%`) when caller does
    /// not provide custom waves.
    #[must_use]
    pub fn default_waves(bake_window_secs: u64) -> Vec<RolloutWave> {
        DEFAULT_WAVE_PERCENTS
            .iter()
            .enumerate()
            .map(|(idx, pct)| RolloutWave {
                name: format!("wave-{}-{pct}pct", idx + 1),
                target_percent: *pct,
                min_nodes: 1,
                bake_window_secs,
                started_unix_ms: None,
                completed_unix_ms: None,
            })
            .collect()
    }
}

/// Resolves the effective worker rollout strategy (`Track A` vs `Track B`).
#[must_use]
pub fn resolve_effective_strategy(
    requested: RolloutStrategy,
    from_manifest: Option<&ReleaseManifest>,
    target_manifest: &ReleaseManifest,
    state: &ControlState,
    pool: &str,
) -> RolloutStrategy {
    match requested {
        RolloutStrategy::InPlaceReattach => RolloutStrategy::InPlaceReattach,
        RolloutStrategy::SurgeAndDrain => RolloutStrategy::SurgeAndDrain,
        RolloutStrategy::Auto => {
            let norm_pool = normalize_pool_id(pool);
            let pool_nodes: Vec<_> = state
                .node_capacities()
                .into_iter()
                .filter(|n| n.pool == norm_pool)
                .collect();
            let all_reattach_capable =
                !pool_nodes.is_empty() && pool_nodes.iter().all(|n| n.reattach_capable);
            if all_reattach_capable
                && from_manifest.is_some_and(|prev| target_manifest.can_hot_reattach_from(prev))
            {
                RolloutStrategy::InPlaceReattach
            } else {
                RolloutStrategy::SurgeAndDrain
            }
        }
    }
}

/// Evaluates cohort-scoped SLIs for `v_new` against `rollout.slo_guardrails`
/// directly from durable `ControlState` (`nodes`, `operations`, `audit_events`,
/// `templates`).
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn evaluate_rollout_slo(
    state: &ControlState,
    rollout: &RolloutRecord,
    target_release: Option<&ReleaseManifest>,
    now_unix_ms: u64,
) -> SloEvaluationReport {
    let norm_pool = normalize_pool_id(&rollout.pool);
    let mut v_new_nodes = HashSet::new();
    let mut v_old_node_count = 0_usize;

    for node in state.node_capacities() {
        if node.pool != norm_pool || node.lifecycle_state == NodeLifecycleState::Retired {
            continue;
        }
        if node.release_id == rollout.target_release_id {
            v_new_nodes.insert(node.id);
        } else {
            v_old_node_count += 1;
        }
    }

    // Identify sandboxes currently on OR recently assigned/executed on v_new nodes
    // so failed Start/Restore operations are attributed accurately even if a
    // failed sandbox subsequently cleared assigned_node.
    let mut v_new_sandboxes = HashSet::new();
    for sb in &state.sandboxes {
        if sb
            .assigned_node
            .as_deref()
            .is_some_and(|n| v_new_nodes.contains(n))
        {
            v_new_sandboxes.insert((sb.tenant.as_str(), sb.sandbox.as_str()));
        }
    }
    for event in &state.audit_events {
        if event.at_unix_ms < rollout.created_unix_ms {
            continue;
        }
        let actor_is_v_new = v_new_nodes.contains(event.actor.as_str());
        let detail_node_is_v_new = event
            .details
            .get("node_id")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|n| v_new_nodes.contains(n));
        if actor_is_v_new || detail_node_is_v_new {
            v_new_sandboxes.insert((event.tenant.as_str(), event.sandbox.as_str()));
        }
    }

    let mut op_latest_at: HashMap<&str, u64> = HashMap::new();
    for event in &state.audit_events {
        if let Some(op_id) = event.operation_id.as_deref() {
            op_latest_at
                .entry(op_id)
                .and_modify(|ts| *ts = (*ts).max(event.at_unix_ms))
                .or_insert(event.at_unix_ms);
        }
    }

    let mut v_new_ops_total = 0_u64;
    let mut v_new_ops_failed = 0_u64;
    for op in &state.operations {
        if !matches!(
            op.kind,
            OperationKind::Start | OperationKind::Resume | OperationKind::Restore
        ) {
            continue;
        }
        if !matches!(op.phase, OperationPhase::Succeeded | OperationPhase::Failed) {
            continue;
        }
        // Exclude historical operations that completed before this rollout started using
        // persisted `terminal_at_unix_ms` (works with `external_audit_sink`) or audit fallback.
        let op_at = op
            .terminal_at_unix_ms
            .or_else(|| op_latest_at.get(op.id.as_str()).copied());
        if let Some(op_at) = op_at
            && op_at < rollout.created_unix_ms
        {
            continue;
        }
        let on_v_new = op
            .node_id
            .as_deref()
            .is_some_and(|n| v_new_nodes.contains(n))
            || v_new_sandboxes.contains(&(op.tenant.as_str(), op.sandbox.as_str()));
        if !on_v_new {
            continue;
        }
        v_new_ops_total = v_new_ops_total.saturating_add(1);
        if op.phase == OperationPhase::Failed {
            v_new_ops_failed = v_new_ops_failed.saturating_add(1);
        }
    }

    // Count unexpected v_new restarts / fail-closed reattach events since rollout started,
    // combining persisted node counters (independent of in-memory `audit_events` when
    // `external_audit_sink` is active) with any audit records without double-counting.
    let mut audit_restarts_by_node: HashMap<&str, u64> = HashMap::new();
    for event in &state.audit_events {
        if event.at_unix_ms < rollout.created_unix_ms {
            continue;
        }
        if event.action == "node.reattach_reconciled"
            && v_new_nodes.contains(event.sandbox.as_str())
        {
            let failed_closed = event
                .details
                .get("failed_closed_count")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            let entry = audit_restarts_by_node
                .entry(event.sandbox.as_str())
                .or_insert(0);
            *entry = entry.saturating_add(failed_closed);
        } else if event.action == "node.restarted" && v_new_nodes.contains(event.sandbox.as_str()) {
            let entry = audit_restarts_by_node
                .entry(event.sandbox.as_str())
                .or_insert(0);
            *entry = entry.saturating_add(1);
        }
    }
    let mut persisted_restarts_by_node: HashMap<&str, u64> = HashMap::new();
    for node in &state.nodes {
        if v_new_nodes.contains(node.id.as_str())
            && node
                .last_unexpected_restart_unix_ms
                .is_some_and(|ts| ts >= rollout.created_unix_ms)
        {
            persisted_restarts_by_node.insert(node.id.as_str(), node.unexpected_restart_count);
        }
    }
    let mut v_new_unexpected_restarts = 0_u64;
    for node_id in &v_new_nodes {
        let audit_n = audit_restarts_by_node
            .get(node_id.as_str())
            .copied()
            .unwrap_or(0);
        let persisted_n = persisted_restarts_by_node
            .get(node_id.as_str())
            .copied()
            .unwrap_or(0);
        v_new_unexpected_restarts =
            v_new_unexpected_restarts.saturating_add(audit_n.max(persisted_n));
    }

    // Check Golden Snapshot re-bake gate if target release introduces a compat class.
    let mut pending_golden_rebakes = 0_usize;
    let mut failed_golden_rebakes = 0_usize;
    let target_compat = target_release
        .map(|m| m.runtime_compat.compat_class_id.as_str())
        .filter(|s| !s.is_empty());
    if rollout.slo_guardrails.require_golden_rebake
        && let Some(compat_id) = target_compat
    {
        for tpl in &state.templates {
            if tpl.pool() != norm_pool || !tpl.spec.bake_snapshot {
                continue;
            }
            match tpl.status {
                TemplateStatus::Ready | TemplateStatus::Pending | TemplateStatus::Building => {
                    if !tpl.golden_snapshots_by_compat.contains_key(compat_id) {
                        pending_golden_rebakes += 1;
                    }
                }
                TemplateStatus::Failed => {
                    failed_golden_rebakes += 1;
                }
                TemplateStatus::Deleting => {}
            }
        }
    }

    let v_new_error_rate_bps = if v_new_ops_total == 0 {
        0
    } else {
        let bps = v_new_ops_failed
            .saturating_mul(10_000)
            .checked_div(v_new_ops_total)
            .unwrap_or(0);
        u32::try_from(bps).unwrap_or(10_000)
    };

    let mut breaches = Vec::new();
    let mut should_rollback = false;

    if v_new_ops_total >= rollout.slo_guardrails.min_sample_ops
        && v_new_error_rate_bps > rollout.slo_guardrails.max_start_restore_error_bps
    {
        breaches.push(format!(
            "v_new Start/Restore error rate {v_new_error_rate_bps} bps ({v_new_ops_failed}/{v_new_ops_total}) exceeded guardrail {} bps",
            rollout.slo_guardrails.max_start_restore_error_bps
        ));
        should_rollback = true;
    }

    if v_new_unexpected_restarts > rollout.slo_guardrails.max_unexpected_restarts {
        breaches.push(format!(
            "v_new unexpected restarts ({v_new_unexpected_restarts}) exceeded guardrail {}",
            rollout.slo_guardrails.max_unexpected_restarts
        ));
        should_rollback = true;
    }

    if failed_golden_rebakes > 0 {
        breaches.push(format!(
            "{failed_golden_rebakes} template Golden Snapshot re-bake(s) failed"
        ));
    }
    if pending_golden_rebakes > 0 && rollout.phase == RolloutPhase::CanaryWorker {
        breaches.push(format!(
            "{pending_golden_rebakes} Ready template(s) still awaiting Golden Snapshot re-bake for compat class {}",
            target_compat.unwrap_or("-")
        ));
    }

    SloEvaluationReport {
        evaluated_unix_ms: now_unix_ms,
        v_new_node_count: v_new_nodes.len(),
        v_old_node_count,
        v_new_ops_total,
        v_new_ops_failed,
        v_new_error_rate_bps,
        v_new_unexpected_restarts,
        pending_golden_rebakes,
        failed_golden_rebakes,
        healthy: breaches.is_empty(),
        should_rollback,
        breaches,
    }
}

/// Selects the deterministic subset of `v_old` nodes in `pool` that should be
/// cordoned & drained for the given target wave percentage.
#[must_use]
pub fn select_wave_drain_nodes(
    state: &ControlState,
    rollout: &RolloutRecord,
    target_percent: u8,
) -> Vec<String> {
    let norm_pool = normalize_pool_id(&rollout.pool);
    let mut old_active: Vec<String> = Vec::new();
    let mut already_draining_or_drained: usize = 0;
    for n in state.node_capacities() {
        if n.pool != norm_pool
            || n.release_id == rollout.target_release_id
            || n.lifecycle_state == NodeLifecycleState::Retired
        {
            continue;
        }
        match n.lifecycle_state {
            NodeLifecycleState::Active | NodeLifecycleState::Cordoned => {
                old_active.push(n.id);
            }
            NodeLifecycleState::Draining | NodeLifecycleState::Drained => {
                already_draining_or_drained += 1;
            }
            NodeLifecycleState::Retired => {}
        }
    }
    old_active.sort();
    if old_active.is_empty() || target_percent == 0 {
        return Vec::new();
    }
    if target_percent >= 100 {
        return old_active;
    }
    let total_v_old = old_active.len().saturating_add(already_draining_or_drained);
    let remaining = mabox_core::fsm::rollout::compute_remaining_wave_drain_budget(
        total_v_old,
        already_draining_or_drained,
        target_percent,
    );
    old_active.truncate(remaining.min(old_active.len()));
    old_active
}

/// Request payload for starting a native multi-plane rollout (`POST /v1/rollouts`).
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct StartRolloutRequest {
    #[serde(default)]
    pub rollout_id: Option<String>,
    #[serde(default)]
    pub pool: String,
    #[serde(default)]
    pub from_release_id: Option<String>,
    pub target_release_id: String,
    #[serde(default)]
    pub strategy: RolloutStrategy,
    #[serde(default)]
    pub waves: Vec<RolloutWave>,
    #[serde(default = "default_bake_window_secs")]
    pub bake_window_secs: u64,
    #[serde(default)]
    pub slo_guardrails: SloGuardrails,
    #[serde(default = "default_true")]
    pub auto_promote: bool,
    #[serde(default = "default_true")]
    pub auto_rollback: bool,
    #[serde(default = "default_max_surge")]
    pub max_surge: usize,
    #[serde(default = "default_drain_deadline_ms")]
    pub drain_deadline_ms: u64,
}

/// Result returned by [`promote_rollout`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RolloutActionOutcome {
    pub rollout: RolloutRecord,
    pub slo: SloEvaluationReport,
    pub auto_rolled_back: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub drained_nodes: Vec<String>,
}

/// Result returned by [`rollback_rollout`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RolloutRollbackOutcome {
    pub rollout: RolloutRecord,
    pub uncordoned_old_nodes: Vec<String>,
    pub cordoned_new_nodes: Vec<String>,
}

/// Creates and persists a new progressive rollout for `req.pool` targeting
/// `req.target_release_id` (ADR-012).
///
/// # Errors
///
/// Returns [`ControlError`] if the target release is missing or another active
/// rollout already owns the pool.
pub async fn start_rollout(
    repo: &dyn crate::ControlRepository,
    req: StartRolloutRequest,
    now_unix_ms: u64,
) -> Result<RolloutRecord, ControlError> {
    let target_manifest = repo
        .get_release(&req.target_release_id)
        .await?
        .ok_or_else(|| {
            ControlError::InvalidSpec(format!(
                "target release {:?} is not registered",
                req.target_release_id
            ))
        })?;
    let state = repo.load_state().await?;
    let norm_pool = normalize_pool_id(&req.pool).to_owned();
    let from_release_id = req.from_release_id.unwrap_or_else(|| {
        state
            .node_capacities()
            .into_iter()
            .find(|n| {
                n.pool == norm_pool
                    && !n.release_id.is_empty()
                    && n.release_id != req.target_release_id
            })
            .map_or_else(String::new, |n| n.release_id)
    });
    let from_manifest = if from_release_id.is_empty() {
        None
    } else {
        repo.get_release(&from_release_id).await?
    };
    let effective_strategy = resolve_effective_strategy(
        req.strategy,
        from_manifest.as_ref(),
        &target_manifest,
        &state,
        &norm_pool,
    );
    let rollout_id = req
        .rollout_id
        .filter(|id| !id.trim().is_empty())
        .unwrap_or_else(|| format!("rollout-{norm_pool}-{now_unix_ms}"));
    let waves = if req.waves.is_empty() {
        RolloutRecord::default_waves(req.bake_window_secs)
    } else {
        req.waves
    };
    let mut record = RolloutRecord {
        rollout_id,
        pool: norm_pool,
        from_release_id,
        target_release_id: req.target_release_id,
        requested_strategy: req.strategy,
        effective_strategy,
        phase: RolloutPhase::SchemaExpand,
        status: RolloutStatus::Running,
        waves,
        current_wave_index: 0,
        slo_guardrails: req.slo_guardrails,
        auto_promote: req.auto_promote,
        auto_rollback: req.auto_rollback,
        max_surge: req.max_surge.max(1),
        drain_deadline_ms: req.drain_deadline_ms.max(1_000),
        last_slo_report: None,
        rollback_reason: None,
        created_unix_ms: now_unix_ms,
        updated_unix_ms: now_unix_ms,
        completed_unix_ms: None,
    };
    let slo = evaluate_rollout_slo(&state, &record, Some(&target_manifest), now_unix_ms);
    record.last_slo_report = Some(slo);
    repo.create_rollout(&record).await
}

/// Evaluates the cohort SLO & Golden Snapshot gates and either advances the
/// rollout to its next phase/wave (cordoning & draining wave `v_old` nodes) or
/// triggers automatic `<10s` rollback on guardrail breach.
///
/// # Errors
///
/// Returns [`ControlError`] if the rollout is missing, paused/terminal, or
/// blocked by a non-rollback gate (such as pending Golden Snapshot re-bake).
#[allow(clippy::too_many_lines)]
pub async fn promote_rollout(
    repo: &dyn crate::ControlRepository,
    rollout_id: &str,
    force: bool,
    now_unix_ms: u64,
) -> Result<RolloutActionOutcome, ControlError> {
    let mut rollout = repo
        .get_rollout(rollout_id)
        .await?
        .ok_or_else(|| ControlError::InvalidSpec(format!("rollout {rollout_id:?} not found")))?;
    if !rollout.status.as_fsm_status().can_promote() {
        if rollout.status.is_terminal() {
            return Err(ControlError::InvalidSpec(format!(
                "rollout {rollout_id:?} is already terminal ({})",
                rollout.status.as_str()
            )));
        }
        if rollout.status == RolloutStatus::Paused {
            return Err(ControlError::InvalidSpec(format!(
                "rollout {rollout_id:?} is paused; resume it before promoting"
            )));
        }
        return Err(ControlError::InvalidSpec(format!(
            "rollout {rollout_id:?} is in state {}; cannot promote",
            rollout.status.as_str()
        )));
    }
    let target_manifest = repo.get_release(&rollout.target_release_id).await?;
    let state = repo.load_state().await?;
    let slo = evaluate_rollout_slo(&state, &rollout, target_manifest.as_ref(), now_unix_ms);

    if !force && slo.should_rollback && rollout.auto_rollback {
        let reason = format!("auto-rollback on SLO breach: {}", slo.breaches.join("; "));
        let rb = rollback_rollout(repo, rollout_id, Some(reason), now_unix_ms).await?;
        let mut rolled = rb.rollout;
        rolled.last_slo_report = Some(slo.clone());
        let saved = repo.update_rollout(&rolled).await?;
        return Ok(RolloutActionOutcome {
            rollout: saved,
            slo,
            auto_rolled_back: true,
            drained_nodes: Vec::new(),
        });
    }

    if !force && !slo.healthy {
        rollout.last_slo_report = Some(slo.clone());
        rollout.updated_unix_ms = now_unix_ms;
        let _ = repo.update_rollout(&rollout).await;
        return Err(ControlError::InvalidSpec(format!(
            "rollout {rollout_id:?} promotion blocked by gate: {}",
            slo.breaches.join("; ")
        )));
    }

    let mut drained_nodes = Vec::new();
    match rollout.phase {
        RolloutPhase::WorkerWaves => {
            if let Some(wave) = rollout.waves.get_mut(rollout.current_wave_index) {
                wave.completed_unix_ms = Some(now_unix_ms);
            }
            if rollout.current_wave_index + 1 < rollout.waves.len() {
                rollout.current_wave_index += 1;
                let target_pct = rollout.waves[rollout.current_wave_index].target_percent;
                rollout.waves[rollout.current_wave_index].started_unix_ms = Some(now_unix_ms);
                if rollout.effective_strategy != RolloutStrategy::InPlaceReattach {
                    drained_nodes =
                        drain_wave_nodes(repo, &state, &rollout, target_pct, now_unix_ms).await?;
                }
            } else {
                rollout.phase = RolloutPhase::Finalize;
            }
        }
        RolloutPhase::Finalize => {
            rollout.status = RolloutStatus::Succeeded;
            rollout.completed_unix_ms = Some(now_unix_ms);
        }
        other => {
            if let Some(next_phase) = other.next() {
                rollout.phase = next_phase;
                if next_phase == RolloutPhase::WorkerWaves && !rollout.waves.is_empty() {
                    rollout.current_wave_index = 0;
                    let target_pct = rollout.waves[0].target_percent;
                    rollout.waves[0].started_unix_ms = Some(now_unix_ms);
                    if rollout.effective_strategy != RolloutStrategy::InPlaceReattach {
                        drained_nodes =
                            drain_wave_nodes(repo, &state, &rollout, target_pct, now_unix_ms)
                                .await?;
                    }
                }
            }
        }
    }

    rollout.last_slo_report = Some(slo.clone());
    rollout.updated_unix_ms = now_unix_ms;
    let saved = repo.update_rollout(&rollout).await?;
    Ok(RolloutActionOutcome {
        rollout: saved,
        slo,
        auto_rolled_back: false,
        drained_nodes,
    })
}

async fn drain_wave_nodes(
    repo: &dyn crate::ControlRepository,
    state: &ControlState,
    rollout: &RolloutRecord,
    target_percent: u8,
    now_unix_ms: u64,
) -> Result<Vec<String>, ControlError> {
    let nodes_to_drain = select_wave_drain_nodes(state, rollout, target_percent);
    let deadline = now_unix_ms.saturating_add(rollout.drain_deadline_ms);
    let reason = format!(
        "rollout {} wave {} ({target_percent}%)",
        rollout.rollout_id,
        rollout.current_wave_index + 1
    );
    let mut drained = Vec::with_capacity(nodes_to_drain.len());
    for node_str in nodes_to_drain {
        if let Ok(node_id) = crate::NodeId::new(node_str.clone()) {
            let _ = repo
                .set_node_lifecycle_state(
                    &node_id,
                    NodeLifecycleState::Draining,
                    Some(reason.clone()),
                    Some(deadline),
                    now_unix_ms,
                )
                .await?;
            drained.push(node_str);
        }
    }
    Ok(drained)
}

/// Pauses an active `Running` rollout without reversing completed waves.
///
/// # Errors
///
/// Returns [`ControlError`] if the rollout does not exist or is not `Running`.
pub async fn pause_rollout(
    repo: &dyn crate::ControlRepository,
    rollout_id: &str,
    now_unix_ms: u64,
) -> Result<RolloutRecord, ControlError> {
    let mut rollout = repo
        .get_rollout(rollout_id)
        .await?
        .ok_or_else(|| ControlError::InvalidSpec(format!("rollout {rollout_id:?} not found")))?;
    if !rollout.status.as_fsm_status().can_pause() {
        return Err(ControlError::InvalidSpec(format!(
            "cannot pause rollout {rollout_id:?} in state {}",
            rollout.status.as_str()
        )));
    }
    rollout.status = RolloutStatus::Paused;
    rollout.updated_unix_ms = now_unix_ms;
    repo.update_rollout(&rollout).await
}

/// Resumes a `Paused` rollout.
///
/// # Errors
///
/// Returns [`ControlError`] if the rollout does not exist or is not `Paused`.
pub async fn resume_rollout(
    repo: &dyn crate::ControlRepository,
    rollout_id: &str,
    now_unix_ms: u64,
) -> Result<RolloutRecord, ControlError> {
    let mut rollout = repo
        .get_rollout(rollout_id)
        .await?
        .ok_or_else(|| ControlError::InvalidSpec(format!("rollout {rollout_id:?} not found")))?;
    if !rollout.status.as_fsm_status().can_resume() {
        return Err(ControlError::InvalidSpec(format!(
            "cannot resume rollout {rollout_id:?} in state {}",
            rollout.status.as_str()
        )));
    }
    rollout.status = RolloutStatus::Running;
    rollout.updated_unix_ms = now_unix_ms;
    repo.update_rollout(&rollout).await
}

/// Executes the `<10s` instant rollback path (ADR-012 Section 5.3):
/// 1. Immediately cordons all `Active` `v_new` nodes in the pool (never regressing `Draining`/`Drained`).
/// 2. Immediately uncordons all healthy `v_old` nodes (`Cordoned`/`Draining`/`Drained` -> `Active`).
/// 3. Marks the rollout `RolledBack` and appends a `rollout.rolled_back` audit event.
///
/// # Errors
///
/// Returns [`ControlError`] if the rollout does not exist or is already terminal.
pub async fn rollback_rollout(
    repo: &dyn crate::ControlRepository,
    rollout_id: &str,
    reason: Option<String>,
    now_unix_ms: u64,
) -> Result<RolloutRollbackOutcome, ControlError> {
    let mut rollout = repo
        .get_rollout(rollout_id)
        .await?
        .ok_or_else(|| ControlError::InvalidSpec(format!("rollout {rollout_id:?} not found")))?;
    if !rollout.status.as_fsm_status().can_rollback() {
        return Err(ControlError::InvalidSpec(format!(
            "rollout {rollout_id:?} is already terminal ({})",
            rollout.status.as_str()
        )));
    }
    let state = repo.load_state().await?;
    let norm_pool = normalize_pool_id(&rollout.pool);
    let reason_text = reason.unwrap_or_else(|| "operator-initiated rollback".to_owned());
    let mut uncordoned_old_nodes = Vec::new();
    let mut cordoned_new_nodes = Vec::new();

    for node in state.node_capacities() {
        if node.pool != norm_pool {
            continue;
        }
        let Ok(node_id) = crate::NodeId::new(node.id.clone()) else {
            continue;
        };
        let pure_lifecycle = match node.lifecycle_state {
            NodeLifecycleState::Active => mabox_core::fsm::rollout::PureNodeLifecycle::Active,
            NodeLifecycleState::Cordoned => mabox_core::fsm::rollout::PureNodeLifecycle::Cordoned,
            NodeLifecycleState::Draining => mabox_core::fsm::rollout::PureNodeLifecycle::Draining,
            NodeLifecycleState::Drained => mabox_core::fsm::rollout::PureNodeLifecycle::Drained,
            NodeLifecycleState::Retired => mabox_core::fsm::rollout::PureNodeLifecycle::Retired,
        };
        match mabox_core::fsm::rollout::evaluate_node_rollback_action(
            pure_lifecycle,
            node.release_id == rollout.target_release_id,
        ) {
            mabox_core::fsm::rollout::RollbackNodeAction::CordonNewNode => {
                let _ = repo
                    .set_node_lifecycle_state(
                        &node_id,
                        NodeLifecycleState::Cordoned,
                        Some(format!("rollback {}: {reason_text}", rollout.rollout_id)),
                        None,
                        now_unix_ms,
                    )
                    .await?;
                cordoned_new_nodes.push(node.id);
            }
            mabox_core::fsm::rollout::RollbackNodeAction::UncordonOldNode => {
                let _ = repo
                    .set_node_lifecycle_state(
                        &node_id,
                        NodeLifecycleState::Active,
                        None,
                        None,
                        now_unix_ms,
                    )
                    .await?;
                uncordoned_old_nodes.push(node.id);
            }
            mabox_core::fsm::rollout::RollbackNodeAction::Noop => {}
        }
    }

    rollout.status = RolloutStatus::RolledBack;
    rollout.rollback_reason = Some(reason_text);
    rollout.updated_unix_ms = now_unix_ms;
    rollout.completed_unix_ms = Some(now_unix_ms);
    let saved = repo.update_rollout(&rollout).await?;
    Ok(RolloutRollbackOutcome {
        rollout: saved,
        uncordoned_old_nodes,
        cordoned_new_nodes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ControlPlane, ControlRepository, ControlStoreRepository, MemoryStore, NodeHeartbeatMetrics,
        NodeId, TemplateOciMetadata, TemplateRecord, TemplateSpec,
    };

    fn sample_rollout_record(strategy: RolloutStrategy) -> RolloutRecord {
        RolloutRecord {
            rollout_id: "ro-unit-1".to_owned(),
            pool: "default".to_owned(),
            from_release_id: "v1".to_owned(),
            target_release_id: "v2".to_owned(),
            requested_strategy: strategy,
            effective_strategy: strategy,
            phase: RolloutPhase::WorkerWaves,
            status: RolloutStatus::Running,
            waves: RolloutRecord::default_waves(0),
            current_wave_index: 0,
            slo_guardrails: SloGuardrails::default(),
            auto_promote: true,
            auto_rollback: true,
            max_surge: 1,
            drain_deadline_ms: 60_000,
            last_slo_report: None,
            rollback_reason: None,
            created_unix_ms: 10_000,
            updated_unix_ms: 10_000,
            completed_unix_ms: None,
        }
    }

    #[test]
    fn select_wave_drain_nodes_subtracts_already_draining_or_drained_delta() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        for idx in 1..=4 {
            let nid = NodeId::new(format!("w-old-{idx}")).expect("nid");
            plane
                .heartbeat_with_metrics(
                    nid,
                    NodeHeartbeatMetrics {
                        capacity_cpu: 8,
                        capacity_memory_mib: 16_384,
                        pool: "default".to_owned(),
                        release_id: "v1".to_owned(),
                        ..NodeHeartbeatMetrics::default()
                    },
                    1_000,
                )
                .expect("hb");
        }
        let rollout = sample_rollout_record(RolloutStrategy::SurgeAndDrain);

        // Wave 1 @ 25% of 4 nodes -> selects 1 node (w-old-1).
        let state1 = plane.state().expect("state1");
        let w1 = select_wave_drain_nodes(&state1, &rollout, 25);
        assert_eq!(w1, vec!["w-old-1".to_owned()]);

        // Once w-old-1 is Draining/Drained, calling wave 1 @ 25% again returns EMPTY (no runaway!).
        plane
            .set_node_lifecycle_state(
                &NodeId::new("w-old-1").expect("nid"),
                NodeLifecycleState::Draining,
                Some("wave1".to_owned()),
                Some(60_000),
                1_100,
            )
            .expect("drain w1");
        let state2 = plane.state().expect("state2");
        assert_eq!(select_wave_drain_nodes(&state2, &rollout, 25).len(), 0);

        // Advancing to wave 2 @ 50% selects only the remaining delta (1 more node: w-old-2).
        let w2 = select_wave_drain_nodes(&state2, &rollout, 50);
        assert_eq!(w2, vec!["w-old-2".to_owned()]);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn rollback_uncordons_drained_v_old_and_preserves_draining_v_new() {
        let repo = ControlStoreRepository::spawn("memory", MemoryStore::default()).expect("repo");
        let old_drained = NodeId::new("node-old-drained").expect("old");
        let new_active = NodeId::new("node-new-active").expect("new active");
        let new_draining = NodeId::new("node-new-draining").expect("new draining");

        for (nid, rel) in [
            (&old_drained, "v1"),
            (&new_active, "v2"),
            (&new_draining, "v2"),
        ] {
            repo.heartbeat_with_metrics(
                nid,
                NodeHeartbeatMetrics {
                    capacity_cpu: 8,
                    capacity_memory_mib: 16_384,
                    pool: "default".to_owned(),
                    release_id: rel.to_owned(),
                    ..NodeHeartbeatMetrics::default()
                },
                1_000,
            )
            .await
            .expect("hb");
        }
        // Empty nodes transition immediately to Drained on set_node_lifecycle_state(Draining).
        repo.set_node_lifecycle_state(
            &old_drained,
            NodeLifecycleState::Draining,
            Some("wave1".to_owned()),
            Some(60_000),
            1_100,
        )
        .await
        .expect("drain old");
        repo.set_node_lifecycle_state(
            &new_draining,
            NodeLifecycleState::Draining,
            Some("maintenance".to_owned()),
            Some(60_000),
            1_100,
        )
        .await
        .expect("drain new");

        repo.register_release(&ReleaseManifest {
            release_id: "v2".to_owned(),
            created_unix_ms: 1_000,
            git_sha: "abc".to_owned(),
            schema_version: 2,
            min_protocol_version: 1,
            max_protocol_version: 2,
            artifacts: ReleaseArtifacts::default(),
            images: ReleaseImages::default(),
            runtime_compat: ReleaseCompatSpec::default(),
            notes: None,
        })
        .await
        .expect("reg v2");
        let ro = sample_rollout_record(RolloutStrategy::SurgeAndDrain);
        repo.create_rollout(&ro).await.expect("create rollout");

        let outcome = rollback_rollout(&repo, &ro.rollout_id, Some("slo".to_owned()), 1_200)
            .await
            .expect("rollback");
        assert_eq!(
            outcome.uncordoned_old_nodes,
            vec!["node-old-drained".to_owned()]
        );
        assert_eq!(
            outcome.cordoned_new_nodes,
            vec!["node-new-active".to_owned()]
        );

        let st = repo.load_state().await.expect("state");
        let caps = st.node_capacities();
        assert_eq!(
            caps.iter()
                .find(|n| n.id == "node-old-drained")
                .expect("old")
                .lifecycle_state,
            NodeLifecycleState::Active
        );
        assert_eq!(
            caps.iter()
                .find(|n| n.id == "node-new-active")
                .expect("new active")
                .lifecycle_state,
            NodeLifecycleState::Cordoned
        );
        assert_eq!(
            caps.iter()
                .find(|n| n.id == "node-new-draining")
                .expect("new draining")
                .lifecycle_state,
            NodeLifecycleState::Drained
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn promote_rejects_rolling_back_skips_drain_on_track_a_and_counts_building_rebakes() {
        let repo = ControlStoreRepository::spawn("memory", MemoryStore::default()).expect("repo");
        let v1_node = NodeId::new("track-a-v1").expect("n1");
        repo.heartbeat_with_metrics(
            &v1_node,
            NodeHeartbeatMetrics {
                capacity_cpu: 8,
                capacity_memory_mib: 16_384,
                pool: "default".to_owned(),
                release_id: "v1".to_owned(),
                reattach_capable: true,
                ..NodeHeartbeatMetrics::default()
            },
            1_000,
        )
        .await
        .expect("hb");
        let v2_manifest = ReleaseManifest {
            release_id: "v2".to_owned(),
            created_unix_ms: 1_000,
            git_sha: "abc".to_owned(),
            schema_version: 2,
            min_protocol_version: 1,
            max_protocol_version: 2,
            artifacts: ReleaseArtifacts::default(),
            images: ReleaseImages::default(),
            runtime_compat: ReleaseCompatSpec {
                compat_class_id: "compat-v2".to_owned(),
                ..ReleaseCompatSpec::default()
            },
            notes: None,
        };
        repo.register_release(&v2_manifest).await.expect("reg v2");

        // Building template with bake_snapshot=true counts toward pending_golden_rebakes in CanaryWorker.
        repo.upsert_template(&TemplateRecord {
            tenant: "acme".to_owned(),
            template_id: "tpl-building".to_owned(),
            alias: None,
            version: 1,
            active_build_id: None,
            active_version: None,
            next_build_version: 2,
            builds: Vec::new(),
            base_template_id: None,
            spec: TemplateSpec {
                base_image: "alpine:3.20".to_owned(),
                base_template_id: None,
                isolation_class: None,
                steps: Vec::new(),
                vcpu_count: 1,
                memory_mib: 512,
                disk_size_mib: None,
                arch: "amd64".to_owned(),
                pool: "default".to_owned(),
                build_network_allowed_hosts: Vec::new(),
                registry_auth_ref: None,
                bake_snapshot: true,
                profile: None,
                harness: None,
                auto_prewarm: false,
                prewarm_replicas: None,
                gpu_count: 0,
                dockerfile: None,
            },
            status: TemplateStatus::Building,
            resolved_oci_digest: None,
            rootfs_digest: None,
            erofs_digest: None,
            erofs_chunk_index_digest: None,
            canonical_rootfs_digest: None,
            artifacts_by_format: std::collections::BTreeMap::new(),
            golden_snapshot: None,
            golden_vcpu_count: None,
            golden_memory_mib: None,
            golden_tap_enabled: None,
            golden_gpu_compat: None,
            golden_snapshots_by_compat: std::collections::BTreeMap::new(),
            init_path: None,
            oci_metadata: TemplateOciMetadata::default(),
            cache_key: None,
            assigned_builder_node: None,
            created_unix_ms: 1_000,
            updated_unix_ms: 1_000,
            build_logs: Vec::new(),
            error: None,
        })
        .await
        .expect("upsert tpl");

        let mut canary_ro = sample_rollout_record(RolloutStrategy::InPlaceReattach);
        canary_ro.phase = RolloutPhase::CanaryWorker;
        let state = repo.load_state().await.expect("state");
        let slo = evaluate_rollout_slo(&state, &canary_ro, Some(&v2_manifest), 2_000);
        assert_eq!(slo.pending_golden_rebakes, 1);
        assert!(!slo.healthy);

        // RollingBack status cannot be promoted.
        let mut rb_ro = sample_rollout_record(RolloutStrategy::InPlaceReattach);
        rb_ro.rollout_id = "ro-rolling-back".to_owned();
        rb_ro.pool = "rb-pool".to_owned();
        rb_ro.status = RolloutStatus::RollingBack;
        repo.create_rollout(&rb_ro).await.expect("create rb");
        assert!(
            promote_rollout(&repo, "ro-rolling-back", true, 2_000)
                .await
                .is_err()
        );

        // Track A (InPlaceReattach) promotion into WorkerWaves must NOT drain v_old nodes.
        let mut track_a_ro = sample_rollout_record(RolloutStrategy::InPlaceReattach);
        track_a_ro.rollout_id = "ro-track-a-promote".to_owned();
        track_a_ro.phase = RolloutPhase::CanaryWorker;
        track_a_ro.slo_guardrails.require_golden_rebake = false;
        repo.create_rollout(&track_a_ro)
            .await
            .expect("create track a");
        let promoted = promote_rollout(&repo, "ro-track-a-promote", false, 2_100)
            .await
            .expect("promote track a");
        assert_eq!(promoted.rollout.phase, RolloutPhase::WorkerWaves);
        assert_eq!(promoted.drained_nodes.len(), 0);
        let st_after = repo.load_state().await.expect("st after");
        assert_eq!(
            st_after
                .node_capacities()
                .iter()
                .find(|n| n.id == "track-a-v1")
                .expect("v1")
                .lifecycle_state,
            NodeLifecycleState::Active
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn evaluate_rollout_slo_and_prune_history_work_without_in_memory_audit_events_issue_145() {
        let mut state = ControlState::default();
        state.nodes.push(crate::PersistedNode {
            id: "v2-node-1".to_owned(),
            last_heartbeat_unix_ms: 5_000,
            capacity_cpu: 8,
            capacity_memory_mib: 16_384,
            physical_cpu: 8,
            physical_memory_mib: 16_384,
            host_memory_used_pct: 20,
            host_cpu_used_pct: 20,
            preempting: false,
            pool: "default".to_owned(),
            availability_zone: None,
            role: crate::NodeRole::Compute,
            active_ingress_sandboxes: Vec::new(),
            cached_artifacts: Vec::new(),
            peer_advertise_addr: None,
            mesh_advertise_addr: None,
            release_id: "v2".to_owned(),
            agent_version: "0.2.0".to_owned(),
            supported_compat_classes: Vec::new(),
            lifecycle_state: NodeLifecycleState::Active,
            drain_reason: None,
            drain_deadline_unix_ms: None,
            reattach_capable: true,
            isolation_classes: Vec::new(),
            capabilities: Vec::new(),
            capacity_cpu_millicores: 8_000,
            capacity_gpus: 0,
            gpu_model: None,
            gpu_vram_mib: 0,
            cuda_driver_version: None,
            gpu_arch: None,
            cuda_checkpoint_available: false,
            trusted_tenant_scope: None,
            host_zram: None,
            surplus_telemetry: None,
            rdma_topology_domain: None,
            attestation_public_key: None,
            unexpected_restart_count: 2,
            last_unexpected_restart_unix_ms: Some(2_500),
        });
        // Zero audit_events (simulating external_audit_sink), operations carry terminal_at_unix_ms + node_id.
        state.operations.push(crate::PersistedOperation {
            id: "op-old".to_owned(),
            kind: OperationKind::Start,
            tenant: "acme".to_owned(),
            sandbox: "sb-old".to_owned(),
            phase: OperationPhase::Failed,
            generation: 1,
            fence_token: 1,
            command: None,
            error: Some("old pre-rollout failure".to_owned()),
            terminal_at_unix_ms: Some(500),
            node_id: Some("v2-node-1".to_owned()),
        });
        state.operations.push(crate::PersistedOperation {
            id: "op-new-fail".to_owned(),
            kind: OperationKind::Start,
            tenant: "acme".to_owned(),
            sandbox: "sb-new".to_owned(),
            phase: OperationPhase::Failed,
            generation: 1,
            fence_token: 1,
            command: None,
            error: Some("post-rollout failure".to_owned()),
            terminal_at_unix_ms: Some(2_200),
            node_id: Some("v2-node-1".to_owned()),
        });
        assert_eq!(state.audit_events.len(), 0);

        let mut ro = sample_rollout_record(RolloutStrategy::SurgeAndDrain);
        ro.created_unix_ms = 2_000;
        ro.slo_guardrails.min_sample_ops = 1;
        ro.slo_guardrails.max_start_restore_error_bps = 100;
        ro.slo_guardrails.max_unexpected_restarts = 1;
        ro.slo_guardrails.require_golden_rebake = false;

        let slo = evaluate_rollout_slo(&state, &ro, None, 3_000);
        // op-old (at 500 < created_unix_ms 2000) is excluded; op-new-fail is attributed via op.node_id!
        assert_eq!(slo.v_new_ops_total, 1);
        assert_eq!(slo.v_new_ops_failed, 1);
        assert_eq!(slo.v_new_unexpected_restarts, 2);
        assert!(slo.should_rollback);

        // Pre-rollout persisted restarts on a second v2 node AND a v1 node.restarted audit event
        // MUST NOT inflate v_new_unexpected_restarts (kills && -> || mutants).
        let mut extra_state = state.clone();
        let mut stale_v2_node = extra_state.nodes[0].clone();
        stale_v2_node.id = "v2-node-stale-restart".to_owned();
        stale_v2_node.unexpected_restart_count = 5;
        stale_v2_node.last_unexpected_restart_unix_ms = Some(1_000); // < created_unix_ms 2_000
        extra_state.nodes.push(stale_v2_node);
        extra_state.audit_events.push(crate::AuditEvent {
            event_id: "aud-v1-restart".to_owned(),
            at_unix_ms: 2_500,
            tenant: "_system".to_owned(),
            sandbox: "v1-other-node".to_owned(),
            action: "node.restarted".to_owned(),
            actor: "control-plane".to_owned(),
            operation_id: None,
            details: serde_json::json!({}),
        });
        // Non-restart audit events targeting a v2 node MUST NOT be counted as node restarts
        // (kills `event.action == "node.restarted" && v_new_nodes.contains(...)` -> `||`).
        for idx in 0..3_u32 {
            extra_state.audit_events.push(crate::AuditEvent {
                event_id: format!("aud-v2-non-restart-{idx}"),
                at_unix_ms: 2_500 + u64::from(idx),
                tenant: "acme".to_owned(),
                sandbox: "v2-node-1".to_owned(),
                action: "sandbox.created".to_owned(),
                actor: "control-plane".to_owned(),
                operation_id: None,
                details: serde_json::json!({}),
            });
        }
        let slo_extra = evaluate_rollout_slo(&extra_state, &ro, None, 3_000);
        assert_eq!(slo_extra.v_new_unexpected_restarts, 2);

        // ControlPlane::prune_history reclaims op-old (terminal_at 500 < cutoff 1000) with empty audit_events,
        // and keeps op-old when ops_cutoff == 500 (strict `<`, killing `< -> <=`).
        let mut store = crate::MemoryStore::default();
        crate::ControlStore::save(&mut store, &state).expect("save");
        let mut plane = crate::ControlPlane::new(store);
        let pruned_exact = plane
            .prune_history(None, Some(500), 100)
            .expect("prune exact");
        assert_eq!(pruned_exact.operations_deleted, 0);
        let pruned = plane.prune_history(None, Some(1_000), 100).expect("prune");
        assert_eq!(pruned.operations_deleted, 1);
        assert_eq!(plane.state().expect("st").operations.len(), 1);
        assert_eq!(plane.state().expect("st").operations[0].id, "op-new-fail");
    }
}
