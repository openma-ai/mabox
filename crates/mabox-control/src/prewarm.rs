//! CHBL optimistic in-flight affinity, sliding-window template heat tracking,
//! automatic hot-template multi-replica pre-warming, and targeted Home-node
//! artifact pre-warm dispatch (zero warm VM RAM overhead).

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::{
    ControlState, NodeArtifactPrewarmDispatch, NodeCapacityView, TemplateRecord,
    normalize_cached_artifacts, normalize_pool_id, rank_nodes_for_artifact_chbl,
};

/// Default TTL (45 seconds) for optimistic in-flight cache affinity between
/// sandbox assignment / pre-warm dispatch and the worker's next real heartbeat.
pub const DEFAULT_IN_FLIGHT_AFFINITY_TTL_MS: u64 = 45_000;

/// Sliding window (15 minutes) used to measure per-template launch heat.
pub const TEMPLATE_HEAT_WINDOW_MS: u64 = 15 * 60 * 1_000;

/// Maximum per-template timestamps retained in the sliding heat window.
const MAX_HEAT_SAMPLES_PER_TEMPLATE: usize = 512;

/// Cooldown (30 seconds) preventing duplicate background auto-prewarm dispatches
/// to the same node while a download is already in flight.
const AUTO_PREWARM_COOLDOWN_MS: u64 = 30_000;

/// Maximum automatic hot-template replicas provisioned by launch heat without
/// an explicit `prewarm_replicas` override.
pub const MAX_AUTO_HEAT_REPLICAS: usize = 4;

/// Tracks optimistic in-flight cache affinity (`node_id -> { artifact_key -> expires_at }`)
/// so concurrent cold bursts immediately see the home node chosen by the first
/// assignment without waiting for a worker heartbeat round-trip.
#[derive(Default)]
pub struct InFlightAffinityHub {
    entries: Mutex<HashMap<String, HashMap<String, u64>>>,
}

impl InFlightAffinityHub {
    /// Records optimistic affinity keys on `node_id` for [`DEFAULT_IN_FLIGHT_AFFINITY_TTL_MS`].
    pub fn record(&self, node_id: &str, keys: &[String], now_unix_ms: u64) {
        if node_id.is_empty() || keys.is_empty() {
            return;
        }
        let expires_at = now_unix_ms.saturating_add(DEFAULT_IN_FLIGHT_AFFINITY_TTL_MS);
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.retain(|_, node_keys| {
            node_keys.retain(|_, exp| *exp > now_unix_ms);
            !node_keys.is_empty()
        });
        let node_map = guard.entry(node_id.to_owned()).or_default();
        for key in keys {
            if !key.is_empty() {
                node_map
                    .entry(key.clone())
                    .and_modify(|exp| *exp = (*exp).max(expires_at))
                    .or_insert(expires_at);
            }
        }
        if node_map.is_empty() {
            guard.remove(node_id);
        }
    }

    /// Number of nodes currently tracked with live in-flight affinity leases.
    #[must_use]
    pub fn tracked_node_count(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// Merges live (unexpired) in-flight affinity keys directly into a precomputed
    /// `NodeCapacityView` slice without cloning [`ControlState`].
    pub fn apply_to_node_capacities(&self, nodes: &mut [NodeCapacityView], now_unix_ms: u64) {
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.retain(|_, keys| {
            keys.retain(|_, exp| *exp > now_unix_ms);
            !keys.is_empty()
        });
        if guard.is_empty() {
            return;
        }
        for node in nodes {
            if let Some(in_flight) = guard.get(&node.id) {
                let mut merged = node.cached_artifacts.clone();
                let mut changed = false;
                for key in in_flight.keys() {
                    if !merged.iter().any(|existing| existing == key) {
                        merged.push(key.clone());
                        changed = true;
                    }
                }
                if changed {
                    node.cached_artifacts = normalize_cached_artifacts(merged);
                }
            }
        }
    }

    /// Merges live (unexpired) in-flight affinity keys into `state.nodes` before
    /// CHBL scheduling runs.
    pub fn merge_into_state(&self, state: &mut ControlState, now_unix_ms: u64) {
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.retain(|_, keys| {
            keys.retain(|_, exp| *exp > now_unix_ms);
            !keys.is_empty()
        });
        if guard.is_empty() {
            return;
        }
        for node in &mut state.nodes {
            if let Some(in_flight) = guard.get(&node.id) {
                let mut merged = node.cached_artifacts.clone();
                let mut changed = false;
                for key in in_flight.keys() {
                    if !merged.iter().any(|existing| existing == key) {
                        merged.push(key.clone());
                        changed = true;
                    }
                }
                if changed {
                    node.cached_artifacts = normalize_cached_artifacts(merged);
                }
            }
        }
    }

    /// Returns whether `node_id` currently has an unexpired in-flight affinity
    /// lease for `key`.
    #[must_use]
    pub fn has_key(&self, node_id: &str, key: &str, now_unix_ms: u64) -> bool {
        let guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .get(node_id)
            .and_then(|map| map.get(key))
            .is_some_and(|exp| *exp > now_unix_ms)
    }
}

/// Sliding-window per-template launch heat tracker driving automatic CHBL
/// multi-replica artifact pre-warming without warm VM RAM overhead.
#[derive(Default)]
pub struct TemplateHeatTracker {
    launches: Mutex<HashMap<(String, String), VecDeque<u64>>>,
    /// Hysteresis latch remembering the last auto-prewarm replica count per
    /// `(tenant, template_id)` so minor oscillations near pressure thresholds
    /// do not flap pre-warm target counts up and down every tick (Issue #145).
    latched_replicas: Mutex<HashMap<(String, String), (usize, u64)>>,
}

/// Hysteresis hold window (60 seconds) before stepping down a previously
/// elevated auto-prewarm replica count when Home #1 pressure dips slightly.
const PREWARM_SCALE_DOWN_HOLD_MS: u64 = 60_000;

impl TemplateHeatTracker {
    /// Records one sandbox launch against `(tenant, template_id)`, reaps expired
    /// empty template buckets, and returns the live 15-minute launch count.
    pub fn record_launch(&self, tenant: &str, template_id: &str, now_unix_ms: u64) -> usize {
        let cutoff = now_unix_ms.saturating_sub(TEMPLATE_HEAT_WINDOW_MS);
        let mut guard = self
            .launches
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.retain(|_, q| {
            while q.front().is_some_and(|ts| *ts < cutoff) {
                q.pop_front();
            }
            !q.is_empty()
        });
        let q = guard
            .entry((tenant.to_owned(), template_id.to_owned()))
            .or_default();
        if q.len() >= MAX_HEAT_SAMPLES_PER_TEMPLATE {
            q.pop_front();
        }
        q.push_back(now_unix_ms);
        q.len()
    }

    /// Returns the live 15-minute launch count for `(tenant, template_id)`,
    /// reaping the map entry when all timestamps have expired.
    #[must_use]
    pub fn heat(&self, tenant: &str, template_id: &str, now_unix_ms: u64) -> usize {
        let cutoff = now_unix_ms.saturating_sub(TEMPLATE_HEAT_WINDOW_MS);
        let mut guard = self
            .launches
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (tenant.to_owned(), template_id.to_owned());
        let len = match guard.get_mut(&key) {
            Some(q) => {
                while q.front().is_some_and(|ts| *ts < cutoff) {
                    q.pop_front();
                }
                q.len()
            }
            None => return 0,
        };
        if len == 0 {
            guard.remove(&key);
        }
        len
    }

    /// Stabilizes a raw `desired_auto_prewarm_replicas` value with hysteresis
    /// hold (`PREWARM_SCALE_DOWN_HOLD_MS`) so brief pressure dips do not flap
    /// replica counts, while honoring explicit `0` (prewarm disabled) immediately.
    #[must_use]
    pub fn stabilize_desired_replicas(
        &self,
        tenant: &str,
        template_id: &str,
        raw_desired: usize,
        now_unix_ms: u64,
    ) -> usize {
        let mut guard = self
            .latched_replicas
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.retain(|_, (_, ts)| now_unix_ms.saturating_sub(*ts) < TEMPLATE_HEAT_WINDOW_MS);
        let key = (tenant.to_owned(), template_id.to_owned());
        if raw_desired == 0 {
            guard.remove(&key);
            return 0;
        }
        let (resolved, ts) = match guard.get(&key).copied() {
            Some((prev, last_up_ms))
                if raw_desired < prev
                    && now_unix_ms.saturating_sub(last_up_ms) < PREWARM_SCALE_DOWN_HOLD_MS =>
            {
                (prev, last_up_ms)
            }
            _ => (raw_desired, now_unix_ms),
        };
        guard.insert(key, (resolved, ts));
        resolved
    }

    /// Number of currently tracked non-empty template heat buckets.
    #[must_use]
    pub fn tracked_template_count(&self) -> usize {
        self.launches
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }
}

/// Computes the desired number of CHBL Home replicas for `template` given its
/// 15-minute launch heat, Home #1's live peak utilization (`max(cpu%, mem%)`),
/// and the healthy node count in the target pool.
///
/// Explicit `template.spec.prewarm_replicas == Some(0)` strictly disables
/// automatic pre-warming (`0` replicas, Issue #145).
#[must_use]
pub fn desired_auto_prewarm_replicas(
    template: &TemplateRecord,
    heat_launches_15m: usize,
    home1_pressure_pct: u8,
    pool_node_count: usize,
) -> usize {
    if pool_node_count == 0 {
        return 0;
    }
    if let Some(explicit) = template.spec.prewarm_replicas {
        if explicit == 0 {
            return 0;
        }
        return (explicit as usize).min(pool_node_count);
    }
    let mut desired = if template.spec.auto_prewarm { 2 } else { 1 };
    if heat_launches_15m >= 4 || (heat_launches_15m >= 1 && home1_pressure_pct >= 60) {
        desired = desired.max(2);
    }
    if heat_launches_15m >= 16 || (heat_launches_15m >= 4 && home1_pressure_pct >= 75) {
        desired = desired.max(3);
    }
    if heat_launches_15m >= 48 {
        desired = desired.max(MAX_AUTO_HEAT_REPLICAS);
    }
    desired.min(pool_node_count)
}

/// Per-node deduplicated in-memory dispatch hub for background artifact
/// pre-warming (delivered via `/v1/node/poll` with zero DB overhead).
#[derive(Default)]
pub struct ArtifactPrewarmHub {
    state: Mutex<ArtifactPrewarmHubState>,
}

#[derive(Default)]
struct ArtifactPrewarmHubState {
    queued: HashMap<String, Vec<NodeArtifactPrewarmDispatch>>,
    cooldowns: HashMap<(String, String), u64>,
}

fn dispatch_dedup_key(dispatch: &NodeArtifactPrewarmDispatch) -> String {
    let golden = dispatch
        .golden_snapshot
        .as_ref()
        .map_or_else(String::new, |g| {
            format!("{}/{}", g.source_sandbox, g.checkpoint_id)
        });
    format!(
        "{}:{}:{}:{}:{}:{}:{}:{}",
        dispatch.tenant,
        dispatch.template_id,
        dispatch.rootfs_digest.as_deref().unwrap_or(""),
        dispatch.rootfs_path.as_deref().unwrap_or(""),
        dispatch.oci_image_ref.as_deref().unwrap_or(""),
        dispatch.affinity_key.as_deref().unwrap_or(""),
        golden,
        dispatch.include_memory
    )
}

impl ArtifactPrewarmHub {
    /// Enqueues a pre-warm dispatch for `node_id`. Returns `true` when newly
    /// queued (and the caller should wake `node_id`). When `force` is `false`,
    /// suppresses duplicate background dispatches within `AUTO_PREWARM_COOLDOWN_MS`.
    pub fn enqueue(
        &self,
        node_id: &str,
        dispatch: NodeArtifactPrewarmDispatch,
        now_unix_ms: u64,
        force: bool,
    ) -> bool {
        let key = dispatch_dedup_key(&dispatch);
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.cooldowns.retain(|_, ts| {
            now_unix_ms.saturating_sub(*ts) < AUTO_PREWARM_COOLDOWN_MS.saturating_mul(2)
        });
        let cd_key = (node_id.to_owned(), key.clone());
        if !force
            && let Some(&last_ts) = guard.cooldowns.get(&cd_key)
            && now_unix_ms.saturating_sub(last_ts) < AUTO_PREWARM_COOLDOWN_MS
        {
            return false;
        }
        let q = guard.queued.entry(node_id.to_owned()).or_default();
        if q.iter().any(|existing| dispatch_dedup_key(existing) == key) {
            return false;
        }
        q.push(dispatch);
        guard.cooldowns.insert(cd_key, now_unix_ms);
        true
    }

    /// Drains all queued pre-warm dispatches for `node_id`.
    #[must_use]
    pub fn drain_for_node(&self, node_id: &str) -> Vec<NodeArtifactPrewarmDispatch> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.queued.remove(node_id).unwrap_or_default()
    }

    /// Reaps queued dispatches and cooldown entries belonging to offline/deleted
    /// nodes not present in `active_node_ids` (Issue #145).
    pub fn reap_offline_nodes(&self, active_node_ids: &std::collections::HashSet<&str>) -> usize {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let before = guard.queued.len();
        guard
            .queued
            .retain(|node_id, q| active_node_ids.contains(node_id.as_str()) && !q.is_empty());
        guard
            .cooldowns
            .retain(|(node_id, _), _| active_node_ids.contains(node_id.as_str()));
        before.saturating_sub(guard.queued.len())
    }

    /// Number of nodes currently holding queued pre-warm dispatches.
    #[must_use]
    pub fn queued_node_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .queued
            .len()
    }
}

/// Optional request body for `POST /v1/templates/{id}/prewarm`.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct TemplatePrewarmRequest {
    #[serde(default)]
    pub tenant: Option<String>,
    #[serde(default)]
    pub pool: Option<String>,
    /// Number of CHBL Home nodes to pre-warm (defaults to `min(2, pool_nodes)`
    /// or `template.spec.prewarm_replicas` when set).
    #[serde(default)]
    pub target_nodes: Option<usize>,
    /// When `true`, pre-warm every healthy schedulable node in the target pool.
    #[serde(default)]
    pub all_nodes: bool,
    /// When `true` (default), materialize Golden Snapshot memory from compact
    /// seekable chunks into local Hot cache for zero-copy `file_map_private`.
    #[serde(default)]
    pub include_memory: Option<bool>,
}

/// Live pre-warm coverage & CHBL Home-ring report returned by
/// `POST /v1/templates/{id}/prewarm` and `GET /v1/templates/{id}/prewarm`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TemplatePrewarmResponse {
    pub tenant: String,
    pub template_id: String,
    pub pool: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_affinity_key: Option<String>,
    pub target_nodes: usize,
    pub desired_auto_replicas: usize,
    pub heat_launches_15m: usize,
    pub total_pool_nodes: usize,
    pub chbl_home_order: Vec<String>,
    pub already_warm_nodes: Vec<String>,
    pub dispatched_nodes: Vec<String>,
    pub warm_nodes: Vec<String>,
    pub pending_nodes: Vec<String>,
    pub ready: bool,
}

/// Computed CHBL pre-warm placement plan over healthy pool nodes.
#[derive(Clone, Debug)]
pub struct TemplatePrewarmPlan {
    pub pool: String,
    pub primary_affinity_key: Option<String>,
    pub target_nodes: usize,
    pub desired_auto_replicas: usize,
    pub chbl_home_order: Vec<String>,
    pub already_warm_nodes: Vec<String>,
    pub cold_target_nodes: Vec<String>,
    pub all_warm_nodes: Vec<String>,
}

/// Computes the deterministic CHBL Home-ring pre-warm plan for `template` over
/// healthy, schedulable nodes in `pool`.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn plan_template_prewarm(
    template: &TemplateRecord,
    pool_override: Option<&str>,
    all_nodes: &[NodeCapacityView],
    now_unix_ms: u64,
    max_heartbeat_age_ms: u64,
    heat_launches_15m: usize,
    explicit_target_nodes: Option<usize>,
    warm_all_nodes: bool,
) -> TemplatePrewarmPlan {
    let pool = normalize_pool_id(pool_override.unwrap_or_else(|| template.pool())).to_owned();
    let primary_key = template.primary_affinity_key(None);

    let eligible: Vec<NodeCapacityView> = all_nodes
        .iter()
        .filter(|node| {
            node.schedulable
                && node.pool == pool
                && (max_heartbeat_age_ms == 0
                    || now_unix_ms.saturating_sub(node.last_heartbeat_unix_ms)
                        <= max_heartbeat_age_ms)
        })
        .cloned()
        .collect();

    let chbl_home_order = if let Some(key) = primary_key.as_deref() {
        rank_nodes_for_artifact_chbl(&eligible, key)
    } else {
        let mut ids: Vec<String> = eligible.iter().map(|n| n.id.clone()).collect();
        ids.sort();
        ids
    };

    let home1_pressure_pct = chbl_home_order
        .first()
        .and_then(|home1| eligible.iter().find(|n| &n.id == home1))
        .map_or(0, |n| n.host_cpu_used_pct.max(n.host_memory_used_pct));

    let desired_auto_replicas = desired_auto_prewarm_replicas(
        template,
        heat_launches_15m,
        home1_pressure_pct,
        chbl_home_order.len(),
    );

    let target_nodes = if warm_all_nodes {
        chbl_home_order.len()
    } else if let Some(explicit) = explicit_target_nodes {
        explicit.min(chbl_home_order.len())
    } else {
        desired_auto_replicas.min(chbl_home_order.len())
    };

    let is_warm = |node_id: &str| -> bool {
        let Some(key) = primary_key.as_deref() else {
            return false;
        };
        eligible
            .iter()
            .find(|n| n.id == node_id)
            .is_some_and(|n| n.cached_artifacts.iter().any(|c| c == key))
    };

    let all_warm_nodes: Vec<String> = chbl_home_order
        .iter()
        .filter(|id| is_warm(id))
        .cloned()
        .collect();

    let mut already_warm_nodes = Vec::new();
    let mut cold_target_nodes = Vec::new();
    for node_id in chbl_home_order.iter().take(target_nodes) {
        if is_warm(node_id) {
            already_warm_nodes.push(node_id.clone());
        } else {
            cold_target_nodes.push(node_id.clone());
        }
    }

    TemplatePrewarmPlan {
        pool,
        primary_affinity_key: primary_key,
        target_nodes,
        desired_auto_replicas,
        chbl_home_order,
        already_warm_nodes,
        cold_target_nodes,
        all_warm_nodes,
    }
}

/// One item in a batch pre-warm request (`POST /v1/nodes/prewarm`), targeting
/// a template, a `cas://<sha256>` rootfs, an allowlisted POSIX `.ext4` path,
/// and/or an explicit RL task `affinity_key`.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct BatchPrewarmItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub affinity_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_nodes: Option<usize>,
    #[serde(default)]
    pub all_nodes: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_memory: Option<bool>,
}

/// Request body for `POST /v1/nodes/prewarm` allowing RL trainers / batch
/// orchestrators to asynchronously pre-stage upcoming rollout artifacts onto
/// deterministic CHBL Home nodes before rollout steps start.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct BatchPrewarmRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool: Option<String>,
    /// Default target CHBL Home node count per item when not overridden on the
    /// item itself (defaults to `1` when `all_nodes` is `false`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_nodes: Option<usize>,
    #[serde(default)]
    pub all_nodes: bool,
    #[serde(default)]
    pub items: Vec<BatchPrewarmItem>,
}

/// Computed CHBL placement plan for one batch pre-warm item.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BatchPrewarmItemPlan {
    pub pool: String,
    pub primary_affinity_key: String,
    pub target_nodes: usize,
    pub total_pool_nodes: usize,
    pub chbl_home_order: Vec<String>,
    pub already_warm_nodes: Vec<String>,
    pub cold_target_nodes: Vec<String>,
}

/// Per-item outcome returned by `POST /v1/nodes/prewarm`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BatchPrewarmItemReport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_ref: Option<String>,
    pub primary_affinity_key: String,
    pub target_nodes: usize,
    pub chbl_home_order: Vec<String>,
    pub already_warm_nodes: Vec<String>,
    pub dispatched_nodes: Vec<String>,
    pub ready: bool,
}

/// Response body for `POST /v1/nodes/prewarm`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BatchPrewarmResponse {
    pub tenant: String,
    pub pool: String,
    pub total_pool_nodes: usize,
    pub items: Vec<BatchPrewarmItemReport>,
    pub total_dispatched: usize,
}

/// Plans CHBL Home-ring pre-warming for an arbitrary `primary_affinity_key`
/// (e.g. `affinity:<task_id>`, `path:/mnt/shared/swe-42.ext4`, `cas:<sha256>`,
/// or `cp:<src>/<ckpt>`) over healthy schedulable nodes in `pool`.
#[must_use]
pub fn plan_batch_prewarm_item(
    primary_affinity_key: &str,
    pool: &str,
    all_nodes: &[NodeCapacityView],
    now_unix_ms: u64,
    max_heartbeat_age_ms: u64,
    explicit_target_nodes: Option<usize>,
    warm_all_nodes: bool,
) -> BatchPrewarmItemPlan {
    let pool = normalize_pool_id(pool).to_owned();
    let eligible: Vec<NodeCapacityView> = all_nodes
        .iter()
        .filter(|node| {
            node.schedulable
                && node.pool == pool
                && (max_heartbeat_age_ms == 0
                    || now_unix_ms.saturating_sub(node.last_heartbeat_unix_ms)
                        <= max_heartbeat_age_ms)
        })
        .cloned()
        .collect();

    let chbl_home_order = rank_nodes_for_artifact_chbl(&eligible, primary_affinity_key);
    let target_nodes = if warm_all_nodes {
        chbl_home_order.len()
    } else {
        explicit_target_nodes
            .unwrap_or(1)
            .max(1)
            .min(chbl_home_order.len())
    };

    let mut already_warm_nodes = Vec::new();
    let mut cold_target_nodes = Vec::new();
    for node_id in chbl_home_order.iter().take(target_nodes) {
        let warm = eligible
            .iter()
            .find(|n| n.id == *node_id)
            .is_some_and(|n| n.cached_artifacts.iter().any(|c| c == primary_affinity_key));
        if warm {
            already_warm_nodes.push(node_id.clone());
        } else {
            cold_target_nodes.push(node_id.clone());
        }
    }

    BatchPrewarmItemPlan {
        pool,
        primary_affinity_key: primary_affinity_key.to_owned(),
        target_nodes,
        total_pool_nodes: chbl_home_order.len(),
        chbl_home_order,
        already_warm_nodes,
        cold_target_nodes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{GoldenSnapshotRef, TemplateOciMetadata, TemplateSpec, TemplateStatus};

    fn make_ready_template(auto_prewarm: bool, prewarm_replicas: Option<u32>) -> TemplateRecord {
        TemplateRecord {
            tenant: "acme".to_owned(),
            template_id: "dev-std".to_owned(),
            alias: None,
            version: 1,
            status: TemplateStatus::Ready,
            active_build_id: None,
            active_version: Some(1),
            next_build_version: 2,
            builds: Vec::new(),
            base_template_id: None,
            spec: TemplateSpec {
                base_image: "/dev-rootfs.ext4".to_owned(),
                base_template_id: None,
                isolation_class: None,
                steps: Vec::new(),
                vcpu_count: 2,
                memory_mib: 2048,
                disk_size_mib: None,
                arch: "amd64".to_owned(),
                pool: "default".to_owned(),
                build_network_allowed_hosts: Vec::new(),
                registry_auth_ref: None,
                bake_snapshot: true,
                profile: None,
                harness: None,
                auto_prewarm,
                prewarm_replicas,
                gpu_count: 0,
                dockerfile: None,
            },
            resolved_oci_digest: None,
            rootfs_digest: Some("a".repeat(64)),
            erofs_digest: None,
            erofs_chunk_index_digest: None,
            canonical_rootfs_digest: None,
            artifacts_by_format: std::collections::BTreeMap::new(),
            golden_snapshot: Some(GoldenSnapshotRef {
                source_sandbox: "tmpl-dev-std-v1".to_owned(),
                checkpoint_id: "golden-v1".to_owned(),
                working_set: None,
            }),
            golden_snapshots_by_compat: std::collections::BTreeMap::new(),
            golden_vcpu_count: Some(2),
            golden_memory_mib: Some(2048),
            golden_tap_enabled: Some(true),
            golden_gpu_compat: None,
            init_path: None,
            oci_metadata: TemplateOciMetadata::default(),
            cache_key: None,
            assigned_builder_node: Some("node-1".to_owned()),
            build_logs: Vec::new(),
            error: None,
            created_unix_ms: 1_000,
            updated_unix_ms: 2_000,
        }
    }

    fn make_node(id: &str, cached: Vec<String>, cpu_pct: u8) -> NodeCapacityView {
        NodeCapacityView {
            id: id.to_owned(),
            pool: "default".to_owned(),
            availability_zone: None,
            rdma_topology_domain: None,
            role: crate::NodeRole::Compute,
            capacity_cpu: 16,
            capacity_memory_mib: 32_768,
            allocated_cpu: 0,
            allocated_memory_mib: 0,
            available_cpu: 16,
            available_memory_mib: 32_768,
            active_sandboxes: 0,
            active_ingress_count: 0,
            last_heartbeat_unix_ms: 10_000,
            schedulable: true,
            physical_cpu: 16,
            physical_memory_mib: 32_768,
            overcommitted: false,
            host_memory_used_pct: 10,
            host_cpu_used_pct: cpu_pct,
            preempting: false,
            cached_artifacts: cached,
            peer_advertise_addr: None,
            mesh_advertise_addr: None,
            release_id: String::new(),
            agent_version: String::new(),
            supported_compat_classes: Vec::new(),
            reattach_capable: false,
            isolation_classes: vec![crate::IsolationClass::MicroVm],
            capabilities: crate::default_micro_vm_capabilities(),
            capacity_cpu_millicores: 16_000,
            allocated_cpu_millicores: 0,
            available_cpu_millicores: 16_000,
            capacity_gpus: 0,
            allocated_gpus: 0,
            available_gpus: 0,
            capacity_gpu_vram_mib: 0,
            allocated_gpu_vram_mib: 0,
            available_gpu_vram_mib: 0,
            gpu_model: None,
            gpu_vram_mib: 0,
            cuda_driver_version: None,
            gpu_arch: None,
            cuda_checkpoint_available: false,
            trusted_tenant_scope: None,
            host_zram: None,
            surplus_telemetry: None,
            allocated_surplus_cpu_millicores: 0,
            allocated_surplus_memory_mib: 0,
            attestation_public_key: None,
            lifecycle_state: crate::NodeLifecycleState::Active,
            drain_deadline_unix_ms: None,
            drain_reason: None,
        }
    }

    #[test]
    fn chbl_converges_cold_requests_disperses_templates_and_spills_on_bound() {
        let mut control = crate::ControlPlane::new(crate::MemoryStore::default());
        for i in 1..=6 {
            control
                .heartbeat_with_metrics(
                    crate::NodeId::new(format!("node-{i}")).expect("id"),
                    crate::NodeHeartbeatMetrics {
                        capacity_cpu: 12,
                        capacity_memory_mib: 24_576,
                        physical_cpu: 8,
                        physical_memory_mib: 16_384,
                        host_memory_used_pct: u8::try_from(10 + i * 2).unwrap_or(10),
                        host_cpu_used_pct: 10,
                        pool: "default".to_owned(),
                        ..crate::NodeHeartbeatMetrics::default()
                    },
                    1_000,
                )
                .expect("hb");
        }
        let state = control.state().expect("state");
        let nodes = state.node_capacities();
        let key_a = "cp:tmpl-dev-std-v1/golden-v1".to_owned();
        let ring_a = rank_nodes_for_artifact_chbl(&nodes, &key_a);

        // Under ALL three strategies, a cold template deterministically picks CHBL Home #1
        // instead of scattering (LeastLoaded) or cramming all templates onto node-1 (MostLoaded).
        for strategy in [
            crate::SchedulerStrategy::LeastLoaded,
            crate::SchedulerStrategy::MostLoaded,
            crate::SchedulerStrategy::DensePack,
        ] {
            let picked = state
                .select_node_for_spec_with_affinity_in_pool(
                    2,
                    2_048,
                    1_500,
                    60_000,
                    strategy,
                    Some("default"),
                    std::slice::from_ref(&key_a),
                )
                .expect("picked");
            assert_eq!(
                picked.id, ring_a[0],
                "cold template must converge onto CHBL Home #1 under {strategy:?}"
            );
        }

        // Distinct templates disperse across distinct Home #1 nodes (preventing cache thrashing).
        let mut homes = std::collections::BTreeSet::new();
        for idx in 0..24 {
            let key = format!("cp:tmpl-service-{idx}-v1/golden-v1");
            let picked = state
                .select_node_for_spec_with_affinity_in_pool(
                    2,
                    2_048,
                    1_500,
                    60_000,
                    crate::SchedulerStrategy::MostLoaded,
                    Some("default"),
                    &[key],
                )
                .expect("picked");
            homes.insert(picked.id);
        }
        assert!(
            homes.len() >= 4,
            "24 distinct templates should disperse across >=4 of 6 nodes, got {homes:?}"
        );

        // Push Home #1 above 75% host pressure (outside bounded load) -> spills cleanly to Home #2!
        control
            .heartbeat_with_metrics(
                crate::NodeId::new(ring_a[0].clone()).expect("id"),
                crate::NodeHeartbeatMetrics {
                    capacity_cpu: 12,
                    capacity_memory_mib: 24_576,
                    physical_cpu: 8,
                    physical_memory_mib: 16_384,
                    host_memory_used_pct: 82,
                    host_cpu_used_pct: 80,
                    pool: "default".to_owned(),
                    ..crate::NodeHeartbeatMetrics::default()
                },
                1_600,
            )
            .expect("hb hot");
        let hot_state = control.state().expect("hot state");
        let spilled = hot_state
            .select_node_for_spec_with_affinity_in_pool(
                2,
                2_048,
                1_700,
                60_000,
                crate::SchedulerStrategy::LeastLoaded,
                Some("default"),
                std::slice::from_ref(&key_a),
            )
            .expect("spilled");
        assert_eq!(
            spilled.id, ring_a[1],
            "overheated Home #1 must spill cleanly to CHBL Home #2"
        );
    }

    #[test]
    fn heat_tracker_scales_chbl_replicas_automatically_and_deduplicates_prewarms() {
        let tmpl = make_ready_template(false, None);
        let tracker = TemplateHeatTracker::default();
        assert_eq!(desired_auto_prewarm_replicas(&tmpl, 0, 10, 4), 1);
        assert_eq!(desired_auto_prewarm_replicas(&tmpl, 1, 65, 4), 2);
        for i in 0..4_u64 {
            tracker.record_launch("acme", "dev-std", 10_000 + i * 1_000);
        }
        let heat = tracker.heat("acme", "dev-std", 15_000);
        assert_eq!(heat, 4);
        assert_eq!(desired_auto_prewarm_replicas(&tmpl, heat, 10, 4), 2);
        assert_eq!(desired_auto_prewarm_replicas(&tmpl, 16, 10, 4), 3);

        // Plan targets ONLY the top `desired_auto_replicas` along the CHBL Home ring.
        let key = tmpl.primary_affinity_key(None).expect("primary key");
        let base_nodes = vec![
            make_node("node-1", Vec::new(), 10),
            make_node("node-2", Vec::new(), 10),
            make_node("node-3", Vec::new(), 10),
            make_node("node-4", Vec::new(), 10),
        ];
        let ring = rank_nodes_for_artifact_chbl(&base_nodes, &key);
        assert_eq!(ring.len(), 4);
        // Mark Home #1 warm, leave Home #2..#4 cold.
        let nodes: Vec<NodeCapacityView> = base_nodes
            .into_iter()
            .map(|mut n| {
                if n.id == ring[0] {
                    n.cached_artifacts.push(key.clone());
                }
                n
            })
            .collect();
        let plan = plan_template_prewarm(&tmpl, None, &nodes, 15_000, 60_000, heat, None, false);
        assert_eq!(plan.desired_auto_replicas, 2);
        assert_eq!(plan.already_warm_nodes, vec![ring[0].clone()]);
        assert_eq!(plan.cold_target_nodes, vec![ring[1].clone()]);

        // Hub deduplicates within cooldown unless force=true.
        let hub = ArtifactPrewarmHub::default();
        let dispatch = NodeArtifactPrewarmDispatch {
            tenant: "acme".to_owned(),
            template_id: "dev-std".to_owned(),
            rootfs_digest: tmpl.rootfs_digest.clone(),
            rootfs_path: None,
            oci_image_ref: None,
            affinity_key: None,
            golden_snapshot: tmpl.golden_snapshot.clone(),
            peer_hints: Vec::new(),
            include_memory: true,
            reason: "auto_hot_heat".to_owned(),
        };
        assert!(hub.enqueue(&ring[1], dispatch.clone(), 15_000, false));
        assert!(!hub.enqueue(&ring[1], dispatch.clone(), 15_500, false));
        assert_eq!(hub.drain_for_node(&ring[1]).len(), 1);
        assert!(!hub.enqueue(&ring[1], dispatch.clone(), 20_000, false));
        assert!(hub.enqueue(&ring[1], dispatch, 20_000, true));
    }

    #[test]
    fn in_flight_affinity_overlay_and_incremental_capacity_delta_match_full_recompute() {
        use crate::{
            ControlPlane, CreateRequest, IdempotencyKey, MemoryStore, NodeHeartbeatMetrics, NodeId,
            SandboxKey, SandboxPolicy, SchedulerStrategy, default_micro_vm_capabilities,
        };
        use mabox_core::{AntiAffinityPolicy, IsolationClass, SandboxId, SandboxSpec};
        use std::time::Duration;

        let now = 50_000;
        let mut cp = ControlPlane::new(MemoryStore::default());
        let mut caps = default_micro_vm_capabilities();
        caps.push(crate::RuntimeCapability::GpuNvidia);
        for (idx, az) in ["az-a", "az-b", "az-c"].iter().enumerate() {
            let nid = NodeId::new(format!("node-{idx}")).expect("nid");
            cp.heartbeat_with_metrics(
                nid,
                NodeHeartbeatMetrics {
                    availability_zone: Some((*az).to_owned()),
                    capacity_cpu: 8,
                    capacity_memory_mib: 8_192,
                    physical_cpu: 4,
                    physical_memory_mib: 4_096,
                    capacity_gpus: 2,
                    isolation_classes: vec![IsolationClass::MicroVm],
                    capabilities: caps.clone(),
                    cached_artifacts: vec!["cas:base".to_owned()],
                    ..NodeHeartbeatMetrics::default()
                },
                now,
            )
            .expect("hb");
        }

        // 1. Verify borrowed `apply_to_node_capacities` is bit-for-bit identical to
        //    cloning `ControlState` + `merge_into_state`.
        let hub = InFlightAffinityHub::default();
        hub.record(
            "node-0",
            &["cas:hot-a".to_owned(), "cas:base".to_owned()],
            now,
        );
        hub.record("node-2", &["cas:hot-b".to_owned()], now);

        let base_state = cp.state().expect("state");
        let mut cloned_state = base_state.clone();
        hub.merge_into_state(&mut cloned_state, now + 100);
        let via_clone = cloned_state.node_capacities();
        let via_overlay = base_state.node_capacities_with_in_flight(Some(&hub), now + 100);
        assert_eq!(via_overlay, via_clone);

        // 2. Verify `record_active_sandbox_allocation` matches full `node_capacities()`
        //    and single-pass `claim_pending_assignments` honors hard cross-AZ anti-affinity.
        let spec = SandboxSpec {
            image_ref: "/rootfs.ext4".to_owned(),
            vcpu_count: 2,
            memory_mib: 2_048,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(10),
        };
        let mut policy = SandboxPolicy {
            gpu_count: 1,
            anti_affinity: Some(AntiAffinityPolicy::hard_az("pg-cluster:main")),
            ..SandboxPolicy::default()
        };
        policy.cpu_millicores = Some(2_000);
        for idx in 0..3 {
            let key = SandboxKey::new("acme", SandboxId::new(format!("pg-r{idx}")).expect("id"))
                .expect("key");
            let op = cp
                .create_with_policy(
                    CreateRequest {
                        key: key.clone(),
                        spec: spec.clone(),
                        idempotency_key: IdempotencyKey::new(format!("cr-pg-{idx}")).expect("idem"),
                        now_unix_ms: now,
                    },
                    policy.clone(),
                )
                .expect("create");
            cp.queue_pending_assignment(&key, op.sandbox.revision)
                .expect("queue");
        }

        let before = cp.state().expect("before");
        let mut incremental_caps = before.node_capacities();
        let claimed = cp
            .claim_pending_assignments(SchedulerStrategy::LeastLoaded, now, 60_000)
            .expect("claim");
        assert_eq!(claimed.len(), 3);
        let unique_nodes: std::collections::BTreeSet<&str> =
            claimed.iter().map(|(nid, _)| nid.as_str()).collect();
        assert_eq!(
            unique_nodes.len(),
            3,
            "hard cross-AZ anti-affinity must spread all 3 replicas across distinct nodes in 1 pass"
        );

        let after = cp.state().expect("after");
        for sb in &after.sandboxes {
            if let Some(nid) = sb.assigned_node.as_deref()
                && let Some(cap) = incremental_caps.iter_mut().find(|n| n.id == nid)
            {
                cap.record_active_sandbox_allocation(sb);
            }
        }
        assert_eq!(incremental_caps, after.node_capacities());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn prewarm_zero_disables_hysteresis_holds_and_reaps_offline_entries_issue_145() {
        let mut tmpl = make_ready_template(true, Some(0));
        assert_eq!(
            desired_auto_prewarm_replicas(&tmpl, 100, 95, 4),
            0,
            "explicit Some(0) must disable prewarm completely"
        );
        tmpl.spec.prewarm_replicas = Some(3);
        assert_eq!(desired_auto_prewarm_replicas(&tmpl, 0, 10, 4), 3);
        assert_eq!(desired_auto_prewarm_replicas(&tmpl, 0, 10, 2), 2);

        // TemplateHeatTracker reaps expired empty entries and stabilizes pressure dips.
        let tracker = TemplateHeatTracker::default();
        assert_eq!(tracker.record_launch("acme", "t1", 1_000), 1);
        assert_eq!(tracker.tracked_template_count(), 1);
        // Exact TEMPLATE_HEAT_WINDOW_MS boundary keeps the launch (cutoff == ts -> not expired)
        // in both `heat()` and `record_launch()` (kills `< -> <=` on both).
        assert_eq!(
            tracker.heat("acme", "t1", 1_000 + TEMPLATE_HEAT_WINDOW_MS),
            1
        );
        assert_eq!(
            tracker.record_launch("acme", "t1", 1_000 + TEMPLATE_HEAT_WINDOW_MS),
            2
        );
        // Recording a launch on another template past t1's expiry reaps t1 inside record_launch.
        assert_eq!(
            tracker.record_launch("acme", "t2", 1_000 + 2 * TEMPLATE_HEAT_WINDOW_MS + 1),
            1
        );
        assert_eq!(tracker.tracked_template_count(), 1);
        assert_eq!(
            tracker.heat("acme", "t2", 1_000 + 3 * TEMPLATE_HEAT_WINDOW_MS + 2),
            0
        );
        assert_eq!(tracker.tracked_template_count(), 0);

        // InFlightAffinityHub reaps expired nodes & empty key sets and reports tracked_node_count.
        let aff = InFlightAffinityHub::default();
        assert_eq!(aff.tracked_node_count(), 0);
        aff.record("n1", &["k1".to_owned()], 1_000);
        assert_eq!(aff.tracked_node_count(), 1);
        // Only-empty-string key slice must NOT leave an empty node map entry behind.
        aff.record("n2", &[String::new()], 2_000);
        assert_eq!(aff.tracked_node_count(), 1);
        // At exact expiry boundary (1_000 + DEFAULT_IN_FLIGHT_AFFINITY_TTL_MS), n1 is expired (> now_unix_ms).
        aff.record(
            "n3",
            &["k3".to_owned()],
            1_000 + DEFAULT_IN_FLIGHT_AFFINITY_TTL_MS,
        );
        assert_eq!(aff.tracked_node_count(), 1);

        assert_eq!(
            tracker.stabilize_desired_replicas("acme", "t1", 3, 10_000),
            3
        );
        // Brief dip at 1ms before hold window (69_999 < 70_000) stays at 3.
        assert_eq!(
            tracker.stabilize_desired_replicas("acme", "t1", 1, 69_999),
            3
        );
        // At exact hold window boundary (70_000 == 10_000 + 60_000), steps down to 1.
        assert_eq!(
            tracker.stabilize_desired_replicas("acme", "t1", 1, 70_000),
            1
        );
        // Equal raw_desired == prev refreshes the hold timestamp (kills < -> <= on raw_desired < prev).
        assert_eq!(
            tracker.stabilize_desired_replicas("acme", "t-eq", 3, 10_000),
            3
        );
        assert_eq!(
            tracker.stabilize_desired_replicas("acme", "t-eq", 3, 50_000),
            3
        );
        assert_eq!(
            tracker.stabilize_desired_replicas("acme", "t-eq", 1, 80_000),
            3,
            "refreshing equal raw_desired at 50s must extend hold through 80s"
        );
        // Exact TEMPLATE_HEAT_WINDOW_MS boundary reaps stale latch entries (kills < -> <= on retain).
        assert_eq!(
            tracker.stabilize_desired_replicas(
                "acme",
                "t-other",
                1,
                50_000 + TEMPLATE_HEAT_WINDOW_MS
            ),
            1
        );
        assert!(
            !tracker
                .latched_replicas
                .lock()
                .unwrap()
                .contains_key(&("acme".to_owned(), "t-eq".to_owned()))
        );
        // Explicit 0 clears latch immediately.
        assert_eq!(
            tracker.stabilize_desired_replicas("acme", "t1", 0, 71_000),
            0
        );
        assert_eq!(
            tracker.stabilize_desired_replicas("acme", "t1", 1, 72_000),
            1
        );

        // ArtifactPrewarmHub reaps offline nodes (both queued dispatches AND cooldowns).
        let hub = ArtifactPrewarmHub::default();
        let dispatch = NodeArtifactPrewarmDispatch {
            tenant: "acme".to_owned(),
            template_id: "t1".to_owned(),
            rootfs_digest: Some("sha256:abc".to_owned()),
            rootfs_path: None,
            oci_image_ref: None,
            affinity_key: None,
            golden_snapshot: None,
            include_memory: false,
            peer_hints: Vec::new(),
            reason: "test".to_owned(),
        };
        assert!(hub.enqueue("node-alive", dispatch.clone(), 1_000, true));
        assert!(hub.enqueue("node-dead", dispatch.clone(), 1_000, true));
        assert_eq!(hub.queued_node_count(), 2);
        let active: std::collections::HashSet<&str> = ["node-alive"].into_iter().collect();
        assert_eq!(hub.reap_offline_nodes(&active), 1);
        assert_eq!(hub.queued_node_count(), 1);
        // Cooldown for node-alive stays active (force=false rejected), while node-dead's cooldown was cleared (force=false accepted).
        assert!(!hub.enqueue("node-alive", dispatch.clone(), 1_500, false));
        assert!(hub.enqueue("node-dead", dispatch, 1_500, false));
    }
}
