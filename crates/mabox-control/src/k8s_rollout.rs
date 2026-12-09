//! Kubernetes `OnDelete` `DaemonSet` rollout sync planner (`k8s-rollout-sync`,
//! ADR-012 Section 6.2).
//!
//! Because deleting a Kubernetes `DaemonSet` Pod sends `SIGKILL` to the entire
//! Pod cgroup (immediately killing Firecracker VMs), `node-daemonset.yaml` uses
//! `updateStrategy.type: OnDelete`. This module computes the exact, safe set of
//! actions to reconcile a [`RolloutRecord`] against live Kubernetes worker Pods:
//! - **Track B (`SurgeAndDrain`)**: ONLY delete a `v_old` worker Pod once its
//!   `mabox-control` node is in `NodeLifecycleState::Drained` with
//!   `active_sandboxes == 0`.
//! - **Track A (`InPlaceReattach`)**: NEVER delete the Pod; emit
//!   `track_a_handover_nodes` so the in-Pod `mabox-node-supervisor` performs
//!   SHA-256 verified zero-pause `v_old -> v_new` handover inside the same Pod
//!   cgroup.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::{
    ControlState, NodeLifecycleState, RolloutPhase, RolloutRecord, RolloutStrategy,
    normalize_pool_id, select_wave_drain_nodes,
};

/// Inventory item describing one Kubernetes `mabox-node` `DaemonSet` Pod.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct K8sWorkerPod {
    pub namespace: String,
    pub pod_name: String,
    /// `mabox` worker node ID (matches `MABOX_NODE_ID` / Kubernetes node name).
    pub node_id: String,
    /// Release identifier currently running inside this Pod (`mabox.dev/release`).
    pub release_id: String,
    pub ready: bool,
}

/// Actionable Pod deletion entry guaranteed safe (0 active sandboxes, `Drained`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct K8sPodDeleteAction {
    pub namespace: String,
    pub pod_name: String,
    pub node_id: String,
    pub from_release_id: String,
    pub target_release_id: String,
}

/// Pod still draining live sandboxes before it may be safely recreated.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct K8sDrainingPodStatus {
    pub namespace: String,
    pub pod_name: String,
    pub node_id: String,
    pub active_sandboxes: u64,
    pub drain_deadline_unix_ms: Option<u64>,
}

/// Deterministic sync plan emitted by [`plan_k8s_rollout_sync`].
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct K8sRolloutSyncPlan {
    pub rollout_id: String,
    pub pool: String,
    pub effective_strategy: RolloutStrategy,
    /// Empty `Drained` `v_old` Pods safe to `kubectl delete pod` (Track B `OnDelete`).
    pub pods_to_delete_drained: Vec<K8sPodDeleteAction>,
    /// `v_old` worker node IDs that should be marked `Draining` in this wave.
    pub nodes_to_drain: Vec<String>,
    /// Pods currently draining active sandboxes (MUST NOT be deleted yet).
    pub pods_blocking_drain: Vec<K8sDrainingPodStatus>,
    /// `reattach_capable` node IDs eligible for in-Pod `mabox-node-supervisor`
    /// zero-pause handover without deleting any Kubernetes Pod (Track A).
    pub track_a_handover_nodes: Vec<String>,
    /// Number of worker Pods already running `rollout.target_release_id`.
    pub upgraded_pods_count: usize,
}

/// Computes a safe, fail-closed Kubernetes `DaemonSet` rollout sync plan for
/// `rollout` given current `ControlState` and live `pods`.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn plan_k8s_rollout_sync(
    state: &ControlState,
    rollout: &RolloutRecord,
    pods: &[K8sWorkerPod],
) -> K8sRolloutSyncPlan {
    let norm_pool = normalize_pool_id(&rollout.pool);
    let node_caps: HashMap<String, _> = state
        .node_capacities()
        .into_iter()
        .filter(|n| n.pool == norm_pool)
        .map(|n| (n.id.clone(), n))
        .collect();

    let mut plan = K8sRolloutSyncPlan {
        rollout_id: rollout.rollout_id.clone(),
        pool: norm_pool.to_owned(),
        effective_strategy: rollout.effective_strategy,
        ..K8sRolloutSyncPlan::default()
    };

    // Fail closed whenever the rollout is paused, rolling back, or terminal:
    // never emit pod deletions, node drains, or handovers on non-running rollouts.
    if !rollout.status.as_fsm_status().allows_k8s_sync_mutation() {
        return plan;
    }

    let wave_pct = rollout
        .waves
        .get(rollout.current_wave_index)
        .map_or(100, |w| w.target_percent);

    if rollout.effective_strategy == RolloutStrategy::InPlaceReattach {
        let mut candidates = select_wave_drain_nodes(state, rollout, wave_pct);
        candidates.retain(|id| node_caps.get(id).is_some_and(|n| n.reattach_capable));
        plan.track_a_handover_nodes = candidates;
        plan.upgraded_pods_count = pods
            .iter()
            .filter(|p| {
                node_caps.contains_key(&p.node_id)
                    && p.release_id == rollout.target_release_id
                    && p.ready
            })
            .count();
        return plan;
    }

    // Track B (SurgeAndDrain + OnDelete): count upgraded pods in all running phases,
    // but only plan wave drains and pod deletions once the rollout reaches WorkerWaves/Finalize.
    if !matches!(
        rollout.phase,
        RolloutPhase::WorkerWaves | RolloutPhase::Finalize
    ) {
        plan.upgraded_pods_count = pods
            .iter()
            .filter(|p| {
                node_caps.get(&p.node_id).is_some_and(|cap| {
                    (p.release_id == rollout.target_release_id
                        || cap.release_id == rollout.target_release_id)
                        && p.ready
                })
            })
            .count();
        return plan;
    }

    // Protect any node hosting Creating, Running, Stopping, Dormant, or unbacked Paused
    // sandboxes so OnDelete pod deletion can never SIGKILL uncheckpointed workloads.
    let protected_nodes: HashSet<&str> = state
        .sandboxes
        .iter()
        .filter_map(|sb| {
            let assigned = sb.assigned_node.as_deref()?;
            let protected = mabox_core::fsm::rollout::is_sandbox_blocking_node_delete(
                sb.observed.into(),
                sb.checkpoint.is_some(),
            );
            protected.then_some(assigned)
        })
        .collect();

    // Track B (SurgeAndDrain + OnDelete): NEVER delete a Pod unless its node is
    // strictly `Drained` with `active_sandboxes == 0` and no protected sandboxes!
    for pod in pods {
        let Some(cap) = node_caps.get(&pod.node_id) else {
            continue;
        };
        if pod.release_id == rollout.target_release_id
            || cap.release_id == rollout.target_release_id
        {
            if pod.ready {
                plan.upgraded_pods_count += 1;
            }
            continue;
        }
        match cap.lifecycle_state {
            NodeLifecycleState::Drained
                if cap.active_sandboxes == 0 && !protected_nodes.contains(pod.node_id.as_str()) =>
            {
                plan.pods_to_delete_drained.push(K8sPodDeleteAction {
                    namespace: pod.namespace.clone(),
                    pod_name: pod.pod_name.clone(),
                    node_id: pod.node_id.clone(),
                    from_release_id: pod.release_id.clone(),
                    target_release_id: rollout.target_release_id.clone(),
                });
            }
            NodeLifecycleState::Draining | NodeLifecycleState::Drained => {
                let blocking_count = cap
                    .active_sandboxes
                    .max(u64::from(protected_nodes.contains(pod.node_id.as_str())));
                plan.pods_blocking_drain.push(K8sDrainingPodStatus {
                    namespace: pod.namespace.clone(),
                    pod_name: pod.pod_name.clone(),
                    node_id: pod.node_id.clone(),
                    active_sandboxes: blocking_count,
                    drain_deadline_unix_ms: cap.drain_deadline_unix_ms,
                });
            }
            NodeLifecycleState::Active
            | NodeLifecycleState::Cordoned
            | NodeLifecycleState::Retired => {}
        }
    }

    plan.nodes_to_drain = select_wave_drain_nodes(state, rollout, wave_pct);
    plan.pods_to_delete_drained
        .sort_by(|a, b| a.pod_name.cmp(&b.pod_name));
    plan.pods_blocking_drain
        .sort_by(|a, b| a.pod_name.cmp(&b.pod_name));
    plan
}

#[cfg(test)]
mod tests {
    use super::{K8sWorkerPod, plan_k8s_rollout_sync};
    use crate::{
        ControlPlane, CreateRequest, IdempotencyKey, MemoryStore, NodeEvent, NodeHeartbeatMetrics,
        NodeId, NodeLifecycleState, ReleaseCompatSpec, ReleaseManifest, RolloutPhase,
        RolloutRecord, RolloutStatus, RolloutStrategy, SandboxKey, SandboxPolicy, SandboxStateWire,
        SloGuardrails,
    };
    use mabox_core::{SandboxId, SandboxSpec};

    #[test]
    #[allow(clippy::too_many_lines)]
    fn k8s_on_delete_sync_deletes_only_drained_empty_pods_and_protects_active_vms() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let n_drained = NodeId::new("k8s-worker-1").unwrap();
        let n_busy = NodeId::new("k8s-worker-2").unwrap();
        let n_new = NodeId::new("k8s-worker-3").unwrap();

        for (node, rel) in [(&n_drained, "v1"), (&n_busy, "v1"), (&n_new, "v2")] {
            plane
                .heartbeat_with_metrics(
                    node.clone(),
                    NodeHeartbeatMetrics {
                        capacity_cpu: 8,
                        capacity_memory_mib: 16_384,
                        pool: "default".to_owned(),
                        release_id: rel.to_owned(),
                        ..NodeHeartbeatMetrics::default()
                    },
                    1_000,
                )
                .unwrap();
        }
        // Put a live sandbox on n_busy so it stays Draining (MUST NOT be deleted!).
        let sb = SandboxKey::new("acme", SandboxId::new("sb-k8s-live").unwrap()).unwrap();
        let created = plane
            .create_with_policy(
                CreateRequest {
                    key: sb.clone(),
                    spec: SandboxSpec {
                        image_ref: "alpine:latest".to_owned(),
                        vcpu_count: 1,
                        memory_mib: 256,
                        hard_ttl: None,
                        lease_ttl: None,
                        renewal_window: std::time::Duration::from_secs(30),
                    },
                    idempotency_key: IdempotencyKey::new("k8s-c1").unwrap(),
                    now_unix_ms: 1_100,
                },
                SandboxPolicy::default(),
            )
            .unwrap();
        let assigned = plane
            .assign_node(
                &sb,
                &n_busy,
                created.sandbox.revision,
                IdempotencyKey::new("k8s-a1").unwrap(),
            )
            .unwrap();
        plane
            .apply_node_event(
                &sb,
                NodeEvent {
                    operation_id: assigned.operation_id,
                    sandbox: "sb-k8s-live".to_owned(),
                    observed: SandboxStateWire::Running,
                    generation: assigned.generation,
                    fence_token: assigned.fence_token,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
            )
            .unwrap();

        plane
            .set_node_lifecycle_state(
                &n_drained,
                NodeLifecycleState::Draining,
                Some("rollout".to_owned()),
                Some(60_000),
                1_200,
            )
            .unwrap();
        plane
            .set_node_lifecycle_state(
                &n_busy,
                NodeLifecycleState::Draining,
                Some("rollout".to_owned()),
                Some(60_000),
                1_200,
            )
            .unwrap();
        let _ = plane.register_release(&ReleaseManifest {
            release_id: "v2".to_owned(),
            created_unix_ms: 1_000,
            git_sha: "abc".to_owned(),
            schema_version: 2,
            min_protocol_version: 1,
            max_protocol_version: 2,
            artifacts: crate::ReleaseArtifacts::default(),
            images: crate::ReleaseImages::default(),
            runtime_compat: ReleaseCompatSpec::default(),
            notes: None,
        });

        let rollout = RolloutRecord {
            rollout_id: "ro-k8s-1".to_owned(),
            pool: "default".to_owned(),
            from_release_id: "v1".to_owned(),
            target_release_id: "v2".to_owned(),
            requested_strategy: RolloutStrategy::SurgeAndDrain,
            effective_strategy: RolloutStrategy::SurgeAndDrain,
            phase: RolloutPhase::WorkerWaves,
            status: RolloutStatus::Running,
            waves: RolloutRecord::default_waves(30),
            current_wave_index: 0,
            slo_guardrails: SloGuardrails::default(),
            auto_promote: true,
            auto_rollback: true,
            max_surge: 1,
            drain_deadline_ms: 60_000,
            last_slo_report: None,
            rollback_reason: None,
            created_unix_ms: 1_200,
            updated_unix_ms: 1_200,
            completed_unix_ms: None,
        };
        let state = plane.state().unwrap();
        let pods = vec![
            K8sWorkerPod {
                namespace: "mabox".to_owned(),
                pod_name: "mabox-node-aaa".to_owned(),
                node_id: "k8s-worker-1".to_owned(),
                release_id: "v1".to_owned(),
                ready: true,
            },
            K8sWorkerPod {
                namespace: "mabox".to_owned(),
                pod_name: "mabox-node-bbb".to_owned(),
                node_id: "k8s-worker-2".to_owned(),
                release_id: "v1".to_owned(),
                ready: true,
            },
            K8sWorkerPod {
                namespace: "mabox".to_owned(),
                pod_name: "mabox-node-ccc".to_owned(),
                node_id: "k8s-worker-3".to_owned(),
                release_id: "v2".to_owned(),
                ready: true,
            },
        ];

        let plan = plan_k8s_rollout_sync(&state, &rollout, &pods);
        assert_eq!(plan.upgraded_pods_count, 1);
        assert_eq!(plan.pods_to_delete_drained.len(), 1);
        assert_eq!(plan.pods_to_delete_drained[0].pod_name, "mabox-node-aaa");
        assert_eq!(plan.pods_blocking_drain.len(), 1);
        assert_eq!(plan.pods_blocking_drain[0].pod_name, "mabox-node-bbb");
        assert_eq!(plan.pods_blocking_drain[0].active_sandboxes, 1);

        // Non-running rollouts (Paused, RollingBack, RolledBack, Failed, Succeeded) must be no-ops.
        for status in [
            RolloutStatus::Paused,
            RolloutStatus::RollingBack,
            RolloutStatus::RolledBack,
            RolloutStatus::Failed,
            RolloutStatus::Succeeded,
        ] {
            let mut stopped = rollout.clone();
            stopped.status = status;
            let noop = plan_k8s_rollout_sync(&state, &stopped, &pods);
            assert_eq!(noop.pods_to_delete_drained.len(), 0);
            assert_eq!(noop.nodes_to_drain.len(), 0);
            assert_eq!(noop.track_a_handover_nodes.len(), 0);
        }

        // Drained node hosting an unbacked Paused/Stopping/Dormant sandbox MUST NOT be deleted!
        let mut state_with_unbacked = state.clone();
        state_with_unbacked.sandboxes.push(crate::PersistedSandbox {
            tenant: "acme".to_owned(),
            sandbox: "sb-unbacked-paused".to_owned(),
            spec: crate::PersistedSpec {
                image_ref: "alpine:latest".to_owned(),
                vcpu_count: 1,
                memory_mib: 256,
                hard_ttl_ms: None,
                lease_ttl_ms: None,
                renewal_window_ms: 30_000,
            },
            desired: crate::DesiredState::Paused,
            observed: SandboxStateWire::Paused,
            runtime_generation: 1,
            fence_token: 1,
            assigned_node: Some("k8s-worker-1".to_owned()),
            checkpoint: None,
            lease: crate::LeaseRecord {
                expires_at_unix_ms: None,
                hard_deadline_unix_ms: None,
                renewal_window_ms: 30_000,
            },
            revision: 2,
            policy: SandboxPolicy::default(),
            last_activity_unix_ms: 1_200,
            pending_assignment: false,
            restore_outcome: None,
        });
        let protected_plan = plan_k8s_rollout_sync(&state_with_unbacked, &rollout, &pods);
        assert_eq!(protected_plan.pods_to_delete_drained.len(), 0);
        assert!(
            protected_plan
                .pods_blocking_drain
                .iter()
                .any(|p| p.pod_name == "mabox-node-aaa")
        );
    }
}
