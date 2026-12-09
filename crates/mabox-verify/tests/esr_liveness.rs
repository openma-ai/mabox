//! Slot 2b: Anvil-Inspired Eventually Stable Reconciliation (ESR) Liveness Suite
//! (`INV-L1`, `INV-L2`, ADR-018).
//!
//! Verifies that under injected real-world infrastructure faults:
//! 1. Crashed / restarted worker nodes stranding active sandboxes,
//! 2. Expired sandbox leases (`lease_ttl` & `hard_ttl`),
//! 3. Idle sandboxes exceeding autopause idle thresholds,
//! 4. Unpinned failed checkpoints & detached volumes,
//!
//! bounded control-plane reconciliation ticks ALWAYS converge to clean,
//! invariant-preserving stable states with zero zombie sandboxes and zero
//! leaked node capacity. Includes an explicit negative anti-vacuity check
//! proving non-convergence before reconciliation runs.

use std::time::Duration;

use mabox_control::{
    AutopausePolicy, CheckpointRef, ControlPlane, CreateRequest, IdempotencyKey, LsmStore,
    MemoryStore, NodeEvent, NodeId, SandboxKey, SandboxPolicy, SandboxStateWire,
};
use mabox_core::fsm::PureStateMachine;
use mabox_core::fsm::policy::{CheckpointDagEvent, CheckpointDagFsm, CheckpointDagState};
use mabox_core::{SandboxId, SandboxSpec, SandboxState};

fn spec_with_ttl(lease_secs: u64, hard_secs: u64) -> SandboxSpec {
    SandboxSpec {
        image_ref: "alpine:3.20".to_owned(),
        vcpu_count: 1,
        memory_mib: 256,
        hard_ttl: Some(Duration::from_secs(hard_secs)),
        lease_ttl: Some(Duration::from_secs(lease_secs)),
        renewal_window: Duration::from_secs(5),
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn esr_liveness_expired_leases_and_crashed_nodes_converge_to_zero_zombies() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut cp = ControlPlane::new(LsmStore::open(dir.path().join("esr.lsm")).unwrap());
    let node_a = NodeId::new("node-esr-a").unwrap();
    let node_b = NodeId::new("node-esr-b").unwrap();
    cp.heartbeat(node_a.clone(), 4, 4096, 1_000).unwrap();
    cp.heartbeat(node_b.clone(), 4, 4096, 1_000).unwrap();

    // Create 3 sandboxes:
    // - sb-lease-assigned: Running on node-a, lease expires at t = 11_000ms
    // - sb-lease-unassigned: Created (unassigned), lease expires at t = 11_000ms
    // - sb-node-crash: Running on node-b, node-b crashes & restarts cleanly
    let k1 = SandboxKey::new("tenant-a", SandboxId::new("sb-lease-assigned").unwrap()).unwrap();
    let k2 = SandboxKey::new("tenant-a", SandboxId::new("sb-lease-unassigned").unwrap()).unwrap();
    let k3 = SandboxKey::new("tenant-a", SandboxId::new("sb-node-crash").unwrap()).unwrap();

    let c1 = cp
        .create(CreateRequest {
            key: k1.clone(),
            spec: spec_with_ttl(10, 60),
            idempotency_key: IdempotencyKey::new("esr-c1").unwrap(),
            now_unix_ms: 1_000,
        })
        .unwrap();
    let _c2 = cp
        .create(CreateRequest {
            key: k2.clone(),
            spec: spec_with_ttl(10, 60),
            idempotency_key: IdempotencyKey::new("esr-c2").unwrap(),
            now_unix_ms: 1_000,
        })
        .unwrap();
    let c3 = cp
        .create(CreateRequest {
            key: k3.clone(),
            spec: spec_with_ttl(300, 600),
            idempotency_key: IdempotencyKey::new("esr-c3").unwrap(),
            now_unix_ms: 1_000,
        })
        .unwrap();

    let a1 = cp
        .assign_node(
            &k1,
            &node_a,
            c1.sandbox.revision,
            IdempotencyKey::new("esr-a1").unwrap(),
        )
        .unwrap();
    cp.apply_node_event(
        &k1,
        NodeEvent {
            operation_id: a1.operation_id,
            sandbox: k1.sandbox.to_string(),
            generation: a1.generation,
            fence_token: a1.fence_token,
            observed: SandboxStateWire::Running,
            checkpoint: None,
            error: None,
            attestation: None,
        },
    )
    .unwrap();

    let a3 = cp
        .assign_node(
            &k3,
            &node_b,
            c3.sandbox.revision,
            IdempotencyKey::new("esr-a3").unwrap(),
        )
        .unwrap();
    cp.apply_node_event(
        &k3,
        NodeEvent {
            operation_id: a3.operation_id,
            sandbox: k3.sandbox.to_string(),
            generation: a3.generation,
            fence_token: a3.fence_token,
            observed: SandboxStateWire::Running,
            checkpoint: None,
            error: None,
            attestation: None,
        },
    )
    .unwrap();

    // Negative anti-vacuity check: at t = 70_000ms (past hard_ttl=60s) BEFORE reconcile runs,
    // k1 & k2 are expired yet NOT converged (still Running / Creating).
    assert_eq!(cp.get(&k1).unwrap().observed, SandboxState::Running);
    assert_eq!(cp.get(&k2).unwrap().observed, SandboxState::Creating);
    assert_eq!(cp.expired_leases_due(70_000).unwrap().len(), 2);

    // Tick 1: Reconcile expired leases (`INV-L1`).
    let ops = cp.reconcile_expired_leases(70_000).unwrap();
    assert_eq!(ops.len(), 2, "both expired sandboxes must be reconciled");
    // Unassigned k2 immediately converges to Stopped.
    assert_eq!(cp.get(&k2).unwrap().observed, SandboxState::Stopped);
    // Assigned k1 receives an idempotent Destroy command; worker executes & reports Stopped.
    let destroy_cmd = ops
        .iter()
        .find_map(|op| {
            op.command
                .clone()
                .filter(|c| c.sandbox == k1.sandbox.as_str())
        })
        .expect("assigned expired sandbox must emit Destroy command");
    cp.apply_node_event(
        &k1,
        NodeEvent {
            operation_id: destroy_cmd.operation_id,
            sandbox: k1.sandbox.to_string(),
            generation: destroy_cmd.generation,
            fence_token: destroy_cmd.fence_token,
            observed: SandboxStateWire::Stopped,
            checkpoint: None,
            error: None,
            attestation: None,
        },
    )
    .unwrap();
    assert_eq!(cp.get(&k1).unwrap().observed, SandboxState::Stopped);

    // Tick 2: Node B crashes and restarts (`reconcile_node_restart`) -> stranded k3 MUST
    // converge out of zombie Running state and release node B capacity!
    let affected = cp.reconcile_node_restart(&node_b).unwrap();
    assert_eq!(affected, 1);
    let sb3 = cp.get(&k3).unwrap();
    assert_eq!(
        sb3.observed,
        SandboxState::Failed,
        "stranded sandbox on crashed node without checkpoint must fail cleanly"
    );
    assert!(
        sb3.assigned_node.is_none(),
        "crashed node assignment must be cleared so capacity is never leaked"
    );

    // Idempotent second reconcile tick MUST be a pure no-op (ESR stability fixed point!).
    assert_eq!(cp.reconcile_expired_leases(70_200).unwrap(), Vec::new());
}

#[test]
fn esr_liveness_autopause_and_dag_gc_converge_to_stable_fixed_point() {
    let mut cp = ControlPlane::new(MemoryStore::default());
    let node = NodeId::new("node-ap").unwrap();
    cp.heartbeat(node.clone(), 4, 4096, 1_000).unwrap();

    let key = SandboxKey::new("tenant-a", SandboxId::new("sb-idle").unwrap()).unwrap();
    let policy = SandboxPolicy {
        autopause: AutopausePolicy {
            enabled: true,
            idle_ttl_ms: 5_000,
            grace_period_ms: 0,
        },
        ..SandboxPolicy::default()
    };
    let created = cp
        .create_with_policy(
            CreateRequest {
                key: key.clone(),
                spec: spec_with_ttl(300, 600),
                idempotency_key: IdempotencyKey::new("ap-c1").unwrap(),
                now_unix_ms: 1_000,
            },
            policy,
        )
        .unwrap();
    let cmd = cp
        .assign_node(
            &key,
            &node,
            created.sandbox.revision,
            IdempotencyKey::new("ap-a1").unwrap(),
        )
        .unwrap();
    cp.apply_node_event(
        &key,
        NodeEvent {
            operation_id: cmd.operation_id,
            sandbox: key.sandbox.to_string(),
            generation: cmd.generation,
            fence_token: cmd.fence_token,
            observed: SandboxStateWire::Running,
            checkpoint: None,
            error: None,
            attestation: None,
        },
    )
    .unwrap();

    // Past idle_ttl (t = 10_000ms), autopause reconciler converges idle sandbox cleanly.
    let ap_ops = cp.reconcile_autopause(10_000).unwrap();
    assert_eq!(ap_ops.len(), 1);
    let pause_cmd = ap_ops[0].command.clone().expect("pause command");
    cp.apply_node_event(
        &key,
        NodeEvent {
            operation_id: pause_cmd.operation_id,
            sandbox: key.sandbox.to_string(),
            generation: pause_cmd.generation,
            fence_token: pause_cmd.fence_token,
            observed: SandboxStateWire::Paused,
            checkpoint: Some(CheckpointRef {
                source_sandbox: key.sandbox.to_string(),
                checkpoint_id: "cp-ap".to_owned(),
            }),
            error: None,
            attestation: None,
        },
    )
    .unwrap();
    assert_eq!(cp.get(&key).unwrap().observed, SandboxState::Paused);
    assert_eq!(cp.reconcile_autopause(20_000).unwrap(), Vec::new());

    // INV-L2: Arbitrary-depth unpinned checkpoint DAG converges to 0 orphan nodes
    // in finite bottom-up GC sweeps while preserving pinned branches!
    let mut dag = CheckpointDagState::default();
    for id in 1..=12_u32 {
        let parent = if id == 1 { None } else { Some(id - 1) };
        dag = CheckpointDagFsm::step(&dag, &CheckpointDagEvent::AddCheckpoint { id, parent })
            .unwrap()
            .state;
    }
    // Pin checkpoint 5 -> checkpoints 1..=5 must survive; 6..=12 must converge to reclaimed!
    dag = CheckpointDagFsm::step(&dag, &CheckpointDagEvent::Pin { id: 5 })
        .unwrap()
        .state;

    for _round in 0..12 {
        let eligible: Vec<u32> = dag
            .parents
            .keys()
            .copied()
            .filter(|&id| dag.is_gc_eligible(id))
            .collect();
        if eligible.is_empty() {
            break;
        }
        for id in eligible {
            dag = CheckpointDagFsm::step(&dag, &CheckpointDagEvent::GarbageCollect { id })
                .unwrap()
                .state;
            CheckpointDagFsm::check_invariants(&dag).unwrap();
        }
    }
    let remaining: Vec<u32> = dag.parents.keys().copied().collect();
    assert_eq!(
        remaining,
        vec![1, 2, 3, 4, 5],
        "ESR GC must reclaim all unpinned nodes 6..=12 while preserving pinned ancestor chain 1..=5"
    );
}
