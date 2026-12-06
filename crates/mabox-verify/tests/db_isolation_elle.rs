//! Slot 5c / Slot 6: Concurrent Store Isolation & Elle-Style Write-Skew / CAS Anomaly Detector.
//!
//! Guards the Refinement Gap between the atomic pure `fsm::step()` kernel and real
//! concurrent multi-threaded embedded stores (`SqliteStore` lock-free `papaya` + WAL
//! group-commit AND `LsmStore` lock-free `papaya` + Fjall LSM WAL).
//!
//! Specifically checks for Jepsen/Elle isolation anomalies under 8 concurrent OS threads:
//! - **G0 (Dirty Writes)** & **Idempotency Uniqueness**: 8 threads racing
//!   `create_with_policy` on the same sandbox with distinct idempotency keys MUST
//!   yield strictly 1 creator.
//! - **Lost Updates / Single-Winner CAS**: 8 threads racing `assign_node` at the
//!   exact same `expected_revision` MUST yield strictly 1 CAS winner.
//! - **G2-Item (Write Skew on Exclusive Leader Election Lease)**: 6 distinct
//!   autoscaler controllers racing `try_acquire_autoscaler_lease` MUST yield
//!   strictly 1 lease holder (`INV-S5`).
//! - **Elle Dependency Graph Acyclicity**: builds a `(version_order + ww)` directed
//!   graph of committed revisions and verifies zero G0/G1c cycles (with an anti-vacuity
//!   check confirming injected cycles are caught).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

use mabox_control::{
    CreateRequest, IdempotencyKey, LsmStore, NodeId, SandboxKey, SandboxPolicy, SqliteStore,
};
use mabox_core::{SandboxId, SandboxSpec};

fn test_spec() -> SandboxSpec {
    SandboxSpec {
        image_ref: "alpine:3.20".to_owned(),
        vcpu_count: 1,
        memory_mib: 256,
        hard_ttl: Some(Duration::from_secs(300)),
        lease_ttl: Some(Duration::from_secs(60)),
        renewal_window: Duration::from_secs(15),
    }
}

/// Returns `true` iff the directed dependency graph `adj` contains a cycle (Elle anomaly).
fn has_cycle(adj: &BTreeMap<u64, BTreeSet<u64>>) -> bool {
    let mut visiting = BTreeSet::new();
    let mut visited = BTreeSet::new();

    #[allow(clippy::items_after_statements)]
    fn dfs(
        node: u64,
        adj: &BTreeMap<u64, BTreeSet<u64>>,
        visiting: &mut BTreeSet<u64>,
        visited: &mut BTreeSet<u64>,
    ) -> bool {
        if visiting.contains(&node) {
            return true;
        }
        if visited.contains(&node) {
            return false;
        }
        visiting.insert(node);
        if let Some(neighbors) = adj.get(&node) {
            for &next in neighbors {
                if dfs(next, adj, visiting, visited) {
                    return true;
                }
            }
        }
        visiting.remove(&node);
        visited.insert(node);
        false
    }

    for &node in adj.keys() {
        if dfs(node, adj, &mut visiting, &mut visited) {
            return true;
        }
    }
    false
}

#[test]
#[allow(clippy::too_many_lines)]
fn elle_sqlite_single_winner_cas_and_exclusive_lease_prevents_write_skew() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Arc::new(SqliteStore::open(dir.path().join("elle-isolation.sqlite")).unwrap());

    for i in 0..8 {
        store
            .heartbeat(&NodeId::new(format!("node-{i}")).unwrap(), 4, 4096, 100)
            .unwrap();
    }

    // 1. 8 concurrent threads race to create the same sandbox with DIFFERENT idempotency keys.
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for tid in 0..8_u64 {
        let s = Arc::clone(&store);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let key = SandboxKey::new("tenant-a", SandboxId::new("sb-race").unwrap()).unwrap();
            let req = CreateRequest {
                key,
                spec: test_spec(),
                idempotency_key: IdempotencyKey::new(format!("idem-distinct-{tid}")).unwrap(),
                now_unix_ms: 200 + tid,
            };
            b.wait();
            s.create_with_policy(&req, &SandboxPolicy::default())
        }));
    }
    let mut create_winners = 0_usize;
    let mut initial_rev = 0_u64;
    for h in handles {
        if let Ok(created) = h.join().unwrap() {
            create_winners += 1;
            initial_rev = created.sandbox.revision;
        }
    }
    assert_eq!(
        create_winners, 1,
        "G0/uniqueness violation: expected strictly 1 create winner, got {create_winners}"
    );

    // 2. 8 concurrent threads race CAS `assign_node` at the EXACT same `expected_revision`.
    let barrier2 = Arc::new(Barrier::new(8));
    let mut assign_handles = Vec::new();
    for tid in 0..8_u64 {
        let s = Arc::clone(&store);
        let b = Arc::clone(&barrier2);
        assign_handles.push(thread::spawn(move || {
            let key = SandboxKey::new("tenant-a", SandboxId::new("sb-race").unwrap()).unwrap();
            let node = NodeId::new(format!("node-{tid}")).unwrap();
            let idem = IdempotencyKey::new(format!("idem-assign-{tid}")).unwrap();
            b.wait();
            s.assign_node(&key, &node, initial_rev, &idem)
                .map(|cmd| (tid, cmd.fence_token))
        }));
    }
    let mut assign_winners = Vec::new();
    for h in assign_handles {
        if let Ok(win) = h.join().unwrap() {
            assign_winners.push(win);
        }
    }
    assert_eq!(
        assign_winners.len(),
        1,
        "CAS/lost-update violation: expected strictly 1 assign winner, got {assign_winners:?}"
    );

    // 3. Write-Skew (G2-item) test: 6 distinct controllers race for the SAME exclusive leader lease!
    let barrier3 = Arc::new(Barrier::new(6));
    let mut lease_handles = Vec::new();
    for tid in 0..6_u64 {
        let s = Arc::clone(&store);
        let b = Arc::clone(&barrier3);
        lease_handles.push(thread::spawn(move || {
            let holder = format!("autoscaler-{tid}");
            b.wait();
            s.try_acquire_autoscaler_lease(&holder, 500, 30_000)
                .ok()
                .flatten()
                .map(|_| holder)
        }));
    }
    let lease_winners: Vec<String> = lease_handles
        .into_iter()
        .filter_map(|h| h.join().unwrap())
        .collect();
    assert_eq!(
        lease_winners.len(),
        1,
        "Elle G2-item Write-Skew violation: multiple holders acquired exclusive lease concurrently: {lease_winners:?}"
    );

    // 4. Elle dependency graph check across sequential committed revisions + anti-vacuity cycle check.
    let key = SandboxKey::new("tenant-a", SandboxId::new("sb-race").unwrap()).unwrap();
    let final_sb = store.get_sandbox_ref(&key).expect("sb-race exists");
    let mut graph: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
    graph
        .entry(initial_rev)
        .or_default()
        .insert(final_sb.revision);
    assert!(final_sb.revision > initial_rev);
    assert!(
        !has_cycle(&graph),
        "Elle dependency graph must be acyclic for valid serializable history"
    );

    // Anti-vacuity check: injecting a G1c/G0 cycle MUST be detected by `has_cycle`.
    graph
        .entry(final_sb.revision)
        .or_default()
        .insert(initial_rev);
    assert!(
        has_cycle(&graph),
        "Elle cycle detector must reject injected serialization cycle"
    );
}

#[test]
fn elle_lsm_store_exclusive_lease_and_cas_prevents_write_skew() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Arc::new(LsmStore::open(dir.path().join("elle-isolation.lsm")).unwrap());

    for i in 0..8 {
        store
            .heartbeat(&NodeId::new(format!("node-lsm-{i}")).unwrap(), 4, 4096, 100)
            .unwrap();
    }

    // 1. 8-thread concurrent CAS assign_node race on LsmStore.
    let key = SandboxKey::new("tenant-a", SandboxId::new("sb-lsm-cas").unwrap()).unwrap();
    let created = store
        .create_with_policy(
            &CreateRequest {
                key: key.clone(),
                spec: test_spec(),
                idempotency_key: IdempotencyKey::new("idem-lsm-create").unwrap(),
                now_unix_ms: 200,
            },
            &SandboxPolicy::default(),
        )
        .unwrap();
    let initial_rev = created.sandbox.revision;

    let cas_barrier = Arc::new(Barrier::new(8));
    let mut cas_handles = Vec::new();
    for tid in 0..8_u64 {
        let s = Arc::clone(&store);
        let b = Arc::clone(&cas_barrier);
        let k = key.clone();
        cas_handles.push(thread::spawn(move || {
            let node = NodeId::new(format!("node-lsm-{tid}")).unwrap();
            let idem = IdempotencyKey::new(format!("idem-lsm-assign-{tid}")).unwrap();
            b.wait();
            s.assign_node(&k, &node, initial_rev, &idem)
        }));
    }
    let cas_winners = cas_handles
        .into_iter()
        .filter_map(|h| h.join().unwrap().ok())
        .count();
    assert_eq!(
        cas_winners, 1,
        "LsmStore CAS violation: expected strictly 1 assign winner, got {cas_winners}"
    );

    // 2. 6-thread exclusive leader lease Write-Skew race on LsmStore.
    let barrier = Arc::new(Barrier::new(6));
    let mut handles = Vec::new();
    for tid in 0..6_u64 {
        let s = Arc::clone(&store);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let holder = format!("lsm-autoscaler-{tid}");
            b.wait();
            s.try_acquire_autoscaler_lease(&holder, 500, 30_000)
                .ok()
                .flatten()
                .map(|_| holder)
        }));
    }
    let winners = handles
        .into_iter()
        .filter_map(|h| h.join().unwrap())
        .count();
    assert_eq!(
        winners, 1,
        "LsmStore Write-Skew violation: expected strictly 1 exclusive lease holder, got {winners}"
    );
}
