//! Integration, crash-recovery, and lock-free multi-thread concurrency tests
//! for [`LsmStore`] (`fjall` v3 LSM-tree + `papaya` lock-free concurrent maps).

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mabox_control::{
    AutopausePolicy, ControlError, ControlPlane, ControlState, ControlStore, CreateRequest,
    DesiredState, ExecRequest, IdempotencyKey, LsmDurability, LsmStore, MemoryStore, MountSpec,
    NetworkAction, NetworkDirection, NetworkPolicy, NetworkRule, NodeEvent, NodeExecResult, NodeId,
    OperationKind, OperationPhase, SandboxKey, SandboxPolicy, SandboxStateWire, StoreError,
    VaultRef,
};
use mabox_core::{SandboxId, SandboxSpec, SandboxState};
use serde_json::json;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path = std::env::temp_dir().join(format!(
            "mabox-lsm-{prefix}-{}-{seq}-{stamp}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn key(tenant: &str, sandbox: &str) -> SandboxKey {
    SandboxKey::new(tenant, SandboxId::new(sandbox).expect("sandbox id")).expect("sandbox key")
}

fn spec_with_leases(hard_ms: Option<u64>, lease_ms: Option<u64>) -> SandboxSpec {
    SandboxSpec {
        image_ref: "/rootfs.ext4".into(),
        vcpu_count: 2,
        memory_mib: 512,
        hard_ttl: hard_ms.map(Duration::from_millis),
        lease_ttl: lease_ms.map(Duration::from_millis),
        renewal_window: Duration::from_millis(5_000),
    }
}

fn rich_policy(autopause_enabled: bool, idle_ttl_ms: u64, grace_period_ms: u64) -> SandboxPolicy {
    SandboxPolicy {
        profile: None,
        pool: mabox_control::DEFAULT_POOL_ID.into(),
        autopause: AutopausePolicy {
            enabled: autopause_enabled,
            idle_ttl_ms,
            grace_period_ms,
        },
        network: NetworkPolicy {
            default_ingress: NetworkAction::Deny,
            default_egress: NetworkAction::Allow,
            rules: vec![NetworkRule {
                direction: NetworkDirection::Egress,
                action: NetworkAction::Deny,
                cidr: "169.254.169.254/32".into(),
                port_start: 80,
                port_end: 80,
                protocol: "tcp".into(),
            }],
            ..NetworkPolicy::default()
        },
        vaults: vec![VaultRef {
            name: "api-key".into(),
            secret_ref: "gcp://secret/api-key".into(),
            mount_path: "/run/secrets/api-key".into(),
            read_only: true,
        }],
        mounts: vec![MountSpec {
            name: "workspace".into(),
            source: "gcs://bucket/workspace".into(),
            mount_path: "/workspace".into(),
            read_only: false,
            ..MountSpec::default()
        }],
        secrets: Vec::new(),
        ..SandboxPolicy::default()
    }
}

fn strip_dynamic_timestamps(mut state: ControlState) -> ControlState {
    for event in &mut state.audit_events {
        if event.actor == "control-plane" {
            event.at_unix_ms = 0;
        }
    }
    for sandbox in &mut state.sandboxes {
        if sandbox.last_activity_unix_ms > 1_000_000_000_000 {
            sandbox.last_activity_unix_ms = 0;
        }
    }
    for checkpoint in &mut state.checkpoints {
        if checkpoint.created_unix_ms > 1_000_000_000_000 {
            checkpoint.created_unix_ms = 0;
        }
    }
    for op in &mut state.operations {
        if op
            .terminal_at_unix_ms
            .is_some_and(|ts| ts > 1_000_000_000_000)
        {
            op.terminal_at_unix_ms = Some(0);
        }
    }
    for node in &mut state.nodes {
        if node
            .last_unexpected_restart_unix_ms
            .is_some_and(|ts| ts > 1_000_000_000_000)
        {
            node.last_unexpected_restart_unix_ms = Some(0);
        }
    }
    state
}

#[test]
#[allow(clippy::too_many_lines)]
fn lsm_store_full_lifecycle_matches_memory_store_and_recovers_after_reopen() {
    let dir = TempDir::new("lifecycle");
    let mut mem = ControlPlane::new(MemoryStore::default());
    let mut lsm = ControlPlane::new(LsmStore::open(&dir.path).expect("open lsm"));
    lsm.check_ready().expect("lsm ready");

    let node_a = NodeId::new("node-a").expect("node-a");
    let node_b = NodeId::new("node-b").expect("node-b");
    let sb1 = key("tenant-alpha", "sb-primary");
    let sb2 = key("tenant-alpha", "sb-hard-expiring");
    let sb3 = key("tenant-beta", "sb-no-autopause");
    let sb_fork = key("tenant-alpha", "sb-forked");

    // 1. Create with rich policies + idempotent replay + conflict.
    let policy1 = rich_policy(true, 10_000, 2_000);
    let create_req = CreateRequest {
        key: sb1.clone(),
        spec: spec_with_leases(Some(100_000), Some(30_000)),
        idempotency_key: IdempotencyKey::new("create-sb1").expect("idem"),
        now_unix_ms: 1_000,
    };
    let c_mem = mem
        .create_with_policy(create_req.clone(), policy1.clone())
        .expect("mem create");
    let c_lsm = lsm
        .create_with_policy(create_req.clone(), policy1.clone())
        .expect("lsm create");
    assert_eq!(c_lsm, c_mem);
    assert!(!c_lsm.replayed);

    let replay_mem = mem
        .create_with_policy(create_req.clone(), policy1.clone())
        .expect("mem replay");
    let replay_lsm = lsm
        .create_with_policy(create_req, policy1)
        .expect("lsm replay");
    assert_eq!(replay_lsm, replay_mem);
    assert!(replay_lsm.replayed);

    assert!(matches!(
        lsm.create_with_policy(
            CreateRequest {
                key: sb1.clone(),
                spec: spec_with_leases(Some(200_000), Some(30_000)),
                idempotency_key: IdempotencyKey::new("create-sb1").expect("idem"),
                now_unix_ms: 1_000,
            },
            rich_policy(true, 10_000, 2_000),
        ),
        Err(ControlError::IdempotencyConflict)
    ));

    let req2 = CreateRequest {
        key: sb2.clone(),
        spec: spec_with_leases(Some(12_000), Some(10_000)),
        idempotency_key: IdempotencyKey::new("create-sb2").expect("idem"),
        now_unix_ms: 1_000,
    };
    let pol2 = rich_policy(true, 5_000, 1_000);
    mem.create_with_policy(req2.clone(), pol2.clone())
        .expect("mem sb2");
    lsm.create_with_policy(req2, pol2).expect("lsm sb2");

    let req3 = CreateRequest {
        key: sb3.clone(),
        spec: spec_with_leases(None, None),
        idempotency_key: IdempotencyKey::new("create-sb3").expect("idem"),
        now_unix_ms: 1_000,
    };
    mem.create(req3.clone()).expect("mem sb3");
    lsm.create(req3).expect("lsm sb3");

    // 2. Heartbeat + assign + pending_node_commands.
    for (node, cpu, mem_mib, now) in [
        (&node_a, 8, 16_384, 2_000),
        (&node_a, 16, 32_768, 2_500),
        (&node_b, 8, 16_384, 2_600),
    ] {
        mem.heartbeat(node.clone(), cpu, mem_mib, now)
            .expect("mem hb");
        lsm.heartbeat(node.clone(), cpu, mem_mib, now)
            .expect("lsm hb");
    }

    let cmd1_mem = mem
        .assign_node(
            &sb1,
            &node_a,
            1,
            IdempotencyKey::new("assign-1").expect("idem"),
        )
        .expect("mem assign 1");
    let cmd1_lsm = lsm
        .assign_node(
            &sb1,
            &node_a,
            1,
            IdempotencyKey::new("assign-1").expect("idem"),
        )
        .expect("lsm assign 1");
    assert_eq!(cmd1_lsm, cmd1_mem);

    let cmd2_mem = mem
        .assign_node(
            &sb2,
            &node_a,
            1,
            IdempotencyKey::new("assign-2").expect("idem"),
        )
        .expect("mem assign 2");
    let cmd2_lsm = lsm
        .assign_node(
            &sb2,
            &node_a,
            1,
            IdempotencyKey::new("assign-2").expect("idem"),
        )
        .expect("lsm assign 2");
    assert_eq!(cmd2_lsm, cmd2_mem);

    let cmd3_mem = mem
        .assign_node(
            &sb3,
            &node_b,
            1,
            IdempotencyKey::new("assign-3").expect("idem"),
        )
        .expect("mem assign 3");
    let cmd3_lsm = lsm
        .assign_node(
            &sb3,
            &node_b,
            1,
            IdempotencyKey::new("assign-3").expect("idem"),
        )
        .expect("lsm assign 3");
    assert_eq!(cmd3_lsm, cmd3_mem);

    assert_eq!(
        lsm.pending_node_commands(&node_a).expect("lsm pending a"),
        mem.pending_node_commands(&node_a).expect("mem pending a")
    );
    assert_eq!(
        lsm.pending_node_commands(&node_b).expect("lsm pending b"),
        mem.pending_node_commands(&node_b).expect("mem pending b")
    );

    // 3. Node events + stale fence rejection.
    for (sb, cmd) in [(&sb1, &cmd1_lsm), (&sb2, &cmd2_lsm), (&sb3, &cmd3_lsm)] {
        let ev = NodeEvent {
            operation_id: cmd.operation_id.clone(),
            sandbox: sb.sandbox.as_str().to_owned(),
            generation: cmd.generation,
            fence_token: cmd.fence_token,
            observed: SandboxStateWire::Running,
            checkpoint: None,
            error: None,
            attestation: None,
        };
        assert_eq!(
            lsm.apply_node_event(sb, ev.clone()).expect("lsm event"),
            mem.apply_node_event(sb, ev).expect("mem event")
        );
    }
    assert!(matches!(
        lsm.apply_node_event(
            &sb1,
            NodeEvent {
                operation_id: cmd1_lsm.operation_id.clone(),
                sandbox: sb1.sandbox.as_str().to_owned(),
                generation: cmd1_lsm.generation,
                fence_token: cmd1_lsm.fence_token + 99,
                observed: SandboxStateWire::Running,
                checkpoint: None,
                error: None,
                attestation: None,
            },
        ),
        Err(ControlError::StaleFence { .. })
    ));

    // 4. Exec + binary stdout/stderr + get_operation.
    let exec_req = ExecRequest {
        request_id: 77,
        program: "/bin/sh".into(),
        args: vec!["-c".into(), "echo hi".into()],
        cwd: Some("/workspace".into()),
        ..ExecRequest::default()
    };
    let exec_mem = mem
        .exec(
            &sb1,
            3,
            IdempotencyKey::new("exec-1").expect("idem"),
            exec_req.clone(),
        )
        .expect("mem exec");
    let exec_lsm = lsm
        .exec(
            &sb1,
            3,
            IdempotencyKey::new("exec-1").expect("idem"),
            exec_req,
        )
        .expect("lsm exec");
    assert_eq!(exec_lsm.operation_id, exec_mem.operation_id);
    assert_eq!(exec_lsm.request, exec_mem.request);
    assert_eq!(
        lsm.pending_node_execs(&node_a).expect("lsm pending exec"),
        mem.pending_node_execs(&node_a).expect("mem pending exec")
    );

    let exec_result = NodeExecResult {
        operation_id: exec_lsm.operation_id.clone(),
        sandbox: sb1.sandbox.as_str().to_owned(),
        generation: exec_lsm.request.generation,
        fence_token: exec_lsm.request.fence_token,
        request_id: 77,
        stdout: vec![0_u8, 1, 2, 0xff, b'o', b'k'],
        stderr: vec![0x80, b'w'],
        exit_code: 0,
        error: None,
        attestation: None,
    };
    assert_eq!(
        lsm.apply_node_exec_result(&sb1, exec_result.clone())
            .expect("lsm exec result"),
        mem.apply_node_exec_result(&sb1, exec_result)
            .expect("mem exec result")
    );
    let (fetched_op, fetched_res) = lsm
        .get_operation(&exec_lsm.operation_id)
        .expect("get op")
        .expect("op exists");
    assert_eq!(fetched_op.kind, OperationKind::Exec);
    assert_eq!(fetched_op.phase, OperationPhase::Succeeded);
    assert_eq!(
        fetched_res.expect("result").stdout,
        vec![0_u8, 1, 2, 0xff, b'o', b'k']
    );

    // 5. Lease renewal + autopause + reconcile + pause + fork + restore + resume + restart + destroy + audit.
    assert_eq!(
        lsm.renew_lease(&sb1, 4, 20_000, 3_000).expect("lsm renew"),
        mem.renew_lease(&sb1, 4, 20_000, 3_000).expect("mem renew")
    );
    for probe_ts in [5_999, 6_000, 12_999, 13_000, 15_000, 101_000] {
        assert_eq!(
            lsm.autopause_due(probe_ts).expect("lsm autopause"),
            mem.autopause_due(probe_ts).expect("mem autopause")
        );
    }
    let rec_mem = mem.reconcile_autopause(15_000).expect("mem reconcile");
    let rec_lsm = lsm.reconcile_autopause(15_000).expect("lsm reconcile");
    assert_eq!(rec_lsm, rec_mem);
    let pause_cmd = rec_lsm[0].command.clone().expect("pause cmd");
    let pause_ev = NodeEvent {
        operation_id: pause_cmd.operation_id,
        sandbox: sb1.sandbox.as_str().to_owned(),
        generation: pause_cmd.generation,
        fence_token: pause_cmd.fence_token,
        observed: SandboxStateWire::Paused,
        checkpoint: Some(mabox_control::CheckpointRef {
            source_sandbox: sb1.sandbox.as_str().to_owned(),
            checkpoint_id: "autopause-sb-primary-3000".into(),
        }),
        error: None,
        attestation: None,
    };
    assert_eq!(
        lsm.apply_node_event(&sb1, pause_ev.clone())
            .expect("lsm pause"),
        mem.apply_node_event(&sb1, pause_ev).expect("mem pause")
    );

    assert_eq!(
        lsm.fork(
            &sb1,
            sb_fork.clone(),
            IdempotencyKey::new("fork-1").expect("idem"),
            16_000
        )
        .expect("lsm fork"),
        mem.fork(
            &sb1,
            sb_fork.clone(),
            IdempotencyKey::new("fork-1").expect("idem"),
            16_000
        )
        .expect("mem fork")
    );
    assert_eq!(
        lsm.restore(
            &sb_fork,
            &node_b,
            1,
            IdempotencyKey::new("restore-1").expect("idem")
        )
        .expect("lsm restore"),
        mem.restore(
            &sb_fork,
            &node_b,
            1,
            IdempotencyKey::new("restore-1").expect("idem")
        )
        .expect("mem restore")
    );
    assert_eq!(
        lsm.resume(&sb1, 7, IdempotencyKey::new("resume-1").expect("idem"))
            .expect("lsm resume"),
        mem.resume(&sb1, 7, IdempotencyKey::new("resume-1").expect("idem"))
            .expect("mem resume")
    );
    assert_eq!(
        lsm.reconcile_node_restart(&node_b).expect("lsm restart"),
        mem.reconcile_node_restart(&node_b).expect("mem restart")
    );
    let destroy_mem = mem
        .destroy(&sb2, 3, IdempotencyKey::new("destroy-sb2").expect("idem"))
        .expect("mem destroy");
    let destroy_lsm = lsm
        .destroy(&sb2, 3, IdempotencyKey::new("destroy-sb2").expect("idem"))
        .expect("lsm destroy");
    assert_eq!(destroy_lsm, destroy_mem);
    let destroy_cmd = destroy_lsm.command.expect("destroy cmd");
    let stop_ev = NodeEvent {
        operation_id: destroy_cmd.operation_id,
        sandbox: sb2.sandbox.as_str().to_owned(),
        generation: destroy_cmd.generation,
        fence_token: destroy_cmd.fence_token,
        observed: SandboxStateWire::Stopped,
        checkpoint: None,
        error: None,
        attestation: None,
    };
    let stopped_lsm = lsm
        .apply_node_event(&sb2, stop_ev.clone())
        .expect("lsm stop");
    let stopped_mem = mem.apply_node_event(&sb2, stop_ev).expect("mem stop");
    assert_eq!(stopped_lsm, stopped_mem);
    assert_eq!(stopped_lsm.observed, SandboxState::Stopped);
    assert_eq!(stopped_lsm.desired, DesiredState::Stopped);
    assert_eq!(stopped_lsm.assigned_node, None);

    assert_eq!(
        lsm.record_audit(
            "tenant-alpha",
            "sb-primary",
            "gateway.inspect",
            "tester",
            20_000,
            None,
            json!({"ok": true}),
        )
        .expect("lsm audit"),
        mem.record_audit(
            "tenant-alpha",
            "sb-primary",
            "gateway.inspect",
            "tester",
            20_000,
            None,
            json!({"ok": true}),
        )
        .expect("mem audit")
    );

    let mem_state = strip_dynamic_timestamps(mem.state().expect("mem state"));
    let lsm_state = strip_dynamic_timestamps(lsm.state().expect("lsm state"));
    assert_eq!(lsm_state, mem_state);

    // Drop the LSM store completely and re-open from disk to prove full crash recovery.
    drop(lsm);
    let reopened = ControlPlane::new(LsmStore::open(&dir.path).expect("reopen lsm"));
    let reopened_state = strip_dynamic_timestamps(reopened.state().expect("reopened state"));
    assert_eq!(reopened_state, mem_state);
    assert_eq!(
        reopened.audit_events().expect("reopened audit").len(),
        mem_state.audit_events.len()
    );
}

#[test]
fn lsm_store_lock_free_parallel_concurrency_zero_conflicts() {
    let dir = TempDir::new("parallel");
    let shared = LsmStore::open(&dir.path).expect("open lsm");
    let workers = 8_usize;
    let per_worker = 50_usize;

    // 1. 8 threads creating 400 distinct sandboxes in parallel -> ZERO conflicts!
    thread::scope(|scope| {
        for worker in 0..workers {
            let store = shared.clone();
            scope.spawn(move || {
                for idx in 0..per_worker {
                    let sb = format!("lsm-w{worker}-s{idx}");
                    store
                        .create_with_policy(
                            &CreateRequest {
                                key: key("tenant-lsm", &sb),
                                spec: spec_with_leases(None, Some(60_000)),
                                idempotency_key: IdempotencyKey::new(format!("idem-{sb}"))
                                    .expect("idem"),
                                now_unix_ms: 1_000 + (worker * 100 + idx) as u64,
                            },
                            &SandboxPolicy::default(),
                        )
                        .expect("lock-free distinct create must never conflict");
                }
            });
        }
    });

    let state = shared.load().expect("load state");
    assert_eq!(state.sandboxes.len(), workers * per_worker);
    assert_eq!(state.operations.len(), workers * per_worker);
    assert_eq!(state.idempotency.len(), workers * per_worker);
    assert_eq!(state.audit_events.len(), workers * per_worker);

    // 2. 8 threads racing renew_lease on the SAME sandbox -> EXACTLY 1 winner, 7 RevisionConflict.
    let target = key("tenant-lsm", "lsm-w0-s0");
    let wins = AtomicUsize::new(0);
    let conflicts = AtomicUsize::new(0);
    thread::scope(|scope| {
        for worker in 0..workers {
            let store = shared.clone();
            let target = target.clone();
            let wins = &wins;
            let conflicts = &conflicts;
            scope.spawn(move || {
                match store.renew_lease(&target, 1, 10_000, 5_000 + worker as u64) {
                    Ok(record) => {
                        assert_eq!(record.revision, 2);
                        wins.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(ControlError::RevisionConflict { expected: 1, .. }) => {
                        conflicts.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(other) => panic!("unexpected renew error: {other}"),
                }
            });
        }
    });
    assert_eq!(wins.load(Ordering::Relaxed), 1);
    assert_eq!(conflicts.load(Ordering::Relaxed), workers - 1);

    // 3. 8 threads racing create with the SAME (tenant, idempotency_key) -> 1 creator, 7 replays.
    let created = AtomicUsize::new(0);
    let replayed = AtomicUsize::new(0);
    thread::scope(|scope| {
        for _ in 0..workers {
            let store = shared.clone();
            let created = &created;
            let replayed = &replayed;
            scope.spawn(move || {
                let result = store
                    .create_with_policy(
                        &CreateRequest {
                            key: key("tenant-lsm", "shared-idem-sb"),
                            spec: spec_with_leases(None, None),
                            idempotency_key: IdempotencyKey::new("shared-idem-key").expect("idem"),
                            now_unix_ms: 9_000,
                        },
                        &SandboxPolicy::default(),
                    )
                    .expect("concurrent idempotent create must succeed or replay");
                if result.replayed {
                    replayed.fetch_add(1, Ordering::Relaxed);
                } else {
                    created.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
    });
    assert_eq!(created.load(Ordering::Relaxed), 1);
    assert_eq!(replayed.load(Ordering::Relaxed), workers - 1);

    shared.flush().expect("flush lsm");
    drop(shared);

    // Reopen and verify every concurrent write survived intact.
    let reopened = LsmStore::open(&dir.path).expect("reopen parallel lsm");
    let recovered = reopened.load().expect("load recovered");
    assert_eq!(recovered.sandboxes.len(), workers * per_worker + 1);
    assert_eq!(
        reopened
            .get_public_sandbox(&target)
            .expect("target")
            .revision,
        2
    );
}

#[test]
fn lsm_store_save_and_commit_support_migration_and_sync_durability() {
    let dir = TempDir::new("migrate");
    let mut mem = ControlPlane::new(MemoryStore::default());
    for idx in 0..5_u64 {
        mem.create(CreateRequest {
            key: key("t-mig", &format!("mig-{idx}")),
            spec: spec_with_leases(None, None),
            idempotency_key: IdempotencyKey::new(format!("mig-{idx}")).expect("idem"),
            now_unix_ms: 1_000 + idx,
        })
        .expect("mem create");
    }
    let exported = mem.state().expect("exported");

    let mut store =
        LsmStore::open_with_durability(&dir.path, LsmDurability::SyncData).expect("open sync");
    assert_eq!(store.durability(), LsmDurability::SyncData);
    assert_eq!(store.path(), dir.path.as_path());
    store.save(&exported).expect("migrate save");
    assert_eq!(store.load().expect("load migrated"), exported);

    // Stale save with same revision must return Conflict.
    assert!(matches!(store.save(&exported), Err(StoreError::Conflict)));

    // Direct commit with a stale before state must return Conflict; matching before commits cleanly.
    mem.create(CreateRequest {
        key: key("t-mig", "mig-next"),
        spec: spec_with_leases(None, None),
        idempotency_key: IdempotencyKey::new("mig-next").expect("idem"),
        now_unix_ms: 2_000,
    })
    .expect("mem create next");
    let next = mem.state().expect("next state");
    let empty_before = ControlState::default();
    assert!(matches!(
        store.commit(&empty_before, &next),
        Err(StoreError::Conflict)
    ));
    store.commit(&exported, &next).expect("valid commit");
    assert_eq!(store.load().expect("after commit"), next);
}

#[test]
fn lsm_store_sync_data_group_commit_recovers_all_parallel_writes() {
    let dir = TempDir::new("group-commit");
    let store = LsmStore::open_with_durability(&dir.path, LsmDurability::SyncData)
        .expect("open sync-data lsm");
    let workers = 8_usize;
    let per_worker = 12_usize;

    thread::scope(|scope| {
        for worker in 0..workers {
            let store = store.clone();
            scope.spawn(move || {
                let policy = SandboxPolicy::default();
                for idx in 0..per_worker {
                    let name = format!("gc-w{worker}-s{idx}");
                    let sb = key("tenant-gc", &name);
                    store
                        .create_with_policy(
                            &CreateRequest {
                                key: sb,
                                spec: spec_with_leases(None, None),
                                idempotency_key: IdempotencyKey::new(format!("idem-{name}"))
                                    .expect("idem"),
                                now_unix_ms: 10_000 + (worker * per_worker + idx) as u64,
                            },
                            &policy,
                        )
                        .expect("group-commit create");
                }
            });
        }
    });

    drop(store);
    let reopened = LsmStore::open_with_durability(&dir.path, LsmDurability::SyncData)
        .expect("reopen group-commit lsm");
    let recovered = reopened.load().expect("load recovered");
    assert_eq!(recovered.sandboxes.len(), workers * per_worker);
    assert_eq!(recovered.operations.len(), workers * per_worker);
    assert_eq!(recovered.audit_events.len(), workers * per_worker);
}

#[test]
fn lsm_store_reconciles_hard_expired_leases_and_prunes_aged_history() {
    let dir = TempDir::new("reap-prune");
    let store = LsmStore::open(&dir.path).expect("open lsm");
    let node_a = NodeId::new("node-a").expect("node");
    store.heartbeat(&node_a, 8, 16_384, 1_000).expect("hb");

    // 1. Assigned running sandbox with hard deadline = 1_000 + 5_000 = 6_000.
    let sb_assigned = key("t-reap", "sb-assigned");
    store
        .create_with_policy(
            &CreateRequest {
                key: sb_assigned.clone(),
                spec: spec_with_leases(Some(5_000), Some(5_000)),
                idempotency_key: IdempotencyKey::new("reap-create-1").expect("idem"),
                now_unix_ms: 1_000,
            },
            &SandboxPolicy::default(),
        )
        .expect("create assigned");
    let cmd = store
        .assign_node(
            &sb_assigned,
            &node_a,
            1,
            &IdempotencyKey::new("reap-assign-1").expect("idem"),
        )
        .expect("assign");
    store
        .apply_node_event(
            &sb_assigned,
            &NodeEvent {
                operation_id: cmd.operation_id,
                sandbox: "sb-assigned".into(),
                generation: cmd.generation,
                fence_token: cmd.fence_token,
                observed: SandboxStateWire::Running,
                checkpoint: None,
                error: None,
                attestation: None,
            },
        )
        .expect("running");

    // 2. Unassigned sandbox with hard deadline = 6_000.
    let sb_unassigned = key("t-reap", "sb-unassigned");
    store
        .create_with_policy(
            &CreateRequest {
                key: sb_unassigned.clone(),
                spec: spec_with_leases(Some(5_000), Some(5_000)),
                idempotency_key: IdempotencyKey::new("reap-create-2").expect("idem"),
                now_unix_ms: 1_000,
            },
            &SandboxPolicy::default(),
        )
        .expect("create unassigned");

    assert_eq!(store.active_sandbox_count("t-reap"), 2);
    assert_eq!(store.expired_leases_due_items(5_999).len(), 0);
    assert_eq!(store.expired_leases_due_items(6_000).len(), 2);

    let reaped = store.reconcile_expired_leases(6_000).expect("reconcile");
    assert_eq!(reaped.len(), 2);
    // Assigned sandbox gets a Destroy command; unassigned sandbox is stopped immediately.
    assert_eq!(
        store
            .get_public_sandbox(&sb_assigned)
            .expect("assigned")
            .desired,
        DesiredState::Stopped
    );
    assert_eq!(
        store
            .get_public_sandbox(&sb_unassigned)
            .expect("unassigned")
            .observed,
        SandboxState::Stopped
    );
    assert_eq!(store.active_sandbox_count("t-reap"), 1);

    // Record an aged audit event and verify bounded history pruning clears aged rows from RAM + disk.
    store
        .record_audit(
            "t-reap",
            "sb-unassigned",
            "custom.old",
            "tester",
            500,
            None,
            &json!({"aged": true}),
        )
        .expect("old audit");
    let before_audits = store.audit_events_list().len();
    let pruned = store
        .prune_history(Some(1_000), Some(u64::MAX), 100)
        .expect("prune");
    assert_eq!(pruned.audit_events_deleted, 1);
    assert!(pruned.operations_deleted >= 2);
    assert_eq!(store.audit_events_list().len(), before_audits - 1);

    drop(store);
    let reopened = LsmStore::open(&dir.path).expect("reopen pruned");
    assert_eq!(reopened.audit_events_list().len(), before_audits - 1);
}

#[test]
fn mabox_autoscaler_binary_exits_nonzero_on_invalid_cli_arg_issue_145() {
    let status = std::process::Command::new(env!("CARGO_BIN_EXE_mabox-autoscaler"))
        .arg("--bogus-flag-issue-145")
        .status()
        .expect("spawn mabox-autoscaler");
    assert!(
        !status.success(),
        "mabox-autoscaler main() must return non-zero ExitCode on invalid flag"
    );
}
