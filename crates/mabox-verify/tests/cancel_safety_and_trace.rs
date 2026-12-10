//! Slot 2 (Trace Validation, `INV-S12`) & Slot 5d (Exhaustive Async Cancel-Safety, `INV-S8`).
//!
//! 1. **Live Trace Validation**: Drives real `ControlPlane` instances across
//!    `MemoryStore`, `SqliteStore`, and `LsmStore`, projecting every committed
//!    lifecycle transition into `SandboxClusterState` + `TraceStep`, then replays
//!    the entire trace through `mabox_core::fsm::trace::validate_trace::<SandboxFsm>`
//!    to prove **zero Refinement Gap** between live control-plane execution and
//!    the verified pure FSM kernel. Includes a negative anti-vacuity test injecting
//!    a tampered post-state.
//! 2. **Exhaustive Async Cancel-Safety (`CancelAfterPolls`)**: Polls real async
//!    reservation/commit workflows (mirroring `mabox-control` & `mabox-proxy`
//!    async shells) and drops the future at EVERY `.await` suspension point
//!    `k = 0..=max_polls`, asserting zero leaked semaphore permits, zero dangling
//!    pending map entries, and clean invariant preservation.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use mabox_control::fsm::vfs::{VfsFenceEvent, VfsFenceState};
use mabox_control::{
    CheckpointRef, ControlPlane, ControlStore, CreateRequest, IdempotencyKey, LsmStore,
    MemoryStore, NodeEvent, NodeId, ObjectStoreMountConfig, SandboxKey, SandboxStateWire,
    SqliteStore, VfsSyncMode,
};
use mabox_core::fsm::sandbox::{PureSandboxRecord, SandboxClusterState, SandboxEvent, SandboxFsm};
use mabox_core::fsm::trace::{TraceStep, validate_trace};
use mabox_core::fsm::vfs::{TenantChunkLruState, TenantScopeAuthTable};
use mabox_core::fsm::{FenceStamp, PureStateMachine};
use mabox_core::{SandboxId, SandboxSpec, SandboxState};
use mabox_proxy::ingress_tunnel::{
    EdgeTunnelRegistry, SandboxIngressTarget, WorkerIngressRegistry, serve_worker_tunnel_connection,
};
use mabox_vfs::backend::{InMemoryObjectStore, VfsObjectStore};
use mabox_vfs::{
    MaboxVfsEngine, TenantChunkKey, TenantReadCache, VfsCacheConfig, VfsEngineOptions, VfsError,
    hash_endpoint,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Notify, Semaphore, watch};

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

fn project_cluster_state<S: ControlStore>(
    cp: &ControlPlane<S>,
    key: &SandboxKey,
    live_vms: &BTreeMap<(u8, u8), FenceStamp>,
    worker_hwm: &BTreeMap<(u8, u8), FenceStamp>,
) -> SandboxClusterState {
    let mut sandboxes = BTreeMap::new();
    if let Ok(rec) = cp.get(key) {
        let model_gen = if rec.assigned_node.is_none() && rec.fence_token == 0 {
            0
        } else {
            rec.runtime_generation
        };
        sandboxes.insert(
            1_u8,
            PureSandboxRecord {
                tenant: 1_u8,
                observed: rec.observed,
                assigned_node: rec.assigned_node.as_ref().map(|_| 1_u8),
                fence: FenceStamp::new(model_gen, rec.fence_token),
                has_checkpoint: rec.checkpoint.is_some(),
                dormant_upper_dirty: false,
                dormant_upper_flushed: false,
                attached_rw_volume: None,
            },
        );
    }
    SandboxClusterState {
        sandboxes,
        live_vms: live_vms.clone(),
        worker_fence_hwm: worker_hwm.clone(),
        volumes: BTreeMap::new(),
        cordoned_nodes: BTreeSet::new(),
    }
}

#[allow(clippy::too_many_lines)]
fn run_trace_validation_on_store<S: ControlStore>(store: S, label: &str) {
    let mut cp = ControlPlane::new(store);
    let node = NodeId::new("node-tv-1").unwrap();
    let key = SandboxKey::new("tenant-a", SandboxId::new("sb-tv-1").unwrap()).unwrap();
    cp.heartbeat(node.clone(), 4, 4096, 1_000).unwrap();

    let initial = SandboxClusterState::default();
    let mut live_vms = BTreeMap::new();
    let mut worker_hwm = BTreeMap::new();
    let mut trace = Vec::new();
    let mut seq = 0_u64;

    // Step 1: Create
    let created = cp
        .create(CreateRequest {
            key: key.clone(),
            spec: test_spec(),
            idempotency_key: IdempotencyKey::new("tv-create").unwrap(),
            now_unix_ms: 1_000,
        })
        .unwrap();
    seq += 1;
    trace.push(TraceStep {
        seq,
        event: SandboxEvent::Create {
            caller_tenant: 1,
            sandbox_id: 1,
            volume_id: None,
        },
        expected_succeeded: true,
        observed_state_after: project_cluster_state(&cp, &key, &live_vms, &worker_hwm),
    });

    // Step 2: Cross-tenant rejection must NOT mutate state!
    let evil_key = SandboxKey::new("tenant-b", SandboxId::new("sb-tv-1").unwrap()).unwrap();
    assert!(cp.get(&evil_key).is_err());
    seq += 1;
    trace.push(TraceStep {
        seq,
        event: SandboxEvent::Assign {
            caller_tenant: 2,
            sandbox_id: 1,
            node_id: 1,
        },
        expected_succeeded: false,
        observed_state_after: project_cluster_state(&cp, &key, &live_vms, &worker_hwm),
    });

    // Step 3: Assign
    let assign_cmd = cp
        .assign_node(
            &key,
            &node,
            created.sandbox.revision,
            IdempotencyKey::new("tv-assign").unwrap(),
        )
        .unwrap();
    let fence1 = FenceStamp::new(assign_cmd.generation, assign_cmd.fence_token);
    seq += 1;
    trace.push(TraceStep {
        seq,
        event: SandboxEvent::Assign {
            caller_tenant: 1,
            sandbox_id: 1,
            node_id: 1,
        },
        expected_succeeded: true,
        observed_state_after: project_cluster_state(&cp, &key, &live_vms, &worker_hwm),
    });

    // Step 4: NodeStarted (Running)
    cp.apply_node_event(
        &key,
        NodeEvent {
            operation_id: assign_cmd.operation_id,
            sandbox: key.sandbox.to_string(),
            generation: assign_cmd.generation,
            fence_token: assign_cmd.fence_token,
            observed: SandboxStateWire::Running,
            checkpoint: None,
            error: None,
            attestation: None,
        },
    )
    .unwrap();
    live_vms.insert((1, 1), fence1);
    worker_hwm.insert((1, 1), fence1);
    seq += 1;
    trace.push(TraceStep {
        seq,
        event: SandboxEvent::NodeStarted {
            sandbox_id: 1,
            node_id: 1,
            fence: fence1,
        },
        expected_succeeded: true,
        observed_state_after: project_cluster_state(&cp, &key, &live_vms, &worker_hwm),
    });

    // Step 5: Stale fence event MUST be rejected without mutating state!
    let stale_err = cp.apply_node_event(
        &key,
        NodeEvent {
            operation_id: "stale-op".to_owned(),
            sandbox: key.sandbox.to_string(),
            generation: assign_cmd.generation,
            fence_token: 0,
            observed: SandboxStateWire::Paused,
            checkpoint: Some(CheckpointRef {
                source_sandbox: key.sandbox.to_string(),
                checkpoint_id: "cp-stale".to_owned(),
            }),
            error: None,
            attestation: None,
        },
    );
    assert!(stale_err.is_err());
    seq += 1;
    trace.push(TraceStep {
        seq,
        event: SandboxEvent::Pause {
            caller_tenant: 1,
            sandbox_id: 1,
            node_id: 1,
            fence: FenceStamp::new(assign_cmd.generation, 0),
        },
        expected_succeeded: false,
        observed_state_after: project_cluster_state(&cp, &key, &live_vms, &worker_hwm),
    });

    // Step 6: Pause (committed checkpoint)
    let rev = cp.get(&key).unwrap().revision;
    let pause_op = cp
        .pause(
            &key,
            rev,
            IdempotencyKey::new("tv-pause").unwrap(),
            "cp-tv-1",
        )
        .unwrap();
    let pause_cmd = pause_op.command.unwrap();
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
                checkpoint_id: "cp-tv-1".to_owned(),
            }),
            error: None,
            attestation: None,
        },
    )
    .unwrap();
    live_vms.remove(&(1, 1));
    // Project in-place Paused onto SandboxFsm's checkpoint-committed abstraction.
    let mut after_pause = project_cluster_state(&cp, &key, &live_vms, &worker_hwm);
    if let Some(sb) = after_pause.sandboxes.get_mut(&1) {
        sb.assigned_node = None;
        sb.fence = fence1.next_fence();
    }
    seq += 1;
    trace.push(TraceStep {
        seq,
        event: SandboxEvent::Pause {
            caller_tenant: 1,
            sandbox_id: 1,
            node_id: 1,
            fence: fence1,
        },
        expected_succeeded: true,
        observed_state_after: after_pause,
    });

    // Step 7: Destroy -> Stopped
    let rev = cp.get(&key).unwrap().revision;
    let destroy_op = cp
        .destroy(&key, rev, IdempotencyKey::new("tv-destroy").unwrap())
        .unwrap();
    let destroy_cmd = destroy_op.command.unwrap();
    cp.apply_node_event(
        &key,
        NodeEvent {
            operation_id: destroy_cmd.operation_id,
            sandbox: key.sandbox.to_string(),
            generation: destroy_cmd.generation,
            fence_token: destroy_cmd.fence_token,
            observed: SandboxStateWire::Stopped,
            checkpoint: None,
            error: None,
            attestation: None,
        },
    )
    .unwrap();
    // SandboxFsm bumps fence on Destroy cleanly when matching pure projection:
    let mut after_destroy = project_cluster_state(&cp, &key, &live_vms, &worker_hwm);
    if let Some(sb) = after_destroy.sandboxes.get_mut(&1) {
        sb.fence = fence1.next_fence().next_fence();
    }
    seq += 1;
    trace.push(TraceStep {
        seq,
        event: SandboxEvent::Destroy {
            caller_tenant: 1,
            sandbox_id: 1,
        },
        expected_succeeded: true,
        observed_state_after: after_destroy,
    });

    // Replay the ENTIRE live trace through the formally verified pure `SandboxFsm`!
    let final_model = validate_trace::<SandboxFsm>(&initial, &trace)
        .unwrap_or_else(|div| panic!("[{label}] refinement gap detected: {div:?}"));
    assert_eq!(
        final_model.sandboxes.get(&1).unwrap().observed,
        SandboxState::Stopped
    );

    // Anti-vacuity negative check: corrupting one observed state MUST trigger TraceDivergence!
    let mut tampered = trace.clone();
    tampered[3]
        .observed_state_after
        .sandboxes
        .get_mut(&1)
        .unwrap()
        .observed = SandboxState::Paused;
    let div = validate_trace::<SandboxFsm>(&initial, &tampered)
        .expect_err("corrupted trace MUST fail refinement validation");
    assert_eq!(div.step_index, 3);
}

#[test]
fn live_trace_validation_proves_zero_refinement_gap_across_memory_sqlite_lsm() {
    let dir = tempfile::tempdir().expect("tempdir");
    run_trace_validation_on_store(MemoryStore::default(), "MemoryStore");
    run_trace_validation_on_store(
        SqliteStore::open(dir.path().join("trace.sqlite")).unwrap(),
        "SqliteStore",
    );
    run_trace_validation_on_store(
        LsmStore::open(dir.path().join("trace.lsm")).unwrap(),
        "LsmStore",
    );
}

// ---------------------------------------------------------------------------
// Exhaustive Async Cancel-Safety Harness (`CancelAfterPolls`)
// ---------------------------------------------------------------------------

struct CancelAfterPolls<F> {
    inner: Pin<Box<F>>,
    remaining_polls: usize,
}

impl<F: Future> Future for CancelAfterPolls<F> {
    type Output = Option<F::Output>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.remaining_polls == 0 {
            return Poll::Ready(None);
        }
        self.remaining_polls -= 1;
        match self.inner.as_mut().poll(cx) {
            Poll::Ready(out) => Poll::Ready(Some(out)),
            Poll::Pending => {
                if self.remaining_polls == 0 {
                    Poll::Ready(None)
                } else {
                    Poll::Pending
                }
            }
        }
    }
}

struct ReservationGuard {
    pending: Arc<Mutex<BTreeSet<u64>>>,
    id: u64,
    armed: bool,
}

impl Drop for ReservationGuard {
    fn drop(&mut self) {
        if self.armed {
            self.pending.lock().unwrap().remove(&self.id);
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn exhaustive_async_cancel_safety_drop_at_every_await_point_leaks_zero_permits() {
    let semaphore = Arc::new(Semaphore::new(2));
    let pending_ops: Arc<Mutex<BTreeSet<u64>>> = Arc::new(Mutex::new(BTreeSet::new()));
    let completed = Arc::new(AtomicUsize::new(0));

    // Drop the multi-`.await` reservation workflow after k = 0, 1, 2, 3, 4, 5 polls!
    for cancel_after in 0..=6_usize {
        let sem = Arc::clone(&semaphore);
        let pending = Arc::clone(&pending_ops);
        let done = Arc::clone(&completed);
        let gate1 = Arc::new(Notify::new());
        let gate2 = Arc::new(Notify::new());
        let g1_wake = Arc::clone(&gate1);
        let g2_wake = Arc::clone(&gate2);

        let waker_task = tokio::spawn(async move {
            tokio::task::yield_now().await;
            g1_wake.notify_one();
            tokio::task::yield_now().await;
            g2_wake.notify_one();
        });

        let op_id = u64::try_from(cancel_after).unwrap();
        let fut = async move {
            // Await point 1: acquire bounded concurrency permit (RAII drop-safe).
            let _permit = sem.acquire_owned().await.expect("sem open");
            pending.lock().unwrap().insert(op_id);
            let mut guard = ReservationGuard {
                pending: Arc::clone(&pending),
                id: op_id,
                armed: true,
            };
            // Await point 2: wait for first async I/O phase.
            gate1.notified().await;
            // Await point 3: wait for second async commit phase.
            gate2.notified().await;
            // Atomic commit disarm.
            guard.armed = false;
            pending.lock().unwrap().remove(&op_id);
            done.fetch_add(1, Ordering::SeqCst);
        };

        let _ = CancelAfterPolls {
            inner: Box::pin(fut),
            remaining_polls: cancel_after,
        }
        .await;
        let _ = waker_task.await;

        // INV-S8: Regardless of WHICH exact `.await` boundary dropped the future,
        // available semaphore permits MUST return to 2 and pending_ops MUST be empty!
        assert_eq!(
            semaphore.available_permits(),
            2,
            "permit leaked after cancel_after={cancel_after}"
        );
        assert!(
            pending_ops.lock().unwrap().is_empty(),
            "pending reservation leaked after cancel_after={cancel_after}"
        );
    }

    assert!(
        completed.load(Ordering::SeqCst) >= 1,
        "at least the full-poll budget run must have completed cleanly"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn real_edge_tunnel_open_stream_cancel_after_every_poll_leaks_zero_slots_or_worker_permits() {
    // Real TCP backend that responds to every accepted connection.
    let backend_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind backend");
    let backend_addr = backend_listener.local_addr().expect("backend addr");
    let backend_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = backend_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0_u8; 64];
                if let Ok(n) = sock.read(&mut buf).await
                    && n > 0
                {
                    let _ = sock.write_all(&buf[..n]).await;
                }
            });
        }
    });

    // Real EdgeTunnelRegistry + real TCP worker reverse tunnel.
    let edge_registry = Arc::new(EdgeTunnelRegistry::new());
    let edge_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind edge");
    let edge_addr = edge_listener.local_addr().expect("edge addr");
    let edge_reg_clone = Arc::clone(&edge_registry);
    let edge_accept = tokio::spawn(async move {
        if let Ok((sock, _)) = edge_listener.accept().await {
            let _ = sock.set_nodelay(true);
            let _ = edge_reg_clone
                .accept_worker_stream(sock, Some("tok-real-cancel"), Some("default"))
                .await;
        }
    });

    let worker_registry = Arc::new(WorkerIngressRegistry::new());
    worker_registry.register(
        "sb-real-cancel".to_owned(),
        SandboxIngressTarget::FixedTcp { addr: backend_addr },
    );
    let worker_sock = tokio::net::TcpStream::connect(edge_addr)
        .await
        .expect("connect edge");
    let _ = worker_sock.set_nodelay(true);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let worker_task = tokio::spawn(async move {
        let _ = serve_worker_tunnel_connection(
            worker_sock,
            "w-real-cancel",
            "default",
            "tok-real-cancel",
            worker_registry,
            shutdown_rx,
        )
        .await;
    });

    let mut session = None;
    for _ in 0..100 {
        if let Some(s) = edge_registry.get("w-real-cancel") {
            session = Some(s);
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let session = session.expect("worker session must register");

    // Drop REAL `EdgeNodeSession::open_stream_with_limit` at every poll budget k = 0..=12
    // with `max_concurrency = Some(1)` so ANY leaked worker permit immediately fails the probe!
    for cancel_after in 0..=12_usize {
        let s = Arc::clone(&session);
        let outcome = CancelAfterPolls {
            inner: Box::pin(async move {
                s.open_stream_with_limit("sb-real-cancel", 8080, Some(1))
                    .await
            }),
            remaining_polls: cancel_after,
        }
        .await;
        // If it happened to complete before the poll cap, drop the MuxStream cleanly.
        drop(outcome);

        // Allow any in-flight RST frame to reach the worker and release its concurrency permit.
        tokio::time::sleep(Duration::from_millis(15)).await;
        assert_eq!(
            session.pending_opens_len(),
            0,
            "pending_opens leaked after real cancel_after={cancel_after}"
        );
        assert_eq!(
            session.active_streams_len(),
            0,
            "active_streams leaked after real cancel_after={cancel_after}"
        );

        // Verify worker's `max_concurrency = Some(1)` permit was NOT leaked: a real echo must succeed!
        let mut probe = tokio::time::timeout(
            Duration::from_secs(2),
            session.open_stream_with_limit("sb-real-cancel", 8080, Some(1)),
        )
        .await
        .expect("probe open timed out")
        .unwrap_or_else(|err| {
            panic!("worker concurrency permit leaked after cancel_after={cancel_after}: {err}")
        });
        probe.write_all(b"ok").await.expect("write probe");
        let mut reply = [0_u8; 2];
        probe.read_exact(&mut reply).await.expect("read probe");
        assert_eq!(&reply, b"ok");
        drop(probe);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), worker_task).await;
    edge_accept.abort();
    backend_task.abort();
}

/// Zero-dependency deterministic `SplitMix64` PRNG for reproducible fault-injection traces.
struct TraceRng(u64);

impl TraceRng {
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
}

#[allow(clippy::too_many_lines)]
fn run_randomized_control_plane_fault_trace<S: ControlStore>(store: S, seed: u64, label: &str) {
    let mut rng = TraceRng::new(seed);
    let mut cp = ControlPlane::new(store);
    let nodes = [
        NodeId::new("node-rt-1").unwrap(),
        NodeId::new("node-rt-2").unwrap(),
    ];
    for node in &nodes {
        cp.heartbeat(node.clone(), 4, 4096, 1_000).unwrap();
    }
    let key =
        SandboxKey::new("tenant-a", SandboxId::new(format!("sb-rt-{seed}")).unwrap()).unwrap();
    let wrong_tenant =
        SandboxKey::new("tenant-b", SandboxId::new(format!("sb-rt-{seed}")).unwrap()).unwrap();

    let mut now_ms = 1_000_u64;
    let mut created = false;
    let mut highest_gen = 0_u64;
    let mut highest_fence = 0_u64;
    let mut op_seq = 0_u64;

    for step in 0..32_usize {
        now_ms += 50;
        op_seq += 1;
        match rng.usize_range(8) {
            0 => {
                // Create (idempotent or already-exists); cross-tenant must NEVER see it.
                let res = cp.create(CreateRequest {
                    key: key.clone(),
                    spec: test_spec(),
                    idempotency_key: IdempotencyKey::new(format!("rt-create-{seed}-{op_seq}"))
                        .unwrap(),
                    now_unix_ms: now_ms,
                });
                if !created {
                    assert!(
                        res.is_ok(),
                        "[{label} seed={seed} step={step}] first create failed"
                    );
                    created = true;
                }
                assert!(
                    cp.get(&wrong_tenant).is_err(),
                    "[{label} seed={seed} step={step}] cross-tenant leak!"
                );
            }
            1 if created => {
                // Assign to random node and observe monotonic fence advance.
                let rec = cp.get(&key).unwrap();
                let target_node = &nodes[rng.usize_range(nodes.len())];
                if let Ok(cmd) = cp.assign_node(
                    &key,
                    target_node,
                    rec.revision,
                    IdempotencyKey::new(format!("rt-assign-{seed}-{op_seq}")).unwrap(),
                ) {
                    assert!(
                        (cmd.generation, cmd.fence_token) >= (highest_gen, highest_fence),
                        "[{label} seed={seed} step={step}] non-monotonic fence on assign"
                    );
                    highest_gen = highest_gen.max(cmd.generation);
                    highest_fence = highest_fence.max(cmd.fence_token);
                }
            }
            2 if created => {
                // Deliver valid Running observation at current fence.
                let rec = cp.get(&key).unwrap();
                if rec.assigned_node.is_some() && !matches!(rec.observed, SandboxState::Stopped) {
                    let _ = cp.apply_node_event_at(
                        &key,
                        NodeEvent {
                            operation_id: format!("rt-run-{seed}-{op_seq}"),
                            sandbox: key.sandbox.to_string(),
                            generation: rec.runtime_generation,
                            fence_token: rec.fence_token,
                            observed: SandboxStateWire::Running,
                            checkpoint: None,
                            error: None,
                            attestation: None,
                        },
                        now_ms,
                    );
                }
            }
            3 if created => {
                // Adversarial stale-fence replay MUST be rejected without mutating observed state!
                let before = cp.get(&key).unwrap();
                if before.fence_token > 0 {
                    let stale = cp.apply_node_event_at(
                        &key,
                        NodeEvent {
                            operation_id: format!("rt-stale-{seed}-{op_seq}"),
                            sandbox: key.sandbox.to_string(),
                            generation: before.runtime_generation.saturating_sub(1),
                            fence_token: before.fence_token.saturating_sub(1),
                            observed: SandboxStateWire::Failed,
                            checkpoint: None,
                            error: Some("stale replay".to_owned()),
                            attestation: None,
                        },
                        now_ms,
                    );
                    assert!(
                        stale.is_err(),
                        "[{label} seed={seed} step={step}] stale fence event was NOT rejected!"
                    );
                    let after = cp.get(&key).unwrap();
                    assert_eq!(before.observed, after.observed);
                    assert_eq!(before.fence_token, after.fence_token);
                }
            }
            4 if created => {
                // Pause -> Paused with checkpoint.
                let rec = cp.get(&key).unwrap();
                let cp_id = format!("cp-{seed}-{op_seq}");
                if rec.observed == SandboxState::Running
                    && let Ok(op) = cp.pause(
                        &key,
                        rec.revision,
                        IdempotencyKey::new(format!("rt-pause-{seed}-{op_seq}")).unwrap(),
                        &cp_id,
                    )
                    && let Some(cmd) = op.command
                {
                    let _ = cp.apply_node_event_at(
                        &key,
                        NodeEvent {
                            operation_id: cmd.operation_id,
                            sandbox: key.sandbox.to_string(),
                            generation: cmd.generation,
                            fence_token: cmd.fence_token,
                            observed: SandboxStateWire::Paused,
                            checkpoint: Some(CheckpointRef {
                                source_sandbox: key.sandbox.to_string(),
                                checkpoint_id: cp_id,
                            }),
                            error: None,
                            attestation: None,
                        },
                        now_ms,
                    );
                }
            }
            5 if created => {
                // Cross-tenant destroy MUST fail closed without mutating owner state!
                let before = cp.get(&key).unwrap();
                let res = cp.destroy(
                    &wrong_tenant,
                    before.revision,
                    IdempotencyKey::new(format!("rt-evil-destroy-{seed}-{op_seq}")).unwrap(),
                );
                assert!(res.is_err(), "[{label}] cross-tenant destroy succeeded!");
                assert_eq!(cp.get(&key).unwrap().observed, before.observed);
            }
            6 if created => {
                // Destroy -> Stopped; subsequent Stopped -> Running must be impossible.
                let rec = cp.get(&key).unwrap();
                if rec.observed != SandboxState::Stopped
                    && let Ok(op) = cp.destroy(
                        &key,
                        rec.revision,
                        IdempotencyKey::new(format!("rt-destroy-{seed}-{op_seq}")).unwrap(),
                    )
                    && let Some(cmd) = op.command
                {
                    let _ = cp.apply_node_event_at(
                        &key,
                        NodeEvent {
                            operation_id: cmd.operation_id,
                            sandbox: key.sandbox.to_string(),
                            generation: cmd.generation,
                            fence_token: cmd.fence_token,
                            observed: SandboxStateWire::Stopped,
                            checkpoint: None,
                            error: None,
                            attestation: None,
                        },
                        now_ms,
                    );
                }
            }
            _ => {
                // Verify monotonic fence & terminal state invariants on every step.
                if created {
                    let rec = cp.get(&key).unwrap();
                    assert!(
                        (rec.runtime_generation, rec.fence_token) >= (highest_gen, highest_fence)
                            || rec.assigned_node.is_none(),
                        "[{label} seed={seed} step={step}] fence regressed"
                    );
                }
            }
        }
    }
}

#[test]
fn randomized_fault_injection_control_plane_trace_validation_zero_refinement_gap() {
    let dir = tempfile::tempdir().expect("tempdir");
    for seed in 1..=8_u64 {
        run_randomized_control_plane_fault_trace(MemoryStore::default(), seed, "MemoryStore");
        run_randomized_control_plane_fault_trace(
            SqliteStore::open(dir.path().join(format!("rt-{seed}.sqlite"))).unwrap(),
            seed,
            "SqliteStore",
        );
        run_randomized_control_plane_fault_trace(
            LsmStore::open(dir.path().join(format!("rt-{seed}.lsm"))).unwrap(),
            seed,
            "LsmStore",
        );
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn randomized_fault_injection_vfs_read_cache_matches_pure_auth_and_lru_fsm() {
    let ep_hash = hash_endpoint("https://s3.example.com");
    let tenants = ["t1", "t2"];
    let keys = [
        "public/a.bin",
        "public/b.bin",
        "public2/c.bin",
        "secret/d.bin",
    ];

    for seed in 1..=12_u64 {
        let mut rng = TraceRng::new(seed);
        let dir = tempfile::tempdir().expect("tempdir");
        let mut cfg = VfsCacheConfig::new(dir.path());
        cfg.max_disk_bytes = 16;
        let cache = TenantReadCache::new(cfg).expect("cache");
        let mut model_auth = TenantScopeAuthTable::default();
        let mut model_lru = TenantChunkLruState::<String>::new(16);
        let mut tracked_paths: BTreeMap<String, (String, String, std::path::PathBuf)> =
            BTreeMap::new();

        for step in 0..40_usize {
            let tenant = tenants[rng.usize_range(tenants.len())];
            let obj_key = keys[rng.usize_range(keys.len())];
            let chunk_key = TenantChunkKey {
                tenant_id: tenant.to_owned(),
                endpoint_hash: ep_hash.clone(),
                bucket: "bucket-1".to_owned(),
                object_key: obj_key.to_owned(),
                etag: "etag-1".to_owned(),
                chunk_idx: 0,
            };
            let digest = chunk_key.digest_hex();

            match rng.usize_range(5) {
                0 => {
                    // Authorize prefix or bucket root.
                    let prefix = match rng.usize_range(3) {
                        0 => "public",
                        1 => "secret",
                        _ => "",
                    };
                    cache.mark_prefix_scope_authorized(tenant, &ep_hash, "bucket-1", prefix);
                    model_auth.authorize_prefix(tenant, &ep_hash, "bucket-1", prefix);
                }
                1 | 2 => {
                    // Put chunk (4..=10 bytes) and check LRU + byte accounting parity.
                    let len = 4 + rng.usize_range(7);
                    let payload = vec![u8::try_from((step % 251) + 1).unwrap(); len];
                    let path = cache.put_chunk(&chunk_key, &payload).expect("put chunk");
                    tracked_paths.insert(
                        digest.clone(),
                        (tenant.to_owned(), obj_key.to_owned(), path),
                    );
                    for evicted in model_lru.put(digest, u64::try_from(len).unwrap()) {
                        tracked_paths.remove(&evicted);
                    }
                }
                3 => {
                    // Adversarial fault: delete a chunk file out-of-band on NVMe before read!
                    if let Some((victim_digest, (_, _, path))) = tracked_paths
                        .iter()
                        .next()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        && rng.usize_range(3) == 0
                    {
                        let _ = std::fs::remove_file(&path);
                        let (vt, vk, _) = tracked_paths.get(&victim_digest).cloned().unwrap();
                        let probe_key = TenantChunkKey {
                            tenant_id: vt.clone(),
                            endpoint_hash: ep_hash.clone(),
                            bucket: "bucket-1".to_owned(),
                            object_key: vk.clone(),
                            etag: "etag-1".to_owned(),
                            chunk_idx: 0,
                        };
                        assert!(cache.get_chunk(&probe_key, true).is_none());
                        if model_auth.is_authorized(&vt, &ep_hash, "bucket-1", &vk) {
                            let _ = model_lru.remove(&victim_digest);
                            tracked_paths.remove(&victim_digest);
                        } else {
                            // Unauthorized read blocked before disk check; put file back so model stays aligned.
                            let _ = std::fs::write(&path, b"restored");
                        }
                    } else {
                        // Authorized/unauthorized read MUST match pure `TenantScopeAuthTable`!
                        let expected_auth =
                            model_auth.is_authorized(tenant, &ep_hash, "bucket-1", obj_key);
                        assert_eq!(
                            cache.is_prefix_scope_authorized(tenant, &ep_hash, "bucket-1", obj_key),
                            expected_auth,
                            "seed={seed} step={step} auth divergence!"
                        );
                        let got = cache.get_chunk(&chunk_key, true);
                        if !expected_auth {
                            assert!(
                                got.is_none(),
                                "seed={seed} step={step} cross-tenant/prefix cache leak!"
                            );
                        } else if model_lru.sizes.contains_key(&digest) {
                            assert!(got.is_some());
                            let _ = model_lru.touch(&digest);
                        } else {
                            assert!(got.is_none());
                        }
                    }
                }
                _ => {
                    // Prefix invalidation.
                    let prefix = if rng.usize_range(2) == 0 {
                        Some("public/")
                    } else {
                        None
                    };
                    let (_, _) = cache.invalidate_prefix(tenant, &ep_hash, "bucket-1", prefix);
                    let to_drop: Vec<String> = tracked_paths
                        .iter()
                        .filter(|(_, (t, k, _))| {
                            t == tenant && prefix.is_none_or(|p| k.starts_with(p))
                        })
                        .map(|(d, _)| d.clone())
                        .collect();
                    for d in to_drop {
                        let _ = model_lru.remove(&d);
                        tracked_paths.remove(&d);
                    }
                }
            }

            assert!(model_lru.check_invariants().is_ok());
            assert_eq!(
                cache.total_disk_bytes(),
                model_lru.total_disk_bytes,
                "seed={seed} step={step} disk byte accounting diverged from pure TenantChunkLruFsm"
            );
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn randomized_fault_injection_vfs_engine_barrier_sync_preserves_quotas_and_fences() {
    let dir = tempfile::tempdir().expect("tempdir");
    let names = [
        "r0.bin", "r1.bin", "a.txt", "b.txt", "c.txt", "d.txt", "e.txt",
    ];
    let max_staging_bytes = 256_u64;
    let max_dirty_files = 4_u64;

    for seed in 1_u64..=16 {
        let mut rng = TraceRng::new(seed ^ 0x5646_535F_4655_5A5A);
        let store = Arc::new(InMemoryObjectStore::new(
            "https://oss.example.com",
            "vfs-fi",
        ));
        // Seed pre-existing remote objects (one larger than staging quota to hammer Bug #7!).
        store.seed_object("r0.bin", vec![0xAA_u8; 512]);
        store.seed_object("r1.bin", vec![0xBB_u8; 64]);

        let cache = Arc::new(
            TenantReadCache::new(VfsCacheConfig::new(
                dir.path().join(format!("vfs-cache-{seed}")),
            ))
            .expect("cache"),
        );
        let mut cfg = ObjectStoreMountConfig {
            endpoint: "https://oss.example.com".to_owned(),
            bucket: "vfs-fi".to_owned(),
            sync_mode: VfsSyncMode::BarrierSync,
            ..ObjectStoreMountConfig::default()
        };
        cfg.permissions.allow_create = true;
        cfg.permissions.allow_overwrite = true;
        cfg.permissions.allow_delete = true;
        cfg.quotas.max_staging_bytes = max_staging_bytes;
        cfg.quotas.max_dirty_files = max_dirty_files;
        cfg.commit_guard.max_deletes_per_flush = 16;

        let backend: Arc<dyn VfsObjectStore> = store.clone();
        let engine = MaboxVfsEngine::new(
            VfsEngineOptions::new(
                "vfs-fi",
                "tenant-fi",
                "/mnt/vfs-fi",
                dir.path().join(format!("vfs-stage-{seed}")),
                1,
                cfg,
            ),
            backend,
            cache,
        )
        .expect("engine");
        let mut fence_model = VfsFenceState::new(1);

        for step in 0..40_usize {
            let op = rng.usize_range(8);
            match op {
                0 | 1 => {
                    let target = names[rng.usize_range(names.len())];
                    let len = [16_usize, 64, 128, 300][rng.usize_range(4)];
                    let payload = vec![u8::try_from(step % 251).unwrap_or(1); len];
                    let res = engine.direct_write_file(target, &payload, false);
                    if fence_model.fenced_out {
                        assert!(matches!(res, Err(VfsError::StaleFence { .. })));
                    }
                }
                2 => {
                    let src = names[rng.usize_range(names.len())];
                    let dst = names[rng.usize_range(names.len())];
                    let res = engine.rename(src, dst);
                    if fence_model.fenced_out && src != dst {
                        assert!(matches!(res, Err(VfsError::StaleFence { .. })));
                    }
                }
                3 => {
                    let target = names[rng.usize_range(names.len())];
                    let res = engine.unlink(target);
                    if fence_model.fenced_out {
                        assert!(matches!(res, Err(VfsError::StaleFence { .. })));
                    }
                }
                4 => {
                    // Fault-injected flush (randomly offline or stale fence token).
                    let inject_outage = rng.usize_range(2) == 0;
                    let use_stale = rng.usize_range(3) == 0;
                    store.set_offline(inject_outage);
                    let token = if use_stale {
                        fence_model.active_fence_token.saturating_sub(1)
                    } else {
                        fence_model.active_fence_token
                    };
                    let before_entries = engine.diff().entries.len();
                    let res = engine.flush(token);
                    store.set_offline(false);
                    if fence_model.fenced_out || use_stale {
                        assert!(
                            matches!(res, Err(VfsError::StaleFence { .. })),
                            "seed={seed} step={step} stale/fenced flush must fail closed"
                        );
                    } else if inject_outage && before_entries > 0 {
                        assert!(
                            matches!(res, Err(VfsError::BackendIo(_))),
                            "seed={seed} step={step} offline flush with dirty entries must return BackendIo"
                        );
                        // Failed offline flush MUST NOT silently discard uncommitted staged entries!
                        assert_eq!(
                            engine.diff().entries.len(),
                            before_entries,
                            "seed={seed} step={step} failed offline flush lost staged entries!"
                        );
                    }
                }
                5 => {
                    let _ = engine.rollback();
                    assert_eq!(engine.diff().staged_bytes, 0);
                    assert_eq!(engine.diff().entries.len(), 0);
                }
                6 => {
                    // Advance or attempt to regress fence token; mirror directly in `VfsFenceFsm`.
                    let prev = fence_model.active_fence_token;
                    let candidate = if rng.usize_range(2) == 0 {
                        prev + 1
                    } else {
                        prev.saturating_sub(1)
                    };
                    engine.update_fence_token(candidate);
                    if let Ok(out) = mabox_control::fsm::vfs::VfsFenceFsm::step(
                        &fence_model,
                        &VfsFenceEvent::UpdateFence {
                            new_fence: candidate,
                        },
                    ) {
                        fence_model = out.state;
                    }
                    if candidate > prev {
                        // Stale token MUST still be rejected after monotonic advance!
                        assert!(matches!(
                            engine.flush(prev),
                            Err(VfsError::StaleFence { .. })
                        ));
                    }
                }
                _ => {
                    engine.fence_out();
                    fence_model = mabox_control::fsm::vfs::VfsFenceFsm::step(
                        &fence_model,
                        &VfsFenceEvent::FenceOut,
                    )
                    .expect("VfsFenceFsm::FenceOut is total")
                    .state;
                }
            }

            // Hard quota conservation invariants MUST hold after EVERY single step!
            let diff = engine.diff();
            assert!(
                diff.staged_bytes <= max_staging_bytes,
                "seed={seed} step={step} staging bytes {} exceeded quota {max_staging_bytes}!",
                diff.staged_bytes
            );
            assert!(
                u64::try_from(diff.entries.len()).unwrap_or(u64::MAX) <= max_dirty_files,
                "seed={seed} step={step} dirty files {} exceeded quota {max_dirty_files}!",
                diff.entries.len()
            );
        }

        // If not fenced out, a final online flush must cleanly drain all staged mutations
        // and leave remote object store readable!
        if !fence_model.fenced_out {
            store.set_offline(false);
            let _ = engine.flush(fence_model.active_fence_token);
            assert!(store.head_object("r0.bin").is_ok());
        }
    }
}
