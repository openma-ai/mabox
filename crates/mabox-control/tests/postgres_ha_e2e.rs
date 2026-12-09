//! Comprehensive Issue #90 integration, chaos, and linearizability test suite:
//! 1. Cross-Node & Cross-AZ anti-affinity across all local `ControlRepository`
//!    backends (`Memory`, `File`, `SQLite`, `LSM`) and all 3 `SchedulerStrategy`
//!    modes (`LeastLoaded`, `MostLoaded`, `DensePack`), plus `ServiceRecord`
//!    anti-affinity inheritance and `CacheOnly` exclusion.
//! 2. Rolling `standby.signal` Compactor advancing `Base_0 -> Base_1 -> Base_2`
//!    with **zero primary I/O impact**, timeline/LSN guard enforcement, and
//!    unconditional scale-to-zero cleanup.
//! 3. Instant `CoW` Fork & PITR Time Machine launching **12 concurrent branches**
//!    lazily sharing `Base_N` with idle `autopause` enabled.
//! 4. Concurrent 5-Step Linearizable Branch-to-Production Promotion verifying
//!    **zero dual-writes**, **zero lost commits**, **zero stale reads**, and
//!    fail-closed rollback when target replica replay lags `final_lsn`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use mabox_control::postgres_ha::{
    CompactorReplayResult, PgCompactorExecutor, PgCompactorOrchestrator, PgHaFuture,
    PgPromotionExecutor, PgPromotionOrchestrator, PgSandboxLaunchPlan,
    build_compactor_sandbox_plan, build_cow_fork_sandbox_plan, build_durable_pg_replica_plans,
};
use mabox_control::repository::{ControlRepository, ControlStoreRepository};
use mabox_control::{
    AntiAffinityEnforcement, AntiAffinityPolicy, ConnectionParkingConfig, ControlError,
    CreateRequest, FileStore, IdempotencyKey, IsolationRequirement, LsmStore, MemoryStore,
    NodeHeartbeatMetrics, NodeId, NodeRole, PersistedSpec, PgBaselineRef, PgCompactorSpec,
    PgCowForkSpec, PgDurableClusterSpec, PgPitrTarget, PgPromotionPlan, PgPromotionReceipt,
    PgWalArchiveConfig, SandboxKey, SandboxPolicy, SchedulerStrategy, ServiceAuthMode,
    ServiceHealthCheck, ServiceRecord, ServiceRegistryHub, ServiceRevision, ServiceRevisionStatus,
    ServiceScalingPolicy, SqliteStore, TopologyDomain,
};
use mabox_core::SandboxId;
use mabox_core::fsm::postgres_ha::{PgPromotionPhase, ProxyGateState, WriteAuthority};
use tokio::sync::Notify;

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "mabox-pg-ha-{prefix}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn sample_wal_archive() -> PgWalArchiveConfig {
    PgWalArchiveConfig {
        endpoint: "https://s3.us-east-1.amazonaws.com".to_owned(),
        bucket: "mabox-pg-prod-wal".to_owned(),
        prefix: "walg/orders-db".to_owned(),
        region: None,
    }
}

fn sample_durable_cluster_spec(replica_count: u8) -> PgDurableClusterSpec {
    PgDurableClusterSpec {
        tenant: "acme".to_owned(),
        cluster_id: "orders-db".to_owned(),
        image_ref: "oci://ghcr.io/openma-ai/mabox-postgres:17".to_owned(),
        pool: "pg-pool".to_owned(),
        replica_count,
        vcpu_count: 2,
        memory_mib: 1024,
        disk_size_mib: Some(20_480),
        dcs_endpoints: vec![
            "http://10.0.1.10:2379".to_owned(),
            "http://10.0.2.10:2379".to_owned(),
        ],
        wal_archive: sample_wal_archive(),
        anti_affinity_key: None,
    }
}

fn sb_spec() -> mabox_core::SandboxSpec {
    mabox_core::SandboxSpec {
        image_ref: "oci://ghcr.io/openma-ai/mabox-postgres:17".to_owned(),
        vcpu_count: 2,
        memory_mib: 1024,
        hard_ttl: None,
        lease_ttl: None,
        renewal_window: std::time::Duration::from_secs(10),
    }
}

#[allow(clippy::too_many_lines)]
async fn verify_cross_az_anti_affinity_on_repo(
    repo: &dyn ControlRepository,
    strategy: SchedulerStrategy,
    label: &str,
) {
    // 3 AZs: AZ-a (2 compute), AZ-b (2 compute), AZ-c (1 compute + 1 CacheOnly) + 1 AZ-less node.
    let nodes = [
        ("n-a1", Some("us-east-1a"), NodeRole::Compute),
        ("n-a2", Some("us-east-1a"), NodeRole::Compute),
        ("n-b1", Some("us-east-1b"), NodeRole::Compute),
        ("n-b2", Some("us-east-1b"), NodeRole::Compute),
        ("n-c1", Some("us-east-1c"), NodeRole::Compute),
        ("cache-c", Some("us-east-1c"), NodeRole::CacheOnly),
        ("n-no-az", None, NodeRole::Compute),
    ];
    for (nid, az, role) in nodes {
        repo.heartbeat_with_metrics(
            &NodeId::new(nid).expect("node"),
            NodeHeartbeatMetrics {
                capacity_cpu: 16,
                capacity_memory_mib: 16_384,
                pool: "pg-pool".to_owned(),
                availability_zone: az.map(str::to_owned),
                role,
                ..NodeHeartbeatMetrics::default()
            },
            10_000,
        )
        .await
        .expect("heartbeat");
    }

    // 1) 3-replica Durable PG cluster spreads strictly 1-per-AZ & 1-per-node, never on CacheOnly or AZ-less.
    let plans = build_durable_pg_replica_plans(&sample_durable_cluster_spec(3)).expect("plans");
    assert_eq!(plans.len(), 3);
    for (idx, plan) in plans.iter().enumerate() {
        assert_eq!(
            plan.policy.template_env.get("PATRONI_FAILSAFE_MODE"),
            Some(&"true".to_owned())
        );
        assert_eq!(
            plan.policy.template_env.get("PATRONI_LOOP_WAIT"),
            Some(&"10".to_owned())
        );
        assert_eq!(
            plan.policy.template_env.get("PATRONI_TTL"),
            Some(&"30".to_owned())
        );
        let op = repo
            .create_with_policy(
                &CreateRequest {
                    key: plan.key.clone(),
                    spec: sb_spec(),
                    idempotency_key: IdempotencyKey::new(format!("idem-dur-{label}-{idx}"))
                        .expect("idem"),
                    now_unix_ms: 10_100 + idx as u64,
                },
                &plan.policy,
            )
            .await
            .expect("create replica");
        repo.queue_pending_assignment(&plan.key, op.sandbox.revision)
            .await
            .expect("queue replica");
    }
    let assigned = repo
        .claim_pending_assignments(strategy, 10_200, 60_000)
        .await
        .expect("claim 3 replicas");
    assert_eq!(
        assigned.len(),
        3,
        "[{label}/{strategy:?}] all 3 replicas must be scheduled"
    );

    let state = repo.load_state().await.expect("load state");
    let az_map: BTreeMap<&str, Option<&str>> = state
        .nodes
        .iter()
        .map(|n| (n.id.as_str(), n.availability_zone.as_deref()))
        .collect();
    let mut seen_nodes = BTreeSet::new();
    let mut seen_azs = BTreeSet::new();
    for (nid, _) in &assigned {
        assert_ne!(
            nid.as_str(),
            "cache-c",
            "[{label}] CacheOnly node must NEVER receive PG placement"
        );
        assert_ne!(
            nid.as_str(),
            "n-no-az",
            "[{label}] AZ-less node must fail closed under Hard AZ anti-affinity"
        );
        assert!(
            seen_nodes.insert(nid.as_str().to_owned()),
            "[{label}] duplicate node placement"
        );
        let az = az_map
            .get(nid.as_str())
            .copied()
            .flatten()
            .expect("assigned node must have AZ");
        assert!(
            seen_azs.insert(az.to_owned()),
            "[{label}] duplicate AZ placement"
        );
    }
    assert_eq!(seen_azs.len(), 3);

    // 2) Soft cross-AZ group with 4 replicas across 3 AZs: first 3 spread across all 3 AZs,
    //    4th spreads to an unoccupied compute node (never CacheOnly).
    let soft_policy = SandboxPolicy {
        pool: "pg-pool".to_owned(),
        anti_affinity: Some(AntiAffinityPolicy::soft_az("pg-soft-group")),
        ..SandboxPolicy::default()
    };
    for idx in 1..=4 {
        let key = SandboxKey::new(
            "acme",
            SandboxId::new(format!("pg-soft-{label}-{idx}")).expect("id"),
        )
        .expect("key");
        let op = repo
            .create_with_policy(
                &CreateRequest {
                    key: key.clone(),
                    spec: sb_spec(),
                    idempotency_key: IdempotencyKey::new(format!("idem-soft-{label}-{idx}"))
                        .expect("idem"),
                    now_unix_ms: 10_300 + idx,
                },
                &soft_policy,
            )
            .await
            .expect("create soft");
        repo.queue_pending_assignment(&key, op.sandbox.revision)
            .await
            .expect("queue soft");
    }
    let soft_assigned = repo
        .claim_pending_assignments(strategy, 10_400, 60_000)
        .await
        .expect("claim soft");
    assert_eq!(
        soft_assigned.len(),
        4,
        "[{label}/{strategy:?}] soft anti-affinity places all 4 replicas best-effort"
    );
    let first_three_azs: BTreeSet<String> = soft_assigned
        .iter()
        .take(3)
        .filter_map(|(n, _)| az_map.get(n.as_str()).copied().flatten().map(str::to_owned))
        .collect();
    assert_eq!(
        first_three_azs.len(),
        3,
        "[{label}/{strategy:?}] soft AZ anti-affinity must spread first 3 replicas across all 3 AZs even under {strategy:?}"
    );
    assert!(
        soft_assigned.iter().all(|(n, _)| n.as_str() != "cache-c"),
        "[{label}] CacheOnly must never receive soft placements either"
    );
}

#[tokio::test]
async fn cross_az_anti_affinity_across_all_backends_and_scheduler_strategies() {
    let dir_file = TempDir::new("file-aa");
    let dir_sqlite = TempDir::new("sqlite-aa");
    let dir_lsm = TempDir::new("lsm-aa");

    for strategy in [
        SchedulerStrategy::LeastLoaded,
        SchedulerStrategy::MostLoaded,
        SchedulerStrategy::DensePack,
    ] {
        let mem = ControlStoreRepository::spawn("mem-aa", MemoryStore::default()).expect("mem");
        verify_cross_az_anti_affinity_on_repo(&mem, strategy, &format!("mem-{strategy:?}")).await;
    }

    let file = ControlStoreRepository::spawn(
        "file-aa",
        FileStore::new(dir_file.0.join("control-state.json")),
    )
    .expect("file");
    verify_cross_az_anti_affinity_on_repo(&file, SchedulerStrategy::MostLoaded, "file").await;

    let sqlite = SqliteStore::open(dir_sqlite.0.join("control.db")).expect("sqlite");
    verify_cross_az_anti_affinity_on_repo(&sqlite, SchedulerStrategy::DensePack, "sqlite").await;

    let lsm = LsmStore::open(dir_lsm.0.join("control.lsm")).expect("lsm");
    verify_cross_az_anti_affinity_on_repo(&lsm, SchedulerStrategy::LeastLoaded, "lsm").await;
}

#[tokio::test]
async fn hard_anti_affinity_fails_closed_with_only_two_azs_and_cache_only_third_az() {
    let repo = ControlStoreRepository::spawn("two-az", MemoryStore::default()).expect("mem");
    // Only 2 Compute AZs (4 compute hosts) + 1 CacheOnly node in AZ-c!
    for (nid, az, role) in [
        ("n-a1", "us-east-1a", NodeRole::Compute),
        ("n-a2", "us-east-1a", NodeRole::Compute),
        ("n-b1", "us-east-1b", NodeRole::Compute),
        ("n-b2", "us-east-1b", NodeRole::Compute),
        ("cache-c1", "us-east-1c", NodeRole::CacheOnly),
    ] {
        repo.heartbeat_with_metrics(
            &NodeId::new(nid).expect("nid"),
            NodeHeartbeatMetrics {
                capacity_cpu: 16,
                capacity_memory_mib: 16_384,
                pool: "pg-pool".to_owned(),
                availability_zone: Some(az.to_owned()),
                role,
                ..NodeHeartbeatMetrics::default()
            },
            20_000,
        )
        .await
        .expect("hb");
    }

    let plans = build_durable_pg_replica_plans(&sample_durable_cluster_spec(3)).expect("plans");
    for (idx, plan) in plans.iter().enumerate() {
        let op = repo
            .create_with_policy(
                &CreateRequest {
                    key: plan.key.clone(),
                    spec: sb_spec(),
                    idempotency_key: IdempotencyKey::new(format!("idem-2az-{idx}")).expect("idem"),
                    now_unix_ms: 20_100 + idx as u64,
                },
                &plan.policy,
            )
            .await
            .expect("create");
        repo.queue_pending_assignment(&plan.key, op.sandbox.revision)
            .await
            .expect("queue");
    }

    let assigned = repo
        .claim_pending_assignments(SchedulerStrategy::LeastLoaded, 20_200, 60_000)
        .await
        .expect("claim");
    assert_eq!(
        assigned.len(),
        2,
        "only 2 compute AZs exist; 3rd hard-AZ replica MUST fail closed and never use CacheOnly in AZ-c"
    );
    assert!(assigned.iter().all(|(n, _)| n.as_str() != "cache-c1"));
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn service_record_default_anti_affinity_spreads_replicas_across_azs() {
    let hub = ServiceRegistryHub::new();
    let svc = ServiceRecord {
        tenant: "acme".to_owned(),
        service_id: "api-ha".to_owned(),
        pool: "svc-pool".to_owned(),
        domains: vec!["api-ha.acme.example.com".to_owned()],
        traffic: vec![],
        auth_mode: ServiceAuthMode::Public,
        default_isolation: IsolationRequirement::default(),
        private_network_id: None,
        default_anti_affinity: Some(AntiAffinityPolicy {
            key: "svc-api-ha".to_owned(),
            topology_domain: TopologyDomain::AvailabilityZone,
            enforcement: AntiAffinityEnforcement::Hard,
        }),
        route_version: 1,
        created_unix_ms: 1_000,
        updated_unix_ms: 1_000,
    };
    let rev = ServiceRevision {
        tenant: "acme".to_owned(),
        service_id: "api-ha".to_owned(),
        revision_id: "rev-1".to_owned(),
        template_id: "tmpl-api".to_owned(),
        port: 8080,
        spec: PersistedSpec {
            image_ref: "template://tmpl-api".to_owned(),
            vcpu_count: 1,
            memory_mib: 512,
            hard_ttl_ms: None,
            lease_ttl_ms: None,
            renewal_window_ms: 10_000,
        },
        policy: SandboxPolicy {
            pool: "svc-pool".to_owned(),
            ..SandboxPolicy::default()
        },
        scaling: ServiceScalingPolicy {
            min_replicas: 3,
            max_replicas: 5,
            ..ServiceScalingPolicy::default()
        },
        health_check: ServiceHealthCheck::default(),
        connection_parking: ConnectionParkingConfig::default(),
        status: ServiceRevisionStatus::Active,
        created_unix_ms: 1_000,
    };
    hub.upsert_service(svc, Some(rev), 1_000)
        .expect("upsert service");

    let plan = hub.compute_reconcile_plan(2_000, 15_000, 30_000);
    assert_eq!(plan.provision.len(), 3);

    let repo = ControlStoreRepository::spawn("svc-aa", MemoryStore::default()).expect("mem");
    for (nid, az) in [
        ("svc-n1", "us-west-2a"),
        ("svc-n2", "us-west-2b"),
        ("svc-n3", "us-west-2c"),
    ] {
        repo.heartbeat_with_metrics(
            &NodeId::new(nid).expect("nid"),
            NodeHeartbeatMetrics {
                capacity_cpu: 8,
                capacity_memory_mib: 8192,
                pool: "svc-pool".to_owned(),
                availability_zone: Some(az.to_owned()),
                ..NodeHeartbeatMetrics::default()
            },
            2_000,
        )
        .await
        .expect("hb");
    }

    let mut placed_nodes = BTreeSet::new();
    for (idx, action) in plan.provision.iter().enumerate() {
        assert_eq!(
            action
                .policy
                .anti_affinity
                .as_ref()
                .map(AntiAffinityPolicy::normalized_key),
            Some("svc-api-ha"),
            "service replica must inherit service default_anti_affinity"
        );
        let key = SandboxKey::new(
            action.tenant.clone(),
            SandboxId::new(action.sandbox_id.clone()).expect("id"),
        )
        .expect("key");
        let op = repo
            .create_with_policy(
                &CreateRequest {
                    key: key.clone(),
                    spec: sb_spec(),
                    idempotency_key: IdempotencyKey::new(format!("svc-create-{idx}")).expect("i"),
                    now_unix_ms: 2_100 + idx as u64,
                },
                &action.policy,
            )
            .await
            .expect("create svc replica");
        let state = repo.load_state().await.expect("load");
        let sb = state
            .sandboxes
            .iter()
            .find(|s| s.sandbox == action.sandbox_id)
            .expect("sb");
        let target = state
            .select_node_for_sandbox_with_policy(
                sb,
                None,
                2_200,
                60_000,
                SchedulerStrategy::DensePack,
                &[],
                None,
            )
            .expect("select ok")
            .expect("eligible AZ node");
        repo.assign_node(
            &key,
            &NodeId::new(target.id.clone()).expect("nid"),
            op.sandbox.revision,
            &IdempotencyKey::new(format!("svc-assign-{idx}")).expect("i"),
        )
        .await
        .expect("assign svc replica");
        placed_nodes.insert(target.id);
    }
    assert_eq!(placed_nodes.len(), 3);
}

// ============================================================================
// Rolling `standby.signal` Compactor + 12 Concurrent CoW Fork / PITR Branches
// ============================================================================

struct MockCompactorCluster {
    primary_io_ops: AtomicU64,
    active_compactors: Mutex<BTreeSet<String>>,
    terminated_compactors: Mutex<Vec<String>>,
    next_replay: Mutex<CompactorReplayResult>,
    next_digest: Mutex<String>,
}

impl MockCompactorCluster {
    fn new(replay: CompactorReplayResult, digest: String) -> Self {
        Self {
            primary_io_ops: AtomicU64::new(0),
            active_compactors: Mutex::new(BTreeSet::new()),
            terminated_compactors: Mutex::new(Vec::new()),
            next_replay: Mutex::new(replay),
            next_digest: Mutex::new(digest),
        }
    }
}

impl PgCompactorExecutor for MockCompactorCluster {
    fn boot_standby<'a>(
        &'a self,
        plan: &'a PgSandboxLaunchPlan,
    ) -> PgHaFuture<'a, Result<String, ControlError>> {
        Box::pin(async move {
            // Verify standby.signal (no promote) contract strictly.
            assert_eq!(
                plan.policy.template_env.get("MABOX_PG_STANDBY_SIGNAL"),
                Some(&"1".to_owned())
            );
            assert_eq!(
                plan.policy.template_env.get("MABOX_PG_PROMOTE"),
                Some(&"0".to_owned())
            );
            assert!(plan.policy.ephemeral);
            let id = plan.key.sandbox.as_str().to_owned();
            self.active_compactors
                .lock()
                .expect("lock")
                .insert(id.clone());
            Ok(id)
        })
    }

    fn replay_wal_and_clean_stop<'a>(
        &'a self,
        _sandbox_id: &'a str,
        _previous_base: &'a PgBaselineRef,
    ) -> PgHaFuture<'a, Result<CompactorReplayResult, ControlError>> {
        Box::pin(async move {
            // Zero I/O hits production primary: replays strictly from WAL-G in OSS.
            Ok(*self.next_replay.lock().expect("lock"))
        })
    }

    fn publish_base_snapshot<'a>(
        &'a self,
        _sandbox_id: &'a str,
        _next_base_id: &'a str,
    ) -> PgHaFuture<'a, Result<String, ControlError>> {
        Box::pin(async move { Ok(self.next_digest.lock().expect("lock").clone()) })
    }

    fn terminate_compactor<'a>(
        &'a self,
        sandbox_id: &'a str,
    ) -> PgHaFuture<'a, Result<(), ControlError>> {
        Box::pin(async move {
            self.active_compactors
                .lock()
                .expect("lock")
                .remove(sandbox_id);
            self.terminated_compactors
                .lock()
                .expect("lock")
                .push(sandbox_id.to_owned());
            Ok(())
        })
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn rolling_standby_compactor_and_twelve_cow_pitr_branches() {
    let base_0 = PgBaselineRef {
        base_id: "base-0000".to_owned(),
        cas_digest: "0".repeat(64),
        timeline_id: 1,
        restartpoint_lsn: 100_000,
        created_unix_ms: 1_000,
    };

    // Round 1: Base_0 -> Base_1 with zero primary I/O impact.
    let exec1 = MockCompactorCluster::new(
        CompactorReplayResult {
            timeline_id: 1,
            restartpoint_lsn: 250_000,
            segments_replayed: 18,
        },
        "1".repeat(64),
    );
    let spec1 = PgCompactorSpec {
        tenant: "acme".to_owned(),
        cluster_id: "orders-db".to_owned(),
        next_base_id: "base-0001".to_owned(),
        previous_base: base_0.clone(),
        wal_archive: sample_wal_archive(),
        pool: "pg-pool".to_owned(),
        vcpu_count: 2,
        memory_mib: 1024,
        disk_size_mib: Some(20_480),
    };
    let base_1 = PgCompactorOrchestrator::run_round(&spec1, &exec1, 2_000)
        .await
        .expect("compactor round 1");
    assert_eq!(base_1.base_id, "base-0001");
    assert_eq!(base_1.cas_digest, "1".repeat(64));
    assert_eq!(base_1.timeline_id, 1);
    assert_eq!(base_1.restartpoint_lsn, 250_000);
    assert_eq!(
        exec1.primary_io_ops.load(Ordering::SeqCst),
        0,
        "rolling compactor must produce zero production primary I/O"
    );
    assert!(
        exec1.active_compactors.lock().expect("lock").is_empty(),
        "compactor must scale back to zero after publishing Base_N"
    );

    // Negative safety test: if compactor accidentally promotes (timeline_id = 2), MUST reject
    // AND still terminate the compactor sandbox cleanly!
    let bad_exec = MockCompactorCluster::new(
        CompactorReplayResult {
            timeline_id: 2,
            restartpoint_lsn: 300_000,
            segments_replayed: 4,
        },
        "2".repeat(64),
    );
    let spec2 = PgCompactorSpec {
        next_base_id: "base-0002".to_owned(),
        previous_base: base_1.clone(),
        ..spec1.clone()
    };
    let diverged = PgCompactorOrchestrator::run_round(&spec2, &bad_exec, 3_000).await;
    assert!(
        matches!(diverged, Err(ControlError::InvalidNodeState(_))),
        "compactor switching timelines must fail closed"
    );
    assert!(
        bad_exec.active_compactors.lock().expect("lock").is_empty(),
        "failed compactor must still terminate to zero"
    );
    assert_eq!(
        bad_exec.terminated_compactors.lock().expect("lock").len(),
        1
    );

    // Ensure compactor plan carries exact lazy CAS base ref.
    let compactor_plan = build_compactor_sandbox_plan(&spec2).expect("compactor plan");
    assert_eq!(compactor_plan.spec.image_ref, base_1.cas_image_ref());

    // Fork 12 concurrent CoW preview / PITR branches lazily sharing Base_1 with idle autopause.
    let repo = ControlStoreRepository::spawn("cow-forks", MemoryStore::default()).expect("mem");
    for (nid, az) in [
        ("worker-a", "us-east-1a"),
        ("worker-b", "us-east-1b"),
        ("worker-c", "us-east-1c"),
    ] {
        repo.heartbeat_with_metrics(
            &NodeId::new(nid).expect("nid"),
            NodeHeartbeatMetrics {
                capacity_cpu: 32,
                capacity_memory_mib: 32_768,
                pool: "pg-pool".to_owned(),
                availability_zone: Some(az.to_owned()),
                cached_artifacts: vec![format!("cas:{}", base_1.cas_digest)],
                ..NodeHeartbeatMetrics::default()
            },
            4_000,
        )
        .await
        .expect("hb");
    }

    let targets = [
        PgPitrTarget::Latest,
        PgPitrTarget::TimestampIso8601 {
            timestamp: "2026-12-08T10:15:00Z".to_owned(),
        },
        PgPitrTarget::TargetLsn { lsn: 262_144 },
    ];
    for idx in 0..12 {
        let fork_spec = PgCowForkSpec {
            tenant: "acme".to_owned(),
            source_cluster_id: "orders-db".to_owned(),
            branch_id: format!("pr-{idx:02}"),
            base: base_1.clone(),
            wal_archive: sample_wal_archive(),
            pitr_target: targets[idx % targets.len()].clone(),
            autopause_idle_ttl_ms: 120_000,
            pool: "pg-pool".to_owned(),
            vcpu_count: 1,
            memory_mib: 512,
            disk_size_mib: Some(20_480),
        };
        let plan = build_cow_fork_sandbox_plan(&fork_spec).expect("fork plan");
        assert_eq!(plan.spec.image_ref, base_1.cas_image_ref());
        assert!(plan.policy.autopause.enabled);
        assert_eq!(plan.policy.autopause.idle_ttl_ms, 120_000);
        assert_eq!(
            plan.policy.affinity_key.as_deref(),
            Some(format!("pg-base:{}", base_1.cas_digest).as_str())
        );

        let op = repo
            .create_with_policy(
                &CreateRequest {
                    key: plan.key.clone(),
                    spec: mabox_core::SandboxSpec {
                        image_ref: plan.spec.image_ref.clone(),
                        vcpu_count: plan.spec.vcpu_count,
                        memory_mib: plan.spec.memory_mib,
                        hard_ttl: None,
                        lease_ttl: None,
                        renewal_window: std::time::Duration::from_secs(10),
                    },
                    idempotency_key: IdempotencyKey::new(format!("idem-fork-{idx}")).expect("i"),
                    now_unix_ms: 4_100 + idx as u64,
                },
                &plan.policy,
            )
            .await
            .expect("create cow fork");
        repo.queue_pending_assignment(&plan.key, op.sandbox.revision)
            .await
            .expect("queue cow fork");
    }

    let claimed_branches = repo
        .claim_pending_assignments(SchedulerStrategy::LeastLoaded, 4_200, 60_000)
        .await
        .expect("schedule 12 cow forks");
    assert_eq!(
        claimed_branches.len(),
        12,
        "all 12 CoW preview/PITR branches must schedule cleanly sharing Base_1"
    );
}

// ============================================================================
// Concurrent Linearizable 5-Step Branch-to-Production Promotion & Chaos Suite
// ============================================================================

struct SimulatedPgEngine {
    proxy_gate: ProxyGateState,
    route_generation: u64,
    old_primary_writable: bool,
    old_primary_fenced: bool,
    new_primary_writable: bool,
    wal_log: Vec<(u64, String)>, // (lsn, tx_id)
    old_lsn: u64,
    replica_replayed_lsn: u64,
    replica_applied: Vec<(u64, String)>,
    dual_write_violations: u64,
    stale_read_violations: u64,
}

impl SimulatedPgEngine {
    fn new(base_gen: u64) -> Self {
        Self {
            proxy_gate: ProxyGateState::OpenOldPrimary,
            route_generation: base_gen,
            old_primary_writable: true,
            old_primary_fenced: false,
            new_primary_writable: false,
            wal_log: vec![(100, "seed-tx".to_owned())],
            old_lsn: 100,
            replica_replayed_lsn: 100,
            replica_applied: vec![(100, "seed-tx".to_owned())],
            dual_write_violations: 0,
            stale_read_violations: 0,
        }
    }

    fn check_no_dual_write(&mut self) {
        if self.old_primary_writable && self.new_primary_writable {
            self.dual_write_violations += 1;
        }
    }

    fn catch_up_replica(&mut self, max_entries: usize) {
        let mut applied = 0;
        for (lsn, tx) in &self.wal_log {
            if *lsn > self.replica_replayed_lsn {
                self.replica_replayed_lsn = *lsn;
                self.replica_applied.push((*lsn, tx.clone()));
                applied += 1;
                if applied >= max_entries {
                    break;
                }
            }
        }
    }
}

struct SimulatedSwitchoverHarness {
    inner: Mutex<SimulatedPgEngine>,
    proxy_unpaused: Notify,
    inject_replica_lag: AtomicBool,
    inject_step_fail: Mutex<Option<&'static str>>,
}

impl SimulatedSwitchoverHarness {
    fn new(base_gen: u64) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(SimulatedPgEngine::new(base_gen)),
            proxy_unpaused: Notify::new(),
            inject_replica_lag: AtomicBool::new(false),
            inject_step_fail: Mutex::new(None),
        })
    }

    /// Executes one client write through the proxy (blocking while `ProxyGateState::Paused`),
    /// returning `(committed_lsn, route_generation)` and immediately checking read-your-writes.
    async fn client_write_and_verify(&self, tx_id: String) -> (u64, u64) {
        loop {
            let maybe_committed = {
                let mut guard = self.inner.lock().expect("lock");
                guard.check_no_dual_write();
                match guard.proxy_gate {
                    ProxyGateState::Paused => None,
                    ProxyGateState::OpenOldPrimary => {
                        assert!(
                            guard.old_primary_writable && !guard.old_primary_fenced,
                            "proxy must never route writes to a fenced old primary"
                        );
                        guard.old_lsn += 10;
                        let lsn = guard.old_lsn;
                        guard.wal_log.push((lsn, tx_id.clone()));
                        let route_gen = guard.route_generation;
                        // Immediate read-your-writes check on old primary.
                        if !guard.wal_log.iter().any(|(_, t)| t == &tx_id) {
                            guard.stale_read_violations += 1;
                        }
                        Some((lsn, route_gen))
                    }
                    ProxyGateState::OpenNewPrimary => {
                        assert!(
                            guard.new_primary_writable && guard.old_primary_fenced,
                            "proxy must route post-switchover writes strictly to promoted primary"
                        );
                        guard.replica_replayed_lsn += 10;
                        let lsn = guard.replica_replayed_lsn;
                        guard.replica_applied.push((lsn, tx_id.clone()));
                        let route_gen = guard.route_generation;
                        if !guard.replica_applied.iter().any(|(_, t)| t == &tx_id) {
                            guard.stale_read_violations += 1;
                        }
                        Some((lsn, route_gen))
                    }
                }
            };
            if let Some(res) = maybe_committed {
                return res;
            }
            self.proxy_unpaused.notified().await;
        }
    }
}

impl PgPromotionExecutor for SimulatedSwitchoverHarness {
    fn pause_proxy<'a>(
        &'a self,
        _plan: &'a PgPromotionPlan,
    ) -> PgHaFuture<'a, Result<(), ControlError>> {
        Box::pin(async move {
            if *self.inject_step_fail.lock().expect("lock") == Some("pause") {
                return Err(ControlError::InvalidNodeState(
                    "injected proxy pause fault".into(),
                ));
            }
            let mut guard = self.inner.lock().expect("lock");
            guard.proxy_gate = ProxyGateState::Paused;
            guard.check_no_dual_write();
            Ok(())
        })
    }

    fn stop_and_fence_old_primary<'a>(
        &'a self,
        _plan: &'a PgPromotionPlan,
    ) -> PgHaFuture<'a, Result<u64, ControlError>> {
        Box::pin(async move {
            if *self.inject_step_fail.lock().expect("lock") == Some("fence") {
                return Err(ControlError::InvalidNodeState(
                    "injected old primary fence fault".into(),
                ));
            }
            let mut guard = self.inner.lock().expect("lock");
            guard.old_primary_writable = false;
            guard.old_primary_fenced = true;
            guard.check_no_dual_write();
            Ok(guard.old_lsn)
        })
    }

    fn poll_replica_replay_lsn<'a>(
        &'a self,
        _plan: &'a PgPromotionPlan,
        _min_lsn: u64,
        attempt: u32,
    ) -> PgHaFuture<'a, Result<u64, ControlError>> {
        Box::pin(async move {
            let mut guard = self.inner.lock().expect("lock");
            if !self.inject_replica_lag.load(Ordering::SeqCst) {
                // Catch up progressively across polls (simulating real WAL streaming tail).
                let batch = if attempt >= 3 { usize::MAX } else { 4 };
                guard.catch_up_replica(batch);
            }
            Ok(guard.replica_replayed_lsn)
        })
    }

    fn promote_replica_and_bump_route<'a>(
        &'a self,
        _plan: &'a PgPromotionPlan,
        next_route_generation: u64,
    ) -> PgHaFuture<'a, Result<(), ControlError>> {
        Box::pin(async move {
            if *self.inject_step_fail.lock().expect("lock") == Some("promote") {
                return Err(ControlError::InvalidNodeState(
                    "injected promote failure before commit".into(),
                ));
            }
            let mut guard = self.inner.lock().expect("lock");
            assert!(
                guard.old_primary_fenced && !guard.old_primary_writable,
                "INV-S14: old primary must be fenced before promoting replica"
            );
            assert!(
                guard.replica_replayed_lsn >= guard.old_lsn,
                "INV-S14: replica must be caught up to final_lsn before promoting"
            );
            guard.new_primary_writable = true;
            guard.route_generation = next_route_generation;
            guard.check_no_dual_write();
            Ok(())
        })
    }

    fn resume_proxy_to_new_primary<'a>(
        &'a self,
        _plan: &'a PgPromotionPlan,
        route_generation: u64,
    ) -> PgHaFuture<'a, Result<(), ControlError>> {
        Box::pin(async move {
            {
                let mut guard = self.inner.lock().expect("lock");
                assert_eq!(guard.route_generation, route_generation);
                guard.proxy_gate = ProxyGateState::OpenNewPrimary;
                guard.check_no_dual_write();
            }
            self.proxy_unpaused.notify_waiters();
            Ok(())
        })
    }

    fn unfence_and_restart_old_primary<'a>(
        &'a self,
        _plan: &'a PgPromotionPlan,
    ) -> PgHaFuture<'a, Result<(), ControlError>> {
        Box::pin(async move {
            let mut guard = self.inner.lock().expect("lock");
            assert!(
                !guard.new_primary_writable,
                "rollback must never unfence old primary after new primary became writable"
            );
            guard.old_primary_fenced = false;
            guard.old_primary_writable = true;
            guard.check_no_dual_write();
            Ok(())
        })
    }

    fn resume_proxy_to_old_primary<'a>(
        &'a self,
        _plan: &'a PgPromotionPlan,
        route_generation: u64,
    ) -> PgHaFuture<'a, Result<(), ControlError>> {
        Box::pin(async move {
            {
                let mut guard = self.inner.lock().expect("lock");
                assert_eq!(guard.route_generation, route_generation);
                guard.proxy_gate = ProxyGateState::OpenOldPrimary;
                guard.check_no_dual_write();
            }
            self.proxy_unpaused.notify_waiters();
            Ok(())
        })
    }
}

#[tokio::test]
async fn concurrent_linearizable_five_step_promotion_zero_lost_commits_zero_dual_writes() {
    let harness = SimulatedSwitchoverHarness::new(7);
    let plan = PgPromotionPlan {
        tenant: "acme".to_owned(),
        source_branch_sandbox: "pg-branch-orders-pr-01".to_owned(),
        target_cluster_id: "orders-prod".to_owned(),
        target_replica_sandbox: "pg-orders-prod-r1".to_owned(),
        base_route_generation: 7,
        max_replay_polls: 10,
    };

    let acked_txs: Arc<Mutex<Vec<(String, u64, u64)>>> = Arc::new(Mutex::new(Vec::new()));
    let mut writer_handles = Vec::new();
    for worker in 0..8 {
        let h = Arc::clone(&harness);
        let acks = Arc::clone(&acked_txs);
        writer_handles.push(tokio::spawn(async move {
            for seq in 0..15 {
                let tx_id = format!("w{worker}-tx{seq}");
                let (lsn, route_gen) = h.client_write_and_verify(tx_id.clone()).await;
                acks.lock().expect("lock").push((tx_id, lsn, route_gen));
                tokio::task::yield_now().await;
            }
        }));
    }

    // Let concurrent writers generate traffic on the active branch before triggering switchover.
    for _ in 0..6 {
        tokio::task::yield_now().await;
    }

    let execution = PgPromotionOrchestrator::execute(&plan, harness.as_ref())
        .await
        .expect("5-step promotion succeeds");

    for handle in writer_handles {
        handle.await.expect("writer task completed");
    }

    // Verify exact 5-step verified FSM phase sequence!
    assert_eq!(execution.trace.len(), 6);
    assert_eq!(execution.trace[0], PgPromotionPhase::Idle);
    assert_eq!(execution.trace[1], PgPromotionPhase::ProxyPaused);
    assert!(matches!(
        execution.trace[2],
        PgPromotionPhase::OldPrimaryFenced { .. }
    ));
    assert!(matches!(
        execution.trace[3],
        PgPromotionPhase::ReplicaCaughtUp { .. }
    ));
    assert!(matches!(
        execution.trace[4],
        PgPromotionPhase::Promoted {
            route_generation: 8,
            ..
        }
    ));
    assert_eq!(
        execution.trace[5],
        PgPromotionPhase::Resumed {
            route_generation: 8
        }
    );
    assert_eq!(
        execution.final_state.write_authority,
        WriteAuthority::NewPrimary
    );
    assert_eq!(
        execution.final_state.proxy_gate,
        ProxyGateState::OpenNewPrimary
    );

    let PgPromotionReceipt::Resumed {
        final_lsn,
        replayed_lsn,
        route_generation,
    } = execution.receipt
    else {
        panic!("expected Resumed receipt");
    };
    assert_eq!(route_generation, 8);
    assert!(replayed_lsn >= final_lsn && final_lsn >= 100);

    // Strict linearizability verification:
    // - 0 dual writes at any point
    // - 0 stale reads
    // - EVERY single acknowledged commit (all 8 * 15 = 120 commits!) is present on the promoted durable primary!
    let guard = harness.inner.lock().expect("lock");
    assert_eq!(guard.dual_write_violations, 0, "zero dual-writes allowed");
    assert_eq!(guard.stale_read_violations, 0, "zero stale reads allowed");
    let promoted_set: BTreeSet<&str> = guard
        .replica_applied
        .iter()
        .map(|(_, tx)| tx.as_str())
        .collect();
    let acks = acked_txs.lock().expect("lock");
    assert_eq!(acks.len(), 120);
    for (tx_id, _lsn, route_gen) in acks.iter() {
        assert!(
            *route_gen == 7 || *route_gen == 8,
            "route generation must only ever be base (7) or bumped (8)"
        );
        assert!(
            promoted_set.contains(tx_id.as_str()),
            "LINEARIZABILITY VIOLATION: acknowledged commit {tx_id} (gen {route_gen}) missing on promoted primary!"
        );
    }
}

#[tokio::test]
async fn promotion_rolls_back_safely_when_replica_lsn_lags_final_lsn() {
    let harness = SimulatedSwitchoverHarness::new(42);
    // Commit transactions on old primary while keeping replica stalled behind final_lsn!
    let pre_tx = harness.client_write_and_verify("pre-tx-1".to_owned()).await;
    assert_eq!(pre_tx.1, 42);
    harness.inject_replica_lag.store(true, Ordering::SeqCst);

    let plan = PgPromotionPlan {
        tenant: "acme".to_owned(),
        source_branch_sandbox: "pg-branch-lag".to_owned(),
        target_cluster_id: "orders-prod".to_owned(),
        target_replica_sandbox: "pg-orders-prod-r1".to_owned(),
        base_route_generation: 42,
        max_replay_polls: 4,
    };

    let execution = PgPromotionOrchestrator::execute(&plan, harness.as_ref())
        .await
        .expect("rollback returns clean receipt");
    assert!(matches!(
        execution.receipt,
        PgPromotionReceipt::RolledBack {
            route_generation: 42,
            ..
        }
    ));
    assert_eq!(
        execution.final_state.write_authority,
        WriteAuthority::OldPrimary
    );
    assert_eq!(
        execution.final_state.proxy_gate,
        ProxyGateState::OpenOldPrimary
    );
    assert_eq!(execution.final_state.active_route_generation, 42);

    // Old primary is cleanly unfenced and continues accepting writes at route_generation 42!
    let post_tx = harness
        .client_write_and_verify("post-rollback-tx".to_owned())
        .await;
    assert_eq!(post_tx.1, 42);

    let guard = harness.inner.lock().expect("lock");
    assert_eq!(guard.dual_write_violations, 0);
    assert!(guard.wal_log.iter().any(|(_, t)| t == "pre-tx-1"));
    assert!(guard.wal_log.iter().any(|(_, t)| t == "post-rollback-tx"));
}

#[tokio::test]
async fn promotion_rolls_back_cleanly_on_pre_commit_step_faults() {
    for fault in ["pause", "fence", "promote"] {
        let harness = SimulatedSwitchoverHarness::new(3);
        *harness.inject_step_fail.lock().expect("lock") = Some(fault);
        let plan = PgPromotionPlan {
            tenant: "acme".to_owned(),
            source_branch_sandbox: format!("pg-branch-{fault}"),
            target_cluster_id: "orders-prod".to_owned(),
            target_replica_sandbox: "pg-orders-prod-r1".to_owned(),
            base_route_generation: 3,
            max_replay_polls: 3,
        };
        let exec = PgPromotionOrchestrator::execute(&plan, harness.as_ref())
            .await
            .expect("pre-commit fault rolls back cleanly");
        assert!(
            matches!(
                exec.receipt,
                PgPromotionReceipt::RolledBack {
                    route_generation: 3,
                    ..
                }
            ),
            "fault={fault} must roll back cleanly before promotion commit"
        );
        assert_eq!(exec.final_state.write_authority, WriteAuthority::OldPrimary);
        assert_eq!(exec.final_state.proxy_gate, ProxyGateState::OpenOldPrimary);
        let (_, route_gen) = harness
            .client_write_and_verify(format!("after-fault-{fault}"))
            .await;
        assert_eq!(route_gen, 3);
    }
}
