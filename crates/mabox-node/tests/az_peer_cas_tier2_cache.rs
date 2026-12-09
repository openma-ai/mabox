//! End-to-end integration tests for GitHub Issue #85:
//! - Phase 0: AZ-aware Peer CAS routing (strict same-AZ cache acceleration,
//!   zero-config `(None, None)` preservation, cross-AZ `LocalOnly`/`Ephemeral`
//!   exception, and cloud metadata AZ auto-detection).
//! - Phase 1: Dedicated `NodeRole::CacheOnly` Tier-2 nodes (zero sandbox
//!   placement, `allow_upstream_fetch = true` singleflight coalescing for full
//!   blobs and HTTP 206 byte ranges, compute worker `allow_upstream_fetch = false`
//!   isolation, and clean OSS failover on `429` or `CacheOnly` node loss).
//! - Phase 2: Horizontally sharded Tier-2 AZ cache via Rendezvous Hashing (HRW)
//!   across 3 same-AZ `CacheOnly` nodes (1 copy per AZ, zero chunk-level
//!   heartbeat bloat, live `cache_nodes` delivery on `/v1/node/poll`, `~1/N`
//!   churn on membership change, and explicit `peer_hints` priority).
//! - Unified Host `NVMe` Chunk Cache Pool (`SharedNvmeCacheBudget`) shared across
//!   `LayerStore` and `mabox-vfs` (`TenantReadCache`) with zero stranded
//!   headroom, bidirectional cross-domain eviction, and `LocalOnly`/pin safety.
//! - Immutable `mabox-vfs` 256 KiB chunk read-through (`OciVfsBackend` +
//!   `ObjectStoreBackend`) via same-AZ Peer / Tier-2 Cache with strict tenant
//!   auth isolation (`INV-SEC1`).

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

use mabox_control::http_server::{ControlServer, TypedNodePoll};
use mabox_control::{
    CheckpointRecord, CheckpointRef, CheckpointRemoteState, CheckpointStatus, ControlError,
    ControlRepository, ControlStoreRepository, CreateExchangeRequest, CreateRequest,
    ExchangeDurabilityMode, ExchangePackItem, ExchangePackPartition, ExchangeRangeQuery,
    IdempotencyKey, MemoryStore, NodeApplyRequest, NodeCommand, NodeCommandKind, NodeDispatch,
    NodeHeartbeatMetrics, NodeId, NodeRole, NodeSpec, ObjectStoreMountConfig,
    ObjectStorePermissions, OciImageMountConfig, SandboxKey, SandboxPolicy, SchedulerStrategy,
    SealPackRequest,
};
use mabox_core::{SandboxId, SandboxSpec};
use mabox_node::{
    PeerCasChunkFetcher, PeerServerConfig, detect_availability_zone_from_metadata,
    start_peer_artifact_server,
};
use mabox_storage::{
    ArtifactBackend, BlobRef, BlobUpload, CacheNodeEndpoint, CheckpointManifest, Digest,
    FilesystemObjectStore, LayerStore, LayerStoreConfig, NvmeCacheDomain, ObjectArtifactBackend,
    PeerClientConfig, PeerFallbackBackend, PeerHintDirectory, SharedNvmeCacheBudget, StorageError,
    compute_file_sha256,
};
use mabox_vfs::{
    EstargzToc, EstargzTocEntry, InMemoryLazyLayerReader, InMemoryObjectStore, LazyLayerReader,
    MaboxVfsEngine, OciManifestAuthorizer, OciVfsBackend, OutboundEndpointPolicy,
    SandboxVfsManager, TenantChunkKey, TenantReadCache, VfsCacheConfig, VfsEngineOptions, VfsError,
    VfsObjectStore, hash_endpoint, oci_mount_engine_config,
};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let dir = std::env::temp_dir().join(format!(
            "mabox-issue85-{prefix}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn sample_spec() -> SandboxSpec {
    SandboxSpec {
        image_ref: "alpine:latest".to_owned(),
        vcpu_count: 1,
        memory_mib: 256,
        hard_ttl: Some(Duration::from_secs(600)),
        lease_ttl: Some(Duration::from_secs(120)),
        renewal_window: Duration::from_secs(30),
    }
}

/// Counting & optionally delayed [`ArtifactBackend`] wrapper for proving
/// exact singleflight coalescing (`1` upstream fetch for N concurrent workers)
/// and 1-copy-per-AZ HRW sharding.
#[derive(Debug)]
struct CountingArtifactBackend {
    inner: Arc<dyn ArtifactBackend>,
    delay: Duration,
    fetch_blob_calls: AtomicUsize,
    fetch_range_calls: AtomicUsize,
    fetch_manifest_calls: AtomicUsize,
}

impl CountingArtifactBackend {
    fn new(inner: Arc<dyn ArtifactBackend>, delay: Duration) -> Self {
        Self {
            inner,
            delay,
            fetch_blob_calls: AtomicUsize::new(0),
            fetch_range_calls: AtomicUsize::new(0),
            fetch_manifest_calls: AtomicUsize::new(0),
        }
    }

    fn blob_calls(&self) -> usize {
        self.fetch_blob_calls.load(Ordering::SeqCst)
    }

    fn range_calls(&self) -> usize {
        self.fetch_range_calls.load(Ordering::SeqCst)
    }
}

impl ArtifactBackend for CountingArtifactBackend {
    fn supports_remote_writes(&self) -> bool {
        self.inner.supports_remote_writes()
    }

    fn publish_blob(&self, digest: &Digest, source: &Path) -> Result<BlobRef, StorageError> {
        self.inner.publish_blob(digest, source)
    }

    fn fetch_blob(&self, digest: &Digest, destination: &Path) -> Result<BlobRef, StorageError> {
        self.fetch_blob_calls.fetch_add(1, Ordering::SeqCst);
        if !self.delay.is_zero() {
            thread::sleep(self.delay);
        }
        self.inner.fetch_blob(digest, destination)
    }

    fn supports_range_fetch(&self) -> bool {
        self.inner.supports_range_fetch()
    }

    fn fetch_blob_range(
        &self,
        digest: &Digest,
        offset: u64,
        length: u64,
    ) -> Result<Vec<u8>, StorageError> {
        self.fetch_range_calls.fetch_add(1, Ordering::SeqCst);
        if !self.delay.is_zero() {
            thread::sleep(self.delay);
        }
        self.inner.fetch_blob_range(digest, offset, length)
    }

    fn publish_manifest(&self, manifest: &CheckpointManifest) -> Result<(), StorageError> {
        self.inner.publish_manifest(manifest)
    }

    fn publish_checkpoint(
        &self,
        manifest: &CheckpointManifest,
        blobs: &[BlobUpload],
    ) -> Result<(), StorageError> {
        self.inner.publish_checkpoint(manifest, blobs)
    }

    fn fetch_manifest(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
    ) -> Result<CheckpointManifest, StorageError> {
        self.fetch_manifest_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.fetch_manifest(sandbox_id, checkpoint_id)
    }

    fn remove_manifest(&self, sandbox_id: &str, checkpoint_id: &str) -> Result<(), StorageError> {
        self.inner.remove_manifest(sandbox_id, checkpoint_id)
    }

    fn remove_blob(&self, digest: &Digest) -> Result<(), StorageError> {
        self.inner.remove_blob(digest)
    }

    fn list_blobs(&self) -> Result<Vec<BlobRef>, StorageError> {
        self.inner.list_blobs()
    }

    fn list_manifests(&self) -> Result<Vec<CheckpointManifest>, StorageError> {
        self.inner.list_manifests()
    }
}

fn seed_remote_blob(
    remote: &dyn ArtifactBackend,
    scratch: &Path,
    name: &str,
    payload: &[u8],
) -> Digest {
    let path = scratch.join(name);
    fs::write(&path, payload).expect("write seed payload");
    let digest = compute_file_sha256(&path).expect("hash seed payload");
    remote
        .publish_blob(&digest, &path)
        .expect("publish seed blob to remote");
    digest
}

fn spawn_mock_http_server<F>(
    max_requests: usize,
    handler: F,
) -> (std::net::SocketAddr, thread::JoinHandle<()>)
where
    F: Fn(&str) -> (u16, String) + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock http");
    let addr = listener.local_addr().expect("mock addr");
    let handle = thread::spawn(move || {
        for _ in 0..max_requests {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = [0_u8; 2048];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let (status, body) = handler(&req);
            let reason = match status {
                200 => "OK",
                429 => "Too Many Requests",
                _ => "Not Found",
            };
            let resp = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        }
    });
    (addr, handle)
}

fn read_vfs_file_all(engine: &MaboxVfsEngine, rel_path: &str, total_len: usize) -> Vec<u8> {
    engine
        .read_range_by_path(rel_path, 0, total_len)
        .expect("read vfs file")
}

fn make_dispatch(tenant: &str, command: NodeCommand, image_ref: &str) -> NodeDispatch {
    NodeDispatch {
        tenant: tenant.to_owned(),
        request: NodeApplyRequest {
            command,
            spec: NodeSpec {
                image_ref: image_ref.to_owned(),
                vcpu_count: 1,
                memory_mib: 256,
                disk_size_mib: None,
                hard_ttl_ms: Some(600_000),
                lease_ttl_ms: Some(120_000),
                renewal_window_ms: 30_000,
                policy: SandboxPolicy::default(),
            },
            peer_hints: Vec::new(),
            local_only_checkpoint: false,
            eager_peer_handoff: false,
        },
    }
}

fn test_endpoint_policy() -> OutboundEndpointPolicy {
    OutboundEndpointPolicy {
        allowed_private_endpoints: vec!["127.0.0.1".to_owned()],
        allow_http_for_allowlisted: true,
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn phase0_multi_az_peer_hint_routing_and_local_only_exception() {
    let repo = Arc::new(
        ControlStoreRepository::spawn("issue85-phase0", MemoryStore::default()).expect("repo"),
    );
    let now_ms = 50_000_u64;
    let cas_digest = "a".repeat(64);
    let cas_key = format!("cas:{cas_digest}");
    let durable_cp_key = "cp:sb-dur/cp-1".to_owned();
    let local_cp_key = "cp:sb-loc/cp-1".to_owned();

    // Register 5 compute nodes: two in us-east-1a, one in us-east-1b, two unzoned.
    for (id, az, addr, artifacts) in [
        (
            "node-a1",
            Some("us-east-1a"),
            "http://10.1.0.1:9201",
            vec![
                cas_key.clone(),
                durable_cp_key.clone(),
                local_cp_key.clone(),
            ],
        ),
        (
            "node-a2",
            Some("us-east-1a"),
            "http://10.1.0.2:9201",
            vec![],
        ),
        (
            "node-b1",
            Some("us-east-1b"),
            "http://10.2.0.1:9201",
            vec![cas_key.clone(), durable_cp_key.clone()],
        ),
        (
            "node-none1",
            None,
            "http://10.9.0.1:9201",
            vec![cas_key.clone()],
        ),
        ("node-none2", None, "http://10.9.0.2:9201", vec![]),
    ] {
        repo.heartbeat_with_metrics(
            &NodeId::new(id).expect("id"),
            NodeHeartbeatMetrics {
                capacity_cpu: 8,
                capacity_memory_mib: 8192,
                pool: "default".to_owned(),
                availability_zone: az.map(ToOwned::to_owned),
                cached_artifacts: artifacts,
                peer_advertise_addr: Some(addr.to_owned()),
                ..NodeHeartbeatMetrics::default()
            },
            now_ms,
        )
        .await
        .expect("heartbeat");
    }

    // Record Durable vs LocalOnly checkpoints.
    repo.upsert_checkpoint(&CheckpointRecord {
        tenant: "tenant-1".to_owned(),
        sandbox: "sb-dur".to_owned(),
        checkpoint_id: "cp-1".to_owned(),
        status: CheckpointStatus::default(),
        pool: "default".to_owned(),
        node_id: Some("node-a1".to_owned()),
        storage_bytes: Some(1024),
        compat_class_id: None,
        created_unix_ms: now_ms,
        deleted_unix_ms: None,
        error: None,
        remote_state: CheckpointRemoteState::Durable,
        durable_unix_ms: Some(now_ms),
        snapshot_kind: mabox_control::CheckpointKind::default(),
        metadata: std::collections::BTreeMap::new(),
        gpu_compat: None,
        attestation: None,
    })
    .await
    .expect("upsert durable cp");
    repo.upsert_checkpoint(&CheckpointRecord {
        tenant: "tenant-1".to_owned(),
        sandbox: "sb-loc".to_owned(),
        checkpoint_id: "cp-1".to_owned(),
        status: CheckpointStatus::default(),
        pool: "default".to_owned(),
        node_id: Some("node-a1".to_owned()),
        storage_bytes: Some(1024),
        compat_class_id: None,
        created_unix_ms: now_ms,
        deleted_unix_ms: None,
        error: None,
        remote_state: CheckpointRemoteState::LocalOnly {
            owner_node_id: "node-a1".to_owned(),
        },
        durable_unix_ms: None,
        snapshot_kind: mabox_control::CheckpointKind::default(),
        metadata: std::collections::BTreeMap::new(),
        gpu_compat: None,
        attestation: None,
    })
    .await
    .expect("upsert local_only cp");

    let state = repo.load_state().await.expect("load state");

    // 1. Ordinary cache acceleration (Start CAS image) strictly stays same-AZ.
    let start_dispatch = make_dispatch(
        "tenant-1",
        NodeCommand {
            operation_id: "op-start".to_owned(),
            sandbox: "sb-x".to_owned(),
            kind: NodeCommandKind::Start,
            generation: 1,
            fence_token: 1,
        },
        &format!("cas://{cas_digest}"),
    );
    let hints_a2 = state.resolve_peer_hints_for_dispatch(
        "node-a2",
        &start_dispatch,
        None,
        now_ms + 10,
        60_000,
    );
    assert_eq!(
        hints_a2,
        vec!["http://10.1.0.1:9201".to_owned()],
        "node-a2 (us-east-1a) must ONLY receive same-AZ peer node-a1 (never us-east-1b or unzoned)"
    );

    // Zero-config `(None, None)` preserves same-pool hints while failing closed against AZ-tagged nodes.
    let hints_none2 = state.resolve_peer_hints_for_dispatch(
        "node-none2",
        &start_dispatch,
        None,
        now_ms + 10,
        60_000,
    );
    assert_eq!(
        hints_none2,
        vec!["http://10.9.0.1:9201".to_owned()],
        "unzoned node-none2 must receive unzoned node-none1 and NEVER AZ-tagged nodes"
    );

    // 2. Durable checkpoint restore strictly stays same-AZ (zero cross-AZ egress).
    let restore_dur_dispatch = make_dispatch(
        "tenant-1",
        NodeCommand {
            operation_id: "op-res-dur".to_owned(),
            sandbox: "sb-dur".to_owned(),
            kind: NodeCommandKind::Restore {
                checkpoint: CheckpointRef {
                    source_sandbox: "sb-dur".to_owned(),
                    checkpoint_id: "cp-1".to_owned(),
                },
            },
            generation: 1,
            fence_token: 2,
        },
        "alpine:latest",
    );
    let hints_dur_a2 = state.resolve_peer_hints_for_dispatch(
        "node-a2",
        &restore_dur_dispatch,
        None,
        now_ms + 10,
        60_000,
    );
    assert_eq!(
        hints_dur_a2,
        vec!["http://10.1.0.1:9201".to_owned()],
        "Durable restore in us-east-1a must NOT include us-east-1b peer"
    );

    // 3. LocalOnly checkpoint restore MUST still allow cross-AZ peer hint (remote OSS has no copy).
    let restore_local_dispatch = make_dispatch(
        "tenant-1",
        NodeCommand {
            operation_id: "op-res-loc".to_owned(),
            sandbox: "sb-loc".to_owned(),
            kind: NodeCommandKind::Restore {
                checkpoint: CheckpointRef {
                    source_sandbox: "sb-loc".to_owned(),
                    checkpoint_id: "cp-1".to_owned(),
                },
            },
            generation: 1,
            fence_token: 2,
        },
        "alpine:latest",
    );
    let hints_loc_b1 = state.resolve_peer_hints_for_dispatch(
        "node-b1",
        &restore_local_dispatch,
        None,
        now_ms + 10,
        60_000,
    );
    assert_eq!(
        hints_loc_b1,
        vec!["http://10.1.0.1:9201".to_owned()],
        "LocalOnly checkpoint restore must permit cross-AZ peer hint to avoid data loss"
    );

    // 4. Exchange peer_hints: Durable stays same-AZ, Ephemeral allows cross-AZ.
    let dur_ex = repo
        .create_exchange(&CreateExchangeRequest {
            tenant: "tenant-1".to_owned(),
            exchange_id: "ex-dur-az".to_owned(),
            pool: Some("default".to_owned()),
            durability: ExchangeDurabilityMode::Durable,
            ttl_ms: Some(60_000),
            partition_scheme: None,
            initial_writer_fence: 1,
            idempotency_key: Some("idem-dur-az".to_owned()),
            now_unix_ms: now_ms,
        })
        .await
        .expect("create durable exchange");
    let _ = repo
        .seal_exchange_pack(&SealPackRequest {
            tenant: "tenant-1".to_owned(),
            exchange_id: dur_ex.exchange_id.clone(),
            pack_id: "p1".to_owned(),
            pack_digest: "b".repeat(64),
            total_bytes: 64,
            writer_fence: 2,
            barrier_id: None,
            idempotency_key: Some("idem-seal-dur-az".to_owned()),
            host_node_id: Some("node-a1".to_owned()),
            partitions: vec![ExchangePackPartition {
                partition_key: "p0".to_owned(),
                offset: 0,
                len: 64,
                item_count: 1,
                partition_sha256: None,
            }],
            items: vec![ExchangePackItem {
                partition_key: "p0".to_owned(),
                item_key: "k1".to_owned(),
                offset: 0,
                len: 64,
                item_sha256: "c".repeat(64),
                producer_sandbox: None,
            }],
            now_unix_ms: now_ms + 5,
        })
        .await
        .expect("seal durable pack");
    let b_ranges = repo
        .list_exchange_ranges(&ExchangeRangeQuery {
            tenant: "tenant-1".to_owned(),
            exchange_id: "ex-dur-az".to_owned(),
            partition_key: None,
            item_key: None,
            exclude_node_id: Some("node-b1".to_owned()),
            availability_zone: None,
            now_unix_ms: now_ms + 10,
            max_heartbeat_age_ms: 60_000,
        })
        .await
        .expect("durable ranges for node-b1");
    assert!(
        b_ranges.ranges[0].peer_hints.is_empty(),
        "Durable exchange must NOT route cross-AZ from us-east-1a to us-east-1b"
    );

    // 5. Cloud metadata AZ auto-detection works for AWS IMDSv2 and GCP Metadata Server.
    let (aws_addr, aws_handle) = spawn_mock_http_server(2, |req| {
        if req.starts_with("PUT /latest/api/token ") {
            (200, "imds-token-123".to_owned())
        } else if req.starts_with("GET /latest/meta-data/placement/availability-zone ")
            && req.contains("X-aws-ec2-metadata-token: imds-token-123")
        {
            (200, "us-west-2c\n".to_owned())
        } else {
            (404, "not found".to_owned())
        }
    });
    assert_eq!(
        detect_availability_zone_from_metadata(aws_addr, Duration::from_secs(1)).as_deref(),
        Some("us-west-2c")
    );
    aws_handle.join().expect("aws mock join");

    let (gcp_addr, gcp_handle) = spawn_mock_http_server(2, |req| {
        if req.starts_with("GET /computeMetadata/v1/instance/zone ")
            && req.contains("Metadata-Flavor: Google")
        {
            (200, "projects/123456/zones/us-central1-b".to_owned())
        } else {
            (404, "not found".to_owned())
        }
    });
    assert_eq!(
        detect_availability_zone_from_metadata(gcp_addr, Duration::from_secs(1)).as_deref(),
        Some("us-central1-b")
    );
    gcp_handle.join().expect("gcp mock join");
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn phase1_cache_only_role_zero_placement_singleflight_and_failover() {
    let tmp = TempDirGuard::new("phase1");
    let remote_root = tmp.path().join("remote-oss");
    let raw_remote: Arc<dyn ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(
        FilesystemObjectStore::new_local_fast(&remote_root),
    ));
    let counting_remote = Arc::new(CountingArtifactBackend::new(
        Arc::clone(&raw_remote),
        Duration::from_millis(60),
    ));

    // Seed a 1 MiB immutable blob into remote OSS.
    let mut payload = vec![0_u8; 1024 * 1024];
    for (idx, b) in payload.iter_mut().enumerate() {
        *b = u8::try_from((idx.wrapping_mul(31) ^ (idx >> 8)) & 0xff).unwrap_or(0);
    }
    let blob_digest = seed_remote_blob(raw_remote.as_ref(), tmp.path(), "seed-1m.bin", &payload);

    // 1. Verify ControlServer never places sandboxes onto CacheOnly nodes.
    let repo: Arc<dyn ControlRepository> = Arc::new(
        ControlStoreRepository::spawn("issue85-phase1", MemoryStore::default()).expect("repo"),
    );
    let control = ControlServer::from_repository(Arc::clone(&repo)).expect("control server");
    let now_ms = 60_000_u64;
    let _ = control
        .poll_node_all_typed(TypedNodePoll {
            node_id: "cache-only-a1".to_owned(),
            pool: "default".to_owned(),
            availability_zone: Some("us-east-1a".to_owned()),
            role: NodeRole::CacheOnly,
            capacity_cpu: 64,
            capacity_memory_mib: 65_536,
            cached_artifacts: vec![format!("cas:{}", blob_digest.as_str())],
            peer_advertise_addr: Some("http://10.85.1.10:9201".to_owned()),
            now_unix_ms: now_ms,
            ..TypedNodePoll::default()
        })
        .await
        .expect("poll cache-only node");

    let state = repo.load_state().await.expect("state");
    let cache_node = state
        .nodes
        .iter()
        .find(|n| n.id == "cache-only-a1")
        .expect("cache node registered");
    assert_eq!(cache_node.role, NodeRole::CacheOnly);
    assert_eq!(cache_node.capacity_cpu, 0);
    assert!(
        cache_node.cached_artifacts.is_empty(),
        "CacheOnly node must never persist artifact/chunk keys in control state"
    );

    let sb_key = SandboxKey {
        tenant: "tenant-1".to_owned(),
        sandbox: SandboxId::new("sb-placement-check").expect("sb id"),
    };
    let created = repo
        .create_with_policy(
            &CreateRequest {
                key: sb_key.clone(),
                spec: sample_spec(),
                idempotency_key: IdempotencyKey::new("idem-create-p1").expect("idem"),
                now_unix_ms: now_ms,
            },
            &SandboxPolicy::default(),
        )
        .await
        .expect("create sandbox");
    let queued_rev = repo
        .queue_pending_assignment(&sb_key, created.sandbox.revision)
        .await
        .expect("queue pending");
    let claimed = repo
        .claim_pending_assignments(SchedulerStrategy::LeastLoaded, now_ms + 5, 60_000)
        .await
        .expect("claim pending");
    assert!(
        claimed.is_empty(),
        "scheduler must NEVER place sandboxes onto a CacheOnly node"
    );
    let explicit_assign = repo
        .assign_node(
            &sb_key,
            &NodeId::new("cache-only-a1").expect("id"),
            queued_rev,
            &IdempotencyKey::new("idem-explicit-cache-assign").expect("idem"),
        )
        .await;
    assert!(
        matches!(explicit_assign, Err(ControlError::InvalidNodeState(_))),
        "explicit assign onto CacheOnly node must fail closed, got {explicit_assign:?}"
    );

    // 2. Compute worker PeerArtifactServer (`allow_upstream_fetch = false`) NEVER hits upstream.
    let compute_store = Arc::new(LayerStore::with_backend(
        tmp.path().join("compute-store"),
        LayerStoreConfig::default(),
        Arc::clone(&counting_remote) as Arc<dyn ArtifactBackend>,
    ));
    let mut compute_peer = start_peer_artifact_server(
        Arc::clone(&compute_store),
        PeerServerConfig {
            listen_addr: "127.0.0.1:0".to_owned(),
            auth_token: Some("cluster-secret".to_owned()),
            allow_upstream_fetch: false,
            ..PeerServerConfig::default()
        },
    )
    .expect("start compute peer server");
    let compute_hints = PeerHintDirectory::default();
    compute_hints.register_blob_peers(&blob_digest, &[compute_peer.base_url()]);
    let peer_only_client = PeerFallbackBackend::new(
        None,
        compute_hints,
        PeerClientConfig {
            auth_token: Some("cluster-secret".to_owned()),
            ..PeerClientConfig::default()
        },
    );
    assert!(
        peer_only_client
            .fetch_blob_range_peers_only(&blob_digest, 0, 256 * 1024, &mut |_| Ok(()))
            .expect("peer only query")
            .is_none(),
        "cold compute peer must return 404 on miss"
    );
    assert_eq!(counting_remote.blob_calls(), 0);
    assert_eq!(counting_remote.range_calls(), 0);
    compute_peer.shutdown();

    // 3. Dedicated CacheOnly PeerArtifactServer (`allow_upstream_fetch = true`)
    //    collapses 32 concurrent cold worker HTTP 206 Range fetches into 1 upstream Range fetch!
    let cache_store = Arc::new(LayerStore::with_backend(
        tmp.path().join("cache-only-store"),
        LayerStoreConfig::default(),
        Arc::clone(&counting_remote) as Arc<dyn ArtifactBackend>,
    ));
    let mut cache_server = start_peer_artifact_server(
        Arc::clone(&cache_store),
        PeerServerConfig {
            listen_addr: "127.0.0.1:0".to_owned(),
            auth_token: Some("cluster-secret".to_owned()),
            allow_upstream_fetch: true,
            max_concurrent_transfers: 128,
            ..PeerServerConfig::default()
        },
    )
    .expect("start cache-only peer server");

    let workers = 32_usize;
    let range_barrier = Arc::new(Barrier::new(workers));
    let mut range_handles = Vec::with_capacity(workers);
    for _ in 0..workers {
        let barrier = Arc::clone(&range_barrier);
        let url = cache_server.base_url();
        let digest = blob_digest.clone();
        range_handles.push(thread::spawn(move || {
            let hints = PeerHintDirectory::default();
            hints.set_cache_nodes(&[CacheNodeEndpoint {
                node_id: "cache-only-a1".to_owned(),
                peer_url: url,
            }]);
            let client = PeerFallbackBackend::new(
                None,
                hints,
                PeerClientConfig {
                    auth_token: Some("cluster-secret".to_owned()),
                    ..PeerClientConfig::default()
                },
            );
            barrier.wait();
            client
                .fetch_blob_range_peers_only_for_chunk(
                    &digest,
                    1,
                    256 * 1024,
                    256 * 1024,
                    &mut |_| Ok(()),
                )
                .expect("range fetch")
                .expect("cache-only hit")
        }));
    }
    for handle in range_handles {
        let bytes = handle.join().expect("worker join");
        assert_eq!(bytes, &payload[256 * 1024..512 * 1024]);
    }
    assert_eq!(
        counting_remote.range_calls(),
        1,
        "32 concurrent cold workers requesting the same 256 KiB range MUST collapse into 1 upstream OSS range fetch"
    );
    assert_eq!(
        counting_remote.blob_calls(),
        0,
        "range singleflight MUST NOT download the entire blob from OSS"
    );
    let snap = cache_server.metrics().snapshot();
    assert_eq!(snap.upstream_fetches, 1);
    assert!(snap.upstream_coalesced_waits >= 1);

    // 4. Full blob singleflight collapses 16 concurrent cold workers into 1 upstream `fetch_blob`.
    let blob_workers = 16_usize;
    let blob_barrier = Arc::new(Barrier::new(blob_workers));
    let mut blob_handles = Vec::with_capacity(blob_workers);
    for idx in 0..blob_workers {
        let barrier = Arc::clone(&blob_barrier);
        let url = cache_server.base_url();
        let digest = blob_digest.clone();
        let dest = tmp.path().join(format!("worker-full-{idx}.bin"));
        blob_handles.push(thread::spawn(move || {
            let hints = PeerHintDirectory::default();
            hints.set_cache_nodes(&[CacheNodeEndpoint {
                node_id: "cache-only-a1".to_owned(),
                peer_url: url,
            }]);
            let client = PeerFallbackBackend::new(
                None,
                hints,
                PeerClientConfig {
                    auth_token: Some("cluster-secret".to_owned()),
                    ..PeerClientConfig::default()
                },
            );
            barrier.wait();
            let blob_ref = client.fetch_blob(&digest, &dest).expect("full blob fetch");
            (blob_ref, dest)
        }));
    }
    for handle in blob_handles {
        let (blob_ref, dest) = handle.join().expect("blob worker join");
        assert_eq!(blob_ref.digest, blob_digest);
        assert_eq!(fs::read(&dest).expect("read fetched"), payload);
    }
    assert_eq!(
        counting_remote.blob_calls(),
        1,
        "16 concurrent cold workers requesting full blob MUST collapse into 1 upstream OSS fetch"
    );

    // 5. Failover to OSS on CacheOnly node shutdown (node loss).
    let dead_url = cache_server.base_url();
    cache_server.shutdown();
    let failover_hints = PeerHintDirectory::default();
    failover_hints.set_cache_nodes(&[CacheNodeEndpoint {
        node_id: "cache-only-a1".to_owned(),
        peer_url: dead_url,
    }]);
    let failover_client = PeerFallbackBackend::new(
        Some(Arc::clone(&raw_remote)),
        failover_hints,
        PeerClientConfig {
            auth_token: Some("cluster-secret".to_owned()),
            connect_timeout: Duration::from_millis(500),
            ..PeerClientConfig::default()
        },
    );
    let fallback_bytes = failover_client
        .fetch_blob_range(&blob_digest, 0, 256 * 1024)
        .expect("must fail over cleanly to OSS when CacheOnly node is down");
    assert_eq!(fallback_bytes, &payload[..256 * 1024]);
    let failover_stats = failover_client.stats();
    assert_eq!(failover_stats.peer_error_failovers, 1);
    assert_eq!(failover_stats.remote_fallback_hits, 1);

    // 6. Failover to OSS on HTTP 429 Too Many Requests from a saturated CacheOnly node.
    let (throttle_addr, throttle_handle) =
        spawn_mock_http_server(1, |_| (429, "peer concurrency limit reached".to_owned()));
    let throttle_hints = PeerHintDirectory::default();
    throttle_hints.set_cache_nodes(&[CacheNodeEndpoint {
        node_id: "cache-throttled".to_owned(),
        peer_url: format!("http://{throttle_addr}"),
    }]);
    let throttle_client = PeerFallbackBackend::new(
        Some(Arc::clone(&raw_remote)),
        throttle_hints,
        PeerClientConfig::default(),
    );
    let bytes_after_429 = throttle_client
        .fetch_blob_range(&blob_digest, 0, 256 * 1024)
        .expect("must fail over cleanly to OSS on HTTP 429");
    assert_eq!(bytes_after_429, &payload[..256 * 1024]);
    throttle_handle.join().expect("throttle mock join");
    let t_stats = throttle_client.stats();
    assert_eq!(t_stats.peer_throttle_failovers, 1);
    assert_eq!(t_stats.remote_fallback_hits, 1);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn phase2_multi_cache_node_hrw_sharding_discovery_and_minimal_churn() {
    let tmp = TempDirGuard::new("phase2");
    let remote_root = tmp.path().join("remote-oss");
    let raw_remote: Arc<dyn ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(
        FilesystemObjectStore::new_local_fast(&remote_root),
    ));
    let counting_remote = Arc::new(CountingArtifactBackend::new(
        Arc::clone(&raw_remote),
        Duration::ZERO,
    ));

    // Seed a 4 MiB blob (16 x 256 KiB chunks).
    let chunk_bytes = 256 * 1024_usize;
    let total_chunks = 16_usize;
    let mut blob_bytes = vec![0_u8; chunk_bytes * total_chunks];
    for (idx, b) in blob_bytes.iter_mut().enumerate() {
        *b = u8::try_from((idx.wrapping_mul(17) ^ (idx >> 7)) & 0xff).unwrap_or(0);
    }
    let digest = seed_remote_blob(raw_remote.as_ref(), tmp.path(), "model-4m.bin", &blob_bytes);

    // Start 3 same-AZ (us-east-1a) CacheOnly PeerArtifactServers and 1 cross-AZ (us-east-1b).
    let mut cache_servers = Vec::new();
    for name in ["cache-a1", "cache-a2", "cache-a3", "cache-b1"] {
        let store = Arc::new(LayerStore::with_backend(
            tmp.path().join(name),
            LayerStoreConfig::default(),
            Arc::clone(&counting_remote) as Arc<dyn ArtifactBackend>,
        ));
        let server = start_peer_artifact_server(
            store,
            PeerServerConfig {
                listen_addr: "127.0.0.1:0".to_owned(),
                auth_token: Some("tier2-tok".to_owned()),
                allow_upstream_fetch: true,
                max_concurrent_transfers: 64,
                ..PeerServerConfig::default()
            },
        )
        .expect("start tier2 cache server");
        cache_servers.push((name.to_owned(), server));
    }

    // Register all 4 CacheOnly nodes with ControlServer and verify same-AZ discovery on poll.
    let repo: Arc<dyn ControlRepository> = Arc::new(
        ControlStoreRepository::spawn("issue85-phase2", MemoryStore::default()).expect("repo"),
    );
    let control = ControlServer::from_repository(Arc::clone(&repo)).expect("control server");
    let now_ms = 70_000_u64;
    for (name, server) in &cache_servers {
        let az = if name.starts_with("cache-a") {
            "us-east-1a"
        } else {
            "us-east-1b"
        };
        let _ = control
            .poll_node_all_typed(TypedNodePoll {
                node_id: name.clone(),
                pool: "default".to_owned(),
                availability_zone: Some(az.to_owned()),
                role: NodeRole::CacheOnly,
                peer_advertise_addr: Some(server.base_url()),
                now_unix_ms: now_ms,
                ..TypedNodePoll::default()
            })
            .await
            .expect("poll cache node");
    }

    // Compute worker in us-east-1a polls -> receives ONLY the 3 same-AZ cache nodes.
    let worker_poll = control
        .poll_node_all_typed(TypedNodePoll {
            node_id: "compute-a1".to_owned(),
            pool: "default".to_owned(),
            availability_zone: Some("us-east-1a".to_owned()),
            role: NodeRole::Compute,
            capacity_cpu: 8,
            capacity_memory_mib: 8192,
            now_unix_ms: now_ms + 10,
            ..TypedNodePoll::default()
        })
        .await
        .expect("poll compute worker");
    let discovered_ids: Vec<String> = worker_poll
        .cache_nodes
        .iter()
        .map(|n| n.node_id.clone())
        .collect();
    assert_eq!(
        discovered_ids,
        vec!["cache-a1", "cache-a2", "cache-a3"],
        "compute worker in us-east-1a must discover ONLY same-AZ CacheOnly nodes"
    );

    // Zero chunk-level heartbeat bloat in control state.
    let state = repo.load_state().await.expect("state");
    for node in state.nodes.iter().filter(|n| n.role.is_cache_only()) {
        assert_eq!(
            node.cached_artifacts,
            Vec::<String>::new(),
            "CacheOnly node {} must not report chunk keys to control plane",
            node.id
        );
    }

    // Wire the discovered 3-node ring into two independent compute workers.
    let endpoints_3: Vec<CacheNodeEndpoint> = worker_poll
        .cache_nodes
        .iter()
        .map(|n| CacheNodeEndpoint {
            node_id: n.node_id.clone(),
            peer_url: n.peer_advertise_addr.clone(),
        })
        .collect();
    let mk_worker_client = |endpoints: &[CacheNodeEndpoint]| {
        let hints = PeerHintDirectory::default();
        hints.set_cache_nodes(endpoints);
        PeerFallbackBackend::new(
            Some(Arc::clone(&counting_remote) as Arc<dyn ArtifactBackend>),
            hints,
            PeerClientConfig {
                auth_token: Some("tier2-tok".to_owned()),
                ..PeerClientConfig::default()
            },
        )
    };
    let worker1 = mk_worker_client(&endpoints_3);
    let worker2 = mk_worker_client(&endpoints_3);

    // Worker 1 reads all 16 chunks (cold Tier-2 -> 16 upstream OSS range fetches, sharded across 3 nodes).
    let mut owners_3 = Vec::new();
    for chunk_idx in 0..total_chunks {
        let owner = worker1
            .hints()
            .select_cache_node_for_chunk(&digest, chunk_idx as u64)
            .expect("owner")
            .node_id;
        owners_3.push(owner);
        let offset_usize = chunk_idx * chunk_bytes;
        let got = worker1
            .fetch_blob_range(&digest, offset_usize as u64, chunk_bytes as u64)
            .expect("worker1 range read");
        assert_eq!(got, &blob_bytes[offset_usize..offset_usize + chunk_bytes]);
    }
    assert_eq!(
        counting_remote.range_calls(),
        total_chunks,
        "each chunk should be fetched from OSS exactly ONCE across the 3-node AZ cache ring"
    );

    // Worker 2 reads all 16 chunks -> 100% Tier-2 AZ cache hits (ZERO additional OSS fetches!).
    for chunk_idx in 0..total_chunks {
        let offset_usize = chunk_idx * chunk_bytes;
        let got = worker2
            .fetch_blob_range(&digest, offset_usize as u64, chunk_bytes as u64)
            .expect("worker2 range read");
        assert_eq!(got, &blob_bytes[offset_usize..offset_usize + chunk_bytes]);
    }
    assert_eq!(
        counting_remote.range_calls(),
        total_chunks,
        "Worker 2 MUST hit the exact same HRW owners with ZERO additional OSS fetches (1 copy per AZ)"
    );
    assert_eq!(worker2.stats().peer_range_hits, total_chunks as u64);
    assert_eq!(worker2.stats().remote_fallback_hits, 0);

    // Every same-AZ cache node served a subset of chunks; cross-AZ cache-b1 served ZERO.
    let b1_reqs = cache_servers[3].1.metrics().snapshot().requests_total;
    assert_eq!(b1_reqs, 0, "cross-AZ cache-b1 must receive ZERO traffic");
    let active_a_nodes = cache_servers[..3]
        .iter()
        .filter(|(_, s)| s.metrics().snapshot().ranges_served > 0)
        .count();
    assert!(
        active_a_nodes >= 2,
        "HRW must shard 16 chunks across multiple same-AZ CacheOnly nodes"
    );

    // Remove cache-a3 from the ring -> ONLY chunks previously owned by cache-a3 miss and fetch from OSS!
    let a3_chunk_count = owners_3
        .iter()
        .filter(|id| id.as_str() == "cache-a3")
        .count();
    let endpoints_2 = endpoints_3[..2].to_vec();
    worker2.hints().set_cache_nodes(&endpoints_2);
    for chunk_idx in 0..total_chunks {
        let offset_usize = chunk_idx * chunk_bytes;
        let got = worker2
            .fetch_blob_range(&digest, offset_usize as u64, chunk_bytes as u64)
            .expect("worker2 read after cache-a3 removal");
        assert_eq!(got, &blob_bytes[offset_usize..offset_usize + chunk_bytes]);
    }
    assert_eq!(
        counting_remote.range_calls(),
        total_chunks + a3_chunk_count,
        "removing cache-a3 must ONLY re-fetch the {a3_chunk_count} chunks owned by cache-a3 (zero unnecessary churn)"
    );

    // Explicit artifact `peer_hints` take priority ahead of HRW `cache_nodes`.
    worker2
        .hints()
        .register_blob_peers(&digest, &["http://10.99.0.1:9201".to_owned()]);
    let ordered = worker2.hints().peers_for_blob_chunk(&digest, 0);
    assert_eq!(ordered[0], "http://10.99.0.1:9201");
    assert_eq!(ordered.len(), 2);

    for (_, mut server) in cache_servers {
        server.shutdown();
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn unified_nvme_cache_budget_across_layer_store_and_vfs() {
    let tmp = TempDirGuard::new("unified-nvme");
    let remote_root = tmp.path().join("remote-oss");
    let remote: Arc<dyn ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(
        FilesystemObjectStore::new_local_fast(&remote_root),
    ));

    // Shared 256 KiB host NVMe ceiling across LayerStore + mabox-vfs.
    let ceiling = 256 * 1024_u64;
    let budget = Arc::new(SharedNvmeCacheBudget::new(ceiling));

    let store = LayerStore::with_backend(
        tmp.path().join("layer-store"),
        LayerStoreConfig::default(),
        Arc::clone(&remote),
    )
    .with_shared_nvme_budget(Arc::clone(&budget));

    let vfs_cache = TenantReadCache::new_with_shared_budget(
        VfsCacheConfig::new(tmp.path().join("vfs-cache")),
        Arc::clone(&budget),
    )
    .expect("vfs cache");
    let ep_hash = hash_endpoint("https://oss.example.com");
    vfs_cache.mark_scope_authorized("tenant-a", &ep_hash, "bucket-1");

    // 1. VFS idle -> LayerStore can consume >75% of the unified pool (zero stranded headroom!).
    for i in 0..3_u8 {
        let data = vec![i.wrapping_add(1); 64 * 1024];
        let d = seed_remote_blob(remote.as_ref(), tmp.path(), &format!("blob-{i}.bin"), &data);
        let _ = store
            .ensure_blob_local(&d)
            .expect("fetch blob into local cache");
    }
    assert_eq!(
        store.cached_nvme_bytes(),
        192 * 1024,
        "LayerStore must be able to use 192 KiB / 256 KiB when VFS is idle (zero static partition waste)"
    );
    assert!(budget.total_used_bytes() <= ceiling);

    // 2. VFS writes 3 x 64 KiB chunks (192 KiB) -> forces cross-domain reclaim from LayerStore!
    for idx in 0..3_u64 {
        let key = TenantChunkKey {
            tenant_id: "tenant-a".to_owned(),
            endpoint_hash: ep_hash.clone(),
            bucket: "bucket-1".to_owned(),
            object_key: format!("file-{idx}.bin"),
            etag: format!("etag-{idx}"),
            chunk_idx: 0,
        };
        vfs_cache
            .put_chunk(&key, &vec![0xAB; 64 * 1024])
            .expect("put vfs chunk");
    }
    assert!(
        store.cached_nvme_bytes() + vfs_cache.total_disk_bytes() <= ceiling,
        "unified LayerStore ({}) + VFS ({}) must stay <= ceiling ({ceiling})",
        store.cached_nvme_bytes(),
        vfs_cache.total_disk_bytes()
    );
    assert!(
        store.cached_nvme_bytes() <= 64 * 1024,
        "LayerStore must have evicted cold unpinned blobs to make room for VFS"
    );

    // 3. Pinned and LocalOnly blobs in LayerStore MUST NEVER be evicted under VFS pressure.
    let pinned_data = vec![0xEE; 64 * 1024];
    let pinned_digest = seed_remote_blob(remote.as_ref(), tmp.path(), "pinned.bin", &pinned_data);
    let _ = store
        .ensure_blob_local(&pinned_digest)
        .expect("fetch pinned");
    store
        .pin("sb-active", &pinned_digest)
        .expect("pin active sandbox blob");

    let base_file = tmp.path().join("lo-base.ext4");
    fs::write(&base_file, vec![0xD1; 16 * 1024]).expect("write lo base");
    let base_ref = store
        .put_file_local_only(&base_file)
        .expect("put local base");
    let rw_file = tmp.path().join("lo-rw.ext4");
    fs::write(&rw_file, vec![0xD2; 16 * 1024]).expect("write lo rw");
    let vmstate_file = tmp.path().join("lo-vmstate");
    fs::write(&vmstate_file, b"vmstate-local").expect("write lo vmstate");
    let mem_file = tmp.path().join("lo-mem");
    fs::write(&mem_file, vec![0xD3; 32 * 1024]).expect("write lo mem");
    let local_commit = store
        .commit_checkpoint_local_only_with_compat(
            "sb-local-only",
            "cp-local-only",
            &base_ref.digest,
            &rw_file,
            &vmstate_file,
            &mem_file,
            None,
        )
        .expect("commit local-only checkpoint");
    let local_only_mem_digest = local_commit
        .manifest
        .memory
        .as_ref()
        .expect("full checkpoint memory blob")
        .digest
        .clone();

    // VFS bursts 4 x 64 KiB (256 KiB): LayerStore's pinned & LocalOnly blobs MUST survive!
    for idx in 10..14_u64 {
        let key = TenantChunkKey {
            tenant_id: "tenant-a".to_owned(),
            endpoint_hash: ep_hash.clone(),
            bucket: "bucket-1".to_owned(),
            object_key: format!("burst-{idx}.bin"),
            etag: format!("etag-{idx}"),
            chunk_idx: 0,
        };
        vfs_cache
            .put_chunk(&key, &vec![0xCD; 64 * 1024])
            .expect("burst put vfs chunk");
    }
    assert!(
        store.local_object_path(&pinned_digest).is_some(),
        "pinned LayerStore blob must NEVER be evicted by VFS budget pressure"
    );
    assert!(
        store.local_object_path(&local_only_mem_digest).is_some(),
        "LocalOnly checkpoint blob must NEVER be evicted by VFS budget pressure"
    );
    assert!(
        store.cached_nvme_bytes() + vfs_cache.total_disk_bytes() <= ceiling,
        "unified ceiling must still hold even when pinned/LocalOnly blobs cannot be evicted (VFS trims itself)"
    );

    // 4. Reverse direction: LayerStore pulls a fresh 64 KiB blob -> forces VFS LRU eviction!
    let before_vfs = vfs_cache.total_disk_bytes();
    assert!(
        before_vfs >= 64 * 1024,
        "VFS should hold chunks before reverse reclaim"
    );
    let fresh_digest = seed_remote_blob(
        remote.as_ref(),
        tmp.path(),
        "fresh-rev.bin",
        &vec![0x77; 64 * 1024],
    );
    let _ = store
        .ensure_blob_local(&fresh_digest)
        .expect("fetch fresh blob");
    assert!(
        vfs_cache.total_disk_bytes() < before_vfs,
        "LayerStore allocation must trigger cross-domain eviction in TenantReadCache"
    );
    assert!(
        store.cached_nvme_bytes() + vfs_cache.total_disk_bytes() <= ceiling,
        "unified budget ceiling must hold after LayerStore -> VFS reclaim"
    );
    assert_eq!(
        budget.domain_used_bytes(NvmeCacheDomain::VfsChunks),
        vfs_cache.total_disk_bytes()
    );
}

#[derive(Debug)]
struct AllowAllOciAuthorizer(String);

impl OciManifestAuthorizer for AllowAllOciAuthorizer {
    fn authorize(
        &self,
        _image_ref: &mabox_oci::OciImageRef,
        _auth: &mabox_oci::RegistryAuth,
    ) -> Result<String, VfsError> {
        Ok(self.0.clone())
    }
}

#[test]
#[allow(clippy::too_many_lines, clippy::similar_names)]
fn vfs_same_az_peer_read_path_oci_and_object_store_with_tenant_auth_isolation() {
    let tmp = TempDirGuard::new("vfs-peer");

    // -----------------------------------------------------------------------
    // Part A: `OciVfsBackend` immutable file chunk miss hits Tier-2 CacheOnly peer
    //         via `immutable_cas_digest` -> 0 origin lazy layer reads.
    // -----------------------------------------------------------------------
    let oci_payload = vec![0x5A_u8; 300 * 1024];
    let remote_root = tmp.path().join("oci-remote");
    let remote_cas: Arc<dyn ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(
        FilesystemObjectStore::new_local_fast(&remote_root),
    ));
    let oci_file_digest = seed_remote_blob(
        remote_cas.as_ref(),
        tmp.path(),
        "weights.safetensors",
        &oci_payload,
    );

    let tier2_store = Arc::new(LayerStore::with_backend(
        tmp.path().join("tier2-oci"),
        LayerStoreConfig::default(),
        Arc::clone(&remote_cas),
    ));
    let mut tier2_server = start_peer_artifact_server(
        tier2_store,
        PeerServerConfig {
            listen_addr: "127.0.0.1:0".to_owned(),
            auth_token: Some("vfs-peer-tok".to_owned()),
            allow_upstream_fetch: true,
            ..PeerServerConfig::default()
        },
    )
    .expect("start tier2 oci server");

    let layer_reader = Arc::new(InMemoryLazyLayerReader::new(oci_payload.clone()));
    let toc = EstargzToc {
        version: 1,
        entries: vec![EstargzTocEntry {
            name: "weights.safetensors".to_owned(),
            entry_type: "reg".to_owned(),
            size: oci_payload.len() as u64,
            offset: 0,
            chunk_offset: 0,
            chunk_size: 0,
            mode: 0o644,
            digest: Some(format!("sha256:{}", oci_file_digest.as_str())),
            link_name: None,
        }],
    };
    let oci_cfg = OciImageMountConfig {
        image_ref: "127.0.0.1:5000/ml/model:v1".to_owned(),
        ..OciImageMountConfig::default()
    };
    let oci_backend = Arc::new(
        OciVfsBackend::from_estargz_layers(
            &oci_cfg,
            &test_endpoint_policy(),
            &HashMap::new(),
            &AllowAllOciAuthorizer(format!("sha256:{}", "f".repeat(64))),
            vec![(toc, Arc::clone(&layer_reader) as Arc<dyn LazyLayerReader>)],
        )
        .expect("open lazy oci backend"),
    );
    assert_eq!(
        oci_backend
            .immutable_cas_digest("weights.safetensors")
            .as_deref(),
        Some(oci_file_digest.as_str())
    );

    let oci_hints = PeerHintDirectory::default();
    oci_hints.set_cache_nodes(&[CacheNodeEndpoint {
        node_id: "cache-a1".to_owned(),
        peer_url: tier2_server.base_url(),
    }]);
    let oci_peer_backend = Arc::new(PeerFallbackBackend::new(
        None,
        oci_hints,
        PeerClientConfig {
            auth_token: Some("vfs-peer-tok".to_owned()),
            ..PeerClientConfig::default()
        },
    ));
    let oci_vfs_mgr =
        SandboxVfsManager::new(tmp.path().join("node-b-oci-vfs"), test_endpoint_policy())
            .expect("oci vfs manager");
    oci_vfs_mgr.set_peer_chunk_fetcher(Some(Arc::new(PeerCasChunkFetcher::new(
        None,
        oci_peer_backend,
    ))));

    let oci_engine = MaboxVfsEngine::new(
        VfsEngineOptions::new(
            "model",
            "tenant-ml",
            "/models",
            tmp.path().join("oci-staging"),
            1,
            oci_mount_engine_config(&oci_cfg),
        ),
        oci_backend,
        Arc::clone(oci_vfs_mgr.read_cache()),
    )
    .expect("oci engine");
    let read_back = read_vfs_file_all(&oci_engine, "weights.safetensors", oci_payload.len());
    assert_eq!(read_back, oci_payload);
    assert_eq!(
        layer_reader.reads_issued(),
        0,
        "OciVfsBackend 256 KiB chunk misses MUST be served from same-AZ Tier-2 cache with 0 origin reads"
    );
    assert_eq!(oci_vfs_mgr.read_cache().peer_stats().peer_chunk_hits, 2);
    tier2_server.shutdown();

    // -----------------------------------------------------------------------
    // Part B: Immutable ObjectStoreBackend 256 KiB chunk sharing via same-AZ
    //         peer `TenantReadCache` + strict `INV-SEC1` tenant isolation.
    // -----------------------------------------------------------------------
    let shared_obj_data = vec![0x3C_u8; 300 * 1024];
    let origin_a = Arc::new(InMemoryObjectStore::new(
        "https://oss.example.com",
        "datasets",
    ));
    let _ = origin_a
        .put_object("corpus/part-0.parquet", &shared_obj_data, None)
        .expect("seed object store");

    // Node A reads the object from origin, warming Node A's `TenantReadCache`.
    let node_a_vfs =
        SandboxVfsManager::new(tmp.path().join("node-a-obj-vfs"), test_endpoint_policy())
            .expect("node-a vfs");
    let obj_mount_cfg = ObjectStoreMountConfig {
        endpoint: "https://oss.example.com".to_owned(),
        bucket: "datasets".to_owned(),
        prefix: String::new(),
        permissions: ObjectStorePermissions::default(),
        ..ObjectStoreMountConfig::default()
    };
    let node_a_engine = MaboxVfsEngine::new(
        VfsEngineOptions::new(
            "data",
            "tenant-alpha",
            "/data",
            tmp.path().join("node-a-staging"),
            1,
            obj_mount_cfg.clone(),
        ),
        Arc::clone(&origin_a) as Arc<dyn VfsObjectStore>,
        Arc::clone(node_a_vfs.read_cache()),
    )
    .expect("node-a engine");
    node_a_engine
        .ensure_authorized()
        .expect("verify node-a access");
    assert_eq!(
        read_vfs_file_all(
            &node_a_engine,
            "corpus/part-0.parquet",
            shared_obj_data.len()
        ),
        shared_obj_data
    );
    assert_eq!(origin_a.stats().get_range_calls, 2);

    // Expose Node A's `TenantReadCache` through its authenticated Peer CAS server.
    let node_a_store = Arc::new(LayerStore::new(tmp.path().join("node-a-cas")));
    let mut node_a_peer = start_peer_artifact_server(
        node_a_store,
        PeerServerConfig {
            listen_addr: "127.0.0.1:0".to_owned(),
            auth_token: Some("vfs-peer-tok".to_owned()),
            allow_upstream_fetch: false,
            vfs_read_cache: Some(Arc::clone(node_a_vfs.read_cache())),
            ..PeerServerConfig::default()
        },
    )
    .expect("start node-a peer server");

    // Node B (same AZ) mounts the same bucket for `tenant-alpha` with peer hint pointing at Node A.
    let origin_b = Arc::new(InMemoryObjectStore::new(
        "https://oss.example.com",
        "datasets",
    ));
    let seeded_meta = origin_b
        .put_object("corpus/part-0.parquet", &shared_obj_data, None)
        .expect("seed node-b origin view");

    let node_b_hints = PeerHintDirectory::default();
    node_b_hints.set_default_peers(&[node_a_peer.base_url()]);
    let node_b_peer_backend = Arc::new(PeerFallbackBackend::new(
        None,
        node_b_hints,
        PeerClientConfig {
            auth_token: Some("vfs-peer-tok".to_owned()),
            ..PeerClientConfig::default()
        },
    ));
    let node_b_vfs =
        SandboxVfsManager::new(tmp.path().join("node-b-obj-vfs"), test_endpoint_policy())
            .expect("node-b vfs");
    node_b_vfs.set_peer_chunk_fetcher(Some(Arc::new(PeerCasChunkFetcher::new(
        None,
        node_b_peer_backend,
    ))));

    // 1. INV-SEC1 fail-closed check: BEFORE tenant authorization, `try_fetch_peer_chunk` MUST NOT hit peer!
    let unauth_key = TenantChunkKey {
        tenant_id: "tenant-alpha".to_owned(),
        endpoint_hash: hash_endpoint("https://oss.example.com"),
        bucket: "datasets".to_owned(),
        object_key: "corpus/part-0.parquet".to_owned(),
        etag: seeded_meta.etag.clone(),
        chunk_idx: 0,
    };
    let reqs_before_unauth = node_a_peer.metrics().snapshot().requests_total;
    assert!(
        node_b_vfs
            .read_cache()
            .try_fetch_peer_chunk(&unauth_key, 0, 256 * 1024, None, true)
            .is_none(),
        "unauthorized tenant MUST fail closed before consulting peer cache"
    );
    assert_eq!(
        node_a_peer.metrics().snapshot().requests_total,
        reqs_before_unauth,
        "unauthorized tenant must generate ZERO peer HTTP requests"
    );

    // 2. Authorized `tenant-alpha` on Node B reads via MaboxVfsEngine -> hits Node A's peer cache (0 origin calls!).
    let node_b_engine_alpha = MaboxVfsEngine::new(
        VfsEngineOptions::new(
            "data-alpha",
            "tenant-alpha",
            "/data",
            tmp.path().join("node-b-staging-alpha"),
            1,
            obj_mount_cfg.clone(),
        ),
        Arc::clone(&origin_b) as Arc<dyn VfsObjectStore>,
        Arc::clone(node_b_vfs.read_cache()),
    )
    .expect("node-b alpha engine");
    node_b_engine_alpha
        .ensure_authorized()
        .expect("verify node-b alpha access");
    assert_eq!(
        read_vfs_file_all(
            &node_b_engine_alpha,
            "corpus/part-0.parquet",
            shared_obj_data.len(),
        ),
        shared_obj_data
    );
    assert_eq!(
        origin_b.stats().get_range_calls,
        0,
        "authorized same-tenant read on Node B must be served from Node A's Peer CAS with 0 origin reads"
    );
    assert_eq!(node_b_vfs.read_cache().peer_stats().peer_chunk_hits, 2);

    // 3. Cross-tenant isolation (`INV-SEC1`): authorized `tenant-beta` on Node B
    //    MUST NOT get a peer hit from `tenant-alpha`'s cached chunk on Node A!
    let hits_before_beta = node_b_vfs.read_cache().peer_stats().peer_chunk_hits;
    let node_b_engine_beta = MaboxVfsEngine::new(
        VfsEngineOptions::new(
            "data-beta",
            "tenant-beta",
            "/data-beta",
            tmp.path().join("node-b-staging-beta"),
            1,
            obj_mount_cfg,
        ),
        Arc::clone(&origin_b) as Arc<dyn VfsObjectStore>,
        Arc::clone(node_b_vfs.read_cache()),
    )
    .expect("node-b beta engine");
    node_b_engine_beta
        .ensure_authorized()
        .expect("verify node-b beta access");
    assert_eq!(
        read_vfs_file_all(
            &node_b_engine_beta,
            "corpus/part-0.parquet",
            shared_obj_data.len(),
        ),
        shared_obj_data
    );
    assert_eq!(
        node_b_vfs.read_cache().peer_stats().peer_chunk_hits,
        hits_before_beta,
        "tenant-beta must NEVER get a peer cache hit from tenant-alpha's chunks"
    );
    assert_eq!(
        origin_b.stats().get_range_calls,
        2,
        "tenant-beta must fall back to its own origin store"
    );

    node_a_peer.shutdown();
}
