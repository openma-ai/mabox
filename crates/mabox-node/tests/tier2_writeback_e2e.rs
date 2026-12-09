//! End-to-end multi-node chaos, 1->50 cross-host Fork fan-out, crash-recovery WAL, and
//! runtime `ilvm trace-check` verification suite for Tier-2 Immutable Striped Write-Back
//! `LoadingCache` (Issue #148, ADR-023).

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mabox_node::peer_server::{
    PeerArtifactServerHandle, PeerServerConfig, start_peer_artifact_server,
};
use mabox_storage::{
    ArtifactBackend, CacheNodeEndpoint, Digest, HEADER_OSS_ARCHIVED, LayerStore, LayerStoreConfig,
    PeerHintDirectory, StaticClusterDiscovery, Tier2ChunkPhase, Tier2TraceRecorder,
    Tier2WriteBackClient, Tier2WriteBackClientConfig, Tier2WriteBackConfig, Tier2WriteBackStore,
    WriteBackReplication,
};

struct TestTempDir(PathBuf);

impl TestTempDir {
    fn new(prefix: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path = std::env::temp_dir().join(format!(
            "mabox-{prefix}-{}-{nanos}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create test tempdir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct TestTier2Node {
    node_id: String,
    dir: TestTempDir,
    storage: Arc<LayerStore>,
    writeback: Arc<Tier2WriteBackStore>,
    server: PeerArtifactServerHandle,
}

impl TestTier2Node {
    fn start(
        node_id: &str,
        remote: Arc<dyn ArtifactBackend>,
        auto_archive: bool,
        auth_token: Option<&str>,
        max_concurrent_transfers: usize,
        trace_recorder: Option<Tier2TraceRecorder>,
    ) -> Self {
        let dir = TestTempDir::new(node_id);
        let storage = Arc::new(LayerStore::with_backend(
            dir.path().join("store"),
            LayerStoreConfig::default(),
            remote,
        ));
        let wb_cfg = Tier2WriteBackConfig {
            default_replication: WriteBackReplication::Single,
            archiver_concurrency: if auto_archive { 4 } else { 0 },
            temp_orphan_ttl: Duration::from_millis(20),
            max_dirty_pin_bytes: None,
            raw_oss_publish: true,
            peer_auth_token: auth_token.map(ToOwned::to_owned),
            tls_client_config: None,
            io_timeout: Duration::from_secs(10),
            auto_archive_enabled: auto_archive,
            trace_recorder,
        };
        let writeback = Tier2WriteBackStore::open(Arc::clone(&storage), wb_cfg)
            .expect("open Tier2WriteBackStore");
        let server = start_peer_artifact_server(
            Arc::clone(&storage),
            PeerServerConfig {
                listen_addr: "127.0.0.1:0".to_owned(),
                auth_token: auth_token.map(ToOwned::to_owned),
                allow_insecure_no_auth: auth_token.is_none(),
                allow_upstream_fetch: true,
                allow_writeback: true,
                writeback_store: Some(Arc::clone(&writeback)),
                max_concurrent_transfers,
                ..PeerServerConfig::default()
            },
        )
        .expect("start tier2 peer server");
        Self {
            node_id: node_id.to_owned(),
            dir,
            storage,
            writeback,
            server,
        }
    }

    fn endpoint(&self) -> CacheNodeEndpoint {
        CacheNodeEndpoint {
            node_id: self.node_id.clone(),
            peer_url: self.server.base_url(),
        }
    }
}

fn deterministic_payload(bytes: usize, seed: u8) -> Vec<u8> {
    let mut out = vec![0_u8; bytes];
    let mut state = (u64::from(seed) ^ 0x9e37_79b9_7f4a_7c15).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    for (idx, chunk) in out.chunks_mut(8).enumerate() {
        state = state
            .wrapping_add((idx as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15))
            .wrapping_mul(0x94d0_49bb_1331_11eb);
        let mixed = state ^ (state >> 31);
        let bytes_le = mixed.to_le_bytes();
        chunk.copy_from_slice(&bytes_le[..chunk.len()]);
    }
    out
}

fn send_raw_http(addr: std::net::SocketAddr, request: &[u8]) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect raw http");
    stream.write_all(request).expect("write raw http");
    stream.flush().expect("flush raw http");
    let mut resp = String::new();
    stream.read_to_string(&mut resp).expect("read raw http");
    let status = resp
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (status, resp)
}

#[test]
#[allow(clippy::too_many_lines)]
fn standalone_tier2_r1_striped_writeback_dirty_pin_non_eviction_and_parallel_oss_archival() {
    let oss_dir = TestTempDir::new("t2-oss-r1");
    let remote: Arc<dyn ArtifactBackend> = Arc::new(LayerStore::new(oss_dir.path()));

    // 0. Compute node with default allow_writeback=false MUST fail closed with 405.
    let compute_dir = TestTempDir::new("t2-compute");
    let compute_store = Arc::new(LayerStore::new(compute_dir.path()));
    let mut compute_peer = start_peer_artifact_server(
        compute_store,
        PeerServerConfig {
            listen_addr: "127.0.0.1:0".to_owned(),
            allow_insecure_no_auth: true,
            ..PeerServerConfig::default()
        },
    )
    .expect("start compute peer server");
    let dummy_digest = Digest::from_bytes(b"hello");
    let req = format!(
        "PUT /v1/peer/writeback/blobs/{} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
        dummy_digest.as_str()
    );
    let (status, _) = send_raw_http(compute_peer.addr(), req.as_bytes());
    assert_eq!(
        status, 405,
        "compute nodes MUST reject Tier-2 write-back fail-closed"
    );
    compute_peer.shutdown();

    // 1. Standalone 3-node Tier-2 ring via StaticClusterDiscovery (zero PG, zero DCS).
    let token = Some("t2-e2e-secret");
    let nodes: Vec<TestTier2Node> = (1..=3)
        .map(|i| {
            TestTier2Node::start(
                &format!("tier2-node-{i}"),
                Arc::clone(&remote),
                false, // hold dirty before OSS archival to prove dirty-pin non-eviction
                token,
                32,
                None,
            )
        })
        .collect();

    let endpoints: Vec<_> = nodes.iter().map(TestTier2Node::endpoint).collect();
    let discovery = StaticClusterDiscovery::new(&endpoints);
    let ring = PeerHintDirectory::default();
    assert_eq!(ring.sync_from_discovery(&discovery).unwrap(), 3);

    let client = Tier2WriteBackClient::new(
        ring.clone(),
        Tier2WriteBackClientConfig {
            replication: WriteBackReplication::Single,
            chunk_bytes: 256 * 1024,
            max_parallel_chunks: 8,
            auth_token: token.map(ToOwned::to_owned),
            ..Tier2WriteBackClientConfig::default()
        },
    );

    // 12 MiB payload -> 48 immutable 256 KiB chunks striped across 3 Tier-2 nodes.
    let payload = deterministic_payload(12 * 1024 * 1024, 7);
    let manifest = client.put_blob_striped(&payload).expect("put striped R=1");
    assert_eq!(manifest.chunks.len(), 48);

    // Verify HRW striped across all 3 Tier-2 nodes.
    let mut per_node_counts = BTreeMap::<String, usize>::new();
    for chunk in &manifest.chunks {
        assert_eq!(chunk.replicas_committed, 1);
        *per_node_counts
            .entry(chunk.replica_peers[0].clone())
            .or_insert(0) += 1;
    }
    assert_eq!(
        per_node_counts.len(),
        3,
        "HRW must spread chunks across all 3 Tier-2 nodes"
    );

    // Verify Layer-0 OSS has 0 blobs yet, yet hot read succeeds directly from Tier-2 NVMe.
    assert_eq!(remote.list_blobs().unwrap().len(), 0);
    let read_before_oss = client
        .get_blob_striped(&manifest, None)
        .expect("hot read before OSS");
    assert_eq!(read_before_oss, payload);

    // Hammer LRU eviction under extreme cache pressure -> ZERO dirty-pinned chunks evicted (RPO=0)!
    for node in &nodes {
        let _ = node.storage.evict_cache_bytes_for_budget(u64::MAX, &[]);
        assert!(node.writeback.metrics().dirty_pinned_bytes > 0);
    }
    for chunk in &manifest.chunks {
        let owner = nodes
            .iter()
            .find(|n| n.server.base_url() == chunk.replica_peers[0])
            .expect("owner node");
        assert!(owner.storage.has_local_object(&chunk.digest));
        assert!(owner.writeback.is_dirty_pinned(&chunk.digest));
        assert_eq!(
            owner.writeback.check_eviction_allowed(&chunk.digest),
            Err("dirty_pinned_chunk_cannot_be_evicted")
        );
    }

    // Parallel OSS archival across all 3 Tier-2 nodes.
    let mut archived_total = 0;
    for node in &nodes {
        archived_total += node
            .writeback
            .archive_all_dirty_now()
            .expect("archive dirty");
        assert_eq!(node.writeback.metrics().dirty_pinned_bytes, 0);
        assert_eq!(node.writeback.metrics().dirty_pinned_chunks, 0);
    }
    assert_eq!(archived_total, 48);
    assert_eq!(remote.list_blobs().unwrap().len(), 48);

    // Now that OSS is confirmed, chunks flipped to CleanCached and CAN be evicted cleanly!
    for chunk in &manifest.chunks {
        let owner = nodes
            .iter()
            .find(|n| n.server.base_url() == chunk.replica_peers[0])
            .expect("owner node");
        assert_eq!(
            owner.writeback.chunk_state(&chunk.digest).unwrap().phase,
            Tier2ChunkPhase::CleanCached
        );
        assert!(
            owner
                .writeback
                .check_eviction_allowed(&chunk.digest)
                .is_ok()
        );
    }
    for node in &nodes {
        let _ = node.storage.evict_cache_bytes_for_budget(u64::MAX, &[]);
    }
    // Even if all Tier-2 caches are evicted after OSS archival, remote OSS fallback still reads 100%!
    let read_from_oss = client
        .get_blob_striped(&manifest, Some(remote.as_ref()))
        .expect("OSS fallback read");
    assert_eq!(read_from_oss, payload);
}

#[test]
#[allow(clippy::too_many_lines)]
fn chained_r2_pipeline_survives_single_node_kill_before_oss_and_prunes_after_oss() {
    let oss_dir = TestTempDir::new("t2-oss-r2");
    let remote: Arc<dyn ArtifactBackend> = Arc::new(LayerStore::new(oss_dir.path()));
    let token = Some("t2-r2-secret");

    let mut nodes: Vec<TestTier2Node> = (1..=3)
        .map(|i| {
            TestTier2Node::start(
                &format!("t2-r2-{i}"),
                Arc::clone(&remote),
                false,
                token,
                32,
                None,
            )
        })
        .collect();

    let endpoints: Vec<_> = nodes.iter().map(TestTier2Node::endpoint).collect();
    let discovery = StaticClusterDiscovery::new(&endpoints);
    let ring = PeerHintDirectory::default();
    ring.sync_from_discovery(&discovery).unwrap();

    let client = Tier2WriteBackClient::new(
        ring.clone(),
        Tier2WriteBackClientConfig {
            replication: WriteBackReplication::Chained { replicas: 2 },
            chunk_bytes: 128 * 1024,
            max_parallel_chunks: 4,
            auth_token: token.map(ToOwned::to_owned),
            ..Tier2WriteBackClientConfig::default()
        },
    );

    // Part A: R=2 chained write -> reject premature prune (409) -> OSS archive -> post-OSS prune back to 1 copy!
    let blob_a = deterministic_payload(512 * 1024, 19);
    let manifest_a = client.put_blob_striped(&blob_a).expect("put R=2 blob A");
    assert_eq!(manifest_a.chunks.len(), 4);

    for chunk in &manifest_a.chunks {
        assert_eq!(chunk.replicas_committed, 2);
        assert_eq!(chunk.replica_peers.len(), 2);
        let head = nodes
            .iter()
            .find(|n| n.server.base_url() == chunk.replica_peers[0])
            .unwrap();
        let secondary = nodes
            .iter()
            .find(|n| n.server.base_url() == chunk.replica_peers[1])
            .unwrap();
        assert!(head.storage.has_local_object(&chunk.digest));
        assert!(secondary.storage.has_local_object(&chunk.digest));

        // Premature DELETE without X-Mabox-Oss-Archived: true MUST fail closed with 409 Conflict!
        let bad_del = format!(
            "DELETE /v1/peer/writeback/replicas/{} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer t2-r2-secret\r\nConnection: close\r\n\r\n",
            chunk.digest.as_str()
        );
        let (status, _) = send_raw_http(secondary.server.addr(), bad_del.as_bytes());
        assert_eq!(status, 409, "must refuse replica prune before OSS archival");
        assert!(secondary.storage.has_local_object(&chunk.digest));
    }

    // Archive from chain heads -> secondary replicas MUST be automatically pruned back to 1 copy!
    for chunk in &manifest_a.chunks {
        let head = nodes
            .iter()
            .find(|n| n.server.base_url() == chunk.replica_peers[0])
            .unwrap();
        let _ = head.writeback.archive_all_dirty_now().unwrap();
    }
    for chunk in &manifest_a.chunks {
        let head = nodes
            .iter()
            .find(|n| n.server.base_url() == chunk.replica_peers[0])
            .unwrap();
        let secondary = nodes
            .iter()
            .find(|n| n.server.base_url() == chunk.replica_peers[1])
            .unwrap();
        assert!(
            head.storage.has_local_object(&chunk.digest),
            "head retains 1 hot NVMe read copy"
        );
        assert!(
            !secondary.storage.has_local_object(&chunk.digest),
            "post-OSS pruner MUST reclaim extra secondary copy (R=2 -> 1 hot copy)"
        );
        assert_eq!(
            head.writeback
                .chunk_state(&chunk.digest)
                .unwrap()
                .replicas_committed,
            1
        );
    }

    // Part B: Single Tier-2 node abrupt kill BEFORE OSS archival -> RPO = 0 survival!
    let blob_b = deterministic_payload(1024 * 1024, 42);
    let manifest_b = client.put_blob_striped(&blob_b).expect("put R=2 blob B");
    assert_eq!(manifest_b.chunks.len(), 8);

    // Kill node 0 BEFORE any chunk of blob_b reaches OSS!
    let mut victim = nodes.remove(0);
    victim.server.shutdown();
    drop(victim);

    // Compute host MUST still read 100% of blob_b directly from surviving Tier-2 nodes (no OSS fallback)!
    let recovered = client
        .get_blob_striped(&manifest_b, None)
        .expect("R=2 must survive single Tier-2 kill with RPO=0");
    assert_eq!(recovered, blob_b);

    // Surviving Tier-2 nodes archive every remaining dirty chunk to Layer-0 OSS.
    for node in &nodes {
        let _ = node.writeback.archive_all_dirty_now().unwrap();
    }
    let oss_blobs: Vec<Digest> = remote
        .list_blobs()
        .unwrap()
        .into_iter()
        .map(|b| b.digest)
        .collect();
    for chunk in &manifest_b.chunks {
        assert!(
            oss_blobs.contains(&chunk.digest),
            "surviving Tier-2 replica must archive {} to OSS after single-node kill",
            chunk.digest
        );
    }
}

#[test]
fn corrupted_sha256_rejected_fail_closed_and_orphan_temps_swept() {
    let oss_dir = TestTempDir::new("t2-oss-corrupt");
    let remote: Arc<dyn ArtifactBackend> = Arc::new(LayerStore::new(oss_dir.path()));
    let node = TestTier2Node::start("t2-corrupt", remote, false, None, 16, None);

    let good_bytes = b"authentic-tier2-chunk-payload";
    let expected_digest = Digest::from_bytes(good_bytes);
    let corrupted_bytes = b"TAMPERED!-tier2-chunk-payload";
    assert_eq!(good_bytes.len(), corrupted_bytes.len());

    let mut req = format!(
        "PUT /v1/peer/writeback/blobs/{} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        expected_digest.as_str(),
        corrupted_bytes.len()
    )
    .into_bytes();
    req.extend_from_slice(corrupted_bytes);

    let (status, _) = send_raw_http(node.server.addr(), &req);
    assert_eq!(
        status, 400,
        "corrupted SHA-256 upload MUST fail closed with 400"
    );
    assert!(!node.storage.has_local_object(&expected_digest));
    assert_eq!(node.writeback.metrics().digest_mismatches_rejected, 1);

    // Drop an abandoned `.tmp.<nonce>` partial-write blob and verify TTL sweep reclaims it.
    let staging = node.dir.path().join("store/staging/writeback");
    fs::create_dir_all(&staging).unwrap();
    let orphan = staging.join(format!(".tmp.{}.1.99999.1", expected_digest.as_str()));
    fs::write(&orphan, b"partial-abandoned-bytes").unwrap();
    thread::sleep(Duration::from_millis(35));
    let swept = node
        .writeback
        .sweep_orphan_temps(SystemTime::now())
        .unwrap();
    assert_eq!(swept, 1);
    assert!(!orphan.exists());
    assert_eq!(node.writeback.metrics().orphan_temps_swept, 1);
}

#[test]
fn crash_recovery_replays_writeback_pins_wal_and_preserves_rpo_zero() {
    let oss_dir = TestTempDir::new("t2-oss-wal");
    let remote: Arc<dyn ArtifactBackend> = Arc::new(LayerStore::new(oss_dir.path()));
    let store_dir = TestTempDir::new("t2-store-wal");
    let store_root = store_dir.path().join("store");

    let payload = deterministic_payload(256 * 1024, 99);
    let digest = Digest::from_bytes(&payload);

    // Boot #1: accept dirty chunk, do NOT archive to OSS yet, simulate abrupt restart (drop).
    {
        let storage = Arc::new(LayerStore::with_backend(
            &store_root,
            LayerStoreConfig::default(),
            Arc::clone(&remote),
        ));
        let wb = Tier2WriteBackStore::open(
            Arc::clone(&storage),
            Tier2WriteBackConfig {
                auto_archive_enabled: false,
                archiver_concurrency: 0,
                ..Tier2WriteBackConfig::default()
            },
        )
        .unwrap();
        let mut cursor = std::io::Cursor::new(&payload);
        let receipt = wb
            .accept_writeback_stream(
                &digest,
                payload.len() as u64,
                WriteBackReplication::Single,
                &[],
                true,
                &mut cursor,
            )
            .unwrap();
        assert_eq!(receipt.replicas_committed, 1);
        assert!(store_root.join("writeback-pins.jsonl").is_file());
    }

    // Boot #2: fresh LayerStore + Tier2WriteBackStore replays writeback-pins.jsonl!
    let storage2 = Arc::new(LayerStore::with_backend(
        &store_root,
        LayerStoreConfig::default(),
        Arc::clone(&remote),
    ));
    let wb2 = Tier2WriteBackStore::open(
        Arc::clone(&storage2),
        Tier2WriteBackConfig {
            auto_archive_enabled: false,
            archiver_concurrency: 0,
            ..Tier2WriteBackConfig::default()
        },
    )
    .unwrap();
    assert!(wb2.is_dirty_pinned(&digest));
    assert!(storage2.is_upload_pinned(&digest));
    assert_eq!(wb2.metrics().dirty_pinned_bytes, payload.len() as u64);

    // Even aggressive LRU pressure right after reboot MUST NOT evict the recovered dirty chunk!
    let _ = storage2.evict_cache_bytes_for_budget(u64::MAX, &[]);
    assert!(storage2.has_local_object(&digest));

    // Archival finishes cleanly -> OSS receives the recovered chunk (RPO = 0)!
    assert_eq!(wb2.archive_all_dirty_now().unwrap(), 1);
    assert_eq!(wb2.metrics().dirty_pinned_bytes, 0);
    assert_eq!(remote.list_blobs().unwrap().len(), 1);
}

#[test]
fn cross_host_1_to_50_fork_fanout_before_oss_with_zero_source_429() {
    let oss_dir = TestTempDir::new("t2-oss-fanout");
    let remote: Arc<dyn ArtifactBackend> = Arc::new(LayerStore::new(oss_dir.path()));

    let nodes: Vec<TestTier2Node> = (1..=3)
        .map(|i| {
            TestTier2Node::start(
                &format!("t2-fanout-{i}"),
                Arc::clone(&remote),
                false, // BEFORE OSS archival!
                None,
                128,
                None,
            )
        })
        .collect();
    let endpoints: Vec<_> = nodes.iter().map(TestTier2Node::endpoint).collect();
    let discovery = StaticClusterDiscovery::new(&endpoints);
    let ring = PeerHintDirectory::default();
    ring.sync_from_discovery(&discovery).unwrap();

    let writer = Tier2WriteBackClient::new(
        ring.clone(),
        Tier2WriteBackClientConfig {
            replication: WriteBackReplication::Single,
            chunk_bytes: 256 * 1024,
            max_parallel_chunks: 8,
            ..Tier2WriteBackClientConfig::default()
        },
    );

    // 8 MiB checkpoint payload striped across 3 Tier-2 nodes (32 chunks, 0 in OSS).
    let payload = Arc::new(deterministic_payload(8 * 1024 * 1024, 123));
    let manifest = Arc::new(writer.put_blob_striped(&payload).expect("stripe 8 MiB"));
    assert_eq!(remote.list_blobs().unwrap().len(), 0);

    // 1 -> 50 concurrent Fork targets reading directly from the 3-node Tier-2 ring!
    let mut handles = Vec::with_capacity(50);
    for _ in 0..50 {
        let reader_ring = ring.clone();
        let m = Arc::clone(&manifest);
        let expected = Arc::clone(&payload);
        handles.push(thread::spawn(move || {
            let reader = Tier2WriteBackClient::new(
                reader_ring,
                Tier2WriteBackClientConfig {
                    replication: WriteBackReplication::Single,
                    chunk_bytes: 256 * 1024,
                    max_parallel_chunks: 4,
                    ..Tier2WriteBackClientConfig::default()
                },
            );
            let got = reader
                .get_blob_striped(&m, None)
                .expect("fork target read from Tier-2 ring before OSS");
            assert_eq!(got.len(), expected.len());
            assert_eq!(Digest::from_bytes(&got), Digest::from_bytes(&expected));
        }));
    }
    for h in handles {
        h.join().expect("fork target thread panicked");
    }

    // Zero 429 saturation and balanced reads across all 3 Tier-2 nodes!
    let mut total_blobs_served = 0_u64;
    for node in &nodes {
        let snap = node.server.metrics().snapshot();
        assert_eq!(
            snap.throttled_429, 0,
            "Tier-2 node {} had 429 saturation",
            node.node_id
        );
        assert!(
            snap.blobs_served > 0,
            "Tier-2 node {} must serve fork fan-out reads",
            node.node_id
        );
        total_blobs_served += snap.blobs_served;
    }
    assert_eq!(total_blobs_served, 50 * 32);
}

#[test]
fn live_runtime_trace_matches_ilvm_tier2_writeback_protocol() {
    let oss_dir = TestTempDir::new("t2-oss-trace");
    let remote: Arc<dyn ArtifactBackend> = Arc::new(LayerStore::new(oss_dir.path()));

    let trace = Tier2TraceRecorder::new();
    let n1 = TestTier2Node::start(
        "t2-trace-1",
        Arc::clone(&remote),
        false,
        None,
        16,
        Some(trace.clone()),
    );
    let n2 = TestTier2Node::start("t2-trace-2", Arc::clone(&remote), false, None, 16, None);

    // Pin n1 as explicit head -> n2 as secondary replica via direct R=2 PUT!
    let payload = deterministic_payload(64 * 1024, 55);
    let digest = Digest::from_bytes(&payload);
    let mut req = format!(
        "PUT /v1/peer/writeback/blobs/{} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nX-Mabox-Replication: 2\r\nX-Mabox-Chain-Next: {}\r\nX-Mabox-Chain-Role: head\r\nConnection: close\r\n\r\n",
        digest.as_str(),
        payload.len(),
        n2.server.base_url()
    )
    .into_bytes();
    req.extend_from_slice(&payload);
    let (status, _) = send_raw_http(n1.server.addr(), &req);
    assert_eq!(status, 201);
    assert!(n1.storage.has_local_object(&digest));
    assert!(n2.storage.has_local_object(&digest));

    // Archive to OSS and auto-prune n2.
    assert_eq!(n1.writeback.archive_all_dirty_now().unwrap(), 1);
    assert!(!n2.storage.has_local_object(&digest));

    // Also confirm X-Mabox-Oss-Archived header constant is wired properly.
    assert_eq!(HEADER_OSS_ARCHIVED, "X-Mabox-Oss-Archived");

    let jsonl = trace.to_jsonl();
    let expected_lines = [
        r#"{"kind":"start","flow":"chained_write_r2"}"#,
        r#"{"kind":"effect_ok","effect":"chain_stage_temp_n1"}"#,
        r#"{"kind":"effect_ok","effect":"chain_verify_and_commit_quorum"}"#,
        r#"{"kind":"start","flow":"archive_dirty_to_oss"}"#,
        r#"{"kind":"effect_ok","effect":"oss_put_chunk"}"#,
        r#"{"kind":"start","flow":"prune_after_oss"}"#,
        r#"{"kind":"effect_ok","effect":"prune_extra_replica"}"#,
    ];
    let actual_lines: Vec<&str> = jsonl.lines().collect();
    assert_eq!(actual_lines, expected_lines);

    if let Ok(out_path) = std::env::var("MABOX_TIER2_TRACE_OUT") {
        fs::write(Path::new(&out_path), &jsonl).expect("write runtime trace");
    }
}
