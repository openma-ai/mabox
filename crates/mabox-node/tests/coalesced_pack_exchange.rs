//! Multi-node end-to-end integration tests for Issue #84:
//! Host-side cross-sandbox coalesced artifact packing & Range-based Peer CAS
//! exchange (`mabox-storage` + `mabox-control` + `mabox-vfs` + `mabox-node`).

use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mabox_control::http_server::ControlServer;
use mabox_control::{
    CommitBarrierRequest, CreateExchangeRequest, ExchangeDurabilityMode, ExchangePartitionScheme,
    ExchangeRangeQuery, MountKind, MountSpec, MountWriteMode, NodeHeartbeatMetrics, NodeId,
    ObjectStoreMountConfig, SqliteStore, VfsSyncMode,
};
use mabox_node::{
    HostCoalescedSinkTarget, PeerCasChunkFetcher, PeerPackRangeReader, PeerServerConfig,
    pack_manifest_to_seal_request, start_peer_artifact_server,
};
use mabox_storage::pack::{
    CoalescedPackSink, CoalescedPackSinkConfig, ExchangeSinkOptions, PackDurabilityMode,
    read_pack_item_verified, read_pack_partition_verified,
};
use mabox_storage::{
    ArtifactBackend, BlobRef, CheckpointManifest, CheckpointUploadConfig, CheckpointUploadManager,
    Digest, FilesystemObjectStore, LayerStore, LayerStoreConfig, ObjectArtifactBackend,
    PeerClientConfig, PeerFallbackBackend, PeerHintDirectory, StorageError,
    scan_cached_affinity_keys,
};
use mabox_vfs::{
    ExchangeSinkTarget, ExchangeSinkVirtualFsPlugin, InMemoryObjectStore, OpenFlags,
    OutboundEndpointPolicy, PeerChunkFetcher, SandboxVfsManager, SealedPackRangeReader,
    SealedPackVirtualFsPlugin,
};

const PEER_AUTH_TOKEN: &str = "issue-84-cluster-peer-secret";

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "mabox-issue84-{label}-{}-{}",
            std::process::id(),
            unix_now_ms()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create test temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Counting & upload-gate-controllable remote OSS backend wrapping a real
/// filesystem object store so tests can assert exact remote PUT / Range-GET
/// counts and prove peer reads succeed BEFORE async remote upload finishes.
#[derive(Debug)]
struct CountingRemoteBackend {
    inner: ObjectArtifactBackend<FilesystemObjectStore>,
    raw_puts: AtomicU64,
    range_gets: AtomicU64,
    full_gets: AtomicU64,
    upload_gate: (Mutex<bool>, Condvar),
}

impl CountingRemoteBackend {
    fn new(root: PathBuf, gate_open_initially: bool) -> Self {
        let store = FilesystemObjectStore::new(root);
        Self {
            inner: ObjectArtifactBackend::new(store),
            raw_puts: AtomicU64::new(0),
            range_gets: AtomicU64::new(0),
            full_gets: AtomicU64::new(0),
            upload_gate: (Mutex::new(gate_open_initially), Condvar::new()),
        }
    }

    fn open_upload_gate(&self) {
        let (lock, cv) = &self.upload_gate;
        let mut open = lock.lock().expect("gate lock");
        *open = true;
        cv.notify_all();
    }

    fn wait_for_upload_gate(&self) {
        let (lock, cv) = &self.upload_gate;
        let mut open = lock.lock().expect("gate lock");
        while !*open {
            open = cv.wait(open).expect("gate wait");
        }
    }

    fn raw_puts(&self) -> u64 {
        self.raw_puts.load(Ordering::SeqCst)
    }

    fn range_gets(&self) -> u64 {
        self.range_gets.load(Ordering::SeqCst)
    }
}

impl ArtifactBackend for CountingRemoteBackend {
    fn publish_blob(&self, digest: &Digest, source: &Path) -> Result<BlobRef, StorageError> {
        self.wait_for_upload_gate();
        self.raw_puts.fetch_add(1, Ordering::SeqCst);
        self.inner.publish_blob(digest, source)
    }

    fn publish_raw_blob(
        &self,
        digest: &Digest,
        source: &Path,
        expected_bytes: u64,
    ) -> Result<BlobRef, StorageError> {
        self.wait_for_upload_gate();
        self.raw_puts.fetch_add(1, Ordering::SeqCst);
        self.inner.publish_raw_blob(digest, source, expected_bytes)
    }

    fn fetch_blob(&self, digest: &Digest, destination: &Path) -> Result<BlobRef, StorageError> {
        self.full_gets.fetch_add(1, Ordering::SeqCst);
        self.inner.fetch_blob(digest, destination)
    }

    fn supports_range_fetch(&self) -> bool {
        true
    }

    fn fetch_blob_range(
        &self,
        digest: &Digest,
        offset: u64,
        length: u64,
    ) -> Result<Vec<u8>, StorageError> {
        self.range_gets.fetch_add(1, Ordering::SeqCst);
        self.inner.fetch_blob_range(digest, offset, length)
    }

    fn fetch_blob_range_verified(
        &self,
        digest: &Digest,
        offset: u64,
        length: u64,
        verify: &mut dyn FnMut(&[u8]) -> Result<(), StorageError>,
    ) -> Result<Vec<u8>, StorageError> {
        self.range_gets.fetch_add(1, Ordering::SeqCst);
        self.inner
            .fetch_blob_range_verified(digest, offset, length, verify)
    }

    fn publish_manifest(&self, manifest: &CheckpointManifest) -> Result<(), StorageError> {
        self.inner.publish_manifest(manifest)
    }

    fn fetch_manifest(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
    ) -> Result<CheckpointManifest, StorageError> {
        self.inner.fetch_manifest(sandbox_id, checkpoint_id)
    }

    fn list_manifests(&self) -> Result<Vec<CheckpointManifest>, StorageError> {
        self.inner.list_manifests()
    }

    fn list_blobs(&self) -> Result<Vec<BlobRef>, StorageError> {
        self.inner.list_blobs()
    }

    fn remove_manifest(&self, sandbox_id: &str, checkpoint_id: &str) -> Result<(), StorageError> {
        self.inner.remove_manifest(sandbox_id, checkpoint_id)
    }

    fn remove_blob(&self, digest: &Digest) -> Result<(), StorageError> {
        self.inner.remove_blob(digest)
    }
}

/// Spawns a tiny mock HTTP server that always replies `HTTP/1.1 429 Too Many Requests`
/// so we deterministically verify `PeerFallbackBackend` HTTP 429 failover to OSS.
struct Mock429Server {
    base_url: String,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Mock429Server {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind 429 server");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let addr = listener.local_addr().expect("local addr");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut req_buf = [0_u8; 2048];
                        let _ = stream.read(&mut req_buf);
                        let resp = b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 1\r\nContent-Length: 9\r\nConnection: close\r\n\r\nthrottled";
                        let _ = stream.write_all(resp);
                        let _ = stream.flush();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            base_url: format!("http://{addr}"),
            stop,
            handle: Some(handle),
        }
    }

    fn base_url(&self) -> String {
        self.base_url.clone()
    }
}

impl Drop for Mock429Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn multi_node_coalesced_pack_exchange_peer_range_failover_and_vfs_integration() {
    let tmp = TestDir::new("multinode");
    let now_ms = unix_now_ms();

    // Shared ControlServer backed by SqliteStore.
    let sqlite_store = Arc::new(
        SqliteStore::open(tmp.path().join("control.db")).expect("open sqlite control store"),
    );
    let control = ControlServer::from_repository(Arc::clone(&sqlite_store) as Arc<_>)
        .expect("build control server");

    // Shared remote OSS (gate initially CLOSED so Durable async upload waits while Node B reads from Node A!).
    let remote = Arc::new(CountingRemoteBackend::new(
        tmp.path().join("remote-oss"),
        false,
    ));

    // --- Node A: LayerStore + async upload_queue + CoalescedPackSink + Peer Server + VFS Manager ---
    let store_a = LayerStore::with_backend(
        tmp.path().join("node-a-storage"),
        LayerStoreConfig::default(),
        Arc::clone(&remote) as Arc<dyn ArtifactBackend>,
    );
    let uploader_a = Arc::new(CheckpointUploadManager::new(
        store_a.clone(),
        CheckpointUploadConfig {
            max_inflight: 2,
            ..CheckpointUploadConfig::default()
        },
    ));
    let sink_a = Arc::new(CoalescedPackSink::new(
        store_a.clone(),
        Some(Arc::clone(&uploader_a)),
        CoalescedPackSinkConfig {
            // 24 sandboxes * ~1.4 KiB (~34 KiB) coalesce into exactly 2 CAS pack blobs!
            max_pack_bytes: 24 * 1024,
            max_pack_items: 16,
            max_open_exchanges: 8,
            max_total_staged_bytes: 512 * 1024,
            flush_window: Duration::from_secs(60),
            staging_root: Some(tmp.path().join("node-a-pack-staging")),
        },
    ));
    let mut peer_server_a = start_peer_artifact_server(
        Arc::new(store_a.clone()),
        PeerServerConfig {
            listen_addr: "127.0.0.1:0".to_owned(),
            auth_token: Some(PEER_AUTH_TOKEN.to_owned()),
            max_concurrent_transfers: 16,
            ..PeerServerConfig::default()
        },
    )
    .expect("start Node A peer server");
    let node_a_peer_url = peer_server_a.base_url();

    let vfs_mgr_a = Arc::new(
        SandboxVfsManager::new(
            tmp.path().join("node-a-vfs"),
            OutboundEndpointPolicy::default(),
        )
        .expect("Node A VFS manager"),
    );
    let sink_target_a = Arc::new(HostCoalescedSinkTarget::new(Arc::clone(&sink_a)));

    // --- (a) Create exchange & run 24 concurrent sandboxes on Node A writing partitioned outputs ---
    let tenant = "tenant-rl";
    let exchange_id = "rl-epoch-42";
    let writer_fence = 1_u64;

    let created = control
        .create_exchange_typed(&CreateExchangeRequest {
            tenant: tenant.to_owned(),
            exchange_id: exchange_id.to_owned(),
            pool: Some("default".to_owned()),
            durability: ExchangeDurabilityMode::Durable,
            ttl_ms: Some(300_000),
            partition_scheme: Some(ExchangePartitionScheme {
                strategy: "hash".to_owned(),
                partition_count: Some(4),
                key_field: Some("partition".to_owned()),
            }),
            initial_writer_fence: writer_fence,
            idempotency_key: Some("create-rl-42".to_owned()),
            now_unix_ms: now_ms,
        })
        .await
        .expect("create exchange in control plane");
    assert_eq!(created.durability, ExchangeDurabilityMode::Durable);

    sink_a
        .open_exchange(ExchangeSinkOptions {
            tenant_id: tenant.to_owned(),
            exchange_id: exchange_id.to_owned(),
            durability: PackDurabilityMode::Durable,
            writer_fence,
            ttl_ms: Some(300_000),
        })
        .expect("open host pack sink exchange");

    // 24 concurrent sandboxes on Node A write small partitioned outputs across 4 partitions (`p0..p3`)
    // via zero-credential `mabox-vfs` mounts (12 WriteThrough + 12 BarrierSync).
    let mut expected_payloads: std::collections::BTreeMap<(String, String), Vec<u8>> =
        std::collections::BTreeMap::new();
    for idx in 0..24_usize {
        let part = format!("p{}", idx % 4);
        let item = format!("sb-{idx:02}.json");
        let payload = format!(
            "{{\"sandbox\":\"sb-{idx:02}\",\"partition\":\"{part}\",\"pad\":\"{}\"}}",
            "x".repeat(1350)
        )
        .into_bytes();
        expected_payloads.insert((part, item), payload);
    }

    let mut handles = Vec::with_capacity(24);
    for idx in 0..24_usize {
        let mgr = Arc::clone(&vfs_mgr_a);
        let target = Arc::clone(&sink_target_a);
        let part = format!("p{}", idx % 4);
        let item = format!("sb-{idx:02}.json");
        let payload = expected_payloads
            .get(&(part.clone(), item.clone()))
            .expect("payload")
            .clone();
        let sync_mode = if idx < 12 {
            VfsSyncMode::WriteThrough
        } else {
            VfsSyncMode::BarrierSync
        };
        handles.push(thread::spawn(move || {
            let sandbox_id = format!("sb-{idx:02}");
            let mount = MountSpec {
                name: "exchange-out".to_owned(),
                kind: MountKind::VirtualFs,
                mount_path: "/mnt/out".to_owned(),
                read_only: false,
                write_mode: MountWriteMode::ReadWrite,
                ..MountSpec::default()
            };
            let plugin = Arc::new(ExchangeSinkVirtualFsPlugin::new(
                tenant,
                exchange_id,
                writer_fence,
                Some(sandbox_id.clone()),
                target as Arc<dyn ExchangeSinkTarget>,
            ));
            mgr.attach_exchange_sink(
                &sandbox_id,
                tenant,
                writer_fence,
                &mount,
                plugin,
                sync_mode,
                false,
            )
            .expect("attach exchange sink VFS mount");

            let guest_path = format!("/mnt/out/{part}/{item}");
            let (engine, rel) = mgr
                .resolve_mount_for_path(&sandbox_id, &guest_path)
                .expect("resolve exchange sink path");
            let opened = engine
                .open_file(
                    &rel,
                    OpenFlags {
                        write: true,
                        create: true,
                        truncate: true,
                        ..OpenFlags::default()
                    },
                )
                .expect("open output file");
            engine
                .write(opened.fh, 0, &payload)
                .expect("write output payload");
            engine
                .finalize_handle(opened.fh, true)
                .expect("finalize output file");
            if sync_mode == VfsSyncMode::BarrierSync {
                let flush_rep = engine.flush(writer_fence).expect("BarrierSync flush");
                assert_eq!(flush_rep.uploaded_files, 1);
            }
        }));
    }
    for h in handles {
        h.join().expect("sandbox producer thread succeeded");
    }

    // Collect auto-sealed pack(s) plus seal the remaining staged batch.
    let mut sealed_packs = sink_target_a.drain_auto_sealed_packs();
    if let Some(final_pack) = sink_a
        .seal_exchange(tenant, exchange_id, writer_fence)
        .expect("seal final exchange pack")
    {
        sealed_packs.push(final_pack);
    }

    assert!(
        (1..=2).contains(&sealed_packs.len()),
        "24 small sandbox outputs must coalesce into 1–2 CAS Pack Blobs, got {}",
        sealed_packs.len()
    );
    let total_packed_items: usize = sealed_packs.iter().map(|p| p.manifest.items.len()).sum();
    assert_eq!(total_packed_items, 24);

    // Confirm async remote upload has NOT finished yet (gate is still CLOSED) -> 0 OSS PUTs so far!
    assert_eq!(remote.raw_puts(), 0);

    // Node A scans its local CAS affinity keys (active exchange pins ensure <1 MiB packs are advertised!)
    // and heartbeats `cached_artifacts` + `peer_advertise_addr` to ControlServer.
    let cached_artifacts = scan_cached_affinity_keys(store_a.root(), 64);
    for pack in &sealed_packs {
        let cas_key = format!("cas:{}", pack.manifest.pack_digest.as_str());
        assert!(
            cached_artifacts.contains(&cas_key),
            "active exchange pack {cas_key} must be advertised in Node A heartbeat cached_artifacts"
        );
    }
    sqlite_store
        .heartbeat_with_metrics(
            &NodeId::new("node-a").unwrap(),
            NodeHeartbeatMetrics {
                capacity_cpu: 16,
                capacity_memory_mib: 32_768,
                cached_artifacts,
                peer_advertise_addr: Some(node_a_peer_url.clone()),
                ..NodeHeartbeatMetrics::default()
            },
            now_ms,
        )
        .expect("Node A heartbeat");

    // Register every sealed pack + commit barrier with ControlServer.
    for (i, pack) in sealed_packs.iter().enumerate() {
        let req = pack_manifest_to_seal_request(
            &pack.manifest,
            Some("node-a".to_owned()),
            None,
            Some(format!("seal-{i}")),
            now_ms + 10,
        );
        control
            .seal_exchange_pack_typed(&req)
            .await
            .expect("register sealed pack in control plane");
    }
    control
        .commit_exchange_barrier_typed(&CommitBarrierRequest {
            tenant: tenant.to_owned(),
            exchange_id: exchange_id.to_owned(),
            barrier_id: "barrier-1".to_owned(),
            writer_fence: writer_fence + 1,
            idempotency_key: Some("barrier-idem-1".to_owned()),
            final_pack: None,
            now_unix_ms: now_ms + 20,
        })
        .await
        .expect("commit exchange barrier");

    // --- (b) Node B reads single item & whole partition via Peer HTTP 206 Range with ZERO OSS reads ---
    // (And proves Durable packs are immediately peer-readable BEFORE remote OSS upload finishes!)
    let hints_b = PeerHintDirectory::default();
    let peer_backend_b = Arc::new(PeerFallbackBackend::new(
        Some(Arc::clone(&remote) as Arc<dyn ArtifactBackend>),
        hints_b,
        PeerClientConfig {
            auth_token: Some(PEER_AUTH_TOKEN.to_owned()),
            ..PeerClientConfig::default()
        },
    ));
    let store_b = LayerStore::with_backend(
        tmp.path().join("node-b-storage"),
        LayerStoreConfig::default(),
        Arc::clone(&peer_backend_b) as Arc<dyn ArtifactBackend>,
    );
    let vfs_mgr_b = SandboxVfsManager::new(
        tmp.path().join("node-b-vfs"),
        OutboundEndpointPolicy::default(),
    )
    .expect("Node B VFS manager");

    // Query control plane for exchange ranges + live peer_hints (excluding node-b).
    let ranges = control
        .list_exchange_ranges_typed(&ExchangeRangeQuery {
            tenant: tenant.to_owned(),
            exchange_id: exchange_id.to_owned(),
            partition_key: None,
            item_key: None,
            exclude_node_id: Some("node-b".to_owned()),
            availability_zone: None,
            now_unix_ms: now_ms + 30,
            max_heartbeat_age_ms: 60_000,
        })
        .await
        .expect("query exchange ranges");
    assert_eq!(ranges.ranges.len(), 24);
    assert!(
        ranges
            .ranges
            .iter()
            .all(|r| r.peer_hints.contains(&node_a_peer_url)),
        "every range entry must carry Node A live peer_hint"
    );

    let reader_b = Arc::new(PeerPackRangeReader::new(
        Some(store_b.clone()),
        Arc::clone(&peer_backend_b),
    ));
    reader_b.register_exchange_peer_hints(&ranges);

    let pack_plugin_b = Arc::new(
        SealedPackVirtualFsPlugin::new(
            &ranges,
            Arc::clone(&reader_b) as Arc<dyn SealedPackRangeReader>,
            None,
        )
        .expect("build sealed pack VFS plugin"),
    );
    let in_mount = MountSpec {
        name: "exchange-in".to_owned(),
        kind: MountKind::VirtualFs,
        mount_path: "/mnt/in".to_owned(),
        read_only: true,
        write_mode: MountWriteMode::ReadOnly,
        ..MountSpec::default()
    };
    vfs_mgr_b
        .attach_sealed_pack(
            "sb-trainer-b",
            tenant,
            1,
            &in_mount,
            Arc::clone(&pack_plugin_b),
            false,
        )
        .expect("attach read-only sealed pack mount on Node B");

    // Strictly read-only (-EROFS) inside downstream guest sandbox.
    let (eng_b, rel_single) = vfs_mgr_b
        .resolve_mount_for_path("sb-trainer-b", "/mnt/in/p3/sb-03.json")
        .expect("resolve sealed pack mount");
    assert!(matches!(
        eng_b.open_file(
            "p3/tamper.json",
            OpenFlags {
                write: true,
                create: true,
                ..OpenFlags::default()
            }
        ),
        Err(mabox_vfs::VfsError::ReadOnlyFs(_))
    ));

    // Point read: single item via Peer HTTP 206 Range (ZERO OSS reads, BEFORE remote upload finishes!).
    let got_single = eng_b
        .read_range_by_path(&rel_single, 0, 8192)
        .expect("read single item through VFS");
    assert_eq!(
        got_single,
        *expected_payloads
            .get(&("p3".to_owned(), "sb-03.json".to_owned()))
            .unwrap()
    );
    assert_eq!(remote.range_gets(), 0, "point read must incur 0 OSS reads");
    assert_eq!(
        remote.raw_puts(),
        0,
        "peer read succeeded before OSS upload"
    );
    assert_eq!(peer_backend_b.stats().peer_range_hits, 1);
    assert_eq!(peer_server_a.metrics().snapshot().ranges_served, 1);

    // Whole-partition batch read: prefetch partition `p0` (6 items) in 1 Range-GET per pack blob!
    let p0_pack_count = ranges
        .partitions
        .iter()
        .filter(|p| p.partition_key == "p0")
        .count() as u64;
    let prefetched_p0 = pack_plugin_b
        .prefetch_partition("p0")
        .expect("whole-partition prefetch via Peer 206 Range");
    assert_eq!(prefetched_p0, 6);
    assert_eq!(
        remote.range_gets(),
        0,
        "whole-partition peer prefetch must incur 0 OSS reads"
    );
    assert_eq!(peer_backend_b.stats().peer_range_hits, 1 + p0_pack_count);
    for idx in (0..24_usize).filter(|i| i % 4 == 0) {
        let key = format!("p0/sb-{idx:02}.json");
        let got = eng_b
            .read_range_by_path(&key, 0, 8192)
            .expect("read prefetched partition item");
        assert_eq!(
            got,
            *expected_payloads
                .get(&("p0".to_owned(), format!("sb-{idx:02}.json")))
                .unwrap()
        );
    }
    // No extra peer or OSS fetches happened while reading the 6 prefetched items!
    assert_eq!(peer_backend_b.stats().peer_range_hits, 1 + p0_pack_count);
    assert_eq!(remote.range_gets(), 0);

    // Direct storage API check: read partition `p1` from pack 0 via `read_pack_partition_verified`.
    let p1_from_pack0 = read_pack_partition_verified(
        Some(&store_b),
        peer_backend_b.as_ref(),
        &sealed_packs[0].manifest,
        "p1",
    )
    .expect("direct partition verified read from Peer CAS");
    assert_ne!(p1_from_pack0.len(), 0);
    for (entry, bytes) in &p1_from_pack0 {
        assert_eq!(
            *bytes,
            *expected_payloads
                .get(&("p1".to_owned(), entry.item_key.clone()))
                .unwrap()
        );
    }
    assert_eq!(remote.range_gets(), 0);
    assert!(peer_server_a.metrics().snapshot().ranges_served >= 2);

    // --- (c) Drain async Durable OSS upload, then verify failover on Peer HTTP 429 & Node A shutdown ---
    remote.open_upload_gate();
    uploader_a
        .wait_for_all_drained(Duration::from_secs(10))
        .expect("async upload queue must drain all Durable pack blobs to OSS");
    assert_eq!(
        remote.raw_puts(),
        sealed_packs.len() as u64,
        "24 sandbox outputs must result in only 1–2 OSS PUTs"
    );

    // (c.1) Peer HTTP 429 failover to remote OSS.
    let mock_429 = Mock429Server::start();
    let hints_429 = PeerHintDirectory::default();
    let target_pack = &sealed_packs[0].manifest;
    let target_item = &target_pack.items[0];
    hints_429.register_blob_peers(&target_pack.pack_digest, &[mock_429.base_url()]);
    let backend_429 = PeerFallbackBackend::new(
        Some(Arc::clone(&remote) as Arc<dyn ArtifactBackend>),
        hints_429,
        PeerClientConfig {
            auth_token: Some(PEER_AUTH_TOKEN.to_owned()),
            ..PeerClientConfig::default()
        },
    );
    let recovered_429 =
        read_pack_item_verified(None, &backend_429, &target_pack.pack_digest, target_item)
            .expect("HTTP 429 peer must transparently fail over to OSS");
    assert_eq!(
        recovered_429,
        *expected_payloads
            .get(&(
                target_item.partition_key.clone(),
                target_item.item_key.clone()
            ))
            .unwrap()
    );
    assert_eq!(backend_429.stats().peer_throttle_failovers, 1);
    assert_eq!(backend_429.stats().remote_fallback_hits, 1);
    assert_eq!(remote.range_gets(), 1);

    // (c.2) Node A shutdown failover to remote OSS (both single-item and whole-partition!).
    peer_server_a.shutdown();
    let fresh_plugin_b = Arc::new(
        SealedPackVirtualFsPlugin::new(
            &ranges,
            Arc::clone(&reader_b) as Arc<dyn SealedPackRangeReader>,
            None,
        )
        .expect("fresh plugin after Node A stop"),
    );
    let in_mount_2 = MountSpec {
        name: "exchange-in-failover".to_owned(),
        kind: MountKind::VirtualFs,
        mount_path: "/mnt/in-failover".to_owned(),
        read_only: true,
        write_mode: MountWriteMode::ReadOnly,
        ..MountSpec::default()
    };
    vfs_mgr_b
        .attach_sealed_pack(
            "sb-trainer-failover",
            tenant,
            2,
            &in_mount_2,
            Arc::clone(&fresh_plugin_b),
            false,
        )
        .expect("attach failover sealed pack mount");

    let (eng_failover, rel_p2) = vfs_mgr_b
        .resolve_mount_for_path("sb-trainer-failover", "/mnt/in-failover/p2/sb-02.json")
        .unwrap();
    let got_p2 = eng_failover
        .read_range_by_path(&rel_p2, 0, 8192)
        .expect("single-item read must fail over to OSS when Node A stops");
    assert_eq!(
        got_p2,
        *expected_payloads
            .get(&("p2".to_owned(), "sb-02.json".to_owned()))
            .unwrap()
    );
    let prefetched_p1_failover = fresh_plugin_b
        .prefetch_partition("p1")
        .expect("whole-partition read must fail over to OSS when Node A stops");
    assert_eq!(prefetched_p1_failover, 6);
    assert!(peer_backend_b.stats().peer_error_failovers >= 2);
    assert!(peer_backend_b.stats().remote_fallback_hits >= 2);
    assert!(remote.range_gets() >= 3);

    // --- (d) `mabox-vfs` 256 KiB chunk cache miss Peer CAS read-through ---
    let mut peer_server_a2 = start_peer_artifact_server(
        Arc::new(store_a.clone()),
        PeerServerConfig {
            listen_addr: "127.0.0.1:0".to_owned(),
            auth_token: Some(PEER_AUTH_TOKEN.to_owned()),
            max_concurrent_transfers: 8,
            ..PeerServerConfig::default()
        },
    )
    .expect("restart Node A peer server for chunk cache test");
    let immutable_bytes = vec![0x42_u8; 40 * 1024];
    let immutable_file = tmp.path().join("immutable-shard.parquet");
    fs::write(&immutable_file, &immutable_bytes).unwrap();
    let immutable_blob = store_a
        .put_file_local_only(&immutable_file)
        .expect("ingest immutable CAS blob on Node A");

    let hints_chunk = PeerHintDirectory::default();
    hints_chunk.register_blob_peers(&immutable_blob.digest, &[peer_server_a2.base_url()]);
    let peer_backend_chunk = Arc::new(PeerFallbackBackend::new(
        None,
        hints_chunk,
        PeerClientConfig {
            auth_token: Some(PEER_AUTH_TOKEN.to_owned()),
            ..PeerClientConfig::default()
        },
    ));
    let chunk_fetcher = Arc::new(PeerCasChunkFetcher::new(
        Some(store_b.clone()),
        Arc::clone(&peer_backend_chunk),
    ));
    vfs_mgr_b.set_peer_chunk_fetcher(Some(chunk_fetcher as Arc<dyn PeerChunkFetcher>));

    let vfs_oss_backend = Arc::new(InMemoryObjectStore::new("https://oss.test", "datasets"));
    vfs_oss_backend.seed_object_with_cas_digest(
        "shard-0.parquet",
        immutable_bytes.clone(),
        Some(immutable_blob.digest.as_str().to_owned()),
    );
    let ds_mount = MountSpec {
        name: "datasets".to_owned(),
        kind: MountKind::ObjectStore,
        mount_path: "/mnt/datasets".to_owned(),
        read_only: true,
        write_mode: MountWriteMode::ReadOnly,
        object_store: Some(ObjectStoreMountConfig {
            endpoint: "https://oss.test".to_owned(),
            bucket: "datasets".to_owned(),
            ..ObjectStoreMountConfig::default()
        }),
        ..MountSpec::default()
    };
    vfs_mgr_b
        .attach_object_store_with_backend(
            "sb-chunk-reader",
            tenant,
            1,
            &ds_mount,
            Arc::clone(&vfs_oss_backend) as Arc<dyn mabox_vfs::VfsObjectStore>,
            false,
        )
        .expect("attach dataset mount");

    let (ds_eng, ds_rel) = vfs_mgr_b
        .resolve_mount_for_path("sb-chunk-reader", "/mnt/datasets/shard-0.parquet")
        .unwrap();
    let chunk_read = ds_eng
        .read_range_by_path(&ds_rel, 0, immutable_bytes.len())
        .expect("read immutable shard via peer chunk cache");
    assert_eq!(chunk_read, immutable_bytes);
    assert_eq!(
        vfs_oss_backend.stats().get_range_calls,
        0,
        "mabox-vfs chunk miss must be served by Peer CAS with 0 OSS get_range calls"
    );
    assert_eq!(vfs_mgr_b.read_cache().peer_stats().peer_chunk_hits, 1);
    assert_eq!(peer_backend_chunk.stats().peer_range_hits, 1);

    peer_server_a2.shutdown();
    uploader_a.shutdown();
}

#[allow(clippy::too_many_lines)]
#[test]
fn ephemeral_exchange_incurs_zero_oss_puts_serves_peer_ranges_and_reclaims_on_drop_and_ttl() {
    let tmp = TestDir::new("ephemeral");
    // Remote OSS is configured and gate is OPEN — proving Ephemeral genuinely never uploads!
    let remote = Arc::new(CountingRemoteBackend::new(
        tmp.path().join("remote-oss"),
        true,
    ));
    let store_a = LayerStore::with_backend(
        tmp.path().join("node-a-storage"),
        LayerStoreConfig {
            gc_grace: Duration::ZERO,
            ..LayerStoreConfig::default()
        },
        Arc::clone(&remote) as Arc<dyn ArtifactBackend>,
    );
    let uploader_a = Arc::new(CheckpointUploadManager::new(
        store_a.clone(),
        CheckpointUploadConfig::default(),
    ));
    let sink_a = CoalescedPackSink::new(
        store_a.clone(),
        Some(Arc::clone(&uploader_a)),
        CoalescedPackSinkConfig {
            max_pack_bytes: 256 * 1024,
            max_pack_items: 64,
            staging_root: Some(tmp.path().join("staging")),
            ..CoalescedPackSinkConfig::default()
        },
    );
    let mut peer_server_a = start_peer_artifact_server(
        Arc::new(store_a.clone()),
        PeerServerConfig {
            listen_addr: "127.0.0.1:0".to_owned(),
            auth_token: Some(PEER_AUTH_TOKEN.to_owned()),
            ..PeerServerConfig::default()
        },
    )
    .expect("start peer server");

    // 1) Ephemeral exchange with explicit drop reclamation.
    sink_a
        .open_exchange(ExchangeSinkOptions {
            tenant_id: "tenant-eph".to_owned(),
            exchange_id: "ex-drop".to_owned(),
            durability: PackDurabilityMode::Ephemeral,
            writer_fence: 1,
            ttl_ms: Some(60_000),
        })
        .unwrap();
    for i in 0..10_usize {
        sink_a
            .stage_item(
                "tenant-eph",
                "ex-drop",
                1,
                &format!("p{}", i % 2),
                &format!("item-{i}.bin"),
                format!("ephemeral-payload-{i}").as_bytes(),
                Some(&format!("sb-{i}")),
            )
            .unwrap();
    }
    let sealed_drop = sink_a
        .seal_exchange("tenant-eph", "ex-drop", 1)
        .unwrap()
        .expect("sealed ephemeral pack");
    assert!(sealed_drop.pending_upload.is_none());
    assert_eq!(
        remote.raw_puts(),
        0,
        "Ephemeral mode MUST incur zero OSS PUTs"
    );

    // Node B reads whole partition via Peer HTTP 206 Range with zero OSS reads.
    let hints_b = PeerHintDirectory::default();
    hints_b.register_blob_peers(
        &sealed_drop.manifest.pack_digest,
        &[peer_server_a.base_url()],
    );
    let backend_b = PeerFallbackBackend::new(
        None,
        hints_b,
        PeerClientConfig {
            auth_token: Some(PEER_AUTH_TOKEN.to_owned()),
            ..PeerClientConfig::default()
        },
    );
    let p0_items =
        read_pack_partition_verified(None, &backend_b, &sealed_drop.manifest, "p0").unwrap();
    assert_eq!(p0_items.len(), 5);
    assert_eq!(backend_b.stats().peer_range_hits, 1);
    assert_eq!(remote.range_gets(), 0);
    assert_eq!(remote.raw_puts(), 0);

    // GC while pinned MUST keep the local CAS pack blob alive!
    let gc_pinned = store_a.gc(SystemTime::now()).unwrap();
    assert_eq!(gc_pinned.deleted_blobs, 0);
    assert!(
        store_a
            .local_object_path(&sealed_drop.manifest.pack_digest)
            .is_some()
    );

    // Dropping the exchange releases the pin and GC cleanly reclaims the blob!
    assert_eq!(sink_a.drop_exchange("tenant-eph", "ex-drop").unwrap(), 1);
    let gc_after_drop = store_a.gc(SystemTime::now()).unwrap();
    assert!(gc_after_drop.deleted_blobs >= 1);
    assert!(
        store_a
            .local_object_path(&sealed_drop.manifest.pack_digest)
            .is_none(),
        "dropped ephemeral pack blob must be reclaimed by LayerStore::gc"
    );

    // 2) Ephemeral exchange with short TTL automatically reclaims after TTL expiry!
    sink_a
        .open_exchange(ExchangeSinkOptions {
            tenant_id: "tenant-eph".to_owned(),
            exchange_id: "ex-ttl".to_owned(),
            durability: PackDurabilityMode::Ephemeral,
            writer_fence: 1,
            ttl_ms: Some(15),
        })
        .unwrap();
    sink_a
        .stage_item(
            "tenant-eph",
            "ex-ttl",
            1,
            "p0",
            "short-lived.bin",
            b"ttl-reclaim-bytes",
            Some("sb-ttl"),
        )
        .unwrap();
    let sealed_ttl = sink_a
        .seal_exchange("tenant-eph", "ex-ttl", 1)
        .unwrap()
        .expect("sealed ttl pack");
    assert_eq!(remote.raw_puts(), 0);
    assert!(
        store_a
            .local_object_path(&sealed_ttl.manifest.pack_digest)
            .is_some()
    );

    thread::sleep(Duration::from_millis(35));
    let gc_after_ttl = store_a.gc(SystemTime::now()).unwrap();
    assert!(gc_after_ttl.deleted_blobs >= 1);
    assert!(
        store_a
            .local_object_path(&sealed_ttl.manifest.pack_digest)
            .is_none(),
        "TTL-expired ephemeral pack blob must be reclaimed automatically by LayerStore::gc"
    );
    assert_eq!(
        remote.raw_puts(),
        0,
        "Ephemeral mode must still have zero OSS PUTs after drop and TTL GC"
    );

    peer_server_a.shutdown();
    uploader_a.shutdown();
}
