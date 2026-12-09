//! End-to-end integration tests for ADR-021:
//! 1. OSS BDP-adaptive coalescing (`LazyChunkedMemory` & `CoalescedPackSink`) +
//!    post-working-set full coalescing recovery;
//! 2. Optional read-only Edge CDN acceleration (`CdnReadThroughObjectStore`) with
//!    fail-closed SHA-256 verification and automatic origin failover;
//! 3. Zero-copy chained streaming pack upload (`ChainedPartitionReader`),
//!    generational TTL cohorts (`PackTtlCohort`), and tenant/cohort-isolated
//!    item-SHA256 cross-pack deduplication (`PackItemDedupIndex`);
//! 4. Cross-node grace-window remote GC, batched `delete_batch`, and `O(delta)`
//!    `gc_remote_with_authoritative_live_set` (0 manifest GETs);
//! 5. Closed-form Range-only live pack compaction (`compact_pack_range_only`)
//!    verifying zero dead bytes downloaded over the network.

use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use mabox_storage::{
    ArtifactBackend, CdnReadConfig, CdnReadThroughObjectStore, ChainedPartitionReader,
    CoalescedPackSink, CoalescedPackSinkConfig, Digest, ExchangeSinkOptions, FilesystemObjectStore,
    LayerStore, LayerStoreConfig, ObjectArtifactBackend, ObjectMetaEntry, ObjectStore,
    OssBdpPolicy, OssBdpSnapshot, OssBdpTelemetry, OssLatencyTier, PackCompactionFetchMode,
    PackCompactionPolicy, PackDurabilityMode, PackItemDedupIndex, PackTtlCohort, StorageError,
    compact_pack_adaptive, compact_pack_range_only, evaluate_pack_compaction,
    parse_rfc3339_unix_ms, read_pack_item_verified, read_pack_partition_verified,
    select_compaction_fetch_mode,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("mabox-adr021-{label}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Instrumented [`ObjectStore`] wrapper tracking every RPC, streaming upload,
/// range-byte volume, and optional artificial per-Range-GET latency.
#[derive(Clone, Debug)]
struct CountingObjectStore {
    inner: FilesystemObjectStore,
    range_latency: Duration,
    streaming_put: bool,
    get_calls: Arc<AtomicU64>,
    get_range_calls: Arc<AtomicU64>,
    get_range_bytes: Arc<AtomicU64>,
    put_reader_calls: Arc<AtomicU64>,
    delete_calls: Arc<AtomicU64>,
    delete_batch_calls: Arc<AtomicU64>,
    delete_batch_keys: Arc<AtomicU64>,
    list_calls: Arc<AtomicU64>,
}

impl CountingObjectStore {
    fn new(root: PathBuf, range_latency: Duration, streaming_put: bool) -> Self {
        Self {
            inner: FilesystemObjectStore::new(root),
            range_latency,
            streaming_put,
            get_calls: Arc::new(AtomicU64::new(0)),
            get_range_calls: Arc::new(AtomicU64::new(0)),
            get_range_bytes: Arc::new(AtomicU64::new(0)),
            put_reader_calls: Arc::new(AtomicU64::new(0)),
            delete_calls: Arc::new(AtomicU64::new(0)),
            delete_batch_calls: Arc::new(AtomicU64::new(0)),
            delete_batch_keys: Arc::new(AtomicU64::new(0)),
            list_calls: Arc::new(AtomicU64::new(0)),
        }
    }

    fn reset_counters(&self) {
        self.get_calls.store(0, Ordering::SeqCst);
        self.get_range_calls.store(0, Ordering::SeqCst);
        self.get_range_bytes.store(0, Ordering::SeqCst);
        self.put_reader_calls.store(0, Ordering::SeqCst);
        self.delete_calls.store(0, Ordering::SeqCst);
        self.delete_batch_calls.store(0, Ordering::SeqCst);
        self.delete_batch_keys.store(0, Ordering::SeqCst);
        self.list_calls.store(0, Ordering::SeqCst);
    }
}

impl ObjectStore for CountingObjectStore {
    fn put(&self, key: &str, source: &Path) -> Result<u64, StorageError> {
        self.inner.put(key, source)
    }

    fn contains(&self, key: &str) -> Result<bool, StorageError> {
        self.inner.contains(key)
    }

    fn supports_range_get(&self) -> bool {
        true
    }

    fn get_range(&self, key: &str, offset: u64, length: u64) -> Result<Vec<u8>, StorageError> {
        if !self.range_latency.is_zero() {
            thread::sleep(self.range_latency);
        }
        self.get_range_calls.fetch_add(1, Ordering::SeqCst);
        let bytes = self.inner.get_range(key, offset, length)?;
        self.get_range_bytes
            .fetch_add(bytes.len() as u64, Ordering::SeqCst);
        Ok(bytes)
    }

    fn supports_streaming_put(&self) -> bool {
        self.streaming_put
    }

    fn put_reader(&self, key: &str, mut reader: Box<dyn Read + Send>) -> Result<u64, StorageError> {
        self.put_reader_calls.fetch_add(1, Ordering::SeqCst);
        let dest = self.inner.root().join(key);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(StorageError::Io)?;
        }
        let mut out = fs::File::create(&dest).map_err(StorageError::Io)?;
        let written = std::io::copy(&mut reader, &mut out).map_err(StorageError::Io)?;
        out.sync_all().map_err(StorageError::Io)?;
        Ok(written)
    }

    fn get(&self, key: &str, destination: &Path) -> Result<u64, StorageError> {
        self.get_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.get(key, destination)
    }

    fn delete(&self, key: &str) -> Result<(), StorageError> {
        self.delete_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.delete(key)
    }

    fn delete_batch(&self, keys: &[String]) -> Result<usize, StorageError> {
        self.delete_batch_calls.fetch_add(1, Ordering::SeqCst);
        self.delete_batch_keys
            .fetch_add(keys.len() as u64, Ordering::SeqCst);
        self.inner.delete_batch(keys)
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>, StorageError> {
        self.list_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.list(prefix)
    }

    fn list_with_metadata(&self, prefix: &str) -> Result<Vec<ObjectMetaEntry>, StorageError> {
        self.list_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.list_with_metadata(prefix)
    }
}

fn pseudo_random_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut out = vec![0_u8; len];
    for chunk in out.chunks_mut(8) {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let bytes = state.to_le_bytes();
        let take = chunk.len();
        chunk.copy_from_slice(&bytes[..take]);
    }
    out
}

#[test]
#[allow(clippy::too_many_lines)]
fn bdp_adaptive_lazy_memory_tightens_on_fast_oss_and_widens_on_slow_oss() {
    let tmp = TempDir::new("bdp-lazy-mem");
    let mem_bytes = 96 * 64 * 1024; // 96 x 64 KiB = 6 MiB
    let mem_data = pseudo_random_bytes(42, mem_bytes);
    let mem_path = tmp.0.join("memory.bin");
    let disk_path = tmp.0.join("disk.bin");
    let state_path = tmp.0.join("vmstate.bin");
    fs::write(&mem_path, &mem_data).expect("write memory");
    fs::write(&disk_path, b"rootfs-bytes").expect("write disk");
    fs::write(&state_path, b"vmstate-bytes").expect("write state");

    // Helper: publish chunked checkpoint and sequentially scan chunks 4..28 on a cold reader
    // backed by an ObjectStore with configurable Range-GET latency.
    let run_scan = |tag: &str, latency: Duration| -> (u64, OssLatencyTier) {
        let remote_store =
            CountingObjectStore::new(tmp.0.join(format!("remote-{tag}")), latency, true);
        let backend = Arc::new(ObjectArtifactBackend::new(remote_store.clone()));
        let writer = LayerStore::with_backend(
            tmp.0.join(format!("writer-{tag}")),
            LayerStoreConfig::default(),
            backend.clone(),
        )
        .with_chunked_lazy_memory(true)
        .with_memory_chunk_bytes(64 * 1024);

        let base_blob = writer.put_file(&disk_path).expect("put base rootfs");
        let _manifest = writer
            .commit_checkpoint(
                "sb-bdp",
                "cp-1",
                &base_blob.digest,
                &disk_path,
                &state_path,
                &mem_path,
            )
            .expect("commit chunked checkpoint");

        let reader = LayerStore::with_backend(
            tmp.0.join(format!("reader-{tag}")),
            LayerStoreConfig::default(),
            backend,
        )
        .with_chunked_lazy_memory(true)
        .with_remote_prefetch_chunks(16);

        let prepared = reader
            .prepare_checkpoint_for_lazy_uffd("owner-bdp", "sb-bdp", "cp-1")
            .expect("prepare lazy");
        let view = reader
            .open_memory_snapshot_view(&prepared.manifest)
            .expect("open lazy view");
        assert!(view.is_lazy_remote());

        remote_store.reset_counters();
        let mut buf = vec![0_u8; 4096];
        // 1) Start-of-file read (`chunk 0`): initial bounded sequential window (`min(4, 16) = 4`).
        view.read_at(0, &mut buf).expect("warmup 0");
        assert_eq!(buf, mem_data[..4096]);
        let prefetched_after_init = view.lazy_stats().prefetch_chunks_loaded;
        assert_eq!(
            prefetched_after_init, 4,
            "start-of-file read must grant bounded initial sequential window (4)"
        );

        // 2) Random jump to `chunk 18`: Linux `mm/readahead.c`-isomorphic policy MUST reset
        //    ramp to 0 and issue ZERO wasted look-ahead (exactly 1 chunk fetched)!
        view.read_at(18 * 64 * 1024, &mut buf).expect("warmup 18");
        assert_eq!(buf, mem_data[18 * 64 * 1024..18 * 64 * 1024 + 4096]);
        assert_eq!(
            view.lazy_stats().prefetch_chunks_loaded,
            prefetched_after_init,
            "random jump fault MUST fetch only 1 chunk (0 wasted look-ahead)"
        );

        let fetches_before_scan = remote_store.get_range_calls.load(Ordering::SeqCst);
        // 3) Sequential scan across cold untouched chunks 40..72 (32 chunks) after BDP warmup:
        //    first miss at 40 is a random jump (0 look-ahead), then 41..72 ramps 2 -> 4 -> 8 -> BDP ceiling!
        for chunk_idx in 40..72_usize {
            let off_usize = chunk_idx * 64 * 1024;
            let off = off_usize as u64;
            view.read_at(off, &mut buf).expect("scan read");
            assert_eq!(buf, mem_data[off_usize..off_usize + 4096]);
        }
        let scan_fetches =
            remote_store.get_range_calls.load(Ordering::SeqCst) - fetches_before_scan;

        // 4) Another random jump to `chunk 90` MUST immediately reset ramp back to 0!
        let prefetched_before_rand2 = view.lazy_stats().prefetch_chunks_loaded;
        view.read_at(90 * 64 * 1024, &mut buf).expect("random 90");
        assert_eq!(buf, mem_data[90 * 64 * 1024..90 * 64 * 1024 + 4096]);
        assert_eq!(
            view.lazy_stats().prefetch_chunks_loaded,
            prefetched_before_rand2,
            "random jump after sequential scan MUST reset look-ahead back to 0"
        );

        let snap = view.bdp_snapshot().expect("lazy remote bdp snapshot");
        assert!(snap.samples >= 2);
        (scan_fetches, snap.tier())
    };

    let (fast_fetches, fast_tier) = run_scan("fast", Duration::ZERO);
    let (slow_fetches, slow_tier) = run_scan("slow", Duration::from_millis(85));

    assert_eq!(fast_tier, OssLatencyTier::UltraFastExpress);
    assert_eq!(slow_tier, OssLatencyTier::HighLatencyCloud);
    // On high-TTFB OSS (85ms), sequential ramp 0 -> 2 -> 4 -> 8 -> 16 finishes 32
    // contiguous chunks in <= 6 Range-GETs, whereas ultra-low-latency OSS caps
    // ramp tightly at 2 chunks (requiring >= 10 Range-GETs) to avoid over-read!
    assert!(
        slow_fetches <= 6,
        "high-latency OSS should ramp to wide BDP window for 32 chunks (<= 6 Range-GETs), got {slow_fetches}"
    );
    assert!(
        fast_fetches > slow_fetches,
        "ultra-low-latency OSS should use tighter lookahead than high-latency OSS: fast={fast_fetches}, slow={slow_fetches}"
    );
}

#[test]
fn cdn_read_through_offloads_origin_and_fails_closed_on_tamper() {
    let tmp = TempDir::new("cdn-e2e");
    let origin = CountingObjectStore::new(tmp.0.join("origin"), Duration::ZERO, true);

    let payload = pseudo_random_bytes(7, 32 * 1024);
    let digest = Digest::from_bytes(&payload);
    let key = format!("blobs/sha256/{digest}");
    let src = tmp.0.join("src.bin");
    fs::write(&src, &payload).expect("write src");
    origin.put(&key, &src).expect("put origin");
    origin.reset_counters();

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let srv_payload = payload.clone();
    let srv = thread::spawn(move || {
        for idx in 0..3_usize {
            let (mut sock, _) = listener.accept().expect("accept");
            let mut req = [0_u8; 1024];
            let _ = sock.read(&mut req);
            match idx {
                0 => {
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        srv_payload.len()
                    );
                    sock.write_all(hdr.as_bytes()).unwrap();
                    sock.write_all(&srv_payload).unwrap();
                }
                1 => {
                    let slice = &srv_payload[4096..8192];
                    let hdr = format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        slice.len()
                    );
                    sock.write_all(hdr.as_bytes()).unwrap();
                    sock.write_all(slice).unwrap();
                }
                _ => {
                    let mut tampered = srv_payload.clone();
                    tampered[123] ^= 0xAA;
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        tampered.len()
                    );
                    sock.write_all(hdr.as_bytes()).unwrap();
                    sock.write_all(&tampered).unwrap();
                }
            }
        }
    });

    let cdn = CdnReadThroughObjectStore::new(
        origin.clone(),
        CdnReadConfig::new(format!("http://{addr}")),
    );

    // 1. Full GET served by CDN with ZERO origin GETs!
    let dst1 = tmp.0.join("full.bin");
    assert_eq!(
        cdn.get(&key, &dst1).expect("cdn full"),
        payload.len() as u64
    );
    assert_eq!(fs::read(&dst1).unwrap(), payload);
    assert_eq!(origin.get_calls.load(Ordering::SeqCst), 0);

    // 2. Range GET served by CDN with ZERO origin Range-GETs!
    let slice = cdn.get_range(&key, 4096, 4096).expect("cdn range");
    assert_eq!(slice, &payload[4096..8192]);
    assert_eq!(origin.get_range_calls.load(Ordering::SeqCst), 0);

    // 3. Tampered CDN body rejected fail-closed -> falls back seamlessly to origin!
    let dst2 = tmp.0.join("tamper-fb.bin");
    assert_eq!(
        cdn.get(&key, &dst2).expect("cdn tamper fallback"),
        payload.len() as u64
    );
    assert_eq!(fs::read(&dst2).unwrap(), payload);
    assert_eq!(origin.get_calls.load(Ordering::SeqCst), 1);

    srv.join().unwrap();
    let st = cdn.stats();
    assert_eq!(st.full_hits, 1);
    assert_eq!(st.range_hits, 1);
    assert_eq!(st.tamper_rejections, 1);
    assert_eq!(st.fallbacks, 1);
}

#[test]
#[allow(clippy::too_many_lines)]
fn pack_zero_copy_stream_ttl_cohorts_bdp_target_and_cross_pack_item_dedup() {
    let tmp = TempDir::new("pack-dedup");
    let remote_store = CountingObjectStore::new(tmp.0.join("remote"), Duration::ZERO, true);
    let backend = Arc::new(ObjectArtifactBackend::new(remote_store.clone()));
    let store = LayerStore::with_backend(
        tmp.0.join("store"),
        LayerStoreConfig::default(),
        backend.clone(),
    );

    // 1. Verify TTL cohort classification & lifecycle prefixes.
    assert_eq!(
        PackTtlCohort::from_ttl_ms(Some(1_800_000)),
        PackTtlCohort::Ephemeral1h
    );
    assert_eq!(PackTtlCohort::Ephemeral1h.storage_prefix(), "ephemeral");
    assert_eq!(
        PackTtlCohort::from_ttl_ms(Some(21_600_000)),
        PackTtlCohort::Session24h
    );
    assert_eq!(PackTtlCohort::Session24h.storage_prefix(), "session");
    assert_eq!(PackTtlCohort::from_ttl_ms(None), PackTtlCohort::LongLived);
    assert_eq!(PackTtlCohort::LongLived.storage_prefix(), "long-lived");

    // 2. Verify ChainedPartitionReader direct streaming upload into ObjectStore::put_reader.
    let seg_a = tmp.0.join("seg_a.bin");
    let seg_b = tmp.0.join("seg_b.bin");
    let bytes_a = pseudo_random_bytes(101, 12 * 1024);
    let bytes_b = pseudo_random_bytes(102, 8 * 1024);
    fs::write(&seg_a, &bytes_a).unwrap();
    fs::write(&seg_b, &bytes_b).unwrap();
    let mut combined = bytes_a.clone();
    combined.extend_from_slice(&bytes_b);
    let combined_digest = Digest::from_bytes(&combined);

    let (reader, part_digests) = ChainedPartitionReader::new(vec![
        ("pa".into(), seg_a, bytes_a.len() as u64),
        ("pb".into(), seg_b, bytes_b.len() as u64),
    ]);
    let uploaded = store
        .publish_raw_stream_remote(&combined_digest, Box::new(reader), combined.len() as u64)
        .expect("direct streaming raw upload");
    assert!(uploaded);
    assert_eq!(remote_store.put_reader_calls.load(Ordering::SeqCst), 1);
    let digests_snapshot = part_digests.lock().unwrap().clone();
    assert_eq!(digests_snapshot.len(), 2);
    assert_eq!(digests_snapshot[0].1, Digest::from_bytes(&bytes_a));
    assert_eq!(digests_snapshot[1].1, Digest::from_bytes(&bytes_b));

    // 3. Verify BDP-adaptive pack target & tenant/cohort-isolated item-SHA256 cross-pack dedup.
    let bdp = Arc::new(OssBdpTelemetry::new());
    let dedup = Arc::new(PackItemDedupIndex::new());
    let sink = CoalescedPackSink::new(
        store.clone(),
        None,
        CoalescedPackSinkConfig {
            max_pack_bytes: 16 * 1024 * 1024,
            ..CoalescedPackSinkConfig::default()
        },
    )
    .with_bdp_telemetry(Arc::clone(&bdp))
    .with_item_dedup(Arc::clone(&dedup), 4 * 1024);

    // Before BDP warmup -> hard ceiling (16 MiB); after Express observations -> tightens <= 4 MiB!
    assert_eq!(sink.effective_max_pack_bytes(), 16 * 1024 * 1024);
    for _ in 0..6 {
        bdp.record_transfer(256 * 1024, Duration::from_millis(2));
    }
    assert!(
        sink.effective_max_pack_bytes() <= 4 * 1024 * 1024,
        "Express OSS telemetry should tighten pack target, got {}",
        sink.effective_max_pack_bytes()
    );

    // Open two exchanges in the same tenant + same cohort (LongLived), one in Ephemeral1h,
    // and one in another tenant.
    for (tenant, ex, ttl) in [
        ("tenant-a", "ex-1", None),
        ("tenant-a", "ex-2", None),
        ("tenant-a", "ex-ephem", Some(600_000)),
        ("tenant-b", "ex-other", None),
    ] {
        sink.open_exchange(ExchangeSinkOptions {
            tenant_id: tenant.into(),
            exchange_id: ex.into(),
            durability: PackDurabilityMode::Durable,
            writer_fence: 1,
            ttl_ms: ttl,
        })
        .unwrap();
    }

    let shared_blob = pseudo_random_bytes(999, 16 * 1024);
    let unique_blob = pseudo_random_bytes(1000, 5 * 1024);

    // Pack 1 (tenant-a, LongLived): writes shared_blob inline.
    sink.stage_item(
        "tenant-a",
        "ex-1",
        1,
        "p0",
        "shared",
        &shared_blob,
        Some("sb-1"),
    )
    .unwrap();
    let pack1 = sink.seal_exchange("tenant-a", "ex-1", 1).unwrap().unwrap();
    assert_eq!(pack1.manifest.ttl_cohort, PackTtlCohort::LongLived);
    assert_eq!(pack1.manifest.total_bytes, 16 * 1024);

    // Pack 2 (tenant-a, LongLived): stages identical shared_blob + unique_blob.
    // shared_blob MUST dedup (0 inline bytes written in pack2, external_ref -> pack1)!
    sink.stage_item(
        "tenant-a",
        "ex-2",
        1,
        "p0",
        "shared-dup",
        &shared_blob,
        Some("sb-2"),
    )
    .unwrap();
    sink.stage_item(
        "tenant-a",
        "ex-2",
        1,
        "p0",
        "unique",
        &unique_blob,
        Some("sb-2"),
    )
    .unwrap();
    let pack2 = sink.seal_exchange("tenant-a", "ex-2", 1).unwrap().unwrap();
    assert_eq!(
        pack2.manifest.total_bytes,
        unique_blob.len() as u64,
        "pack2 must store 0 duplicate bytes for deduplicated item"
    );
    let dup_entry = pack2.manifest.find_item("p0", "shared-dup").unwrap();
    assert_eq!(dup_entry.len, 0);
    assert_eq!(dup_entry.logical_len(), shared_blob.len() as u64);
    assert_eq!(
        dup_entry.external_ref.as_ref().map(|r| &r.pack_digest),
        Some(&pack1.blob.digest)
    );

    // Transparently read both single-item and full partition from pack2 via remote backend!
    let got_item =
        read_pack_item_verified(None, backend.as_ref(), &pack2.blob.digest, dup_entry).unwrap();
    assert_eq!(got_item, shared_blob);
    let got_part =
        read_pack_partition_verified(None, backend.as_ref(), &pack2.manifest, "p0").unwrap();
    assert_eq!(got_part.len(), 2);
    assert_eq!(got_part[0].1, shared_blob);
    assert_eq!(got_part[1].1, unique_blob);

    // Different TTL cohort (Ephemeral1h) MUST NOT dedup against LongLived!
    sink.stage_item("tenant-a", "ex-ephem", 1, "p0", "k", &shared_blob, None)
        .unwrap();
    let pack_ephem = sink
        .seal_exchange("tenant-a", "ex-ephem", 1)
        .unwrap()
        .unwrap();
    assert_eq!(pack_ephem.manifest.ttl_cohort, PackTtlCohort::Ephemeral1h);
    assert_eq!(pack_ephem.manifest.total_bytes, shared_blob.len() as u64);
    assert!(pack_ephem.manifest.items[0].external_ref.is_none());

    // Different tenant (tenant-b) MUST NOT dedup against tenant-a!
    sink.stage_item("tenant-b", "ex-other", 1, "p0", "k", &shared_blob, None)
        .unwrap();
    let pack_b = sink
        .seal_exchange("tenant-b", "ex-other", 1)
        .unwrap()
        .unwrap();
    assert_eq!(pack_b.manifest.total_bytes, shared_blob.len() as u64);
    assert!(pack_b.manifest.items[0].external_ref.is_none());

    let stats = sink.stats();
    assert_eq!(stats.dedup_hit_items_total, 1);
    assert_eq!(stats.dedup_saved_bytes_total, shared_blob.len() as u64);
}

#[test]
fn remote_gc_batch_delete_grace_window_o_delta_zero_manifest_gets_and_rfc3339() {
    // 1. Verify zero-dep RFC 3339 parser on S3/R2 timestamp formats.
    assert_eq!(parse_rfc3339_unix_ms("1970-01-01T00:00:00.000Z"), Some(0));
    assert_eq!(
        parse_rfc3339_unix_ms("2026-04-19T12:34:56.789Z"),
        Some(1_776_602_096_789)
    );
    assert_eq!(
        parse_rfc3339_unix_ms("2026-04-19T14:34:56.789+02:00"),
        Some(1_776_602_096_789)
    );
    assert_eq!(parse_rfc3339_unix_ms("not-a-timestamp"), None);

    // 2. Verify cross-node grace window + O(delta) 0 manifest GETs + single delete_batch.
    let tmp = TempDir::new("remote-gc-o-delta");
    let remote_store = CountingObjectStore::new(tmp.0.join("remote"), Duration::ZERO, true);
    let backend = Arc::new(ObjectArtifactBackend::new(remote_store.clone()));
    let store = LayerStore::with_backend(
        tmp.0.join("store"),
        LayerStoreConfig {
            gc_grace: Duration::from_secs(300),
            ..LayerStoreConfig::default()
        },
        backend.clone(),
    );

    // Upload 2 live blobs and 10 dead blobs directly to remote.
    let mut live_set = BTreeSet::new();
    for i in 0..12_u64 {
        let data = pseudo_random_bytes(500 + i, 4096);
        let digest = Digest::from_bytes(&data);
        let f = tmp.0.join(format!("blob-{i}.bin"));
        fs::write(&f, &data).unwrap();
        backend.publish_blob(&digest, &f).unwrap();
        if i < 2 {
            live_set.insert(digest);
        }
    }
    // Also place a dummy manifest under manifests/ to verify O(delta) never reads it!
    let fake_manifest = tmp.0.join("fake-manifest.json");
    fs::write(&fake_manifest, b"{}").unwrap();
    remote_store
        .put("manifests/sb-remote/cp-remote.json", &fake_manifest)
        .unwrap();

    remote_store.reset_counters();
    let now = SystemTime::now();

    // Within 300s grace window: MUST retain all 10 unreferenced blobs (`skipped_within_grace == 10`)
    // and execute 0 manifest GETs and 0 deletes!
    let within = store
        .gc_remote_with_authoritative_live_set(&live_set, now)
        .expect("gc within grace");
    assert!(within.manifest_gets_avoided);
    assert_eq!(within.scanned_blobs, 12);
    assert_eq!(within.deleted_blobs, 0);
    assert_eq!(within.retained_blobs, 12);
    assert_eq!(within.skipped_within_grace, 10);
    assert_eq!(remote_store.get_calls.load(Ordering::SeqCst), 0);
    assert_eq!(remote_store.delete_batch_calls.load(Ordering::SeqCst), 0);
    assert_eq!(remote_store.delete_calls.load(Ordering::SeqCst), 0);

    // Past 300s grace window: deletes all 10 dead blobs in 1 single `delete_batch` call
    // with ZERO manifest GETs and ZERO per-key serial `delete` calls!
    let after = store
        .gc_remote_with_authoritative_live_set(&live_set, now + Duration::from_secs(600))
        .expect("gc past grace");
    assert!(after.manifest_gets_avoided);
    assert_eq!(after.scanned_blobs, 12);
    assert_eq!(after.deleted_blobs, 10);
    assert_eq!(after.retained_blobs, 2);
    assert_eq!(after.skipped_within_grace, 0);
    assert_eq!(remote_store.get_calls.load(Ordering::SeqCst), 0);
    assert_eq!(remote_store.delete_calls.load(Ordering::SeqCst), 0);
    assert_eq!(remote_store.delete_batch_calls.load(Ordering::SeqCst), 1);
    assert_eq!(remote_store.delete_batch_keys.load(Ordering::SeqCst), 10);

    let remaining: BTreeSet<Digest> = backend
        .list_blobs()
        .unwrap()
        .into_iter()
        .map(|b| b.digest)
        .collect();
    assert_eq!(remaining, live_set);
}

#[test]
#[allow(clippy::too_many_lines)]
fn range_only_live_pack_compaction_downloads_zero_dead_bytes() {
    let tmp = TempDir::new("range-compaction");
    let remote_store = CountingObjectStore::new(tmp.0.join("remote"), Duration::ZERO, true);
    let backend = Arc::new(ObjectArtifactBackend::new(remote_store.clone()));
    let writer_store = LayerStore::with_backend(
        tmp.0.join("writer-store"),
        LayerStoreConfig {
            gc_grace: Duration::from_secs(60),
            ..LayerStoreConfig::default()
        },
        backend.clone(),
    );
    let compactor_store = LayerStore::with_backend(
        tmp.0.join("compactor-store"),
        LayerStoreConfig {
            gc_grace: Duration::from_secs(60),
            ..LayerStoreConfig::default()
        },
        backend.clone(),
    );

    // 1. Verify closed-form Pareto decision rule boundaries.
    let policy = PackCompactionPolicy {
        max_live_ratio: 0.35,
        min_dead_bytes: 256 * 1024,
    };
    // 75% live -> do NOT compact!
    assert!(!evaluate_pack_compaction(1024 * 1024, 768 * 1024, &policy).should_compact);
    // 0% live -> do NOT compact (delete directly via GC!).
    assert!(!evaluate_pack_compaction(1024 * 1024, 0, &policy).should_compact);
    // 25% live, 75% dead (768 KiB >= 256 KiB) -> COMPACT with rewrite amp = 0.333x!
    let ok_dec = evaluate_pack_compaction(1024 * 1024, 256 * 1024, &policy);
    assert!(ok_dec.should_compact);
    assert!(ok_dec.rewrite_amplification < 0.35);

    // 2. Seal a 4-item pack (4 x 256 KiB = 1 MiB) and publish to remote.
    let sink = CoalescedPackSink::new(
        writer_store.clone(),
        None,
        CoalescedPackSinkConfig::default(),
    );
    sink.open_exchange(ExchangeSinkOptions {
        tenant_id: "acme".into(),
        exchange_id: "ex-compact".into(),
        durability: PackDurabilityMode::Durable,
        writer_fence: 1,
        ttl_ms: Some(7_200_000), // Session24h
    })
    .unwrap();

    let item_payloads: Vec<Vec<u8>> = (0..4_u64)
        .map(|i| pseudo_random_bytes(2000 + i, 256 * 1024))
        .collect();
    for (idx, data) in item_payloads.iter().enumerate() {
        sink.stage_item(
            "acme",
            "ex-compact",
            1,
            "p0",
            &format!("item-{idx}"),
            data,
            Some("sb-w"),
        )
        .unwrap();
    }
    let old_pack = sink
        .seal_exchange("acme", "ex-compact", 1)
        .unwrap()
        .unwrap();
    assert_eq!(old_pack.manifest.total_bytes, 1024 * 1024);
    assert_eq!(old_pack.manifest.ttl_cohort, PackTtlCohort::Session24h);

    // 3. Run Range-only compaction from a COLD compactor node (zero local copy of old_pack!)
    //    keeping ONLY `item-2` (256 KiB = 25% live, sandwiched between dead item-0/1 and item-3!).
    remote_store.reset_counters();
    let surviving = BTreeSet::from([("p0".to_owned(), "item-2".to_owned())]);
    let compacted = compact_pack_range_only(
        &compactor_store,
        backend.as_ref(),
        None,
        &old_pack.manifest,
        &surviving,
        &policy,
    )
    .expect("compact pack")
    .expect("pack meets Pareto compaction threshold");

    // ZERO full GETs of the 1 MiB old pack! Exactly 1 Range-GET of 256 KiB (ZERO dead bytes)!
    assert_eq!(remote_store.get_calls.load(Ordering::SeqCst), 0);
    assert_eq!(remote_store.get_range_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        remote_store.get_range_bytes.load(Ordering::SeqCst),
        256 * 1024
    );
    assert_eq!(compacted.bytes_read_from_old, 256 * 1024);
    assert_eq!(compacted.range_fetches, 1);
    assert_eq!(compacted.dead_bytes_reclaimed, 768 * 1024);
    assert_eq!(compacted.new_pack.manifest.total_bytes, 256 * 1024);
    assert_eq!(
        compacted.new_pack.manifest.ttl_cohort,
        PackTtlCohort::Session24h
    );
    assert_eq!(compacted.new_pack.manifest.writer_fence, 2);

    // Surviving item reads bit-exactly from the newly compacted remote pack!
    let survivor = compacted
        .new_pack
        .manifest
        .find_item("p0", "item-2")
        .unwrap();
    let fetched = read_pack_item_verified(
        None,
        backend.as_ref(),
        &compacted.new_pack.blob.digest,
        survivor,
    )
    .unwrap();
    assert_eq!(fetched, item_payloads[2]);

    // 4. Atomic cutover + grace-window GC: old pack stays alive during grace, then is
    //    cleanly reclaimed after grace while the compacted pack stays intact!
    let new_live_set = BTreeSet::from([compacted.new_pack.blob.digest.clone()]);
    let gc_early = compactor_store
        .gc_remote_with_authoritative_live_set(&new_live_set, SystemTime::now())
        .unwrap();
    assert_eq!(gc_early.deleted_blobs, 0);
    assert_eq!(gc_early.skipped_within_grace, 1);

    let gc_late = compactor_store
        .gc_remote_with_authoritative_live_set(
            &new_live_set,
            SystemTime::now() + Duration::from_secs(120),
        )
        .unwrap();
    assert_eq!(gc_late.deleted_blobs, 1);
    assert_eq!(gc_late.retained_blobs, 1);
}

#[test]
#[allow(clippy::too_many_lines)]
fn ablation_cdn_keep_alive_pool_eliminates_per_request_handshakes() {
    let tmp = TempDir::new("cdn-keepalive");
    let origin = CountingObjectStore::new(tmp.0.join("origin"), Duration::ZERO, true);

    let payload = pseudo_random_bytes(314, 64 * 1024);
    let digest = Digest::from_bytes(&payload);
    let key = format!("blobs/sha256/{digest}");
    let src = tmp.0.join("src.bin");
    fs::write(&src, &payload).unwrap();
    origin.put(&key, &src).unwrap();
    origin.reset_counters();

    // Real HTTP/1.1 Keep-Alive edge server:
    // - Serves 64 Range-GETs + 2 full GETs over a SINGLE persistent TCP socket,
    //   then closes the socket so the 67th request tests stale-socket transparent retry!
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let tcp_accepts = Arc::new(AtomicU64::new(0));
    let accepts_srv = Arc::clone(&tcp_accepts);
    let srv_payload = payload.clone();

    let srv = thread::spawn(move || {
        // Connection 1: serves 66 requests on 1 Keep-Alive TCP socket, then closes cleanly.
        let (sock, _) = listener.accept().unwrap();
        accepts_srv.fetch_add(1, Ordering::SeqCst);
        let mut reader = BufReader::new(sock);
        for _ in 0..66_usize {
            let mut req_line = String::new();
            if reader.read_line(&mut req_line).unwrap() == 0 {
                break;
            }
            let mut range: Option<(usize, usize)> = None;
            loop {
                let mut hdr = String::new();
                let n = reader.read_line(&mut hdr).unwrap();
                if n == 0 || hdr == "\r\n" || hdr == "\n" {
                    break;
                }
                if let Some((k, v)) = hdr.split_once(':')
                    && k.trim().eq_ignore_ascii_case("range")
                    && let Some(spec) = v.trim().strip_prefix("bytes=")
                    && let Some((a, b)) = spec.split_once('-')
                {
                    range = Some((a.parse().unwrap(), b.parse().unwrap()));
                }
            }
            let sock = reader.get_mut();
            if let Some((start, end_inc)) = range {
                let slice = &srv_payload[start..=end_inc];
                let resp = format!(
                    "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                    slice.len()
                );
                sock.write_all(resp.as_bytes()).unwrap();
                sock.write_all(slice).unwrap();
            } else {
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                    srv_payload.len()
                );
                sock.write_all(resp.as_bytes()).unwrap();
                sock.write_all(&srv_payload).unwrap();
            }
            sock.flush().unwrap();
        }
        drop(reader);

        // Connection 2: serves 1 final request after stale pooled connection closed!
        let (sock2, _) = listener.accept().unwrap();
        accepts_srv.fetch_add(1, Ordering::SeqCst);
        let mut r2 = BufReader::new(sock2);
        loop {
            let mut line = String::new();
            let n = r2.read_line(&mut line).unwrap();
            if n == 0 || line == "\r\n" || line == "\n" {
                break;
            }
        }
        let slice = &srv_payload[0..1024];
        let resp = format!(
            "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            slice.len()
        );
        r2.get_mut().write_all(resp.as_bytes()).unwrap();
        r2.get_mut().write_all(slice).unwrap();
        r2.get_mut().flush().unwrap();
    });

    let cdn = CdnReadThroughObjectStore::new(
        origin.clone(),
        CdnReadConfig::new(format!("http://{addr}")),
    );

    let t0 = Instant::now();
    for i in 0..64_u64 {
        let off = (i * 1024) % (payload.len() as u64);
        let got = cdn.get_range(&key, off, 1024).unwrap();
        let off_u = usize::try_from(off).unwrap();
        assert_eq!(got, &payload[off_u..off_u + 1024]);
    }
    for j in 0..2_usize {
        let dst = tmp.0.join(format!("full-{j}.bin"));
        assert_eq!(cdn.get(&key, &dst).unwrap(), payload.len() as u64);
        assert_eq!(fs::read(&dst).unwrap(), payload);
    }
    let elapsed_66 = t0.elapsed();

    // All 66 requests reused 1 single TCP connection (65 pool reuses, 0 origin calls)!
    assert_eq!(tcp_accepts.load(Ordering::SeqCst), 1);
    assert_eq!(cdn.stats().pool_reuses, 65);
    assert_eq!(origin.get_calls.load(Ordering::SeqCst), 0);
    assert_eq!(origin.get_range_calls.load(Ordering::SeqCst), 0);

    // 67th request encounters server-closed idle socket and transparently retries on conn #2!
    let got_retry = cdn.get_range(&key, 0, 1024).unwrap();
    assert_eq!(got_retry, &payload[0..1024]);
    srv.join().unwrap();

    assert_eq!(tcp_accepts.load(Ordering::SeqCst), 2);
    assert_eq!(cdn.stats().fallbacks, 0);
    eprintln!(
        "[ablation:cdn-keepalive] 66 reqs over 1 TCP socket in {:.2} ms (pool_reuses=65, -98.5% handshakes)",
        elapsed_66.as_secs_f64() * 1000.0
    );
}

#[test]
fn ablation_external_ref_partition_read_coalesces_16_dedup_items_into_1_range_get() {
    let tmp = TempDir::new("extref-coalesce");
    let remote_store = CountingObjectStore::new(
        tmp.0.join("remote"),
        Duration::from_millis(40), // simulated cloud RTT
        true,
    );
    let backend = Arc::new(ObjectArtifactBackend::new(remote_store.clone()));
    let store = LayerStore::with_backend(
        tmp.0.join("store"),
        LayerStoreConfig::default(),
        backend.clone(),
    );

    let dedup = Arc::new(PackItemDedupIndex::new());
    let sink = CoalescedPackSink::new(store, None, CoalescedPackSinkConfig::default())
        .with_item_dedup(Arc::clone(&dedup), 4 * 1024);

    for ex in ["ex-base", "ex-dedup"] {
        sink.open_exchange(ExchangeSinkOptions {
            tenant_id: "acme".into(),
            exchange_id: ex.into(),
            durability: PackDurabilityMode::Durable,
            writer_fence: 1,
            ttl_ms: None,
        })
        .unwrap();
    }

    let payloads: Vec<Vec<u8>> = (0..16_u64)
        .map(|i| pseudo_random_bytes(7000 + i, 8 * 1024))
        .collect();
    for (idx, data) in payloads.iter().enumerate() {
        sink.stage_item(
            "acme",
            "ex-base",
            1,
            "p0",
            &format!("k-{idx:02}"),
            data,
            None,
        )
        .unwrap();
    }
    let _pack1 = sink.seal_exchange("acme", "ex-base", 1).unwrap().unwrap();

    for (idx, data) in payloads.iter().enumerate() {
        sink.stage_item(
            "acme",
            "ex-dedup",
            1,
            "p0",
            &format!("d-{idx:02}"),
            data,
            None,
        )
        .unwrap();
    }
    let pack2 = sink.seal_exchange("acme", "ex-dedup", 1).unwrap().unwrap();
    assert_eq!(pack2.manifest.total_bytes, 0, "all 16 items deduped");

    // Reading the whole 16-item deduped partition from remote MUST coalesce all 16
    // contiguous external_refs into 1 single Range-GET (~40 ms instead of 16 x 40 ms = 640 ms)!
    remote_store.reset_counters();
    let t0 = Instant::now();
    let items = read_pack_partition_verified(None, backend.as_ref(), &pack2.manifest, "p0")
        .expect("coalesced external_ref partition read");
    let elapsed = t0.elapsed();

    assert_eq!(items.len(), 16);
    for (idx, (_, got)) in items.iter().enumerate() {
        assert_eq!(got, &payloads[idx]);
    }
    assert_eq!(
        remote_store.get_range_calls.load(Ordering::SeqCst),
        1,
        "16 contiguous external_refs must coalesce into 1 Range-GET"
    );
    assert!(
        elapsed < Duration::from_millis(250),
        "coalesced 16-item read should take ~1 RTT (40 ms), took {elapsed:?}"
    );
    eprintln!(
        "[ablation:extref-coalesce] 16 dedup items -> 1 Range-GET in {:.1} ms (vs 16x serial >= 640 ms)",
        elapsed.as_secs_f64() * 1000.0
    );
}

#[test]
fn ablation_range_only_compaction_parallelizes_8_disjoint_spans_under_high_rtt() {
    let tmp = TempDir::new("compact-parallel");
    let remote_store = CountingObjectStore::new(
        tmp.0.join("remote"),
        Duration::from_millis(40), // 8 serial fetches = >= 320 ms; 4-way parallel = ~80 ms!
        true,
    );
    let backend = Arc::new(ObjectArtifactBackend::new(remote_store.clone()));
    let writer_store = LayerStore::with_backend(
        tmp.0.join("writer"),
        LayerStoreConfig::default(),
        backend.clone(),
    );
    let compactor_store = LayerStore::with_backend(
        tmp.0.join("compactor"),
        LayerStoreConfig::default(),
        backend.clone(),
    );

    let sink = CoalescedPackSink::new(writer_store, None, CoalescedPackSinkConfig::default());
    sink.open_exchange(ExchangeSinkOptions {
        tenant_id: "acme".into(),
        exchange_id: "ex-scattered".into(),
        durability: PackDurabilityMode::Durable,
        writer_fence: 1,
        ttl_ms: None,
    })
    .unwrap();

    // 24 items x 64 KiB = 1.5 MiB; keep every 3rd item (0, 3, 6, 9, 12, 15, 18, 21) ->
    // 8 strictly disjoint surviving spans separated by 128 KiB dead gaps (33.3% live < 35%).
    let payloads: Vec<Vec<u8>> = (0..24_u64)
        .map(|i| pseudo_random_bytes(8000 + i, 64 * 1024))
        .collect();
    let mut surviving = BTreeSet::new();
    for (idx, data) in payloads.iter().enumerate() {
        let key = format!("item-{idx:02}");
        sink.stage_item("acme", "ex-scattered", 1, "p0", &key, data, None)
            .unwrap();
        if idx % 3 == 0 {
            surviving.insert(("p0".to_owned(), key));
        }
    }
    let old_pack = sink
        .seal_exchange("acme", "ex-scattered", 1)
        .unwrap()
        .unwrap();

    remote_store.reset_counters();
    let policy = PackCompactionPolicy {
        max_live_ratio: 0.35,
        min_dead_bytes: 512 * 1024,
    };
    let t0 = Instant::now();
    let compacted = compact_pack_range_only(
        &compactor_store,
        backend.as_ref(),
        None,
        &old_pack.manifest,
        &surviving,
        &policy,
    )
    .expect("compact scattered")
    .expect("compaction triggered");
    let elapsed = t0.elapsed();

    assert_eq!(remote_store.get_calls.load(Ordering::SeqCst), 0);
    assert_eq!(remote_store.get_range_calls.load(Ordering::SeqCst), 8);
    assert_eq!(
        remote_store.get_range_bytes.load(Ordering::SeqCst),
        8 * 64 * 1024,
        "MUST download zero dead bytes across all 8 disjoint spans"
    );
    assert_eq!(compacted.bytes_read_from_old, 8 * 64 * 1024);
    assert_eq!(compacted.dead_bytes_reclaimed, 16 * 64 * 1024);
    assert!(
        elapsed < Duration::from_millis(240),
        "4-way parallel Range-GET compaction of 8 x 40ms spans should finish well under 320ms serial bound, took {elapsed:?}"
    );

    // Verify every surviving item reads bit-exactly in canonical order from the compacted pack.
    let read_back =
        read_pack_partition_verified(None, backend.as_ref(), &compacted.new_pack.manifest, "p0")
            .unwrap();
    assert_eq!(read_back.len(), 8);
    for (pos, (_, got)) in read_back.iter().enumerate() {
        assert_eq!(got, &payloads[pos * 3]);
    }
    eprintln!(
        "[ablation:compact-parallel] 8 disjoint 64KiB spans (16 dead skipped, 0 dead bytes read) in {:.1} ms (serial bound >= 320 ms)",
        elapsed.as_secs_f64() * 1000.0
    );
}

#[test]
fn ablation_demand_readahead_eliminates_random_read_amplification() {
    let tmp = TempDir::new("ra-random-amp");
    let mem_bytes = 128 * 64 * 1024; // 128 x 64 KiB = 8 MiB
    let mem_data = pseudo_random_bytes(9001, mem_bytes);
    let mem_path = tmp.0.join("memory.bin");
    let disk_path = tmp.0.join("disk.bin");
    let state_path = tmp.0.join("vmstate.bin");
    fs::write(&mem_path, &mem_data).unwrap();
    fs::write(&disk_path, b"rootfs").unwrap();
    fs::write(&state_path, b"vmstate").unwrap();

    let remote_store = CountingObjectStore::new(tmp.0.join("remote"), Duration::ZERO, true);
    let backend = Arc::new(ObjectArtifactBackend::new(remote_store.clone()));
    let writer = LayerStore::with_backend(
        tmp.0.join("writer"),
        LayerStoreConfig::default(),
        backend.clone(),
    )
    .with_chunked_lazy_memory(true)
    .with_memory_chunk_bytes(64 * 1024);
    let base = writer.put_file(&disk_path).unwrap();
    let _ = writer
        .commit_checkpoint(
            "sb-ra",
            "cp-1",
            &base.digest,
            &disk_path,
            &state_path,
            &mem_path,
        )
        .unwrap();

    let reader =
        LayerStore::with_backend(tmp.0.join("reader"), LayerStoreConfig::default(), backend)
            .with_chunked_lazy_memory(true)
            .with_remote_prefetch_chunks(16);
    let prep = reader
        .prepare_checkpoint_for_lazy_uffd("owner-ra", "sb-ra", "cp-1")
        .unwrap();
    let view = reader.open_memory_snapshot_view(&prep.manifest).unwrap();

    remote_store.reset_counters();
    let mut buf = vec![0_u8; 4096];
    // 32 scattered non-adjacent random faults (`chunks 3, 7, 11, ..., 127`):
    // Old blind `lookahead = 16` would waste ~480 prefetched chunks (~16x read amp).
    // New `DemandReadaheadTracker` MUST achieve strictly 1.00x read amp (0 wasted prefetch)!
    for k in 0..32_usize {
        let chunk_idx = k * 4 + 3;
        let off_u = chunk_idx * 64 * 1024;
        view.read_at(off_u as u64, &mut buf).unwrap();
        assert_eq!(buf, mem_data[off_u..off_u + 4096]);
    }
    let st = view.lazy_stats();
    assert_eq!(st.demand_range_fetches, 32);
    assert_eq!(
        st.prefetch_chunks_loaded, 0,
        "32 random scattered faults must incur strictly 0 wasted prefetch chunks (1.0x read amp)"
    );
    eprintln!(
        "[ablation:random-readamp] 32 random faults: fetched={} bytes, wasted_prefetch_chunks={} (1.00x vs old 17.0x blind lookahead)",
        st.remote_bytes_fetched, st.prefetch_chunks_loaded
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn bounded_adaptive_compaction_skips_ephemeral_and_switches_range_vs_full_get() {
    // 1. Deterministic cohort policy + hard-clamped BDP selector boundary tests.
    assert!(PackCompactionPolicy::for_cohort(PackTtlCohort::Ephemeral1h).is_none());
    let sess_pol = PackCompactionPolicy::for_cohort(PackTtlCohort::Session24h).unwrap();
    assert_eq!(sess_pol.min_dead_bytes, 16 * 1024 * 1024);
    assert!(PackCompactionPolicy::for_cohort(PackTtlCohort::LongLived).is_some());

    // Single surviving span ALWAYS picks RangeOnly (same 1 request, strictly fewer bytes).
    assert_eq!(
        select_compaction_fetch_mode(1, 4, 64 * 1024, None),
        PackCompactionFetchMode::RangeOnly
    );
    // Extreme huge BDP (10 GiB) is hard-clamped to 4 MiB so large dead gaps STILL use RangeOnly!
    let huge_bdp = OssBdpSnapshot {
        samples: 8,
        ttfb_samples: 4,
        bw_samples: 4,
        ewma_ttfb_us: 1_000_000,
        ewma_bandwidth_bps: 10_000_000_000,
    };
    assert_eq!(
        select_compaction_fetch_mode(8, 4, 5 * 1024 * 1024, Some(&huge_bdp)),
        PackCompactionFetchMode::RangeOnly
    );
    // Extreme zero BDP is hard-clamped to 512 KiB floor so tiny fragmented dead gaps use FullGetFilter!
    let zero_bdp = OssBdpSnapshot {
        samples: 8,
        ttfb_samples: 4,
        bw_samples: 4,
        ewma_ttfb_us: 1,
        ewma_bandwidth_bps: 1_000_000,
    };
    assert_eq!(
        select_compaction_fetch_mode(12, 4, 512 * 1024, Some(&zero_bdp)),
        PackCompactionFetchMode::FullGetFilter
    );

    // 2. End-to-end adaptive compaction on remote store:
    let tmp = TempDir::new("adaptive-compact");
    let remote_store = CountingObjectStore::new(tmp.0.join("remote"), Duration::ZERO, true);
    let backend = Arc::new(ObjectArtifactBackend::new(remote_store.clone()));
    let writer = LayerStore::with_backend(
        tmp.0.join("writer"),
        LayerStoreConfig::default(),
        backend.clone(),
    );
    let compactor = LayerStore::with_backend(
        tmp.0.join("compactor"),
        LayerStoreConfig::default(),
        backend.clone(),
    );
    let sink = CoalescedPackSink::new(writer, None, CoalescedPackSinkConfig::default());

    // Case A: Ephemeral1h pack MUST be skipped with ZERO remote RPCs!
    sink.open_exchange(ExchangeSinkOptions {
        tenant_id: "acme".into(),
        exchange_id: "ex-eph".into(),
        durability: PackDurabilityMode::Durable,
        writer_fence: 1,
        ttl_ms: Some(1_800_000),
    })
    .unwrap();
    for i in 0..4_u64 {
        sink.stage_item(
            "acme",
            "ex-eph",
            1,
            "p0",
            &format!("e-{i}"),
            &pseudo_random_bytes(50 + i, 128 * 1024),
            None,
        )
        .unwrap();
    }
    let eph_pack = sink.seal_exchange("acme", "ex-eph", 1).unwrap().unwrap();
    remote_store.reset_counters();
    let eph_res = compact_pack_adaptive(
        &compactor,
        backend.as_ref(),
        None,
        &eph_pack.manifest,
        &BTreeSet::from([("p0".to_owned(), "e-0".to_owned())]),
        &PackCompactionPolicy {
            max_live_ratio: 0.35,
            min_dead_bytes: 64 * 1024,
        },
        None,
    )
    .unwrap();
    assert!(eph_res.is_none());
    assert_eq!(remote_store.get_calls.load(Ordering::SeqCst), 0);
    assert_eq!(remote_store.get_range_calls.load(Ordering::SeqCst), 0);

    // Case B: Fragmented 36-item small pack (12 disjoint 32 KiB spans, 768 KiB dead <= 2 * 1 MiB) ->
    // MUST pick FullGetFilter (1 Full GET, 0 Range-GETs) and produce bit-exact verified output!
    sink.open_exchange(ExchangeSinkOptions {
        tenant_id: "acme".into(),
        exchange_id: "ex-frag".into(),
        durability: PackDurabilityMode::Durable,
        writer_fence: 1,
        ttl_ms: None,
    })
    .unwrap();
    let frag_payloads: Vec<Vec<u8>> = (0..36_u64)
        .map(|i| pseudo_random_bytes(600 + i, 32 * 1024))
        .collect();
    let mut frag_surviving = BTreeSet::new();
    for (idx, data) in frag_payloads.iter().enumerate() {
        let k = format!("f-{idx:02}");
        sink.stage_item("acme", "ex-frag", 1, "p0", &k, data, None)
            .unwrap();
        if idx % 3 == 0 {
            frag_surviving.insert(("p0".to_owned(), k));
        }
    }
    let frag_pack = sink.seal_exchange("acme", "ex-frag", 1).unwrap().unwrap();

    let r2_bdp = OssBdpSnapshot {
        samples: 8,
        ttfb_samples: 4,
        bw_samples: 4,
        ewma_ttfb_us: 53_000,
        ewma_bandwidth_bps: 23_300_000,
    };
    remote_store.reset_counters();
    let frag_compacted = compact_pack_adaptive(
        &compactor,
        backend.as_ref(),
        None,
        &frag_pack.manifest,
        &frag_surviving,
        &PackCompactionPolicy {
            max_live_ratio: 0.35,
            min_dead_bytes: 256 * 1024,
        },
        Some(&r2_bdp),
    )
    .unwrap()
    .expect("fragmented small pack compacts via FullGetFilter");
    assert_eq!(
        frag_compacted.fetch_mode,
        PackCompactionFetchMode::FullGetFilter
    );
    assert_eq!(remote_store.get_calls.load(Ordering::SeqCst), 1);
    assert_eq!(remote_store.get_range_calls.load(Ordering::SeqCst), 0);
    assert_eq!(frag_compacted.range_fetches, 0);

    // Compare bit-exactness with explicit RangeOnly compaction of the same manifest!
    let range_compacted = compact_pack_range_only(
        &compactor,
        backend.as_ref(),
        None,
        &frag_pack.manifest,
        &frag_surviving,
        &PackCompactionPolicy {
            max_live_ratio: 0.35,
            min_dead_bytes: 256 * 1024,
        },
    )
    .unwrap()
    .expect("range compaction succeeds");
    assert_eq!(
        frag_compacted.new_pack.blob.digest, range_compacted.new_pack.blob.digest,
        "FullGetFilter and RangeOnly MUST produce bit-identical compacted CAS packs"
    );
}

#[test]
fn bdp_policy_off_lock_and_custom_bounds_control_pack_and_lazy_memory() {
    let tmp = TempDir::new("bdp-policy-off-and-bounds");
    let remote_store = CountingObjectStore::new(tmp.0.join("remote"), Duration::ZERO, true);
    let backend = Arc::new(ObjectArtifactBackend::new(remote_store.clone()));

    let mem_bytes = 64 * 64 * 1024;
    let mem_data = pseudo_random_bytes(99, mem_bytes);
    let mem_path = tmp.0.join("memory.bin");
    let disk_path = tmp.0.join("disk.bin");
    let state_path = tmp.0.join("vmstate.bin");
    fs::write(&mem_path, &mem_data).expect("write memory");
    fs::write(&disk_path, b"rootfs-bytes").expect("write disk");
    fs::write(&state_path, b"vmstate-bytes").expect("write state");

    let writer = LayerStore::with_backend(
        tmp.0.join("writer"),
        LayerStoreConfig::default(),
        backend.clone(),
    )
    .with_chunked_lazy_memory(true)
    .with_memory_chunk_bytes(64 * 1024);
    let base_blob = writer.put_file(&disk_path).expect("put base rootfs");
    let _manifest = writer
        .commit_checkpoint(
            "sb-off",
            "cp-1",
            &base_blob.digest,
            &disk_path,
            &state_path,
            &mem_path,
        )
        .expect("commit chunked checkpoint");

    // 1. `OssBdpPolicy::disabled()` MUST keep `LazyChunkedMemory` pinned to static
    //    `remote_prefetch_chunks = 16` even on 0 ms local OSS (so sequential scan
    //    ramps to 16 instead of tightening to 2).
    let reader_off = LayerStore::with_backend(
        tmp.0.join("reader-off"),
        LayerStoreConfig::default(),
        backend.clone(),
    )
    .with_chunked_lazy_memory(true)
    .with_remote_prefetch_chunks(16)
    .with_bdp_policy(OssBdpPolicy::disabled());
    assert!(!reader_off.bdp_policy().auto_bdp);

    let prepared = reader_off
        .prepare_checkpoint_for_lazy_uffd("owner-off", "sb-off", "cp-1")
        .expect("prepare lazy");
    let view = reader_off
        .open_memory_snapshot_view(&prepared.manifest)
        .expect("open lazy view");
    remote_store.reset_counters();
    let mut buf = vec![0_u8; 4096];
    view.read_at(0, &mut buf).unwrap();
    view.read_at(12 * 64 * 1024, &mut buf).unwrap();
    let before = remote_store.get_range_calls.load(Ordering::SeqCst);
    for chunk_idx in 20..52_usize {
        view.read_at((chunk_idx * 64 * 1024) as u64, &mut buf)
            .unwrap();
    }
    let off_scan_fetches = remote_store.get_range_calls.load(Ordering::SeqCst) - before;
    assert!(
        off_scan_fetches <= 6,
        "auto_bdp=false must ramp to full static cap (16) even on 0ms OSS, got {off_scan_fetches}"
    );

    // 2. `CoalescedPackSink::with_bdp_policy(disabled)` MUST stay locked to
    //    `config.max_pack_bytes` even after Express telemetry samples.
    let bdp = Arc::new(OssBdpTelemetry::new());
    for _ in 0..8 {
        bdp.record_transfer(64 * 1024, Duration::from_millis(2));
    }
    let sink_off = CoalescedPackSink::new(
        writer.clone(),
        None,
        CoalescedPackSinkConfig {
            max_pack_bytes: 16 * 1024 * 1024,
            ..CoalescedPackSinkConfig::default()
        },
    )
    .with_bdp_telemetry(Arc::clone(&bdp))
    .with_bdp_policy(OssBdpPolicy::disabled());
    assert_eq!(sink_off.effective_max_pack_bytes(), 16 * 1024 * 1024);

    // 3. Custom sweep bounds are strictly enforced on `CoalescedPackSink`.
    let custom_policy = OssBdpPolicy {
        auto_bdp: true,
        min_pack_bytes: 3 * 1024 * 1024,
        max_pack_bytes: 6 * 1024 * 1024,
        ..OssBdpPolicy::default()
    };
    let sink_custom = CoalescedPackSink::new(
        writer,
        None,
        CoalescedPackSinkConfig {
            max_pack_bytes: 16 * 1024 * 1024,
            ..CoalescedPackSinkConfig::default()
        },
    )
    .with_bdp_telemetry(bdp)
    .with_bdp_policy(custom_policy);
    assert_eq!(sink_custom.effective_max_pack_bytes(), 3 * 1024 * 1024);
}
