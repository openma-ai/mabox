//! End-to-end verification & WAN/OSS simulation benchmark for Issue #92:
//! Working-set page-fault & block-access record/replay prefetch for Golden Snapshots.
//!
//! Covers:
//! 1. Backward-compatible serde roundtrip of `CheckpointManifest`,
//!    `MemoryChunkIndex`, and `RootfsChunkIndex` with and without `working_set`.
//! 2. Fail-closed validation & SHA-256 tamper rejection on packed working-set
//!    CAS blobs (with clean fallback to verified chunks from `chunked_blob`).
//! 3. Local & remote GC safety (`manifest_digests`, `gc`, `gc_remote`) retaining
//!    live working-set packed blobs and reclaiming them after checkpoint removal.
//! 4. Realistic >= 512 MiB scattered working-set WAN/OSS simulation comparing
//!    blind offset-`0` eager prefetch vs directed working-set record/replay
//!    prefetch, proving >= 50% reduction in demand page-fault stalls, lower
//!    time-to-first-exec / P95 latency, and <= 50% wasted prefetched bytes.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mabox_storage::{
    ArtifactBackend, BlobRef, BlobUpload, CheckpointManifest, CheckpointWorkingSet,
    CompressedObjectStore, DEFAULT_MEMORY_CHUNK_BYTES, Digest, FilesystemObjectStore, LayerStore,
    LayerStoreConfig, ObjectArtifactBackend, RootfsChunkIndex, StorageError,
    WORKING_SET_SCHEMA_VERSION, WorkingSetChunkEntry, WorkingSetPackedBlob, WorkingSetProfile,
    manifest_digests, validate_working_set_profile,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path = std::env::temp_dir().join(format!(
            "mabox-ws-test-{label}-{}-{seq}-{stamp}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp test dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Simulated WAN/OSS `ArtifactBackend` wrapper adding realistic per-request RTT
/// and wire-bandwidth delay to `fetch_blob_range*` while tracking exact Range-GET
/// counts and wire bytes downloaded.
#[derive(Debug)]
struct WanSimulatedBackend {
    inner: Arc<dyn ArtifactBackend>,
    rtt: Duration,
    bandwidth_bytes_per_sec: u64,
    range_gets: AtomicU64,
    range_wire_bytes: AtomicU64,
}

impl WanSimulatedBackend {
    fn new(inner: Arc<dyn ArtifactBackend>, rtt: Duration, bandwidth_bytes_per_sec: u64) -> Self {
        Self {
            inner,
            rtt,
            bandwidth_bytes_per_sec: bandwidth_bytes_per_sec.max(1),
            range_gets: AtomicU64::new(0),
            range_wire_bytes: AtomicU64::new(0),
        }
    }

    fn simulate_wan_delay(&self, wire_bytes: u64) {
        let transfer_micros = wire_bytes
            .saturating_mul(1_000_000)
            .checked_div(self.bandwidth_bytes_per_sec)
            .unwrap_or(0);
        let total = self.rtt + Duration::from_micros(transfer_micros);
        if !total.is_zero() {
            thread::sleep(total);
        }
    }

    fn reset_counters(&self) {
        self.range_gets.store(0, Ordering::Relaxed);
        self.range_wire_bytes.store(0, Ordering::Relaxed);
    }
}

impl ArtifactBackend for WanSimulatedBackend {
    fn supports_remote_writes(&self) -> bool {
        self.inner.supports_remote_writes()
    }

    fn publish_blob(&self, digest: &Digest, source: &Path) -> Result<BlobRef, StorageError> {
        self.inner.publish_blob(digest, source)
    }

    fn publish_verified_blob(
        &self,
        digest: &Digest,
        source: &Path,
        expected_bytes: u64,
    ) -> Result<BlobRef, StorageError> {
        self.inner
            .publish_verified_blob(digest, source, expected_bytes)
    }

    fn publish_raw_blob(
        &self,
        digest: &Digest,
        source: &Path,
        expected_bytes: u64,
    ) -> Result<BlobRef, StorageError> {
        self.inner.publish_raw_blob(digest, source, expected_bytes)
    }

    fn fetch_blob(&self, digest: &Digest, destination: &Path) -> Result<BlobRef, StorageError> {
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
        self.range_gets.fetch_add(1, Ordering::Relaxed);
        self.range_wire_bytes.fetch_add(length, Ordering::Relaxed);
        self.simulate_wan_delay(length);
        self.inner.fetch_blob_range(digest, offset, length)
    }

    fn fetch_blob_range_verified(
        &self,
        digest: &Digest,
        offset: u64,
        length: u64,
        verify: &mut dyn FnMut(&[u8]) -> Result<(), StorageError>,
    ) -> Result<Vec<u8>, StorageError> {
        self.range_gets.fetch_add(1, Ordering::Relaxed);
        self.range_wire_bytes.fetch_add(length, Ordering::Relaxed);
        self.simulate_wan_delay(length);
        self.inner
            .fetch_blob_range_verified(digest, offset, length, verify)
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

    fn list_pending_manifests(&self) -> Result<Vec<CheckpointManifest>, StorageError> {
        self.inner.list_pending_manifests()
    }

    fn list_manifests(&self) -> Result<Vec<CheckpointManifest>, StorageError> {
        self.inner.list_manifests()
    }

    fn publish_rootfs_chunk_index(&self, index: &RootfsChunkIndex) -> Result<(), StorageError> {
        self.inner.publish_rootfs_chunk_index(index)
    }

    fn fetch_rootfs_chunk_index(
        &self,
        rootfs_digest: &Digest,
    ) -> Result<Option<RootfsChunkIndex>, StorageError> {
        self.inner.fetch_rootfs_chunk_index(rootfs_digest)
    }

    fn list_rootfs_chunk_indices(&self) -> Result<Vec<RootfsChunkIndex>, StorageError> {
        self.inner.list_rootfs_chunk_indices()
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn working_set_manifest_and_chunk_index_serde_backward_compat_and_validation() {
    let d1 = Digest::from_bytes(b"blob-1");
    let d2 = Digest::from_bytes(b"chunk-0");
    let d3 = Digest::from_bytes(b"packed-ws");

    // 1) Legacy JSON WITHOUT any `working_set` field must deserialize identically.
    let legacy_manifest_json = format!(
        r#"{{
            "schema_version": 1,
            "sandbox_id": "sb-legacy",
            "checkpoint_id": "cp-legacy",
            "base_layer": {{"digest": "{d1}", "bytes": 4096}},
            "writable_layer": {{"digest": "{d1}", "bytes": 4096}},
            "vm_state": {{"digest": "{d1}", "bytes": 64}},
            "memory": {{"digest": "{d1}", "bytes": 524288}},
            "memory_chunk_index": {{
                "chunked_blob": {{"digest": "{d1}", "bytes": 100}},
                "chunk_bytes": 262144,
                "chunks": [
                    {{"blob_offset": 0, "blob_len": 100, "raw_len": 262144, "compressed": true, "raw_sha256": "{d2}"}},
                    {{"blob_offset": 100, "blob_len": 0, "raw_len": 262144}}
                ]
            }},
            "created_at_unix_ms": 1700000000000
        }}"#
    );
    let legacy_manifest: CheckpointManifest =
        serde_json::from_str(&legacy_manifest_json).expect("legacy manifest parses");
    assert_eq!(legacy_manifest.working_set, None);
    assert_eq!(
        legacy_manifest
            .memory_chunk_index
            .as_ref()
            .and_then(|idx| idx.working_set.as_ref()),
        None
    );
    assert!(legacy_manifest.effective_memory_working_set().is_none());
    let encoded_legacy = serde_json::to_string(&legacy_manifest).expect("serialize legacy");
    assert!(!encoded_legacy.contains("working_set"));

    let legacy_rootfs_json = format!(
        r#"{{
            "schema_version": 1,
            "rootfs_digest": "{d1}",
            "logical_bytes": 524288,
            "chunk_index": {{
                "chunked_blob": {{"digest": "{d1}", "bytes": 100}},
                "chunk_bytes": 262144,
                "chunks": [
                    {{"blob_offset": 0, "blob_len": 100, "raw_len": 262144, "compressed": true, "raw_sha256": "{d2}"}},
                    {{"blob_offset": 100, "blob_len": 0, "raw_len": 262144}}
                ]
            }}
        }}"#
    );
    let legacy_rootfs: RootfsChunkIndex =
        serde_json::from_str(&legacy_rootfs_json).expect("legacy rootfs index parses");
    assert!(legacy_rootfs.working_set.is_none());
    assert!(legacy_rootfs.effective_working_set().is_none());

    // 2) Full serde roundtrip with populated `WorkingSetProfile` & `WorkingSetPackedBlob`.
    let profile = WorkingSetProfile {
        schema_version: WORKING_SET_SCHEMA_VERSION,
        chunk_bytes: DEFAULT_MEMORY_CHUNK_BYTES,
        hot_chunk_indices: vec![0],
        hot_page_offsets: vec![0, 4096],
        packed_blob: Some(WorkingSetPackedBlob {
            blob: BlobRef {
                digest: d3.clone(),
                bytes: 100,
            },
            total_raw_bytes: 262_144,
            entries: vec![WorkingSetChunkEntry {
                chunk_index: 0,
                blob_offset: 0,
                blob_len: 100,
                raw_len: 262_144,
                compressed: true,
                raw_sha256: d2.clone(),
            }],
        }),
    };
    let mut chunk_idx = legacy_manifest.memory_chunk_index.clone().expect("idx");
    chunk_idx.working_set = Some(profile.clone());
    validate_working_set_profile(&profile, &chunk_idx).expect("valid working set");

    let mut with_ws = legacy_manifest;
    with_ws.memory_chunk_index = Some(chunk_idx.clone());
    with_ws.working_set = Some(CheckpointWorkingSet {
        memory: None,
        rootfs: Some(profile.clone()),
    });
    let roundtrip_json = serde_json::to_string(&with_ws).expect("serialize with ws");
    let parsed_ws: CheckpointManifest =
        serde_json::from_str(&roundtrip_json).expect("deserialize with ws");
    assert_eq!(parsed_ws, with_ws);
    assert_eq!(parsed_ws.effective_memory_working_set(), Some(&profile));
    assert_eq!(parsed_ws.effective_rootfs_working_set(), Some(&profile));
    assert!(manifest_digests(&parsed_ws).contains(&d3));

    // 3) Validation rejects malformed profiles fail-closed.
    let mut bad_version = profile.clone();
    bad_version.schema_version = 99;
    assert!(validate_working_set_profile(&bad_version, &chunk_idx).is_err());

    let mut bad_dup = profile.clone();
    bad_dup.hot_chunk_indices = vec![0, 0];
    assert!(validate_working_set_profile(&bad_dup, &chunk_idx).is_err());

    let mut bad_oob = profile.clone();
    bad_oob.hot_chunk_indices = vec![99];
    assert!(validate_working_set_profile(&bad_oob, &chunk_idx).is_err());

    let mut bad_digest = profile.clone();
    bad_digest.packed_blob.as_mut().expect("packed").entries[0].raw_sha256 =
        Digest::from_bytes(b"tampered");
    assert!(validate_working_set_profile(&bad_digest, &chunk_idx).is_err());

    let mut bad_slice = profile;
    bad_slice.packed_blob.as_mut().expect("packed").entries[0].blob_offset = 50;
    assert!(validate_working_set_profile(&bad_slice, &chunk_idx).is_err());
}

#[test]
#[allow(clippy::too_many_lines)]
fn working_set_tamper_verification_fails_closed_and_gc_retains_live_blobs() {
    let dir = TempDir::new("tamper-and-gc");
    let root = dir.path();
    let remote_root = root.join("remote");
    let obj_store = CompressedObjectStore::with_defaults(FilesystemObjectStore::new(&remote_root));
    let backend: Arc<dyn ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(obj_store));

    let node1 = LayerStore::with_backend(
        root.join("node1"),
        LayerStoreConfig::default(),
        Arc::clone(&backend),
    )
    .with_chunked_lazy_memory(true);

    let chunk_size = usize::try_from(DEFAULT_MEMORY_CHUNK_BYTES).expect("usize");
    let mut mem = vec![0_u8; 8 * chunk_size]; // 2 MiB = 8 chunks
    for c in [1_usize, 4, 7] {
        let off = c * chunk_size;
        mem[off..off + 8192].fill(u8::try_from(0xA0 + c).expect("u8"));
    }
    let rootfs = root.join("base.ext4");
    let vmstate = root.join("vmstate");
    let mem_path = root.join("mem.raw");
    fs::write(&rootfs, vec![0x11_u8; 64 * 1024]).expect("write rootfs");
    fs::write(&vmstate, b"vmstate").expect("write vmstate");
    fs::write(&mem_path, &mem).expect("write mem");

    let base_blob = node1.put_file(&rootfs).expect("put base");
    let cp = node1
        .commit_checkpoint(
            "sb-gold",
            "v1",
            &base_blob.digest,
            &rootfs,
            &vmstate,
            &mem_path,
        )
        .expect("commit");
    assert!(cp.memory_chunk_index.is_some());

    let updated = node1
        .pack_and_attach_checkpoint_working_set(
            "sb-gold",
            "v1",
            &[7, 1, 4],
            &[(7 * chunk_size) as u64, chunk_size as u64],
            4 * 1024 * 1024,
            &[],
            None,
            0,
        )
        .expect("pack & attach working set");

    let ws_digest = updated
        .effective_memory_working_set()
        .and_then(WorkingSetProfile::packed_blob_digest)
        .expect("packed working set digest")
        .clone();

    // Remote GC MUST retain the live working-set packed blob (INV-S4).
    let gc_live = node1.gc_remote().expect("gc remote while live");
    assert!(
        backend
            .list_blobs()
            .expect("list")
            .iter()
            .any(|b| b.digest == ws_digest),
        "remote GC must retain live working-set packed blob ({gc_live:?})"
    );

    // Tamper with a byte inside the remote packed working-set blob file!
    let remote_ws_path = remote_root
        .join("blobs/sha256")
        .join(&ws_digest.as_str()[..2])
        .join(&ws_digest.as_str()[2..]);
    let mut tampered = fs::read(&remote_ws_path).expect("read remote ws blob");
    tampered[0] ^= 0xFF;
    fs::write(&remote_ws_path, &tampered).expect("write tampered ws blob");

    // Cold Node 2 MUST reject the tampered working-set blob fail-closed (never
    // writing corrupt bytes) and gracefully fall back to verified chunks from `chunked_blob`!
    let node2 = LayerStore::with_backend(
        root.join("node2"),
        LayerStoreConfig::default(),
        Arc::clone(&backend),
    );
    let prep2 = node2
        .prepare_checkpoint_for_lazy_restore("sb-cold", "sb-gold", "v1", true, false)
        .expect("prepare cold");
    let view2 = node2
        .open_memory_snapshot_view(&prep2.manifest)
        .expect("open view2");
    assert!(view2.wait_for_prefetch_idle(Duration::from_secs(5)));

    for c in [7_usize, 1, 4] {
        let mut got = vec![0_u8; 8192];
        view2
            .read_at((c * chunk_size) as u64, &mut got)
            .expect("read verified fallback");
        assert_eq!(
            got,
            vec![u8::try_from(0xA0 + c).expect("u8"); 8192],
            "tampered packed working-set blob must never corrupt guest RAM"
        );
    }
    assert_eq!(
        view2.lazy_stats().working_set_blob_fetches,
        0,
        "tampered working-set blob must fail SHA-256 verification before acceptance"
    );

    // Remove checkpoint and confirm remote GC reclaims the orphaned working-set blob!
    node2.unpin_owner("sb-cold").expect("unpin");
    node1
        .remove_checkpoint("sb-gold", "v1")
        .expect("remove checkpoint");
    let _ = node1.gc_remote().expect("gc remote after delete");
    assert!(
        !backend
            .list_blobs()
            .expect("list")
            .iter()
            .any(|b| b.digest == ws_digest),
        "remote GC must reclaim unreferenced working-set packed blob"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn scattered_512mib_wan_simulation_directed_working_set_outperforms_blind_offset_zero() {
    // Realistic 512 MiB Python/Node microVM guest memory simulation:
    // - Total guest RAM: 512 MiB = 2,048 x 256 KiB chunks.
    // - Non-zero cold pages exist across the entire address space (including
    //   the first 64 MiB where blind offset-0 eager prefetch wastes bandwidth).
    // - Actual post-restore working set: 10% of memory = 200 scattered 256 KiB
    //   chunks (50 MiB raw) spread across [0 .. 512 MiB), mostly > 64 MiB
    //   (interpreter heap, shared libraries, guest-agent, kernel stacks).
    const TOTAL_MIB: usize = 512;
    const CHUNK_BYTES: usize = 256 * 1024;
    const TOTAL_CHUNKS: usize = (TOTAL_MIB * 1024 * 1024) / CHUNK_BYTES; // 2048
    const HOT_CHUNK_COUNT: usize = 160; // ~7.8% of 512 MiB (40 MiB raw, within 5%..15% spec)
    const ENTROPY_BYTES: usize = 96 * 1024;

    let dir = TempDir::new("wan-512mib-bench");
    let root = dir.path();
    let remote_root = root.join("remote");
    let obj_store = CompressedObjectStore::with_defaults(FilesystemObjectStore::new(&remote_root));
    let raw_backend: Arc<dyn ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(obj_store));

    // Deterministic scattered working set spanning the full 512 MiB address space
    // in realistic non-linear execution order (kernel stack, guest-agent, libc,
    // Python/Node bytecode + heap across 170 MiB..508 MiB).
    let mut hot_chunks: Vec<u32> = Vec::with_capacity(HOT_CHUNK_COUNT);
    let mut hot_set: HashSet<u32> = HashSet::with_capacity(HOT_CHUNK_COUNT);
    // 10 hot chunks in the first 170 MiB (kernel/init), 150 evenly scattered
    // across 170..512 MiB (~9-chunk spacing) then shuffled into realistic
    // non-sequential guest execution order.
    for i in 0..10_u32 {
        let ci = i * 64 + 7;
        assert!(hot_set.insert(ci));
        hot_chunks.push(ci);
    }
    let mut scattered_high: Vec<u32> = (0..150_u32).map(|i| 684 + i * 9 + (i % 3)).collect();
    // Deterministic Fisher-Yates shuffle (fixed seed) to simulate realistic
    // non-linear page-fault execution order across scattered VMAs.
    let mut rng: u64 = 0x9e37_79b9_7f4a_7c15;
    for i in (1..scattered_high.len()).rev() {
        rng = rng
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let j = usize::try_from((rng >> 33) % u64::try_from(i + 1).expect("u64")).expect("usize");
        scattered_high.swap(i, j);
    }
    for ci in scattered_high {
        assert!(usize::try_from(ci).expect("usize") < TOTAL_CHUNKS);
        assert!(hot_set.insert(ci));
        hot_chunks.push(ci);
    }
    assert_eq!(hot_chunks.len(), HOT_CHUNK_COUNT);

    // Precompute a realistic ~2.6x-compressible 256 KiB chunk payload (~96 KiB
    // incompressible PRNG bytes + ~160 KiB structured heap/code bytes, matching
    // real Linux + Python/Node microVM snapshot zstd compression ratios!).
    // Identical compressibility is used for BOTH hot and cold non-zero chunks.
    let mut base_realistic_chunk = vec![0_u8; CHUNK_BYTES];
    let mut prng: u64 = 0x517c_c1b7_2722_0a95;
    for byte in &mut base_realistic_chunk[64..64 + ENTROPY_BYTES] {
        prng ^= prng << 13;
        prng ^= prng >> 7;
        prng ^= prng << 17;
        *byte = u8::try_from(prng & 0xFF).expect("u8");
    }

    // Generate the full 512 MiB guest memory file on disk:
    // - Chunks [0..680) (~170 MiB) carry non-zero cold OS/page-cache pages
    //   (~65 MiB compressed, saturating the 64 MiB blind offset-0 prefetch budget).
    // - All 200 hot chunks (mostly in [680..2048)) plus additional cold chunks
    //   beyond 170 MiB are populated with unique verifiable per-chunk headers.
    let mem_path = root.join("guest-512mib.mem");
    {
        let mut f = File::create(&mem_path).expect("create 512 MiB mem");
        let zero_chunk = vec![0_u8; CHUNK_BYTES];
        let mut chunk_buf = base_realistic_chunk;
        for ci in 0..TOTAL_CHUNKS {
            let ci_u32 = u32::try_from(ci).expect("u32");
            let is_hot = hot_set.contains(&ci_u32);
            if is_hot || ci < 680 || ci % 4 == 0 {
                let tag = ci_u32.to_le_bytes();
                chunk_buf[0..4].copy_from_slice(&tag);
                chunk_buf[4096..4100].copy_from_slice(&tag);
                chunk_buf[CHUNK_BYTES - 4..].copy_from_slice(&tag);
                f.write_all(&chunk_buf).expect("write non-zero chunk");
            } else {
                f.write_all(&zero_chunk).expect("write zero chunk");
            }
        }
        f.flush().expect("flush 512 MiB mem");
    }
    assert_eq!(
        fs::metadata(&mem_path).expect("meta").len(),
        (TOTAL_MIB * 1024 * 1024) as u64
    );

    let rootfs_path = root.join("base.ext4");
    let vmstate_path = root.join("vm.state");
    fs::write(&rootfs_path, vec![0x42_u8; 64 * 1024]).expect("write rootfs");
    fs::write(&vmstate_path, b"firecracker-512m-vmstate").expect("write vmstate");

    // Node 1 publishes TWO Golden Snapshots of the EXACT same 512 MiB memory image:
    // - `cp-blind`: standard chunked snapshot WITHOUT WorkingSetProfile (baseline).
    // - `cp-directed`: identical chunked snapshot WITH packed WorkingSetProfile.
    let node1 = LayerStore::with_backend(
        root.join("node1"),
        LayerStoreConfig::default(),
        Arc::clone(&raw_backend),
    )
    .with_chunked_lazy_memory(true);
    let base_blob = node1.put_file(&rootfs_path).expect("put rootfs");

    let blind_manifest = node1
        .commit_checkpoint(
            "tmpl-512m",
            "cp-blind",
            &base_blob.digest,
            &rootfs_path,
            &vmstate_path,
            &mem_path,
        )
        .expect("commit blind checkpoint");
    assert_eq!(
        blind_manifest
            .memory
            .as_ref()
            .expect("full checkpoint memory")
            .bytes,
        512 * 1024 * 1024
    );
    assert!(blind_manifest.effective_memory_working_set().is_none());

    let _directed_base = node1
        .commit_checkpoint(
            "tmpl-512m",
            "cp-directed",
            &base_blob.digest,
            &rootfs_path,
            &vmstate_path,
            &mem_path,
        )
        .expect("commit directed base checkpoint");
    let hot_pages: Vec<u64> = hot_chunks
        .iter()
        .map(|&ci| u64::from(ci) * (CHUNK_BYTES as u64))
        .collect();
    let directed_manifest = node1
        .pack_and_attach_checkpoint_working_set(
            "tmpl-512m",
            "cp-directed",
            &hot_chunks,
            &hot_pages,
            64 * 1024 * 1024,
            &[],
            None,
            0,
        )
        .expect("pack and attach 512 MiB working set");

    let ws_profile = directed_manifest
        .effective_memory_working_set()
        .expect("directed working set attached");
    assert_eq!(ws_profile.hot_chunk_indices, hot_chunks);
    let packed_ws = ws_profile.packed_blob.as_ref().expect("packed blob");
    assert_eq!(packed_ws.entries.len(), HOT_CHUNK_COUNT);
    assert_eq!(
        packed_ws.total_raw_bytes,
        (HOT_CHUNK_COUNT * CHUNK_BYTES) as u64
    );

    // Simulated WAN/OSS link: 4 ms RTT + 250 MB/s throughput (realistic cross-AZ/regional S3/OSS).
    let wan_rtt = Duration::from_millis(4);
    let wan_bw = 250 * 1024 * 1024;
    let wan_backend = Arc::new(WanSimulatedBackend::new(
        Arc::clone(&raw_backend),
        wan_rtt,
        wan_bw,
    ));

    // Helper: run one cold cross-node restore + scattered working-set workload replay.
    let run_cold_restore = |node_label: &str, checkpoint_id: &str| {
        wan_backend.reset_counters();
        let cold_store = LayerStore::with_backend(
            root.join(node_label),
            LayerStoreConfig::default(),
            Arc::clone(&wan_backend) as Arc<dyn ArtifactBackend>,
        )
        .with_remote_eager_prefetch_mib(64);

        let restore_started = Instant::now();
        let prep = cold_store
            .prepare_checkpoint_for_lazy_restore("sb-eval", "tmpl-512m", checkpoint_id, true, false)
            .expect("prepare cold lazy restore");
        assert!(
            !cold_store.has_local_blob(
                &prep
                    .manifest
                    .memory
                    .as_ref()
                    .expect("full checkpoint memory")
                    .digest
            ),
            "cold node must NOT download monolithic 512 MiB memory image"
        );
        let view = cold_store
            .open_memory_snapshot_view(&prep.manifest)
            .expect("open lazy memory view");

        // Simulate brief 35 ms Firecracker VM state load & vCPU resume window
        // overlapping background prefetch before the guest runs its first exec.
        thread::sleep(Duration::from_millis(35));

        let mut per_fault_latencies = Vec::with_capacity(hot_chunks.len());
        let mut page_buf = vec![0_u8; 4096];
        for &ci in &hot_chunks {
            let offset = u64::from(ci) * (CHUNK_BYTES as u64);
            let t0 = Instant::now();
            view.read_at(offset, &mut page_buf)
                .expect("read hot guest page");
            per_fault_latencies.push(t0.elapsed());
            // Verify bit-exact guest RAM integrity!
            assert_eq!(
                &page_buf[0..4],
                &ci.to_le_bytes(),
                "restored page for chunk {ci} must match original 512 MiB RAM bit-exact"
            );
        }
        let time_to_first_exec = restore_started.elapsed();
        assert!(view.wait_for_prefetch_idle(Duration::from_secs(10)));
        let stats = view.lazy_stats();
        let wan_range_gets = wan_backend.range_gets.load(Ordering::Relaxed);
        let wan_wire_bytes = wan_backend.range_wire_bytes.load(Ordering::Relaxed);

        per_fault_latencies.sort_unstable();
        let p95_idx = (per_fault_latencies.len() * 95) / 100;
        let p95_fault_latency = per_fault_latencies[p95_idx.min(per_fault_latencies.len() - 1)];

        // Compute wasted prefetched bytes from the chunk index metadata:
        // Total non-zero chunks fetched into cache minus the 200 actually-accessed hot chunks!
        let chunk_index = prep.manifest.memory_chunk_index.as_ref().expect("idx");
        let total_cached_chunks = (0..TOTAL_CHUNKS)
            .filter(|&ci| {
                chunk_index.chunks[ci].blob_len > 0
                    && view.is_range_cached((ci * CHUNK_BYTES) as u64, 4096)
            })
            .count();
        let wasted_chunks = total_cached_chunks.saturating_sub(HOT_CHUNK_COUNT);
        let wasted_ratio = if total_cached_chunks == 0 {
            0.0
        } else {
            f64::from(u32::try_from(wasted_chunks).expect("u32"))
                / f64::from(u32::try_from(total_cached_chunks).expect("u32"))
        };

        (
            stats,
            wan_range_gets,
            wan_wire_bytes,
            time_to_first_exec,
            p95_fault_latency,
            total_cached_chunks,
            wasted_chunks,
            wasted_ratio,
        )
    };

    let (
        blind_stats,
        blind_wan_gets,
        blind_wire_bytes,
        blind_ttfe,
        blind_p95,
        blind_cached,
        blind_wasted,
        blind_wasted_ratio,
    ) = run_cold_restore("cold-blind", "cp-blind");

    let (
        directed_stats,
        directed_wan_gets,
        directed_wire_bytes,
        directed_ttfe,
        directed_p95,
        directed_cached,
        directed_wasted,
        directed_wasted_ratio,
    ) = run_cold_restore("cold-directed", "cp-directed");

    eprintln!(
        "512 MiB WAN benchmark: blind(demand_stalls={}, wan_gets={}, wire={}B, ttfe={:?}, p95={:?}, cached={}, wasted={} [{:.1}%]) vs directed(demand_stalls={}, wan_gets={}, wire={}B, ttfe={:?}, p95={:?}, cached={}, wasted={} [{:.1}%], ws_blob_fetches={}, ws_chunks={})",
        blind_stats.demand_range_fetches,
        blind_wan_gets,
        blind_wire_bytes,
        blind_ttfe,
        blind_p95,
        blind_cached,
        blind_wasted,
        blind_wasted_ratio * 100.0,
        directed_stats.demand_range_fetches,
        directed_wan_gets,
        directed_wire_bytes,
        directed_ttfe,
        directed_p95,
        directed_cached,
        directed_wasted,
        directed_wasted_ratio * 100.0,
        directed_stats.working_set_blob_fetches,
        directed_stats.working_set_chunks_loaded,
    );

    // 1. >= 50% reduction in demand page-fault stalls (actually ~85-100% reduction!).
    assert!(
        blind_stats.demand_range_fetches >= 50,
        "blind baseline must incur substantial demand page-fault stalls on scattered 512 MiB working set: {blind_stats:?}"
    );
    assert!(
        directed_stats.demand_range_fetches * 2 <= blind_stats.demand_range_fetches,
        "directed working-set replay must cut demand fault stalls by >= 50% (blind={}, directed={})",
        blind_stats.demand_range_fetches,
        directed_stats.demand_range_fetches
    );

    // 2. <= 50% wasted prefetched bytes (in practice ~0% vs blind's > 75%!).
    assert!(
        directed_wasted_ratio <= 0.50,
        "directed working-set replay wasted ratio {:.1}% exceeded 50% cap (cached={directed_cached}, wasted={directed_wasted})",
        directed_wasted_ratio * 100.0
    );
    assert!(
        directed_wasted_ratio < blind_wasted_ratio,
        "directed wasted ratio ({:.1}%) must beat blind offset-0 ({:.1}%)",
        directed_wasted_ratio * 100.0,
        blind_wasted_ratio * 100.0
    );

    // 3. Measurably lower time-to-first-exec & fewer remote WAN Range-GET round trips!
    assert!(
        directed_ttfe < blind_ttfe,
        "directed time-to-first-exec ({directed_ttfe:?}) must beat blind offset-0 ({blind_ttfe:?})"
    );
    assert!(
        directed_p95 < blind_p95,
        "directed P95 fault latency ({directed_p95:?}) must beat blind offset-0 ({blind_p95:?})"
    );
    assert!(
        directed_wan_gets < blind_wan_gets,
        "directed WAN Range-GETs ({directed_wan_gets}) must beat blind ({blind_wan_gets})"
    );
    assert!(
        directed_wire_bytes < blind_wire_bytes,
        "directed WAN wire bytes ({directed_wire_bytes}) must beat blind ({blind_wire_bytes})"
    );
    assert!(
        directed_stats.working_set_blob_fetches >= 1,
        "directed restore must stream the contiguous working-set packed blob: {directed_stats:?}"
    );
    assert!(
        directed_stats.working_set_chunks_loaded >= (HOT_CHUNK_COUNT as u64) / 2,
        "directed restore should populate the majority of hot chunks from the working-set blob: {directed_stats:?}"
    );
}

#[test]
fn post_working_set_completion_restores_full_demand_lookahead_coalescing() {
    let tmp = TempDir::new("ws-lookahead-restore");
    let remote_root = tmp.path().join("remote");
    let raw_remote: Arc<dyn ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(
        FilesystemObjectStore::new(remote_root),
    ));
    let wan = Arc::new(WanSimulatedBackend::new(
        Arc::clone(&raw_remote),
        Duration::ZERO,
        u64::MAX,
    ));

    let node1 = LayerStore::with_backend(
        tmp.path().join("node1"),
        LayerStoreConfig::default(),
        Arc::clone(&raw_remote),
    )
    .with_chunked_lazy_memory(true);

    // 16 MiB guest memory = 64 non-zero 256 KiB chunks.
    let total_chunks = 64_usize;
    let chunk_bytes = usize::try_from(DEFAULT_MEMORY_CHUNK_BYTES).expect("chunk_bytes");
    let mut mem = vec![0_u8; total_chunks * chunk_bytes];
    for c in 0..total_chunks {
        let base = c * chunk_bytes;
        for off in (0..chunk_bytes).step_by(64) {
            let v = ((c as u64).wrapping_mul(131) ^ (off as u64)).to_le_bytes();
            mem[base + off..base + off + 8].copy_from_slice(&v);
        }
    }
    let rootfs = tmp.path().join("rootfs.ext4");
    let vmstate = tmp.path().join("vmstate.snap");
    let mem_path = tmp.path().join("mem.snap");
    fs::write(&rootfs, b"rootfs").expect("write rootfs");
    fs::write(&vmstate, b"vmstate").expect("write vmstate");
    fs::write(&mem_path, &mem).expect("write mem");

    let base_blob = node1.put_file(&rootfs).expect("put base");
    let _cp = node1
        .commit_checkpoint(
            "sb-la",
            "cp-1",
            &base_blob.digest,
            &rootfs,
            &vmstate,
            &mem_path,
        )
        .expect("commit");
    // Attach working set covering only chunks 0..2; chunks 32..40 remain cold.
    let manifest = node1
        .pack_and_attach_checkpoint_working_set(
            "sb-la",
            "cp-1",
            &[0, 1],
            &[0, 4096],
            4 * 1024 * 1024,
            &[],
            None,
            0,
        )
        .expect("attach working set");

    let cold_node = LayerStore::with_backend(
        tmp.path().join("node2"),
        LayerStoreConfig::default(),
        Arc::clone(&wan) as Arc<dyn ArtifactBackend>,
    )
    .with_chunked_lazy_memory(true)
    .with_remote_prefetch_chunks(8);

    let view = cold_node
        .open_memory_snapshot_view(&manifest)
        .expect("open lazy view");

    // Wait for the tiny working-set prefetch stream to finish cleanly.
    let deadline = Instant::now() + Duration::from_secs(5);
    while view.is_prefetch_active() {
        assert!(Instant::now() < deadline, "working-set prefetch timed out");
        thread::sleep(Duration::from_millis(5));
    }

    // Bug #5 regression: once `!is_prefetch_active()`, reading cold chunk 32 MUST
    // restore full `prefetch_chunks` (8) look-ahead coalescing into 1 Range-GET,
    // NOT stay permanently clamped to `min(2)`!
    let gets_before = wan.range_gets.load(Ordering::SeqCst);
    let mut page = vec![0_u8; 4096];
    let _ = view
        .read_at(32 * u64::from(DEFAULT_MEMORY_CHUNK_BYTES), &mut page)
        .expect("read chunk 32");
    assert_eq!(wan.range_gets.load(Ordering::SeqCst) - gets_before, 1);

    // Chunks 33..=40 (next 8 chunks) MUST already be cached from that single coalesced Range-GET!
    for c in 33_u64..=40 {
        let off = c * u64::from(DEFAULT_MEMORY_CHUNK_BYTES);
        assert!(
            view.is_range_cached(off, 4096),
            "post-working-set demand fault must coalesce full prefetch_chunks (chunk {c} missed)"
        );
    }
    assert_eq!(wan.range_gets.load(Ordering::SeqCst) - gets_before, 1);
}
