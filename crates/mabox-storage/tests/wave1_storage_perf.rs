//! Wave 1 hot-path storage performance & correctness regressions (Issue #149):
//! 1. Incremental `Diff` checkpoints after remote lazy UFFD restore download
//!    **zero** parent base memory / `chunked_blob` / parent delta bytes;
//! 2. Parallel `build_memory_chunk_index_unlocked` produces bit-exact seekable
//!    chunk indices across zero holes, compressible pages, and incompressible
//!    pages;
//! 3. Single-pass `verify_partition_bytes` eliminates redundant double SHA-256
//!    hashing while remaining strictly fail-closed on inline byte tampering.

use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;

use mabox_storage::{
    ArtifactBackend, BlobRef, CheckpointManifest, CoalescedPackSink, CoalescedPackSinkConfig,
    Digest, ExchangeSinkOptions, FilesystemObjectStore, LayerStore, LayerStoreConfig,
    ObjectArtifactBackend, ObjectMetaEntry, ObjectStore, PackDurabilityMode, StorageError,
    read_pack_partition_verified,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("mabox-wave1-{label}-{}-{n}", std::process::id()));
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

fn write_sparse_diff_file(path: &Path, logical_bytes: u64, writes: &[(u64, &[u8])]) {
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(path)
        .expect("create sparse diff file");
    // Prime sparse extent tracking past the APFS sparse threshold so both
    // macOS APFS and Linux ext4/xfs/tmpfs retain exact holes across close.
    let sentinel_offset = logical_bytes.max(16 * 1024 * 1024);
    file.seek(SeekFrom::Start(sentinel_offset))
        .expect("seek sentinel");
    file.write_all(&[1_u8]).expect("write sentinel");
    file.sync_all().expect("sync sparse sentinel");

    for &(offset, payload) in writes {
        file.seek(SeekFrom::Start(offset)).expect("seek diff write");
        file.write_all(payload).expect("write diff extent");
    }
    file.sync_all().expect("sync diff writes");
    file.set_len(logical_bytes).expect("set logical length");
}

#[derive(Clone, Debug)]
struct CountingObjectStore {
    inner: FilesystemObjectStore,
    get_calls: Arc<AtomicU64>,
    get_blob_calls: Arc<AtomicU64>,
    get_range_calls: Arc<AtomicU64>,
    contains_calls: Arc<AtomicU64>,
}

impl CountingObjectStore {
    fn new(root: PathBuf) -> Self {
        Self {
            inner: FilesystemObjectStore::new(root),
            get_calls: Arc::new(AtomicU64::new(0)),
            get_blob_calls: Arc::new(AtomicU64::new(0)),
            get_range_calls: Arc::new(AtomicU64::new(0)),
            contains_calls: Arc::new(AtomicU64::new(0)),
        }
    }

    fn reset(&self) {
        self.get_calls.store(0, Ordering::SeqCst);
        self.get_blob_calls.store(0, Ordering::SeqCst);
        self.get_range_calls.store(0, Ordering::SeqCst);
        self.contains_calls.store(0, Ordering::SeqCst);
    }
}

impl ObjectStore for CountingObjectStore {
    fn put(&self, key: &str, source: &Path) -> Result<u64, StorageError> {
        self.inner.put(key, source)
    }

    fn contains(&self, key: &str) -> Result<bool, StorageError> {
        self.contains_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.contains(key)
    }

    fn supports_range_get(&self) -> bool {
        true
    }

    fn get_range(&self, key: &str, offset: u64, length: u64) -> Result<Vec<u8>, StorageError> {
        self.get_range_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.get_range(key, offset, length)
    }

    fn get(&self, key: &str, destination: &Path) -> Result<u64, StorageError> {
        self.get_calls.fetch_add(1, Ordering::SeqCst);
        if key.starts_with("blobs/") {
            self.get_blob_calls.fetch_add(1, Ordering::SeqCst);
        }
        self.inner.get(key, destination)
    }

    fn delete(&self, key: &str) -> Result<(), StorageError> {
        self.inner.delete(key)
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>, StorageError> {
        self.inner.list(prefix)
    }

    fn list_with_metadata(&self, prefix: &str) -> Result<Vec<ObjectMetaEntry>, StorageError> {
        self.inner.list_with_metadata(prefix)
    }
}

#[derive(Debug)]
struct TamperingRangeBackend {
    inner: Arc<dyn ArtifactBackend>,
    flip_index: usize,
}

impl ArtifactBackend for TamperingRangeBackend {
    fn publish_blob(&self, digest: &Digest, source: &Path) -> Result<BlobRef, StorageError> {
        self.inner.publish_blob(digest, source)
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
        let mut bytes = self.inner.fetch_blob_range(digest, offset, length)?;
        if let Some(byte) = bytes.get_mut(self.flip_index) {
            *byte ^= 0x01;
        }
        Ok(bytes)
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

    fn remove_manifest(&self, sandbox_id: &str, checkpoint_id: &str) -> Result<(), StorageError> {
        self.inner.remove_manifest(sandbox_id, checkpoint_id)
    }

    fn remove_blob(&self, digest: &Digest) -> Result<(), StorageError> {
        self.inner.remove_blob(digest)
    }

    fn list_blobs(&self) -> Result<Vec<BlobRef>, StorageError> {
        self.inner.list_blobs()
    }
}

/// Regression & ablation test for Issue #149 Wave 1:
/// Committing an incremental `Diff` checkpoint on a cold node after a remote
/// lazy UFFD restore MUST download **zero** bytes of the parent base memory or
/// `chunked_blob` (using metadata `contains_blob` instead of downloading and
/// re-hashing multi-GiB base RAM), while remaining 100% restorable on a third
/// cold node.
#[test]
#[allow(clippy::too_many_lines)]
fn lazy_incremental_checkpoint_downloads_zero_parent_base_memory() {
    let dir = TempDir::new("lazy-diff-zero-base-get");
    let remote_store = CountingObjectStore::new(dir.0.join("remote-oss"));
    let remote_backend = Arc::new(ObjectArtifactBackend::new(remote_store.clone()));

    let store_a = LayerStore::with_backend(
        dir.0.join("node-a"),
        LayerStoreConfig::default(),
        remote_backend.clone() as Arc<dyn ArtifactBackend>,
    )
    .with_chunked_lazy_memory(true)
    .with_remote_eager_prefetch_mib(0);

    // 1. Node A commits a 4 MiB chunked base checkpoint and publishes it remotely.
    let base_src = dir.0.join("base.ext4");
    fs::write(&base_src, vec![0x11_u8; 64 * 1024]).expect("write base");
    let base_blob = store_a.put_file(&base_src).expect("put base");

    let rootfs_a = dir.0.join("rootfs-a.ext4");
    fs::write(&rootfs_a, vec![0x22_u8; 64 * 1024]).expect("write rootfs");
    let vmstate_a = dir.0.join("vmstate-a.bin");
    fs::write(&vmstate_a, b"vmstate-base-v1").expect("write vmstate");

    let mem_len = 4 * 1024 * 1024;
    let mut base_mem = vec![0_u8; mem_len];
    for (idx, chunk) in base_mem.chunks_mut(4096).enumerate() {
        if idx % 3 != 0 {
            let tag = u8::try_from(idx % 251).unwrap_or(1);
            chunk.fill(tag);
        }
    }
    let mem_a = dir.0.join("mem-a.bin");
    fs::write(&mem_a, &base_mem).expect("write base mem");

    let parent_manifest = store_a
        .commit_checkpoint(
            "sb-base",
            "cp-0",
            &base_blob.digest,
            &rootfs_a,
            &vmstate_a,
            &mem_a,
        )
        .expect("commit base checkpoint");
    assert!(
        parent_manifest.memory_chunk_index.is_some(),
        "base checkpoint should build chunked lazy memory index"
    );

    // 2. Node B (cold cache) restores ONLY base rootfs + parent manifest (simulating
    //    a lazy UFFD restore where multi-GiB base RAM was NEVER materialized locally).
    let store_b = LayerStore::with_backend(
        dir.0.join("node-b"),
        LayerStoreConfig::default(),
        remote_backend.clone() as Arc<dyn ArtifactBackend>,
    )
    .with_chunked_lazy_memory(true)
    .with_remote_eager_prefetch_mib(0);

    let _ = store_b
        .load_checkpoint("sb-base", "cp-0")
        .expect("load parent manifest on node B");
    let writable_b = store_b
        .create_writable_layer("sb-child", &base_blob.digest)
        .expect("prepare local base rootfs on node B");

    // Verify neither base `memory` nor `chunked_blob` exists locally on Node B.
    let base_mem_digest = &parent_manifest.memory.as_ref().unwrap().digest;
    let chunked_digest = &parent_manifest
        .memory_chunk_index
        .as_ref()
        .unwrap()
        .chunked_blob
        .digest;
    assert!(store_b.local_object_path(base_mem_digest).is_none());
    assert!(store_b.local_object_path(chunked_digest).is_none());

    // Create a sparse 4 MiB memory diff file containing ONLY 16 KiB of dirty pages.
    let diff_path = dir.0.join("mem-diff-1.bin");
    let dirty_offset: u64 = 512 * 1024;
    let dirty_payload = vec![0xee_u8; 16 * 1024];
    write_sparse_diff_file(
        &diff_path,
        mem_len as u64,
        &[(dirty_offset, &dirty_payload)],
    );
    let vmstate_b1 = dir.0.join("vmstate-b1.bin");
    fs::write(&vmstate_b1, b"vmstate-inc-1").expect("write vmstate b1");

    // Reset remote counters right before incremental checkpoint commit!
    remote_store.reset();

    // 2a. Async two-phase incremental commit (Phase 1 local + Phase 2 publish).
    let local_commit = store_b
        .commit_incremental_checkpoint_local(
            "sb-child",
            "cp-1",
            "sb-base",
            "cp-0",
            &base_blob.digest,
            &writable_b.path,
            &vmstate_b1,
            &diff_path,
        )
        .expect("local incremental commit without downloading base RAM");
    assert_eq!(
        remote_store.get_blob_calls.load(Ordering::SeqCst),
        0,
        "Phase 1 local incremental commit MUST NOT download parent base memory or chunked_blob"
    );
    assert_eq!(
        remote_store.get_range_calls.load(Ordering::SeqCst),
        0,
        "Phase 1 local incremental commit MUST NOT range-fetch parent base memory"
    );

    let published_1 = store_b
        .publish_checkpoint_remote("sb-child", "cp-1")
        .expect("Phase 2 async publish without re-downloading durable base blobs");
    assert_eq!(
        remote_store.get_blob_calls.load(Ordering::SeqCst),
        0,
        "Phase 2 remote publish MUST NOT download already-remote-durable parent blobs"
    );
    assert_eq!(published_1.memory_layers.len(), 1);
    assert_eq!(local_commit.manifest.checkpoint_id, "cp-1");

    // 2b. Synchronous incremental commit on top of cp-1 (also zero parent blob downloads!).
    // Use 16 KiB alignment so both 4 KiB (Linux/x86_64) and 16 KiB (Apple Silicon APFS)
    // sparse extent granularities match exact dirty extents.
    let diff2_path = dir.0.join("mem-diff-2.bin");
    let second_offset: u64 = 2 * 1024 * 1024;
    let second_patch = vec![0xaa_u8; 16 * 1024];
    write_sparse_diff_file(
        &diff2_path,
        mem_len as u64,
        &[(second_offset, &second_patch)],
    );
    let vmstate_b2 = dir.0.join("vmstate-b2.bin");
    fs::write(&vmstate_b2, b"vmstate-inc-2").expect("write vmstate b2");

    remote_store.reset();
    let published_2 = store_b
        .commit_incremental_checkpoint(
            "sb-child",
            "cp-2",
            "sb-child",
            "cp-1",
            &base_blob.digest,
            &writable_b.path,
            &vmstate_b2,
            &diff2_path,
        )
        .expect("sync incremental commit without downloading base RAM");
    assert_eq!(
        remote_store.get_blob_calls.load(Ordering::SeqCst),
        0,
        "sync incremental commit MUST NOT download already-remote-durable base/parent blobs"
    );
    assert_eq!(published_2.memory_layers.len(), 2);

    // 3. Node C (third completely cold node) restores `cp-2` and reconstructs exact
    //    4 MiB guest memory (base + diff-1 + diff-2).
    let store_c = LayerStore::with_backend(
        dir.0.join("node-c"),
        LayerStoreConfig::default(),
        remote_backend as Arc<dyn ArtifactBackend>,
    )
    .with_chunked_lazy_memory(true)
    .with_remote_eager_prefetch_mib(0);

    let restored = store_c
        .restore_checkpoint_as("sb-restored", "sb-child", "cp-2")
        .expect("restore incremental checkpoint on cold node C");
    let reconstructed = fs::read(&restored.memory_path).expect("read reconstructed memory");

    let mut expected = base_mem;
    let d1 = usize::try_from(dirty_offset).unwrap();
    expected[d1..d1 + dirty_payload.len()].copy_from_slice(&dirty_payload);
    let d2 = usize::try_from(second_offset).unwrap();
    expected[d2..d2 + second_patch.len()].copy_from_slice(&second_patch);

    assert_eq!(reconstructed.len(), expected.len());
    if let Some(first_diff) = reconstructed
        .iter()
        .zip(expected.iter())
        .position(|(a, b)| a != b)
    {
        panic!(
            "cold restore mismatch at byte {first_diff}: got {} expected {}; layers={:?}",
            reconstructed[first_diff], expected[first_diff], published_2.memory_layers
        );
    }
    eprintln!(
        "[wave1-bench] lazy incremental diff commit: 0 remote base/chunked blob downloads (was full multi-GiB download)"
    );
}

/// Verifies parallel `build_memory_chunk_index_unlocked` on a 16 MiB mixed
/// memory image (zero holes + compressible + incompressible chunks) produces
/// bit-exact seekable chunk digests and full reconstruction.
#[test]
fn parallel_memory_chunk_index_is_bit_exact_on_16mib_mixed_image() {
    let dir = TempDir::new("parallel-chunk-index");
    let remote = Arc::new(ObjectArtifactBackend::new(FilesystemObjectStore::new(
        dir.0.join("oss"),
    )));
    let store = LayerStore::with_backend(
        dir.0.join("store"),
        LayerStoreConfig::default(),
        remote.clone() as Arc<dyn ArtifactBackend>,
    )
    .with_chunked_lazy_memory(true)
    .with_remote_eager_prefetch_mib(0);

    let base_src = dir.0.join("base.ext4");
    fs::write(&base_src, vec![0x33_u8; 32 * 1024]).expect("write base");
    let base_blob = store.put_file(&base_src).expect("put base");

    let rootfs = dir.0.join("rootfs.ext4");
    fs::write(&rootfs, vec![0x44_u8; 32 * 1024]).expect("write rootfs");
    let vmstate = dir.0.join("vmstate.bin");
    fs::write(&vmstate, b"vmstate-16mib").expect("write vmstate");

    // 16 MiB = 64 x 256 KiB chunks: mix of zero chunks, compressible text-like
    // chunks, and pseudo-random incompressible chunks to exercise every branch
    // (`Zero`, `Zstd`, `Raw`) inside the parallel pipeline.
    let mem_len = 16 * 1024 * 1024;
    let mut mem = vec![0_u8; mem_len];
    let mut prng: u64 = 0x9e37_79b9_7f4a_7c15;
    for (chunk_idx, chunk) in mem.chunks_mut(256 * 1024).enumerate() {
        match chunk_idx % 3 {
            0 => {
                // Zero hole chunk -> `SeekableChunkEncoding::Zero`
            }
            1 => {
                // Highly compressible chunk -> `SeekableChunkEncoding::Zstd`
                let pattern = format!("mabox-page-chunk-{chunk_idx:04}-repeated-block-");
                for sub in chunk.chunks_mut(pattern.len()) {
                    sub.copy_from_slice(&pattern.as_bytes()[..sub.len()]);
                }
            }
            _ => {
                // Incompressible pseudo-random chunk -> `SeekableChunkEncoding::Raw`
                for word in chunk.as_chunks_mut::<8>().0 {
                    prng ^= prng << 13;
                    prng ^= prng >> 7;
                    prng ^= prng << 17;
                    *word = prng.to_le_bytes();
                }
            }
        }
    }
    let mem_path = dir.0.join("mem-16mib.bin");
    fs::write(&mem_path, &mem).expect("write 16 MiB mem");

    let started = Instant::now();
    let manifest = store
        .commit_checkpoint(
            "sb-16m",
            "cp-16m",
            &base_blob.digest,
            &rootfs,
            &vmstate,
            &mem_path,
        )
        .expect("commit 16 MiB chunked checkpoint");
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    let index = manifest
        .memory_chunk_index
        .as_ref()
        .expect("chunk index present");
    assert_eq!(index.chunks.len(), 64);

    // Restore on a cold node strictly via the chunked blob and verify bit-exact bytes.
    let cold_store = LayerStore::with_backend(
        dir.0.join("cold-node"),
        LayerStoreConfig::default(),
        remote as Arc<dyn ArtifactBackend>,
    )
    .with_chunked_lazy_memory(true)
    .with_remote_eager_prefetch_mib(0);
    let restored = cold_store
        .restore_checkpoint_as("sb-16m-restored", "sb-16m", "cp-16m")
        .expect("cold restore from parallel chunked index");
    let reconstructed = fs::read(&restored.memory_path).expect("read reconstructed 16 MiB memory");
    assert_eq!(
        reconstructed, mem,
        "parallel chunked memory index must reconstruct 16 MiB bit-for-bit identically"
    );
    eprintln!(
        "[wave1-bench] 16 MiB mixed memory parallel chunk-index commit+publish: {elapsed_ms:.2} ms ({:.1} MiB/s)",
        16.0 / (elapsed_ms / 1000.0).max(1e-6)
    );
}

/// Verifies single-pass `verify_partition_bytes` succeeds on valid partitions
/// and fails closed with `CorruptBlob` if any byte inside an inline item is
/// flipped.
#[test]
fn single_pass_partition_verification_detects_inline_tampering() {
    let dir = TempDir::new("pack-single-pass");
    let remote = Arc::new(ObjectArtifactBackend::new(FilesystemObjectStore::new(
        dir.0.join("oss"),
    )));
    let store = LayerStore::with_backend(
        dir.0.join("store"),
        LayerStoreConfig::default(),
        remote.clone() as Arc<dyn ArtifactBackend>,
    );
    let sink = CoalescedPackSink::new(
        store,
        None,
        CoalescedPackSinkConfig {
            staging_root: Some(dir.0.join("staging")),
            ..CoalescedPackSinkConfig::default()
        },
    );

    sink.open_exchange(ExchangeSinkOptions {
        tenant_id: "tenant-a".to_owned(),
        exchange_id: "ex-1".to_owned(),
        durability: PackDurabilityMode::Durable,
        writer_fence: 1,
        ttl_ms: None,
    })
    .expect("register exchange");

    for idx in 0..8_u32 {
        let payload = vec![u8::try_from(idx + 1).unwrap(); 16 * 1024];
        sink.stage_item(
            "tenant-a",
            "ex-1",
            1,
            "p0",
            &format!("item-{idx}"),
            &payload,
            Some("sb-1"),
        )
        .expect("stage item");
    }
    let sealed = sink
        .seal_exchange("tenant-a", "ex-1", 1)
        .expect("seal exchange")
        .expect("sealed pack");
    let span = sealed
        .manifest
        .partition_span("p0")
        .expect("partition p0 span");
    assert!(span.partition_sha256.is_some());

    // Happy path: single-pass partition verification succeeds.
    let items = read_pack_partition_verified(None, remote.as_ref(), &sealed.manifest, "p0")
        .expect("valid partition verifies cleanly");
    assert_eq!(items.len(), 8);

    // Tamper path: flip 1 bit inside the partition bytes -> fails closed!
    let tampered = TamperingRangeBackend {
        inner: remote as Arc<dyn ArtifactBackend>,
        flip_index: 1234,
    };
    let err = read_pack_partition_verified(None, &tampered, &sealed.manifest, "p0").unwrap_err();
    assert!(
        matches!(err, StorageError::CorruptBlob { .. }),
        "expected CorruptBlob on flipped partition bit, got {err:?}"
    );
}
