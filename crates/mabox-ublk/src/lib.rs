//! ADR-008 node-local shared-memory `ublk` provider daemon for mabox.
//!
//! Exposes a Unix-domain socket speaking the `mabox_node::UnixLazyMemoryProvider`
//! JSONL v1 protocol (`MABOX_LAZY_MEMORY_SOCKET`), deduplicates immutable
//! template memory graphs by content-addressed digest, maintains reference-counted
//! leases + CAS owner pins, serves read-only shared page-cache backends
//! (`/dev/ublkb<id>` on Linux 6.0+ or deduplicated read-only page-cache files),
//! and provides a reproducible RAM density benchmark against per-VM UFFD restore.

pub mod backend;
pub mod bench;
pub mod io_uring_dataplane;
pub mod lease;
pub mod linux_ublk;
pub mod overlaybd;
pub mod protocol;
pub mod quorum_wal;
pub mod rootfs;
pub mod server;
pub mod tier1_ram;

use std::fmt;
use std::io;

pub use backend::{
    AutoBackendFactory, BackendMode, DEFAULT_GRAPH_CACHE_BYTES, MemoryBackendFactory,
    SHARED_CACHE_CHUNK_BYTES, SharedFileBackend, SharedMemoryBackend, SharedPageCache,
};
pub use bench::{RamDensityBenchConfig, RamDensityBenchReport, run_ram_density_benchmark};
pub use io_uring_dataplane::{
    DEFAULT_IO_URING_QUEUE_DEPTH, IoUringDataPlane, is_io_uring_dataplane_supported,
    is_zero_copy_sendfile_supported, send_tcp_header_more, zero_copy_send_file_range,
    zero_copy_send_memory_slice,
};
pub use lease::{LeaseManager, UblkProviderStats, compute_graph_digest};
pub use linux_ublk::{
    BDEV_DEDUP_MERGE_GAP_BYTES, BdevCacheDedupTracker, DEFAULT_BDEV_DEDUP_THRESHOLD_BYTES,
    LinuxUblkCowBackend, MAX_TRACKED_DEDUP_RANGES, UBLK_AUTO_BUF_REG_FALLBACK, UBLK_CONTROL_DEV,
    UBLK_F_AUTO_BUF_REG, UBLK_F_QUIESCE, UBLK_F_SUPPORT_ZERO_COPY, UBLK_F_USER_COPY,
    UBLK_F_USER_RECOVERY, UBLK_F_USER_RECOVERY_REISSUE, UBLK_USER_RECOVERY_FLAGS, UblkAutoBufReg,
    UblkDataTransferMode, UblkRecoveryHandle, UblkTransferStats, build_rw_ublk_params,
    build_ublk_recovery_flags, force_delete_recovery_handle, is_ublk_supported,
    is_ublk_zero_copy_supported, probe_or_load_ublk_driver, probe_ublk_features,
    select_ublk_transfer_mode, ublk_user_copy_offset,
};
pub use overlaybd::OverlayBdCowBlockDevice;
pub use protocol::{
    AcquireResponse, ErrorResponse, GraphSummary, LAZY_MEMORY_PROTOCOL_VERSION, LeaseSummary,
    ProviderRequest, ProviderStatusReport, ReleaseResponse,
};
pub use quorum_wal::{QuorumWalCowBlockDevice, QuorumWalDeviceConfig, QuorumWalDeviceStats};
#[cfg(unix)]
pub use rootfs::DirectBackingFile;
pub use rootfs::{
    COW_BLOCK_BYTES, CowBlockDevice, DEFAULT_BACKGROUND_IO_MAX_BYTES_PER_SEC,
    DEFAULT_BASE_CACHE_MAX_BYTES, DEFAULT_BASE_CACHE_PAGE_BYTES,
    DEFAULT_ROOTFS_WORKING_SET_CHUNK_BYTES, GenerationRollConfig, GenerationRollStats,
    LazyCowRootfsDevice, LazyCowRootfsStats, MountedCowBlockDevice, PosixBaseReadCache,
    PosixBaseReadCacheStats, RolledOverlaySnapshot, RootfsWorkingSetRecorder,
    RootfsWorkingSetTrace, UblkCowWritableCloneBackend,
};
pub use server::{UblkMetricsServerHandle, UblkProviderServer, start_metrics_server};
pub use tier1_ram::{
    DEFAULT_PINNED_SLAB_PERCENT, DeviceMemoryRegistrar, MAX_PINNED_SLAB_PERCENT, MemoryDeviceKind,
    MemoryRegion, PINNED_SLAB_ALIGNMENT, PinnedSlabGuard, Tier1RamConfig, Tier1RamError,
    Tier1RamManager, Tier1RamStatsSnapshot, UnpinnedPoolGuard,
};

/// Errors returned by the ADR-008 shared-memory provider daemon.
#[derive(Debug)]
pub enum UblkError {
    InvalidRequest(String),
    UnknownLease(String),
    Unsupported(String),
    Storage(mabox_storage::StorageError),
    Io(io::Error),
    Backend(String),
}

impl fmt::Display for UblkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest(msg) => write!(f, "invalid lazy-memory request: {msg}"),
            Self::UnknownLease(id) => write!(f, "unknown lazy-memory lease {id:?}"),
            Self::Unsupported(msg) => write!(f, "unsupported ublk backend: {msg}"),
            Self::Storage(err) => write!(f, "storage error: {err}"),
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::Backend(msg) => write!(f, "ublk backend error: {msg}"),
        }
    }
}

impl std::error::Error for UblkError {}

#[cfg(test)]
mod tests {
    use std::fs;
    #[cfg(unix)]
    use std::io::{Read, Write};
    #[cfg(unix)]
    use std::net::TcpStream;
    #[cfg(unix)]
    use std::sync::Arc;
    #[cfg(unix)]
    use std::time::Duration;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[cfg(unix)]
    use mabox_node::UnixLazyMemoryProvider;
    #[cfg(unix)]
    use mabox_storage::{BlobRef, CheckpointManifest, LayerStore};

    #[cfg(unix)]
    use crate::{
        AutoBackendFactory, BackendMode, LeaseManager, UblkProviderServer, compute_graph_digest,
        start_metrics_server,
    };
    use crate::{RamDensityBenchConfig, run_ram_density_benchmark};

    fn unique_temp_dir(prefix: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()))
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn unix_lazy_memory_provider_round_trips_refcounted_leases_and_metrics() {
        let root = unique_temp_dir("mabox-ublk-e2e");
        let storage_root = root.join("storage");
        let cache_dir = root.join("cache");
        // Keep Unix socket path short for macOS SUN_LEN (104 bytes) when TMPDIR is deep.
        let sock_dir = std::path::PathBuf::from(format!("/tmp/mbx-ublk-{}", std::process::id()));
        fs::create_dir_all(&sock_dir).expect("mkdir sock dir");
        let socket_path = sock_dir.join("p.sock");
        fs::create_dir_all(&storage_root).expect("mkdir");

        let storage = LayerStore::new(&storage_root);
        let mem_file = root.join("guest.mem");
        let rootfs_file = root.join("rootfs.ext4");
        let vmstate_file = root.join("vm.state");
        let mut mem_bytes = vec![0_u8; 256 * 1024];
        mem_bytes[0..8].copy_from_slice(b"MABOXMEM");
        mem_bytes[131_072..131_080].copy_from_slice(b"PAGE0032");
        fs::write(&mem_file, &mem_bytes).expect("write mem");
        fs::write(&rootfs_file, b"rootfs").expect("write rootfs");
        fs::write(&vmstate_file, b"vmstate").expect("write vmstate");

        let mem_blob = storage.put_file(&mem_file).expect("put mem");
        let rootfs_blob = storage.put_file(&rootfs_file).expect("put rootfs");
        let vmstate_blob = storage.put_file(&vmstate_file).expect("put vmstate");

        let manifest = CheckpointManifest {
            schema_version: 1,
            sandbox_id: "tmpl-python".to_owned(),
            checkpoint_id: "cp-1".to_owned(),
            snapshot_kind: mabox_storage::CheckpointKind::FullMemoryAndDisk,
            base_layer: BlobRef {
                digest: rootfs_blob.digest.clone(),
                bytes: rootfs_blob.bytes,
            },
            writable_layer: BlobRef {
                digest: rootfs_blob.digest,
                bytes: rootfs_blob.bytes,
            },
            writable_delta: None,
            vm_state: Some(BlobRef {
                digest: vmstate_blob.digest,
                bytes: vmstate_blob.bytes,
            }),
            memory: Some(BlobRef {
                digest: mem_blob.digest,
                bytes: mem_blob.bytes,
            }),
            memory_chunk_index: None,
            memory_layers: Vec::new(),
            working_set: None,
            created_at_unix_ms: 1_700_000_000_000,
            runtime_compat: None,
            metadata: std::collections::BTreeMap::new(),
        };

        // Two manifests with different sandbox IDs but identical memory layers MUST hash identically.
        let mut fork_manifest = manifest.clone();
        fork_manifest.sandbox_id = "sb-child-2".to_owned();
        fork_manifest.checkpoint_id = "cp-fork".to_owned();
        assert_eq!(
            compute_graph_digest(&manifest),
            compute_graph_digest(&fork_manifest)
        );

        let factory = Arc::new(AutoBackendFactory::new(BackendMode::SharedFile, &cache_dir));
        let manager = Arc::new(LeaseManager::new(storage, factory));
        let mut server = UblkProviderServer::bind(&socket_path, Arc::clone(&manager))
            .expect("bind ublk provider server");
        let metrics_srv =
            start_metrics_server("127.0.0.1:0".parse().expect("addr"), Arc::clone(&manager))
                .expect("start metrics server");

        let client = UnixLazyMemoryProvider::new(&socket_path, Duration::from_secs(3));
        let lease1 = client
            .acquire("sb-1", "cp-1", &manifest)
            .expect("acquire lease 1");
        assert!(lease1.backend_path.is_file());
        let materialized = fs::read(&lease1.backend_path).expect("read shared backend");
        assert_eq!(materialized, mem_bytes);

        // Second VM acquiring the same template graph MUST reuse the exact same backend_path!
        let lease2 = client
            .acquire("sb-2", "cp-fork", &fork_manifest)
            .expect("acquire lease 2");
        assert_ne!(lease1.lease_id, lease2.lease_id);
        assert_eq!(lease1.backend_path, lease2.backend_path);

        let status = manager.status();
        assert_eq!(status.active_graphs, 1);
        assert_eq!(status.active_leases, 2);
        assert_eq!(status.acquire_total, 2);
        assert_eq!(status.acquire_reused_total, 1);
        assert_eq!(status.total_logical_bytes_mapped, 512 * 1024);
        assert_eq!(status.deduplicated_graph_bytes, 256 * 1024);

        // Scrape Prometheus `/metrics` endpoint on the daemon.
        let mut sock = TcpStream::connect(metrics_srv.local_addr()).expect("connect metrics");
        sock.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .expect("write");
        let mut prom = String::new();
        sock.read_to_string(&mut prom).expect("read");
        assert!(prom.contains("mabox_ublk_active_graphs 1"));
        assert!(prom.contains("mabox_ublk_active_leases 2"));
        assert!(prom.contains("mabox_ublk_acquire_reused_total{mode=\"shared-file\"} 1"));

        // Release lease 1 -> refcount drops to 1, shared backend MUST stay alive!
        client.release(&lease1).expect("release lease 1");
        assert!(lease1.backend_path.is_file());
        assert_eq!(manager.status().active_leases, 1);

        // Release lease 2 -> refcount hits 0, shared backend MUST be cleaned up!
        client.release(&lease2).expect("release lease 2");
        assert!(!lease1.backend_path.exists());
        assert_eq!(manager.status().active_graphs, 0);
        assert_eq!(manager.status().active_leases, 0);

        // Double release must be cleanly rejected!
        assert!(client.release(&lease2).is_err());

        server.shutdown();
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&sock_dir);
    }

    #[test]
    fn ram_density_benchmark_demonstrates_shared_page_cache_efficiency() {
        let root = unique_temp_dir("mabox-ublk-bench");
        let cfg = RamDensityBenchConfig {
            vm_count: 16,
            template_memory_mib: 4,
            working_set_pct: 50,
            dirty_pct: 10,
            page_size: 4096,
        };
        let report = run_ram_density_benchmark(&root, &cfg).expect("run bench");
        assert_eq!(report.vm_count, 16);
        assert_eq!(report.active_graphs, 1);
        assert_eq!(report.active_leases, 16);
        assert_eq!(report.reused_leases, 15);
        // 16 VMs with 10% dirty pages -> 16 / (1 + 1.6) = ~6.15x RAM density improvement!
        assert!(
            report.ram_density_multiplier > 5.0,
            "expected >5x density gain, got {:.2}x",
            report.ram_density_multiplier
        );
        assert!(
            report.cache_hit_ratio > 0.90,
            "expected >90% shared cache hit ratio, got {:.3}",
            report.cache_hit_ratio
        );
        let _ = fs::remove_dir_all(&root);
    }
}
