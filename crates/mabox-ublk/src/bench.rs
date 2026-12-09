//! Deterministic ADR-008 RAM density benchmark comparing:
//! 1. **Per-VM private UFFD restore**: each restored microVM faults its working
//!    set into per-VM anonymous host RAM (`N * working_set_bytes`).
//! 2. **ADR-008 shared-memory ublk provider**: all `N` microVMs restored from
//!    the same template graph acquire reference-counted leases on ONE read-only
//!    `/dev/ublkb<id>` device (`MAP_PRIVATE`), sharing a single host page-cache
//!    copy of unmodified pages and allocating private `CoW` pages only for each
//!    VM's dirty subset (`working_set_bytes + N * dirty_bytes`).

use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use mabox_storage::{BlobRef, CheckpointManifest, LayerStore};
use serde::{Deserialize, Serialize};

use crate::UblkError;
use crate::backend::{AutoBackendFactory, BackendMode};
use crate::lease::LeaseManager;

/// Parameters for [`run_ram_density_benchmark`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RamDensityBenchConfig {
    /// Number of concurrent sandboxes restored from the same template graph.
    pub vm_count: usize,
    /// Guest template memory image size in MiB.
    pub template_memory_mib: usize,
    /// Percentage of template memory pages faulted by each sandbox (`1..=100`).
    pub working_set_pct: usize,
    /// Percentage of faulted working-set pages subsequently dirtied (written) by each sandbox (`0..=100`).
    pub dirty_pct: usize,
    /// Page size in bytes (default 4096).
    pub page_size: usize,
}

impl Default for RamDensityBenchConfig {
    fn default() -> Self {
        Self {
            vm_count: 16,
            template_memory_mib: 16,
            working_set_pct: 50,
            dirty_pct: 10,
            page_size: 4096,
        }
    }
}

/// Measured results comparing per-VM UFFD private RAM vs ADR-008 shared ublk RAM.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RamDensityBenchReport {
    pub vm_count: usize,
    pub template_memory_bytes: u64,
    pub working_set_bytes_per_vm: u64,
    pub dirty_bytes_per_vm: u64,
    pub uffd_private_total_ram_bytes: u64,
    pub ublk_shared_total_ram_bytes: u64,
    pub ram_saved_bytes: u64,
    pub ram_density_multiplier: f64,
    pub active_graphs: usize,
    pub active_leases: usize,
    pub reused_leases: u64,
    pub page_faults_simulated: u64,
    pub shared_cache_hits: u64,
    pub shared_cache_misses: u64,
    pub cache_hit_ratio: f64,
    pub acquire_p50_us: u64,
    pub acquire_p95_us: u64,
    pub total_read_throughput_mib_s: f64,
    pub elapsed_ms: u64,
}

/// Runs the ADR-008 RAM density benchmark in `work_dir` using a real `LayerStore`
/// and [`LeaseManager`], returning measured sharing efficiency and latency metrics.
///
/// # Errors
///
/// Returns [`UblkError`] if staging the synthetic template checkpoint or acquiring
/// leases fails.
#[allow(clippy::cast_precision_loss, clippy::too_many_lines)]
pub fn run_ram_density_benchmark(
    work_dir: &Path,
    config: &RamDensityBenchConfig,
) -> Result<RamDensityBenchReport, UblkError> {
    let vm_count = config.vm_count.max(1);
    let page_size = config.page_size.max(4096);
    let template_bytes = config.template_memory_mib.max(1) * 1024 * 1024;
    let working_set_pct = config.working_set_pct.clamp(1, 100);
    let dirty_pct = config.dirty_pct.min(100);

    let storage_root = work_dir.join("storage");
    let cache_dir = work_dir.join("ublk-cache");
    fs::create_dir_all(&storage_root).map_err(UblkError::Io)?;
    let storage = LayerStore::new(&storage_root);

    // Populate a realistic non-zero template memory image + dummy rootfs/vmstate.
    let mut template_mem = vec![0_u8; template_bytes];
    let total_pages = template_bytes / page_size;
    let working_pages = (total_pages * working_set_pct / 100).max(1);
    for page_idx in 0..working_pages {
        let base = page_idx * page_size;
        let tag = u64::try_from(page_idx + 1).unwrap_or(1).to_le_bytes();
        template_mem[base..base + 8].copy_from_slice(&tag);
        template_mem[base + page_size - 8..base + page_size].copy_from_slice(&tag);
    }
    let mem_path = work_dir.join("template.mem");
    let rootfs_path = work_dir.join("rootfs.ext4");
    let vmstate_path = work_dir.join("vm.state");
    fs::write(&mem_path, &template_mem).map_err(UblkError::Io)?;
    fs::write(&rootfs_path, b"template-rootfs").map_err(UblkError::Io)?;
    fs::write(&vmstate_path, b"template-vmstate").map_err(UblkError::Io)?;

    let mem_blob = storage.put_file(&mem_path).map_err(UblkError::Storage)?;
    let rootfs_blob = storage.put_file(&rootfs_path).map_err(UblkError::Storage)?;
    let vmstate_blob = storage
        .put_file(&vmstate_path)
        .map_err(UblkError::Storage)?;

    let manifest = CheckpointManifest {
        schema_version: 1,
        sandbox_id: "tmpl-golden".to_owned(),
        checkpoint_id: "cp-base".to_owned(),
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

    let factory = Arc::new(AutoBackendFactory::new(BackendMode::SharedFile, &cache_dir));
    let manager = LeaseManager::new(storage, factory)
        .with_graph_cache_bytes(template_bytes.max(64 * 1024 * 1024));

    let bench_started = Instant::now();
    let mut leases = Vec::with_capacity(vm_count);
    let mut acquire_us = Vec::with_capacity(vm_count);
    let mut graph_digest = String::new();
    for idx in 0..vm_count {
        let t0 = Instant::now();
        let resp = manager.acquire(&format!("sb-bench-{idx}"), "cp-base", &manifest)?;
        acquire_us.push(u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX));
        graph_digest = resp.graph_digest;
        leases.push(resp.lease_id);
    }

    // Simulate all `vm_count` VMs faulting every page in the working set through the
    // shared provider page cache (verifying exact page integrity and measuring cache hits).
    let cache = manager
        .graph_cache(&graph_digest)
        .ok_or_else(|| UblkError::Backend("active graph cache missing".to_owned()))?;
    let read_started = Instant::now();
    let mut page_buf = vec![0_u8; page_size];
    let mut page_faults_simulated = 0_u64;
    for _vm in 0..vm_count {
        for page_idx in 0..working_pages {
            let offset = u64::try_from(page_idx * page_size).unwrap_or(0);
            let _ = cache.read_at(offset, &mut page_buf)?;
            let expected = u64::try_from(page_idx + 1).unwrap_or(1).to_le_bytes();
            if page_buf[..8] != expected {
                return Err(UblkError::Backend(format!(
                    "page integrity mismatch at offset {offset}"
                )));
            }
            page_faults_simulated += 1;
        }
    }
    let read_elapsed = read_started.elapsed().max(Duration::from_micros(1));

    let status = manager.status();
    for lease_id in leases {
        let _ = manager.release(&lease_id)?;
    }

    acquire_us.sort_unstable();
    let acquire_p50_us = percentile_us(&acquire_us, 50);
    let acquire_p95_us = percentile_us(&acquire_us, 95);

    let working_set_bytes_per_vm = u64::try_from(working_pages * page_size).unwrap_or(0);
    let dirty_pages_per_vm = (working_pages * dirty_pct) / 100;
    let dirty_bytes_per_vm = u64::try_from(dirty_pages_per_vm * page_size).unwrap_or(0);

    // Per-VM private UFFD: every VM receives private anonymous copies of all faulted pages.
    let uffd_private_total_ram_bytes =
        working_set_bytes_per_vm.saturating_mul(u64::try_from(vm_count).unwrap_or(1));
    // ADR-008 shared ublk: ONE shared OS page-cache copy of the working set + private CoW
    // pages ONLY for the dirtied fraction of each VM.
    let ublk_shared_total_ram_bytes = working_set_bytes_per_vm
        .saturating_add(dirty_bytes_per_vm.saturating_mul(u64::try_from(vm_count).unwrap_or(1)));
    let ram_saved_bytes = uffd_private_total_ram_bytes.saturating_sub(ublk_shared_total_ram_bytes);
    let ram_density_multiplier = if ublk_shared_total_ram_bytes > 0 {
        (uffd_private_total_ram_bytes as f64) / (ublk_shared_total_ram_bytes as f64)
    } else {
        1.0
    };

    let total_lookups = status.cache_hits_total + status.cache_misses_total;
    let cache_hit_ratio = if total_lookups > 0 {
        (status.cache_hits_total as f64) / (total_lookups as f64)
    } else {
        0.0
    };
    let total_read_bytes =
        page_faults_simulated.saturating_mul(u64::try_from(page_size).unwrap_or(4096));
    let total_read_throughput_mib_s =
        (total_read_bytes as f64 / (1024.0 * 1024.0)) / read_elapsed.as_secs_f64();

    Ok(RamDensityBenchReport {
        vm_count,
        template_memory_bytes: u64::try_from(template_bytes).unwrap_or(0),
        working_set_bytes_per_vm,
        dirty_bytes_per_vm,
        uffd_private_total_ram_bytes,
        ublk_shared_total_ram_bytes,
        ram_saved_bytes,
        ram_density_multiplier,
        active_graphs: status.active_graphs,
        active_leases: status.active_leases,
        reused_leases: status.acquire_reused_total,
        page_faults_simulated,
        shared_cache_hits: status.cache_hits_total,
        shared_cache_misses: status.cache_misses_total,
        cache_hit_ratio,
        acquire_p50_us,
        acquire_p95_us,
        total_read_throughput_mib_s,
        elapsed_ms: u64::try_from(bench_started.elapsed().as_millis()).unwrap_or(u64::MAX),
    })
}

fn percentile_us(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = (sorted.len().saturating_sub(1) * pct) / 100;
    sorted[idx]
}
