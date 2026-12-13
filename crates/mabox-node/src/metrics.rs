//! Lock-free Prometheus `/metrics` & `/healthz` exposition for `mabox-node-agent`.

use std::fmt::Write as _;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use mabox_control::observability::{LatencyHistogram, PROMETHEUS_CONTENT_TYPE, escape_prom_label};

use crate::{HostMemoryInfo, HostPreset};

/// Cache tier label for template build cache observability counters.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TemplateCacheTier {
    OciBase,
    FullBuild,
    StepPrefix,
}

/// Lock-free snapshot of node-side ADR-024 template build cache, GDSF
/// eviction, ghost-thrash, and `BuildKit` opaque ingestion metrics.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NodeBuildObservabilitySnapshot {
    pub cache_oci_base_hits_total: u64,
    pub cache_oci_base_misses_total: u64,
    pub cache_full_build_hits_total: u64,
    pub cache_full_build_misses_total: u64,
    pub cache_step_prefix_hits_total: u64,
    pub cache_step_prefix_misses_total: u64,
    pub cache_ghost_hits_total: u64,
    pub cache_evictions_total: u64,
    pub buildkit_opaque_ingests_ok_total: u64,
    pub buildkit_opaque_ingests_rejected_total: u64,
    pub buildkit_ingest_bytes_total: u64,
}

static NODE_CACHE_OCI_BASE_HITS: AtomicU64 = AtomicU64::new(0);
static NODE_CACHE_OCI_BASE_MISSES: AtomicU64 = AtomicU64::new(0);
static NODE_CACHE_FULL_HITS: AtomicU64 = AtomicU64::new(0);
static NODE_CACHE_FULL_MISSES: AtomicU64 = AtomicU64::new(0);
static NODE_CACHE_STEP_HITS: AtomicU64 = AtomicU64::new(0);
static NODE_CACHE_STEP_MISSES: AtomicU64 = AtomicU64::new(0);
static NODE_CACHE_GHOST_HITS: AtomicU64 = AtomicU64::new(0);
static NODE_CACHE_EVICTIONS: AtomicU64 = AtomicU64::new(0);
static NODE_BUILDKIT_INGEST_OK: AtomicU64 = AtomicU64::new(0);
static NODE_BUILDKIT_INGEST_REJECTED: AtomicU64 = AtomicU64::new(0);
static NODE_BUILDKIT_INGEST_BYTES: AtomicU64 = AtomicU64::new(0);

/// Records a lock-free template build cache lookup (`hit` or `miss`).
pub fn record_template_cache_lookup(tier: TemplateCacheTier, hit: bool) {
    let counter = match (tier, hit) {
        (TemplateCacheTier::OciBase, true) => &NODE_CACHE_OCI_BASE_HITS,
        (TemplateCacheTier::OciBase, false) => &NODE_CACHE_OCI_BASE_MISSES,
        (TemplateCacheTier::FullBuild, true) => &NODE_CACHE_FULL_HITS,
        (TemplateCacheTier::FullBuild, false) => &NODE_CACHE_FULL_MISSES,
        (TemplateCacheTier::StepPrefix, true) => &NODE_CACHE_STEP_HITS,
        (TemplateCacheTier::StepPrefix, false) => &NODE_CACHE_STEP_MISSES,
    };
    counter.fetch_add(1, Ordering::Relaxed);
}

/// Records a premature-eviction ghost hit (`GdsfGhostRing` thrash signal).
pub fn record_template_cache_ghost_hit() {
    NODE_CACHE_GHOST_HITS.fetch_add(1, Ordering::Relaxed);
}

/// Records `count` GDSF cache evictions.
pub fn record_template_cache_evictions(count: u64) {
    if count > 0 {
        NODE_CACHE_EVICTIONS.fetch_add(count, Ordering::Relaxed);
    }
}

/// Records one `BuildKit` opaque `/dev/vdc` userspace ingestion outcome.
pub fn record_buildkit_opaque_ingest(ok: bool, ingested_bytes: u64) {
    if ok {
        NODE_BUILDKIT_INGEST_OK.fetch_add(1, Ordering::Relaxed);
        NODE_BUILDKIT_INGEST_BYTES.fetch_add(ingested_bytes, Ordering::Relaxed);
    } else {
        NODE_BUILDKIT_INGEST_REJECTED.fetch_add(1, Ordering::Relaxed);
    }
}

/// Returns a lock-free snapshot of node build/cache observability counters.
#[must_use]
pub fn node_build_observability_snapshot() -> NodeBuildObservabilitySnapshot {
    NodeBuildObservabilitySnapshot {
        cache_oci_base_hits_total: NODE_CACHE_OCI_BASE_HITS.load(Ordering::Relaxed),
        cache_oci_base_misses_total: NODE_CACHE_OCI_BASE_MISSES.load(Ordering::Relaxed),
        cache_full_build_hits_total: NODE_CACHE_FULL_HITS.load(Ordering::Relaxed),
        cache_full_build_misses_total: NODE_CACHE_FULL_MISSES.load(Ordering::Relaxed),
        cache_step_prefix_hits_total: NODE_CACHE_STEP_HITS.load(Ordering::Relaxed),
        cache_step_prefix_misses_total: NODE_CACHE_STEP_MISSES.load(Ordering::Relaxed),
        cache_ghost_hits_total: NODE_CACHE_GHOST_HITS.load(Ordering::Relaxed),
        cache_evictions_total: NODE_CACHE_EVICTIONS.load(Ordering::Relaxed),
        buildkit_opaque_ingests_ok_total: NODE_BUILDKIT_INGEST_OK.load(Ordering::Relaxed),
        buildkit_opaque_ingests_rejected_total: NODE_BUILDKIT_INGEST_REJECTED
            .load(Ordering::Relaxed),
        buildkit_ingest_bytes_total: NODE_BUILDKIT_INGEST_BYTES.load(Ordering::Relaxed),
    }
}

/// Lock-free worker telemetry counters and latency histograms for `mabox-node-agent`.
pub struct NodeMetrics {
    started_at: Instant,
    polls_total: AtomicU64,
    poll_errors_total: AtomicU64,
    commands_total: AtomicU64,
    command_errors_total: AtomicU64,
    execs_total: AtomicU64,
    exec_errors_total: AtomicU64,
    exec_duration: LatencyHistogram,
    reattached_sandboxes_total: AtomicU64,
    reattach_failed_total: AtomicU64,
    active_sandboxes: AtomicU64,
    host_memory_used_pct: AtomicU64,
    host_preset_code: AtomicU8,
    zram_orig_data_bytes: AtomicU64,
    zram_compr_data_bytes: AtomicU64,
    zram_mem_used_total_bytes: AtomicU64,
    zram_disksize_bytes: AtomicU64,
    zram_compression_ratio_milli: AtomicU64,
    zram_swap_faults_total: AtomicU64,
    zram_effective_density_headroom_bytes: AtomicU64,
    zram_effective_density_headroom_milli: AtomicU64,
    zram_idle_reclaims_total: AtomicU64,
    host_disk_probe_path: std::sync::RwLock<Option<std::path::PathBuf>>,
    host_disk_free_bytes: AtomicU64,
    tap_pool: std::sync::RwLock<Option<crate::TapSlotPool>>,
    tap_pool_in_use: AtomicU64,
    tap_pool_ready: AtomicU64,
    tap_pool_cooling_down: AtomicU64,
    tap_pool_created_total: AtomicU64,
    tap_pool_recycled_total: AtomicU64,
    tap_pool_destroyed_total: AtomicU64,
}

impl Default for NodeMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl NodeMetrics {
    /// Creates an empty lock-free node metrics registry.
    #[must_use]
    pub fn new() -> Self {
        Self {
            started_at: Instant::now(),
            polls_total: AtomicU64::new(0),
            poll_errors_total: AtomicU64::new(0),
            commands_total: AtomicU64::new(0),
            command_errors_total: AtomicU64::new(0),
            execs_total: AtomicU64::new(0),
            exec_errors_total: AtomicU64::new(0),
            exec_duration: LatencyHistogram::new(),
            reattached_sandboxes_total: AtomicU64::new(0),
            reattach_failed_total: AtomicU64::new(0),
            active_sandboxes: AtomicU64::new(0),
            host_memory_used_pct: AtomicU64::new(0),
            host_preset_code: AtomicU8::new(0),
            zram_orig_data_bytes: AtomicU64::new(0),
            zram_compr_data_bytes: AtomicU64::new(0),
            zram_mem_used_total_bytes: AtomicU64::new(0),
            zram_disksize_bytes: AtomicU64::new(0),
            zram_compression_ratio_milli: AtomicU64::new(0),
            zram_swap_faults_total: AtomicU64::new(0),
            zram_effective_density_headroom_bytes: AtomicU64::new(0),
            zram_effective_density_headroom_milli: AtomicU64::new(1000),
            zram_idle_reclaims_total: AtomicU64::new(0),
            host_disk_probe_path: std::sync::RwLock::new(None),
            host_disk_free_bytes: AtomicU64::new(0),
            tap_pool: std::sync::RwLock::new(None),
            tap_pool_in_use: AtomicU64::new(0),
            tap_pool_ready: AtomicU64::new(0),
            tap_pool_cooling_down: AtomicU64::new(0),
            tap_pool_created_total: AtomicU64::new(0),
            tap_pool_recycled_total: AtomicU64::new(0),
            tap_pool_destroyed_total: AtomicU64::new(0),
        }
    }

    pub fn inc_poll(&self) {
        self.polls_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_poll_error(&self) {
        self.poll_errors_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_command(&self, ok: bool) {
        self.commands_total.fetch_add(1, Ordering::Relaxed);
        if !ok {
            self.command_errors_total.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record_exec(&self, ok: bool, elapsed: Duration) {
        self.execs_total.fetch_add(1, Ordering::Relaxed);
        if !ok {
            self.exec_errors_total.fetch_add(1, Ordering::Relaxed);
        }
        self.exec_duration.observe(elapsed);
    }

    pub fn record_reattach(&self, reattached: usize, failed: usize) {
        if reattached > 0 {
            self.reattached_sandboxes_total
                .fetch_add(u64::try_from(reattached).unwrap_or(0), Ordering::Relaxed);
        }
        if failed > 0 {
            self.reattach_failed_total
                .fetch_add(u64::try_from(failed).unwrap_or(0), Ordering::Relaxed);
        }
    }

    pub fn set_active_sandboxes(&self, count: u64) {
        self.active_sandboxes.store(count, Ordering::Relaxed);
    }

    pub fn set_host_memory_used_pct(&self, pct: u8) {
        self.host_memory_used_pct
            .store(u64::from(pct), Ordering::Relaxed);
    }

    /// Registers the host state/storage path used to probe live
    /// `mabox_node_host_disk_free_bytes` (`statvfs`) on every Prometheus and
    /// OTLP scrape.
    pub fn set_host_disk_probe_path(&self, path: std::path::PathBuf) {
        if let Some(free) = probe_host_disk_free_bytes(&path) {
            self.host_disk_free_bytes.store(free, Ordering::Relaxed);
        }
        let mut guard = self
            .host_disk_probe_path
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some(path);
    }

    /// Explicitly sets `mabox_node_host_disk_free_bytes` (useful for tests or
    /// custom storage probes).
    pub fn set_host_disk_free_bytes(&self, bytes: u64) {
        self.host_disk_free_bytes.store(bytes, Ordering::Relaxed);
    }

    /// Attaches a shared [`crate::TapSlotPool`] so TAP pool gauges/counters
    /// are sampled live on every Prometheus and OTLP scrape.
    pub fn set_tap_pool(&self, pool: crate::TapSlotPool) {
        self.update_tap_pool_stats(&pool.stats());
        let mut guard = self
            .tap_pool
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some(pool);
    }

    /// Updates TAP pool survival gauges/counters from a [`crate::TapSlotPoolStats`]
    /// snapshot.
    pub fn update_tap_pool_stats(&self, stats: &crate::TapSlotPoolStats) {
        let ready = stats.new_ready.saturating_add(stats.reused_ready);
        self.tap_pool_in_use.store(
            u64::try_from(stats.in_use).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
        self.tap_pool_ready
            .store(u64::try_from(ready).unwrap_or(u64::MAX), Ordering::Relaxed);
        self.tap_pool_cooling_down.store(
            u64::try_from(stats.cooling_down).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
        self.tap_pool_created_total
            .store(stats.total_created, Ordering::Relaxed);
        self.tap_pool_recycled_total
            .store(stats.total_recycled, Ordering::Relaxed);
        self.tap_pool_destroyed_total
            .store(stats.total_destroyed, Ordering::Relaxed);
    }

    fn current_host_disk_free_bytes(&self) -> u64 {
        let probe_path = self
            .host_disk_probe_path
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(path) = probe_path
            && let Some(free) = probe_host_disk_free_bytes(&path)
        {
            self.host_disk_free_bytes.store(free, Ordering::Relaxed);
            return free;
        }
        self.host_disk_free_bytes.load(Ordering::Relaxed)
    }

    fn current_tap_pool_snapshot(&self) -> (u64, u64, u64, u64, u64, u64) {
        let pool = self
            .tap_pool
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(pool) = pool {
            let stats = pool.stats();
            self.update_tap_pool_stats(&stats);
        }
        (
            self.tap_pool_in_use.load(Ordering::Relaxed),
            self.tap_pool_ready.load(Ordering::Relaxed),
            self.tap_pool_cooling_down.load(Ordering::Relaxed),
            self.tap_pool_created_total.load(Ordering::Relaxed),
            self.tap_pool_recycled_total.load(Ordering::Relaxed),
            self.tap_pool_destroyed_total.load(Ordering::Relaxed),
        )
    }

    /// Updates lock-free host `zram` compression, swap-fault, and per-preset
    /// effective density headroom gauges from the latest [`HostMemoryInfo`].
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )]
    pub fn set_zram_telemetry(&self, host_mem: Option<&HostMemoryInfo>, preset: HostPreset) {
        let preset_code = match preset {
            HostPreset::Balanced => 0_u8,
            HostPreset::AgentDensity => 1_u8,
            HostPreset::CiDedicated => 2_u8,
        };
        self.host_preset_code.store(preset_code, Ordering::Relaxed);

        let Some(mem) = host_mem else {
            self.zram_orig_data_bytes.store(0, Ordering::Relaxed);
            self.zram_compr_data_bytes.store(0, Ordering::Relaxed);
            self.zram_mem_used_total_bytes.store(0, Ordering::Relaxed);
            self.zram_disksize_bytes.store(0, Ordering::Relaxed);
            self.zram_compression_ratio_milli
                .store(0, Ordering::Relaxed);
            self.zram_effective_density_headroom_bytes
                .store(0, Ordering::Relaxed);
            self.zram_effective_density_headroom_milli
                .store(1000, Ordering::Relaxed);
            return;
        };

        let eff_headroom_bytes = mem.effective_headroom_bytes();
        let eff_density_milli =
            (mem.effective_density_multiplier().max(1.0) * 1000.0).round() as u64;
        self.zram_effective_density_headroom_bytes
            .store(eff_headroom_bytes, Ordering::Relaxed);
        self.zram_effective_density_headroom_milli
            .store(eff_density_milli, Ordering::Relaxed);

        if let Some(zram) = &mem.zram {
            self.zram_orig_data_bytes
                .store(zram.orig_data_bytes, Ordering::Relaxed);
            self.zram_compr_data_bytes
                .store(zram.compr_data_bytes, Ordering::Relaxed);
            self.zram_mem_used_total_bytes
                .store(zram.mem_used_total_bytes, Ordering::Relaxed);
            self.zram_disksize_bytes
                .store(zram.total_disksize_bytes, Ordering::Relaxed);
            self.zram_compression_ratio_milli
                .store(u64::from(zram.compression_ratio_milli), Ordering::Relaxed);
            // Monotonic counter update so swap_faults_total never regresses.
            self.zram_swap_faults_total
                .fetch_max(zram.swap_faults_total, Ordering::Relaxed);
        } else {
            self.zram_orig_data_bytes.store(0, Ordering::Relaxed);
            self.zram_compr_data_bytes.store(0, Ordering::Relaxed);
            self.zram_mem_used_total_bytes.store(0, Ordering::Relaxed);
            self.zram_disksize_bytes.store(0, Ordering::Relaxed);
            self.zram_compression_ratio_milli
                .store(0, Ordering::Relaxed);
        }
    }

    /// Increments the counter of idle-aware proactive `zram` reclaim operations.
    pub fn inc_zram_idle_reclaims(&self, count: u64) {
        if count > 0 {
            self.zram_idle_reclaims_total
                .fetch_add(count, Ordering::Relaxed);
        }
    }

    fn host_preset_label(&self) -> &'static str {
        match self.host_preset_code.load(Ordering::Relaxed) {
            1 => "agent-density",
            2 => "ci-dedicated",
            _ => "balanced",
        }
    }

    /// Renders all worker metrics in Prometheus `0.0.4` text exposition format.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn render_prometheus(&self, node_id: &str, pool: &str) -> String {
        let labels = format!(
            "node=\"{}\",pool=\"{}\"",
            escape_prom_label(node_id),
            escape_prom_label(pool)
        );
        let mut out = String::with_capacity(2048);

        let _ = writeln!(
            out,
            "# HELP mabox_node_polls_total Total control-plane poll cycles completed by this worker."
        );
        let _ = writeln!(out, "# TYPE mabox_node_polls_total counter");
        let _ = writeln!(
            out,
            "mabox_node_polls_total{{{labels}}} {}",
            self.polls_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_node_poll_errors_total Total control-plane poll transport errors."
        );
        let _ = writeln!(out, "# TYPE mabox_node_poll_errors_total counter");
        let _ = writeln!(
            out,
            "mabox_node_poll_errors_total{{{labels}}} {}",
            self.poll_errors_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_node_commands_total Total lifecycle commands executed by this worker."
        );
        let _ = writeln!(out, "# TYPE mabox_node_commands_total counter");
        let _ = writeln!(
            out,
            "mabox_node_commands_total{{{labels}}} {}",
            self.commands_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_node_command_errors_total Total lifecycle commands that ended in error."
        );
        let _ = writeln!(out, "# TYPE mabox_node_command_errors_total counter");
        let _ = writeln!(
            out,
            "mabox_node_command_errors_total{{{labels}}} {}",
            self.command_errors_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_node_execs_total Total guest exec commands run by this worker."
        );
        let _ = writeln!(out, "# TYPE mabox_node_execs_total counter");
        let _ = writeln!(
            out,
            "mabox_node_execs_total{{{labels}}} {}",
            self.execs_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_node_exec_errors_total Total guest exec commands that failed."
        );
        let _ = writeln!(out, "# TYPE mabox_node_exec_errors_total counter");
        let _ = writeln!(
            out,
            "mabox_node_exec_errors_total{{{labels}}} {}",
            self.exec_errors_total.load(Ordering::Relaxed)
        );

        self.exec_duration.render_prometheus(
            &mut out,
            "mabox_node_exec_duration_seconds",
            "Guest exec execution latency in seconds.",
            &labels,
        );

        let _ = writeln!(
            out,
            "# HELP mabox_node_reattached_sandboxes_total Live microVMs reattached across worker startup."
        );
        let _ = writeln!(out, "# TYPE mabox_node_reattached_sandboxes_total counter");
        let _ = writeln!(
            out,
            "mabox_node_reattached_sandboxes_total{{{labels}}} {}",
            self.reattached_sandboxes_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_node_reattach_failed_total Sandboxes that failed reattach and were failed closed."
        );
        let _ = writeln!(out, "# TYPE mabox_node_reattach_failed_total counter");
        let _ = writeln!(
            out,
            "mabox_node_reattach_failed_total{{{labels}}} {}",
            self.reattach_failed_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_node_active_sandboxes Current active sandboxes hosted by this worker."
        );
        let _ = writeln!(out, "# TYPE mabox_node_active_sandboxes gauge");
        let _ = writeln!(
            out,
            "mabox_node_active_sandboxes{{{labels}}} {}",
            self.active_sandboxes.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_node_host_memory_used_percent Last reported host memory utilization percentage."
        );
        let _ = writeln!(out, "# TYPE mabox_node_host_memory_used_percent gauge");
        let _ = writeln!(
            out,
            "mabox_node_host_memory_used_percent{{{labels}}} {}",
            self.host_memory_used_pct.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_node_zram_orig_data_bytes Uncompressed bytes currently stored in host zram compressed swap."
        );
        let _ = writeln!(out, "# TYPE mabox_node_zram_orig_data_bytes gauge");
        let _ = writeln!(
            out,
            "mabox_node_zram_orig_data_bytes{{{labels}}} {}",
            self.zram_orig_data_bytes.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_node_zram_compr_data_bytes Compressed bytes currently stored in host zram compressed swap."
        );
        let _ = writeln!(out, "# TYPE mabox_node_zram_compr_data_bytes gauge");
        let _ = writeln!(
            out,
            "mabox_node_zram_compr_data_bytes{{{labels}}} {}",
            self.zram_compr_data_bytes.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_node_zram_mem_used_total_bytes Physical host RAM bytes consumed by zram allocator including metadata."
        );
        let _ = writeln!(out, "# TYPE mabox_node_zram_mem_used_total_bytes gauge");
        let _ = writeln!(
            out,
            "mabox_node_zram_mem_used_total_bytes{{{labels}}} {}",
            self.zram_mem_used_total_bytes.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_node_zram_disksize_bytes Total configured host zram swap capacity in bytes."
        );
        let _ = writeln!(out, "# TYPE mabox_node_zram_disksize_bytes gauge");
        let _ = writeln!(
            out,
            "mabox_node_zram_disksize_bytes{{{labels}}} {}",
            self.zram_disksize_bytes.load(Ordering::Relaxed)
        );

        #[allow(clippy::cast_precision_loss)]
        let compression_ratio =
            self.zram_compression_ratio_milli.load(Ordering::Relaxed) as f64 / 1000.0;
        let _ = writeln!(
            out,
            "# HELP mabox_node_zram_compression_ratio Observed host zram compression ratio (orig_data_bytes / compr_data_bytes)."
        );
        let _ = writeln!(out, "# TYPE mabox_node_zram_compression_ratio gauge");
        let _ = writeln!(
            out,
            "mabox_node_zram_compression_ratio{{{labels}}} {compression_ratio:.3}"
        );

        let _ = writeln!(
            out,
            "# HELP mabox_node_zram_swap_faults_total Cumulative zram swap-in decompression fault operations."
        );
        let _ = writeln!(out, "# TYPE mabox_node_zram_swap_faults_total counter");
        let _ = writeln!(
            out,
            "mabox_node_zram_swap_faults_total{{{labels}}} {}",
            self.zram_swap_faults_total.load(Ordering::Relaxed)
        );

        let preset_labels = format!("{labels},preset=\"{}\"", self.host_preset_label());
        let _ = writeln!(
            out,
            "# HELP mabox_node_zram_effective_density_headroom_bytes Effective uncompressed memory headroom combining available RAM and bounded zram capacity."
        );
        let _ = writeln!(
            out,
            "# TYPE mabox_node_zram_effective_density_headroom_bytes gauge"
        );
        let _ = writeln!(
            out,
            "mabox_node_zram_effective_density_headroom_bytes{{{preset_labels}}} {}",
            self.zram_effective_density_headroom_bytes
                .load(Ordering::Relaxed)
        );

        #[allow(clippy::cast_precision_loss)]
        let density_ratio = self
            .zram_effective_density_headroom_milli
            .load(Ordering::Relaxed) as f64
            / 1000.0;
        let _ = writeln!(
            out,
            "# HELP mabox_node_zram_effective_density_headroom_ratio Effective active memory density multiplier relative to physical RAM for the active host preset."
        );
        let _ = writeln!(
            out,
            "# TYPE mabox_node_zram_effective_density_headroom_ratio gauge"
        );
        let _ = writeln!(
            out,
            "mabox_node_zram_effective_density_headroom_ratio{{{preset_labels}}} {density_ratio:.3}"
        );

        let _ = writeln!(
            out,
            "# HELP mabox_node_zram_idle_reclaims_total Total idle-aware proactive cgroup v2 memory.reclaim operations triggered toward zram."
        );
        let _ = writeln!(out, "# TYPE mabox_node_zram_idle_reclaims_total counter");
        let _ = writeln!(
            out,
            "mabox_node_zram_idle_reclaims_total{{{labels}}} {}",
            self.zram_idle_reclaims_total.load(Ordering::Relaxed)
        );

        // ADR-024 Build Cache, GDSF Eviction/Ghost Thrash, & BuildKit Opaque Ingest telemetry.
        let b_snap = node_build_observability_snapshot();
        let _ = writeln!(
            out,
            "# HELP mabox_node_template_cache_lookups_total Template build cache lookups by tier and result."
        );
        let _ = writeln!(
            out,
            "# TYPE mabox_node_template_cache_lookups_total counter"
        );
        let _ = writeln!(
            out,
            "mabox_node_template_cache_lookups_total{{{labels},tier=\"oci_base\",result=\"hit\"}} {}",
            b_snap.cache_oci_base_hits_total
        );
        let _ = writeln!(
            out,
            "mabox_node_template_cache_lookups_total{{{labels},tier=\"oci_base\",result=\"miss\"}} {}",
            b_snap.cache_oci_base_misses_total
        );
        let _ = writeln!(
            out,
            "mabox_node_template_cache_lookups_total{{{labels},tier=\"full_build\",result=\"hit\"}} {}",
            b_snap.cache_full_build_hits_total
        );
        let _ = writeln!(
            out,
            "mabox_node_template_cache_lookups_total{{{labels},tier=\"full_build\",result=\"miss\"}} {}",
            b_snap.cache_full_build_misses_total
        );
        let _ = writeln!(
            out,
            "mabox_node_template_cache_lookups_total{{{labels},tier=\"step_prefix\",result=\"hit\"}} {}",
            b_snap.cache_step_prefix_hits_total
        );
        let _ = writeln!(
            out,
            "mabox_node_template_cache_lookups_total{{{labels},tier=\"step_prefix\",result=\"miss\"}} {}",
            b_snap.cache_step_prefix_misses_total
        );

        let _ = writeln!(
            out,
            "# HELP mabox_node_template_cache_ghost_hits_total Premature-eviction ghost hits indicating cache thrashing."
        );
        let _ = writeln!(
            out,
            "# TYPE mabox_node_template_cache_ghost_hits_total counter"
        );
        let _ = writeln!(
            out,
            "mabox_node_template_cache_ghost_hits_total{{{labels}}} {}",
            b_snap.cache_ghost_hits_total
        );

        let _ = writeln!(
            out,
            "# HELP mabox_node_template_cache_evictions_total Total GDSF cost-aware template build cache evictions."
        );
        let _ = writeln!(
            out,
            "# TYPE mabox_node_template_cache_evictions_total counter"
        );
        let _ = writeln!(
            out,
            "mabox_node_template_cache_evictions_total{{{labels}}} {}",
            b_snap.cache_evictions_total
        );

        let _ = writeln!(
            out,
            "# HELP mabox_node_buildkit_opaque_ingests_total Untrusted BuildKit /dev/vdc userspace opaque CAS ingests by result."
        );
        let _ = writeln!(
            out,
            "# TYPE mabox_node_buildkit_opaque_ingests_total counter"
        );
        let _ = writeln!(
            out,
            "mabox_node_buildkit_opaque_ingests_total{{{labels},result=\"ok\"}} {}",
            b_snap.buildkit_opaque_ingests_ok_total
        );
        let _ = writeln!(
            out,
            "mabox_node_buildkit_opaque_ingests_total{{{labels},result=\"rejected\"}} {}",
            b_snap.buildkit_opaque_ingests_rejected_total
        );

        let _ = writeln!(
            out,
            "# HELP mabox_node_buildkit_ingest_bytes_total Cumulative bytes ingested opaquely from BuildKit /dev/vdc devices."
        );
        let _ = writeln!(out, "# TYPE mabox_node_buildkit_ingest_bytes_total counter");
        let _ = writeln!(
            out,
            "mabox_node_buildkit_ingest_bytes_total{{{labels}}} {}",
            b_snap.buildkit_ingest_bytes_total
        );

        // ADR-024 Phase 3 Storage, Multi-Blob Flat View, Mark-Sweep GC, & OverlayBD telemetry.
        let s_snap = mabox_storage::storage_observability_snapshot();
        let _ = writeln!(
            out,
            "# HELP mabox_storage_flat_view_derivations_total Multi-blob flat rootfs view derivations by mode."
        );
        let _ = writeln!(
            out,
            "# TYPE mabox_storage_flat_view_derivations_total counter"
        );
        let _ = writeln!(
            out,
            "mabox_storage_flat_view_derivations_total{{{labels},mode=\"delta\"}} {}",
            s_snap.flat_view_derivations_delta_total
        );
        let _ = writeln!(
            out,
            "mabox_storage_flat_view_derivations_total{{{labels},mode=\"auto_flatten\"}} {}",
            s_snap.flat_view_derivations_auto_flatten_total
        );

        let _ = writeln!(
            out,
            "# HELP mabox_storage_flat_view_delta_upload_bytes_total Total wire bytes uploaded for flat-view derivations."
        );
        let _ = writeln!(
            out,
            "# TYPE mabox_storage_flat_view_delta_upload_bytes_total counter"
        );
        let _ = writeln!(
            out,
            "mabox_storage_flat_view_delta_upload_bytes_total{{{labels}}} {}",
            s_snap.flat_view_delta_upload_bytes_total
        );

        let _ = writeln!(
            out,
            "# HELP mabox_storage_flat_view_max_chain_depth High-water mark of multi-blob flat-view chain depth."
        );
        let _ = writeln!(out, "# TYPE mabox_storage_flat_view_max_chain_depth gauge");
        let _ = writeln!(
            out,
            "mabox_storage_flat_view_max_chain_depth{{{labels}}} {}",
            s_snap.flat_view_max_chain_depth
        );

        let _ = writeln!(
            out,
            "# HELP mabox_storage_gc_runs_total Total remote object-level Mark-Sweep GC runs completed."
        );
        let _ = writeln!(out, "# TYPE mabox_storage_gc_runs_total counter");
        let _ = writeln!(
            out,
            "mabox_storage_gc_runs_total{{{labels}}} {}",
            s_snap.gc_runs_total
        );

        let _ = writeln!(
            out,
            "# HELP mabox_storage_gc_blobs_total Remote object-level Mark-Sweep GC blob decisions by action."
        );
        let _ = writeln!(out, "# TYPE mabox_storage_gc_blobs_total counter");
        let _ = writeln!(
            out,
            "mabox_storage_gc_blobs_total{{{labels},action=\"scanned\"}} {}",
            s_snap.gc_blobs_scanned_total
        );
        let _ = writeln!(
            out,
            "mabox_storage_gc_blobs_total{{{labels},action=\"retained\"}} {}",
            s_snap.gc_blobs_retained_total
        );
        let _ = writeln!(
            out,
            "mabox_storage_gc_blobs_total{{{labels},action=\"deleted\"}} {}",
            s_snap.gc_blobs_deleted_total
        );
        let _ = writeln!(
            out,
            "mabox_storage_gc_blobs_total{{{labels},action=\"skipped_grace\"}} {}",
            s_snap.gc_blobs_skipped_grace_total
        );

        let _ = writeln!(
            out,
            "# HELP mabox_storage_overlaybd_range_fetches_total OverlayBD zfile remote Range-GET block fetches."
        );
        let _ = writeln!(
            out,
            "# TYPE mabox_storage_overlaybd_range_fetches_total counter"
        );
        let _ = writeln!(
            out,
            "mabox_storage_overlaybd_range_fetches_total{{{labels}}} {}",
            s_snap.overlaybd_range_fetches_total
        );

        let _ = writeln!(
            out,
            "# HELP mabox_storage_overlaybd_wire_bytes_total Cumulative wire bytes fetched for OverlayBD zfile reads."
        );
        let _ = writeln!(
            out,
            "# TYPE mabox_storage_overlaybd_wire_bytes_total counter"
        );
        let _ = writeln!(
            out,
            "mabox_storage_overlaybd_wire_bytes_total{{{labels}}} {}",
            s_snap.overlaybd_wire_bytes_total
        );

        let _ = writeln!(
            out,
            "# HELP mabox_storage_overlaybd_cache_hits_total OverlayBD zfile local decompressed block cache hits."
        );
        let _ = writeln!(
            out,
            "# TYPE mabox_storage_overlaybd_cache_hits_total counter"
        );
        let _ = writeln!(
            out,
            "mabox_storage_overlaybd_cache_hits_total{{{labels}}} {}",
            s_snap.overlaybd_cache_hits_total
        );

        let _ = writeln!(
            out,
            "# HELP mabox_node_uptime_seconds Worker process uptime in seconds."
        );
        let _ = writeln!(out, "# TYPE mabox_node_uptime_seconds gauge");
        let _ = writeln!(
            out,
            "mabox_node_uptime_seconds{{{labels}}} {:.3}",
            self.started_at.elapsed().as_secs_f64()
        );

        let proc_survival = mabox_control::observability::sample_process_survival_metrics();
        let _ = writeln!(
            out,
            "# HELP process_resident_memory_bytes Resident memory size in bytes."
        );
        let _ = writeln!(out, "# TYPE process_resident_memory_bytes gauge");
        let _ = writeln!(
            out,
            "process_resident_memory_bytes {}",
            proc_survival.resident_memory_bytes
        );

        let _ = writeln!(
            out,
            "# HELP process_open_fds Number of open file descriptors."
        );
        let _ = writeln!(out, "# TYPE process_open_fds gauge");
        let _ = writeln!(out, "process_open_fds {}", proc_survival.open_fds);

        let host_disk_free = self.current_host_disk_free_bytes();
        let _ = writeln!(
            out,
            "# HELP mabox_node_host_disk_free_bytes Available free bytes on the host filesystem backing node state/storage."
        );
        let _ = writeln!(out, "# TYPE mabox_node_host_disk_free_bytes gauge");
        let _ = writeln!(
            out,
            "mabox_node_host_disk_free_bytes{{{labels}}} {host_disk_free}"
        );

        let (tap_in_use, tap_ready, tap_cooling, tap_created, tap_recycled, tap_destroyed) =
            self.current_tap_pool_snapshot();
        let _ = writeln!(
            out,
            "# HELP mabox_node_tap_pool_in_use Number of TAP network slots currently leased to running sandboxes."
        );
        let _ = writeln!(out, "# TYPE mabox_node_tap_pool_in_use gauge");
        let _ = writeln!(out, "mabox_node_tap_pool_in_use{{{labels}}} {tap_in_use}");

        let _ = writeln!(
            out,
            "# HELP mabox_node_tap_pool_ready Number of pre-warmed TAP network slots ready for immediate lease."
        );
        let _ = writeln!(out, "# TYPE mabox_node_tap_pool_ready gauge");
        let _ = writeln!(out, "mabox_node_tap_pool_ready{{{labels}}} {tap_ready}");

        let _ = writeln!(
            out,
            "# HELP mabox_node_tap_pool_cooling_down Number of recycled TAP slots currently in teardown cooldown."
        );
        let _ = writeln!(out, "# TYPE mabox_node_tap_pool_cooling_down gauge");
        let _ = writeln!(
            out,
            "mabox_node_tap_pool_cooling_down{{{labels}}} {tap_cooling}"
        );

        let _ = writeln!(
            out,
            "# HELP mabox_node_tap_pool_created_total Cumulative TAP slots created by the node TAP pool."
        );
        let _ = writeln!(out, "# TYPE mabox_node_tap_pool_created_total counter");
        let _ = writeln!(
            out,
            "mabox_node_tap_pool_created_total{{{labels}}} {tap_created}"
        );

        let _ = writeln!(
            out,
            "# HELP mabox_node_tap_pool_recycled_total Cumulative TAP slots recycled back into the pool."
        );
        let _ = writeln!(out, "# TYPE mabox_node_tap_pool_recycled_total counter");
        let _ = writeln!(
            out,
            "mabox_node_tap_pool_recycled_total{{{labels}}} {tap_recycled}"
        );

        let _ = writeln!(
            out,
            "# HELP mabox_node_tap_pool_destroyed_total Cumulative TAP slots destroyed by the pool."
        );
        let _ = writeln!(out, "# TYPE mabox_node_tap_pool_destroyed_total counter");
        let _ = writeln!(
            out,
            "mabox_node_tap_pool_destroyed_total{{{labels}}} {tap_destroyed}"
        );

        out
    }

    /// Collects all worker, template-cache, GDSF ghost-hit, `BuildKit`, and
    /// storage/GC/OverlayBD lock-free counters as standard OTLP metric samples.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn otlp_metric_samples(
        &self,
        node_id: &str,
        pool: &str,
    ) -> Vec<mabox_storage::telemetry_spool::OtlpMetricSample> {
        use mabox_storage::telemetry_spool::{OtlpMetricSample, current_storage_otlp_samples};

        let base_attrs = |extra: &[(&'static str, &str)]| -> Vec<(&'static str, String)> {
            let mut attrs = Vec::with_capacity(2 + extra.len());
            attrs.push(("node", node_id.to_owned()));
            attrs.push(("pool", pool.to_owned()));
            for (k, v) in extra {
                attrs.push((*k, (*v).to_owned()));
            }
            attrs
        };

        let build_snap = node_build_observability_snapshot();
        let mut samples = vec![
            OtlpMetricSample::counter(
                "mabox_node_polls_total",
                "1",
                self.polls_total.load(Ordering::Relaxed),
                base_attrs(&[]),
            ),
            OtlpMetricSample::counter(
                "mabox_node_commands_total",
                "1",
                self.commands_total.load(Ordering::Relaxed),
                base_attrs(&[]),
            ),
            OtlpMetricSample::gauge(
                "mabox_node_active_sandboxes",
                "1",
                self.active_sandboxes.load(Ordering::Relaxed),
                base_attrs(&[]),
            ),
            OtlpMetricSample::gauge(
                "mabox_node_host_memory_used_percent",
                "1",
                self.host_memory_used_pct.load(Ordering::Relaxed),
                base_attrs(&[]),
            ),
            OtlpMetricSample::counter(
                "mabox_node_template_cache_lookups_total",
                "1",
                build_snap.cache_oci_base_hits_total,
                base_attrs(&[("tier", "oci_base"), ("result", "hit")]),
            ),
            OtlpMetricSample::counter(
                "mabox_node_template_cache_lookups_total",
                "1",
                build_snap.cache_oci_base_misses_total,
                base_attrs(&[("tier", "oci_base"), ("result", "miss")]),
            ),
            OtlpMetricSample::counter(
                "mabox_node_template_cache_lookups_total",
                "1",
                build_snap.cache_step_prefix_hits_total,
                base_attrs(&[("tier", "step"), ("result", "hit")]),
            ),
            OtlpMetricSample::counter(
                "mabox_node_template_cache_lookups_total",
                "1",
                build_snap.cache_step_prefix_misses_total,
                base_attrs(&[("tier", "step"), ("result", "miss")]),
            ),
            OtlpMetricSample::counter(
                "mabox_node_template_cache_lookups_total",
                "1",
                build_snap.cache_full_build_hits_total,
                base_attrs(&[("tier", "full"), ("result", "hit")]),
            ),
            OtlpMetricSample::counter(
                "mabox_node_template_cache_lookups_total",
                "1",
                build_snap.cache_full_build_misses_total,
                base_attrs(&[("tier", "full"), ("result", "miss")]),
            ),
            OtlpMetricSample::counter(
                "mabox_node_template_cache_ghost_hits_total",
                "1",
                build_snap.cache_ghost_hits_total,
                base_attrs(&[]),
            ),
            OtlpMetricSample::counter(
                "mabox_node_template_cache_evictions_total",
                "1",
                build_snap.cache_evictions_total,
                base_attrs(&[]),
            ),
            OtlpMetricSample::counter(
                "mabox_node_buildkit_opaque_ingests_total",
                "1",
                build_snap.buildkit_opaque_ingests_ok_total,
                base_attrs(&[("result", "ok")]),
            ),
            OtlpMetricSample::counter(
                "mabox_node_buildkit_opaque_ingests_total",
                "1",
                build_snap.buildkit_opaque_ingests_rejected_total,
                base_attrs(&[("result", "rejected")]),
            ),
            OtlpMetricSample::counter(
                "mabox_node_buildkit_ingest_bytes_total",
                "By",
                build_snap.buildkit_ingest_bytes_total,
                base_attrs(&[]),
            ),
        ];

        let proc_survival = mabox_control::observability::sample_process_survival_metrics();
        let host_disk_free = self.current_host_disk_free_bytes();
        let (tap_in_use, tap_ready, tap_cooling, tap_created, tap_recycled, tap_destroyed) =
            self.current_tap_pool_snapshot();
        samples.extend([
            OtlpMetricSample::gauge(
                "process_resident_memory_bytes",
                "By",
                proc_survival.resident_memory_bytes,
                base_attrs(&[]),
            ),
            OtlpMetricSample::gauge(
                "process_open_fds",
                "1",
                proc_survival.open_fds,
                base_attrs(&[]),
            ),
            OtlpMetricSample::gauge(
                "mabox_node_host_disk_free_bytes",
                "By",
                host_disk_free,
                base_attrs(&[]),
            ),
            OtlpMetricSample::gauge(
                "mabox_node_tap_pool_in_use",
                "1",
                tap_in_use,
                base_attrs(&[]),
            ),
            OtlpMetricSample::gauge("mabox_node_tap_pool_ready", "1", tap_ready, base_attrs(&[])),
            OtlpMetricSample::gauge(
                "mabox_node_tap_pool_cooling_down",
                "1",
                tap_cooling,
                base_attrs(&[]),
            ),
            OtlpMetricSample::counter(
                "mabox_node_tap_pool_created_total",
                "1",
                tap_created,
                base_attrs(&[]),
            ),
            OtlpMetricSample::counter(
                "mabox_node_tap_pool_recycled_total",
                "1",
                tap_recycled,
                base_attrs(&[]),
            ),
            OtlpMetricSample::counter(
                "mabox_node_tap_pool_destroyed_total",
                "1",
                tap_destroyed,
                base_attrs(&[]),
            ),
        ]);

        for mut storage_sample in current_storage_otlp_samples() {
            storage_sample.attributes.push(("node", node_id.to_owned()));
            storage_sample.attributes.push(("pool", pool.to_owned()));
            samples.push(storage_sample);
        }
        samples
    }

    /// Appends one OTLP JSONL snapshot into `spool` (rotating to a sealed local
    /// segment when `max_segment_bytes` is reached for native [`mabox_storage::ObjectStore`]
    /// collection).
    ///
    /// # Errors
    ///
    /// Returns [`mabox_storage::StorageError`] if local spool write fails.
    pub fn flush_to_otlp_spool(
        &self,
        spool: &mabox_storage::telemetry_spool::OtlpDiskSpool,
        node_id: &str,
        pool: &str,
    ) -> Result<Option<std::path::PathBuf>, mabox_storage::StorageError> {
        let samples = self.otlp_metric_samples(node_id, pool);
        spool.append_metrics_snapshot(&samples)
    }
}

fn probe_host_disk_free_bytes(path: &std::path::Path) -> Option<u64> {
    #[cfg(unix)]
    {
        fn into_u64<T: TryInto<u64>>(v: T) -> u64 {
            v.try_into().unwrap_or(0)
        }

        let mut probe = path;
        while !probe.exists() {
            match probe.parent() {
                Some(parent) if !parent.as_os_str().is_empty() => probe = parent,
                _ => {
                    probe = std::path::Path::new(".");
                    break;
                }
            }
        }
        let stat = nix::sys::statvfs::statvfs(probe).ok()?;
        Some(into_u64(stat.blocks_available()).saturating_mul(into_u64(stat.fragment_size())))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// Handle to a running background worker `/metrics` & `/healthz` HTTP server.
pub struct NodeMetricsServerHandle {
    local_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl NodeMetricsServerHandle {
    /// Returns the bound listening address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Stops accepting connections and joins the listener thread so the bound
    /// TCP socket is released immediately (critical for Track A `SIGUSR2` handover).
    pub fn shutdown(&mut self) {
        if !self.stop.swap(true, Ordering::SeqCst) {
            let wake_addr = if self.local_addr.ip().is_unspecified() {
                SocketAddr::from(([127, 0, 0, 1], self.local_addr.port()))
            } else {
                self.local_addr
            };
            let _ = TcpStream::connect_timeout(&wake_addr, Duration::from_millis(200));
        }
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for NodeMetricsServerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Starts a lightweight background HTTP server exposing `GET /metrics` (Prometheus 0.0.4)
/// and `GET /healthz` for `mabox-node-agent` (`MABOX_NODE_METRICS_ADDR`).
///
/// # Errors
///
/// Returns an I/O error if binding `addr` fails.
pub fn start_node_metrics_server(
    addr: SocketAddr,
    node_id: String,
    pool: String,
    metrics: Arc<NodeMetrics>,
) -> io::Result<NodeMetricsServerHandle> {
    let listener = TcpListener::bind(addr)?;
    let local_addr = listener.local_addr()?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);

    let join = thread::Builder::new()
        .name("mabox-node-metrics".to_owned())
        .spawn(move || {
            for incoming in listener.incoming() {
                if stop_flag.load(Ordering::Acquire) {
                    break;
                }
                let Ok(mut stream) = incoming else {
                    continue;
                };
                if stop_flag.load(Ordering::Acquire) {
                    break;
                }
                handle_metrics_connection(&mut stream, &node_id, &pool, &metrics);
            }
        })?;

    Ok(NodeMetricsServerHandle {
        local_addr,
        stop,
        join: Some(join),
    })
}

fn handle_metrics_connection(
    stream: &mut TcpStream,
    node_id: &str,
    pool: &str,
    metrics: &NodeMetrics,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let mut buf = [0_u8; 2048];
    let Ok(n) = stream.read(&mut buf) else {
        return;
    };
    if n == 0 {
        return;
    }
    let req_line = String::from_utf8_lossy(&buf[..n]);
    let first_line = req_line.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("/").split('?').next().unwrap_or("/");

    let (status, content_type, body) = if method == "GET" && path == "/metrics" {
        (
            "200 OK",
            PROMETHEUS_CONTENT_TYPE,
            metrics.render_prometheus(node_id, pool),
        )
    } else if method == "GET" && matches!(path, "/healthz" | "/readyz") {
        let json = serde_json::json!({
            "status": "ok",
            "node_id": node_id,
            "pool": pool,
            "active_sandboxes": metrics.active_sandboxes.load(Ordering::Relaxed),
        });
        ("200 OK", "application/json", json.to_string())
    } else {
        (
            "404 Not Found",
            "text/plain; charset=utf-8",
            "not found\n".to_owned(),
        )
    };

    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::sync::Arc;
    use std::time::Duration;

    use super::{NodeMetrics, start_node_metrics_server};

    #[test]
    #[allow(clippy::too_many_lines)]
    fn node_metrics_server_serves_prometheus_and_healthz() {
        let metrics = Arc::new(NodeMetrics::new());
        metrics.inc_poll();
        metrics.record_command(true);
        metrics.record_exec(true, Duration::from_millis(12));
        metrics.record_reattach(2, 1);
        metrics.set_active_sandboxes(4);
        metrics.set_host_memory_used_pct(55);
        let gib = 1024_u64 * 1024 * 1024;
        metrics.set_zram_telemetry(
            Some(&crate::HostMemoryInfo {
                total_mib: 16_384,
                available_mib: 8_192,
                zram: Some(crate::HostZramStatus {
                    active_devices: 1,
                    comp_algorithm: Some("zstd".to_owned()),
                    total_disksize_bytes: 16 * gib,
                    orig_data_bytes: 3 * gib,
                    compr_data_bytes: gib,
                    mem_used_total_bytes: gib,
                    headroom_bytes: 13 * gib,
                    compression_ratio_milli: 3000,
                    swap_faults_total: 128,
                }),
            }),
            crate::HostPreset::AgentDensity,
        );
        metrics.inc_zram_idle_reclaims(3);

        let handle = start_node_metrics_server(
            "127.0.0.1:0".parse().expect("addr"),
            "kvm-1".to_owned(),
            "us-west".to_owned(),
            Arc::clone(&metrics),
        )
        .expect("start node metrics server");

        let mut sock = TcpStream::connect(handle.local_addr()).expect("connect metrics");
        sock.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .expect("write");
        let mut raw = String::new();
        sock.read_to_string(&mut raw).expect("read");
        assert!(raw.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(raw.contains("Content-Type: text/plain; version=0.0.4; charset=utf-8"));
        assert!(raw.contains("mabox_node_polls_total{node=\"kvm-1\",pool=\"us-west\"} 1"));
        assert!(raw.contains("mabox_node_commands_total{node=\"kvm-1\",pool=\"us-west\"} 1"));
        assert!(raw.contains("mabox_node_execs_total{node=\"kvm-1\",pool=\"us-west\"} 1"));
        assert!(
            raw.contains(
                "mabox_node_reattached_sandboxes_total{node=\"kvm-1\",pool=\"us-west\"} 2"
            )
        );
        assert!(raw.contains("mabox_node_active_sandboxes{node=\"kvm-1\",pool=\"us-west\"} 4"));
        assert!(raw.contains(
            "mabox_node_zram_orig_data_bytes{node=\"kvm-1\",pool=\"us-west\"} 3221225472"
        ));
        assert!(raw.contains(
            "mabox_node_zram_compr_data_bytes{node=\"kvm-1\",pool=\"us-west\"} 1073741824"
        ));
        assert!(
            raw.contains(
                "mabox_node_zram_compression_ratio{node=\"kvm-1\",pool=\"us-west\"} 3.000"
            )
        );
        assert!(
            raw.contains("mabox_node_zram_swap_faults_total{node=\"kvm-1\",pool=\"us-west\"} 128")
        );
        assert!(raw.contains(
            "mabox_node_zram_effective_density_headroom_bytes{node=\"kvm-1\",pool=\"us-west\",preset=\"agent-density\"}"
        ));
        assert!(raw.contains(
            "mabox_node_zram_effective_density_headroom_ratio{node=\"kvm-1\",pool=\"us-west\",preset=\"agent-density\"}"
        ));
        assert!(
            raw.contains("mabox_node_zram_idle_reclaims_total{node=\"kvm-1\",pool=\"us-west\"} 3")
        );
        assert!(raw.contains("mabox_node_template_cache_lookups_total{node=\"kvm-1\",pool=\"us-west\",tier=\"oci_base\",result=\"hit\"}"));
        assert!(raw.contains(
            "mabox_node_template_cache_ghost_hits_total{node=\"kvm-1\",pool=\"us-west\"}"
        ));
        assert!(raw.contains("mabox_node_buildkit_opaque_ingests_total{node=\"kvm-1\",pool=\"us-west\",result=\"ok\"}"));
        assert!(raw.contains("mabox_storage_flat_view_derivations_total{node=\"kvm-1\",pool=\"us-west\",mode=\"delta\"}"));
        assert!(raw.contains(
            "mabox_storage_gc_blobs_total{node=\"kvm-1\",pool=\"us-west\",action=\"deleted\"}"
        ));
        assert!(raw.contains(
            "mabox_storage_overlaybd_range_fetches_total{node=\"kvm-1\",pool=\"us-west\"}"
        ));

        // Verify GDSF cost-aware eviction retains expensive compact entry over cheap bulky entry
        // and records premature-eviction ghost hits.
        let mut cache = crate::template_builder::TemplateBuildCacheIndex::default();
        let expensive = crate::template_builder::CachedStepCheckpointEntry {
            tenant: "acme".to_owned(),
            source_sandbox: "sb-1".to_owned(),
            checkpoint_id: "step-pip".to_owned(),
            base_rootfs_digest: "1".repeat(64),
            oci_metadata: mabox_control::TemplateOciMetadata::default(),
            last_used_unix_ms: 100, // older timestamp!
        };
        let cheap = crate::template_builder::CachedStepCheckpointEntry {
            tenant: "acme".to_owned(),
            source_sandbox: "sb-2".to_owned(),
            checkpoint_id: "step-empty".to_owned(),
            base_rootfs_digest: "2".repeat(64),
            oci_metadata: mabox_control::TemplateOciMetadata::default(),
            last_used_unix_ms: 999, // much newer timestamp!
        };
        cache.put_step_checkpoint_with_cost(
            "k-expensive".to_owned(),
            expensive,
            90_000,
            20 * 1024 * 1024,
        );
        cache.put_step_checkpoint_with_cost("k-cheap".to_owned(), cheap, 20, 256 * 1024 * 1024);
        let mut map = std::mem::take(&mut cache.step_checkpoints);
        cache.prune_gdsf(&mut map, 1, |e| e.last_used_unix_ms);
        cache.step_checkpoints = map;
        assert!(
            cache.step_checkpoints.contains_key("k-expensive"),
            "GDSF must retain expensive compact step over newer cheap bulky step"
        );
        assert!(!cache.step_checkpoints.contains_key("k-cheap"));
        assert!(cache.ghost_evictions.contains(&"k-cheap".to_owned()));

        let ghost_before = super::node_build_observability_snapshot().cache_ghost_hits_total;
        let tmp_cas = mabox_storage::LayerStore::new(
            std::env::temp_dir().join(format!("mabox-gdsf-ghost-{}", std::process::id())),
        );
        let _ = cache.lookup_verified_base(&tmp_cas, "k-cheap", 1_000);
        let ghost_after = super::node_build_observability_snapshot().cache_ghost_hits_total;
        assert!(
            ghost_after > ghost_before,
            "looking up recently evicted key must increment ghost-hit thrash counter"
        );

        // Verify mabox-native OTLP JSONL local disk spool export captures node + GC/storage metrics.
        let spool_dir =
            std::env::temp_dir().join(format!("mabox-node-otlp-spool-{}", std::process::id()));
        let spool = mabox_storage::telemetry_spool::OtlpDiskSpool::open(
            mabox_storage::telemetry_spool::OtlpDiskSpoolConfig::new(
                &spool_dir,
                "mabox-node",
                "kvm-1",
            ),
        )
        .expect("open node OTLP spool");
        let _ = metrics
            .flush_to_otlp_spool(&spool, "kvm-1", "us-west")
            .expect("flush OTLP snapshot");
        let sealed = spool
            .seal_active()
            .expect("seal active")
            .expect("sealed file");
        let otlp_line = std::fs::read_to_string(&sealed).expect("read OTLP JSONL");
        assert!(otlp_line.contains("\"resourceMetrics\""));
        assert!(otlp_line.contains("mabox_node_template_cache_ghost_hits_total"));
        assert!(otlp_line.contains("mabox_storage_flat_view_derivations_total"));
        let _ = std::fs::remove_dir_all(&spool_dir);

        let mut health_sock = TcpStream::connect(handle.local_addr()).expect("connect healthz");
        health_sock
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .expect("write healthz");
        let mut health_raw = String::new();
        health_sock
            .read_to_string(&mut health_raw)
            .expect("read healthz");
        assert!(health_raw.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(health_raw.contains("\"active_sandboxes\":4"));
    }

    #[test]
    fn issue_224_node_survival_disk_and_tap_pool_metrics_in_prometheus_and_otlp() {
        let metrics = NodeMetrics::new();
        metrics.set_host_disk_probe_path(std::env::temp_dir());
        metrics.update_tap_pool_stats(&crate::TapSlotPoolStats {
            new_ready: 4,
            reused_ready: 2,
            cooling_down: 1,
            in_use: 3,
            total_created: 10,
            total_acquired_from_new: 6,
            total_acquired_from_reused: 4,
            total_acquired_on_demand: 0,
            total_recycled: 5,
            total_destroyed: 2,
            conntrack_flushes: 5,
            firewall_mutations: 8,
            egress_fences: 0,
        });

        let prom = metrics.render_prometheus("node-soak", "us-west");
        assert!(prom.contains("process_resident_memory_bytes "));
        assert!(prom.contains("process_open_fds "));
        assert!(
            prom.contains("mabox_node_host_disk_free_bytes{node=\"node-soak\",pool=\"us-west\"}")
        );
        assert!(prom.contains("mabox_node_tap_pool_in_use{node=\"node-soak\",pool=\"us-west\"} 3"));
        assert!(prom.contains("mabox_node_tap_pool_ready{node=\"node-soak\",pool=\"us-west\"} 6"));
        assert!(
            prom.contains(
                "mabox_node_tap_pool_cooling_down{node=\"node-soak\",pool=\"us-west\"} 1"
            )
        );
        assert!(
            prom.contains(
                "mabox_node_tap_pool_created_total{node=\"node-soak\",pool=\"us-west\"} 10"
            )
        );
        assert!(
            prom.contains(
                "mabox_node_tap_pool_recycled_total{node=\"node-soak\",pool=\"us-west\"} 5"
            )
        );
        assert!(prom.contains(
            "mabox_node_tap_pool_destroyed_total{node=\"node-soak\",pool=\"us-west\"} 2"
        ));

        let samples = metrics.otlp_metric_samples("node-soak", "us-west");
        let find_val = |name: &str| samples.iter().find(|s| s.name == name).map(|s| s.value);
        assert!(find_val("process_resident_memory_bytes").is_some());
        assert!(find_val("process_open_fds").is_some());
        #[cfg(unix)]
        assert!(
            find_val("mabox_node_host_disk_free_bytes").unwrap_or(0) > 0,
            "unix statvfs probe on temp_dir must report >0 free bytes"
        );
        assert_eq!(find_val("mabox_node_tap_pool_in_use"), Some(3));
        assert_eq!(find_val("mabox_node_tap_pool_ready"), Some(6));
        assert_eq!(find_val("mabox_node_tap_pool_cooling_down"), Some(1));
        assert_eq!(find_val("mabox_node_tap_pool_created_total"), Some(10));
        assert_eq!(find_val("mabox_node_tap_pool_recycled_total"), Some(5));
        assert_eq!(find_val("mabox_node_tap_pool_destroyed_total"), Some(2));
    }
}
