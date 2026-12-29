//! Engine-agnostic runtime optimization platform (`engine_kit`).
//!
//! Previously, production optimizations such as pre-allocated network slot
//! pools, single-table host `nftables`, SMT/NUMA CPU pinning, `cgroup v2`
//! soft overcommit, non-blocking local-first CAS writeback with WAL, and
//! Track A 0 ms hot-upgrade reattach lived only inside the Firecracker backend.
//!
//! `engine_kit` extracts every non-KVM optimization into composable primitives
//! unified behind [`EnginePlatform`]:
//! - [`net_pool::VethSlotPool`]: O(1) pre-warmed `(netns, veth)` slot pool +
//!   single-table host `nftables` with unconditional cloud IMDS drop.
//! - [`reattach::DetachedSandboxLedger`]: atomic per-sandbox Track A reattach
//!   ledger for 0 ms interruption `mabox-node-agent` hot reloads.
//! - [`resources::EngineCpuPinPool`] & [`resources::EngineHostPresetConfig`]:
//!   SMT/NUMA physical core pinning, `cgroup v2` `memory.high` /
//!   `memory.reclaim`, and zero-config semantic host presets.
//! - [`async_cas::AsyncCasWriteback`]: <10 ms local-first CAS commits with
//!   crash-safe WAL and bounded background remote upload for checkpoints and
//!   portable disk snapshots.
//! - [`oci_rootfs`]: unified `overlayfs` `CoW` layering, lazy `mabox-vfs` OCI
//!   `lowerdir` integration, `PT_INTERP`-safe static `mabox-pause` discovery,
//!   and portable `upperdir` disk-only snapshots.
//!
//! ## Adding a New Sandbox Engine
//! Any new runtime backend (e.g. `kata`, `youki`, `libkrun`) embeds a single
//! [`EnginePlatform`] initialized via [`EnginePlatform::new`], and immediately
//! inherits all five optimization pillars without re-implementing networking,
//! firewalls, CPU pinning, async storage writeback, or hot-upgrade reattach.

pub mod async_cas;
pub mod cuda_checkpoint;
pub mod erofs_fscache;
pub mod gpu_backfill;
pub mod net_pool;
pub mod oci_rootfs;
pub mod reattach;
pub mod resources;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use mabox_control::NetworkPolicy;
use mabox_storage::{Digest, LayerStore};

pub use async_cas::{AsyncCasStats, AsyncCasWriteback, PendingEngineUpload};
pub use cuda_checkpoint::{
    CudaCheckpointCliMode, CudaCheckpointError, CudaCheckpointRunner, CudaProcessState,
    NvidiaGpuProbeInfo, NvidiaSmiProbe, cuda_checkpoint_cli_mode_for_driver,
    discover_cuda_checkpoint_bin, parse_cuda_checkpoint_cli_mode_from_help,
    parse_cuda_checkpoint_state, parse_nvidia_smi_live_sample, parse_nvidia_smi_query_output,
    probe_host_nvidia_gpu_capabilities, probe_nvidia_gpu_capabilities_with,
    probe_nvml_live_sample_with,
};
pub(crate) use erofs_fscache::extract_erofs_to_dir;
pub use erofs_fscache::{
    CACHEFILES_IOC_READ_COMPLETE, CACHEFILES_MSG_HEADER_BYTES, CACHEFILES_OP_CLOSE,
    CACHEFILES_OP_OPEN, CACHEFILES_OP_READ, CachefilesCodecError, CachefilesDaemonStats,
    CachefilesDemandDaemon, CachefilesRequest, CachefilesTransport, CrunRootfsStorageMode,
    DEFAULT_EROFS_LAZY_METADATA_PREFETCH_BYTES, ErofsBackingSource, ErofsFscacheCapabilities,
    ErofsFscacheReadiness, ErofsMountMode, InMemoryCachefilesTransport, MAX_CACHEFILES_MSG_BYTES,
    MIN_EROFS_FSCACHE_KERNEL, MIN_EROFS_LOOPBACK_KERNEL, SharedErofsLease, SharedErofsMountManager,
    SharedErofsMountStats, decode_cachefiles_msg, encode_cachefiles_msg,
    evaluate_erofs_fscache_probe, format_cachefiles_bind_commands, format_cachefiles_copen_reply,
    format_cachefiles_cread_reply, parse_linux_kernel_major_minor, probe_erofs_fscache,
    resolve_cas_erofs_backing, resolve_complete_cas_erofs_backing,
};
pub use gpu_backfill::{
    CudaCheckpointBackfillHook, GPU_GAP_SIGNAL_FILE_ENV, GpuBackfillActionHook,
    GpuBackfillController,
};
pub use net_pool::{
    DEFAULT_CONTAINER_DNS_SERVERS, DockerForwardPosture, DockerUserReconcileAction,
    EGRESS_FENCED_MARKER_FILENAME, TransparentEgressPorts, VethPoolBackend, VethPoolConfig,
    VethSlotAttachment, VethSlotPool, VethSlotPoolStats, can_enforce_veth_policy_via_ebpf_only,
    docker_user_auto_bypass_enabled, docker_user_comment_tag, extract_private_ipv4_dns_servers,
    parse_dns_servers_override, parse_docker_user_rule_handles, parse_ip_filter_forward_posture,
    parse_orphan_veth_slot_ids, parse_usable_container_dns_servers, plan_docker_user_reconcile,
    probe_docker_forward_posture_with_bin, render_docker_user_cleanup_rules,
    render_docker_user_passthrough_rules, render_slot_nftables_rules_with_dns,
    resolve_container_dns_servers_from_sources, resolve_host_container_dns_servers,
    should_cleanup_docker_user_on_shutdown,
};
pub(crate) use oci_rootfs::ChunkedTarWriter;
pub use oci_rootfs::{
    UpperdirSnapshotManifest, attach_erofs_fscache_lowerdir, attach_lazy_oci_vfs_lowerdir,
    clone_tree_cow, copy_tree_cow_with_hides, discover_static_pause_bin,
    is_dynamically_linked_linux_elf, materialize_overlay_or_cow, restore_overlay_upperdir,
    snapshot_overlay_upperdir, snapshot_overlay_upperdir_with_metadata, unmount_overlay_if_mounted,
};
pub use reattach::{DetachedSandboxLedger, DetachedSandboxRecord, ReattachScanResult};
pub use resources::{
    DEFAULT_IDLE_RECLAIM_COOLDOWN_MS, DEFAULT_IDLE_RECLAIM_MAX_TOTAL_PCT,
    DEFAULT_IDLE_RECLAIM_MIN_STEP_BYTES, DEFAULT_IDLE_RECLAIM_STEP_PCT,
    DEFAULT_IDLE_RECLAIM_THRESHOLD_MS, DEFAULT_ZRAM_MAX_SANDBOX_POOL_SHARE_PCT, EngineCpuPinPool,
    EngineHostPresetConfig, FIRECRACKER_CGROUP_VMM_OVERHEAD_BYTES, FirecrackerCgroupV2Limits,
    HostSurplusController, IdleReclaimEffect, IdleReclaimEvent, IdleReclaimFsm, IdleReclaimPhase,
    IdleReclaimPolicy, IdleReclaimState, IdleReclaimTriggerReason, KsmGuardrailDecision,
    KsmGuardrailMode, KsmGuardrailReport, KsmHostState, KsmSecurityError, PinnedEngineCpus,
    ZramMmStat, apply_cgroup_v2_memory_high, apply_cgroup_v2_memory_max,
    apply_cgroup_v2_memory_swap_max, apply_reserved_slice_cgroup_v2,
    attach_pid_to_sandbox_cgroup_v2, attach_pid_to_surplus_cgroup_v2, compute_cgroup_memory_high,
    compute_cgroup_memory_swap_max, compute_sandbox_swap_max_bytes, enforce_host_ksm_guardrail,
    enforce_host_ksm_guardrail_at, evaluate_ksm_guardrail, parse_block_stat_read_ios,
    parse_capacity_gpus, parse_ksm_run_value, parse_non_empty_env_path,
    parse_proc_swaps_zram_devices, parse_proc_vmstat_pswpin, parse_zram_comp_algorithm,
    parse_zram_mm_stat, probe_host_ksm_state, probe_host_zram, probe_host_zram_from_roots,
    probe_ksm_state_at, read_cgroup_v2_cpu_usage_usec, read_cgroup_v2_frozen,
    remove_sandbox_cgroup_v2, resolve_host_surplus_controller_for_topology,
    resolve_host_surplus_controller_from_env, resolve_host_surplus_controller_from_values,
    sanitize_cgroup_leaf_name, set_cgroup_v2_frozen, trigger_cgroup_v2_memory_reclaim,
};

use crate::{HostPreset, RuntimeBackendKind};

/// Construction configuration for [`EnginePlatform`].
#[derive(Clone, Debug)]
pub struct EnginePlatformConfig {
    /// Short engine identifier (`"crun"`, `"gvisor"`, `"isolate"`, `"kata"`, ...).
    pub engine_tag: String,
    /// Runtime backend kind used to resolve semantic [`EngineHostPresetConfig`] defaults.
    pub backend_kind: RuntimeBackendKind,
    /// Per-engine working directory (`<work_dir>/reattach`, `<work_dir>/bundles`, etc.).
    pub work_dir: PathBuf,
    /// Shared node-local (+ optional remote) CAS store.
    pub storage: LayerStore,
    /// Optional pre-warmed `netns` + `veth` + single-table `nftables` pool config.
    /// `None` for engines that do not allocate per-sandbox `veth` namespaces
    /// (such as host-network or L0 process `Isolate`).
    pub net_pool: Option<VethPoolConfig>,
    /// Semantic host preset (`Balanced`, `AgentDensity`, `CiDedicated`).
    pub host_preset: HostPreset,
    /// Optional override for physical core pinning (`None` inherits `host_preset`).
    pub pin_physical_cores: Option<bool>,
    /// Optional override for `cgroup v2` soft memory high-watermark percentage
    /// (`None` inherits `host_preset`).
    pub cgroup_memory_high_pct: Option<u8>,
    /// Optional override for `cgroup v2` `memory.swap.max` percentage of a
    /// sandbox's memory limit when host `zram` is active (`None` inherits `host_preset`).
    pub cgroup_memory_swap_max_pct: Option<u8>,
    /// Optional host `zram` pool capacity override in bytes (`None` auto-probes
    /// `/proc/swaps` + `/sys/block/zram*` on Linux).
    pub zram_pool_disksize_bytes: Option<u64>,
}

impl EnginePlatformConfig {
    /// Builds a minimal configuration with zero-config semantic defaults for
    /// `backend_kind` and `host_preset`.
    #[must_use]
    pub fn new(
        engine_tag: impl Into<String>,
        backend_kind: RuntimeBackendKind,
        work_dir: impl Into<PathBuf>,
        storage: LayerStore,
    ) -> Self {
        Self {
            engine_tag: engine_tag.into(),
            backend_kind,
            work_dir: work_dir.into(),
            storage,
            net_pool: None,
            host_preset: HostPreset::Balanced,
            pin_physical_cores: None,
            cgroup_memory_high_pct: None,
            cgroup_memory_swap_max_pct: None,
            zram_pool_disksize_bytes: None,
        }
    }
}

/// Composable engine platform bundling all five Firecracker-grade node
/// optimizations for any sandbox runtime backend.
#[derive(Debug)]
pub struct EnginePlatform {
    engine_tag: String,
    work_dir: PathBuf,
    storage: LayerStore,
    net_pool: Option<Arc<VethSlotPool>>,
    reattach_ledger: DetachedSandboxLedger,
    async_cas: AsyncCasWriteback,
    cpu_pins: Option<EngineCpuPinPool>,
    preset: EngineHostPresetConfig,
    zram_pool_disksize_bytes: u64,
    explicit_swap_max_override: bool,
}

impl EnginePlatform {
    /// Initializes an [`EnginePlatform`] from `config`, starting the background
    /// network pre-warmer (if configured) and replaying any crash-surviving
    /// async CAS WAL entries.
    #[must_use]
    pub fn new(config: EnginePlatformConfig) -> Self {
        let mut preset = EngineHostPresetConfig::resolve(config.backend_kind, config.host_preset);
        if let Some(pin) = config.pin_physical_cores {
            preset.pin_physical_cores = pin;
        }
        if let Some(pct) = config.cgroup_memory_high_pct {
            preset.cgroup_memory_high_pct = if pct == 0 { 0 } else { pct.clamp(10, 99) };
        }
        let explicit_swap_max_override = config.cgroup_memory_swap_max_pct.is_some();
        if let Some(pct) = config.cgroup_memory_swap_max_pct {
            preset.cgroup_memory_swap_max_pct = pct.min(100);
        }
        let zram_pool_disksize_bytes = config
            .zram_pool_disksize_bytes
            .unwrap_or_else(|| probe_host_zram().map_or(0, |z| z.total_disksize_bytes));

        let net_pool = config.net_pool.map(VethSlotPool::shared_or_new);
        let reattach_ledger = DetachedSandboxLedger::new(&config.work_dir);
        let async_cas = AsyncCasWriteback::new(config.storage.clone());
        let cpu_pins = preset
            .pin_physical_cores
            .then(EngineCpuPinPool::detect_host);

        Self {
            engine_tag: config.engine_tag,
            work_dir: config.work_dir,
            storage: config.storage,
            net_pool,
            reattach_ledger,
            async_cas,
            cpu_pins,
            preset,
            zram_pool_disksize_bytes,
            explicit_swap_max_override,
        }
    }

    /// Returns this engine's short identifier (`"crun"`, `"gvisor"`, etc.).
    #[must_use]
    pub fn engine_tag(&self) -> &str {
        &self.engine_tag
    }

    /// Returns the engine working directory.
    #[must_use]
    pub fn work_dir(&self) -> &Path {
        &self.work_dir
    }

    /// Returns the underlying [`LayerStore`].
    #[must_use]
    pub fn storage(&self) -> &LayerStore {
        &self.storage
    }

    /// Returns the resolved semantic host preset parameters.
    #[must_use]
    pub const fn preset(&self) -> EngineHostPresetConfig {
        self.preset
    }

    /// Returns the optional pre-warmed [`VethSlotPool`].
    #[must_use]
    pub fn net_pool(&self) -> Option<&Arc<VethSlotPool>> {
        self.net_pool.as_ref()
    }

    /// Returns the Track A [`DetachedSandboxLedger`].
    #[must_use]
    pub fn reattach_ledger(&self) -> &DetachedSandboxLedger {
        &self.reattach_ledger
    }

    /// Returns the asynchronous local-first CAS writeback coordinator.
    #[must_use]
    pub fn async_cas(&self) -> &AsyncCasWriteback {
        &self.async_cas
    }

    /// Returns the optional SMT/NUMA physical core pinning pool.
    #[must_use]
    pub fn cpu_pins(&self) -> Option<&EngineCpuPinPool> {
        self.cpu_pins.as_ref()
    }

    /// Acquires a pre-warmed (or freshly provisioned) `(netns, veth)` slot with
    /// single-table `nftables` firewall rules applied.
    ///
    /// # Errors
    ///
    /// Returns an error string when networking pool is not configured or slot
    /// provisioning fails.
    pub fn acquire_network(
        &self,
        policy: &NetworkPolicy,
        proxy_port: Option<u16>,
        bundle_dir: &Path,
    ) -> Result<VethSlotAttachment, String> {
        self.acquire_network_with_transparent(policy, proxy_port, None, bundle_dir)
    }

    /// Acquires a pre-warmed (or freshly provisioned) `(netns, veth)` slot with
    /// optional transparent L7 DNS/HTTP/TLS `nftables` DNAT rules (Issue #286).
    ///
    /// # Errors
    ///
    /// Returns an error string when networking pool is not configured or slot
    /// provisioning fails.
    pub fn acquire_network_with_transparent(
        &self,
        policy: &NetworkPolicy,
        proxy_port: Option<u16>,
        transparent_egress: Option<TransparentEgressPorts>,
        bundle_dir: &Path,
    ) -> Result<VethSlotAttachment, String> {
        self.acquire_network_with_transparent_and_dns(
            policy,
            proxy_port,
            transparent_egress,
            &[],
            bundle_dir,
        )
    }

    /// Acquires a pre-warmed (or freshly provisioned) `(netns, veth)` slot with
    /// optional transparent L7 DNS/HTTP/TLS `nftables` rules (`Issue #286`) and
    /// inherited private/VPC IPv4 DNS port-53 allow rules (`Issue #304`).
    ///
    /// # Errors
    ///
    /// Returns an error string when networking pool is not configured or slot
    /// provisioning fails.
    pub fn acquire_network_with_transparent_and_dns(
        &self,
        policy: &NetworkPolicy,
        proxy_port: Option<u16>,
        transparent_egress: Option<TransparentEgressPorts>,
        direct_dns_servers: &[std::net::Ipv4Addr],
        bundle_dir: &Path,
    ) -> Result<VethSlotAttachment, String> {
        let pool = self.net_pool.as_ref().ok_or_else(|| {
            format!(
                "engine {:?} has no configured VethSlotPool",
                self.engine_tag
            )
        })?;
        pool.acquire_with_transparent_and_dns(
            policy,
            proxy_port,
            transparent_egress,
            direct_dns_servers,
            bundle_dir,
        )
    }

    /// Resets and asynchronously recycles a slot back into the warm pool.
    pub fn release_network(&self, attachment: &VethSlotAttachment) {
        if let Some(pool) = &self.net_pool {
            pool.release(attachment);
        }
    }

    /// Immediately fences a sandbox's L2/L3 `veth` egress channel (brings
    /// `<host_veth>` `DOWN`, flushes slot `conntrack`, writes `egress-fenced`
    /// marker — PR #68).
    ///
    /// # Errors
    ///
    /// Returns an error string if the underlying interface state transition fails.
    pub fn fence_network(
        &self,
        attachment: &VethSlotAttachment,
        bundle_dir: &Path,
    ) -> Result<(), String> {
        if let Some(pool) = &self.net_pool {
            pool.fence_slot(attachment, bundle_dir)?;
        }
        Ok(())
    }

    /// Lifts a previous [`Self::fence_network`] on live same-node `resume`.
    ///
    /// # Errors
    ///
    /// Returns an error string if restoring the host interface fails.
    pub fn unfence_network(
        &self,
        attachment: &VethSlotAttachment,
        bundle_dir: &Path,
    ) -> Result<(), String> {
        if let Some(pool) = &self.net_pool {
            pool.unfence_slot(attachment, bundle_dir)?;
        }
        Ok(())
    }

    /// Marks an existing slot index as in-use during Track A hot-upgrade
    /// reattach so future launches never collide with live containers.
    pub fn reserve_reattached_slot(&self, slot: u32) {
        if let Some(pool) = &self.net_pool {
            pool.reserve_slot(slot);
        }
    }

    /// Allocates `physical_cores` SMT-clean physical cores when CPU pinning is
    /// enabled by the host preset or explicit configuration.
    #[must_use]
    pub fn pin_cpus(&self, cpu_millicores: u32) -> Option<PinnedEngineCpus> {
        let pool = self.cpu_pins.as_ref()?;
        let cores = usize::try_from(cpu_millicores.div_ceil(1000))
            .unwrap_or(1)
            .max(1);
        pool.allocate(cores)
    }

    /// Computes the OCI `cgroup v2` `memory.high` soft limit in bytes (if
    /// enabled by the resolved preset or override).
    #[must_use]
    pub fn cgroup_memory_high_bytes(&self, memory_limit_bytes: u64) -> Option<u64> {
        compute_cgroup_memory_high(memory_limit_bytes, self.preset.cgroup_memory_high_pct)
    }

    /// Computes bounded per-sandbox `cgroup v2` `memory.swap.max` in bytes
    /// when host `zram` is active (or `Some(0)` if operator explicitly forced
    /// `cgroup_memory_swap_max_pct = Some(0)`). Returns `None` on hosts
    /// without `zram` so uncompressed behavior remains unchanged.
    #[must_use]
    pub fn cgroup_memory_swap_max_bytes(&self, memory_limit_bytes: u64) -> Option<u64> {
        if let Some(bounded) = compute_cgroup_memory_swap_max(
            memory_limit_bytes,
            self.preset.cgroup_memory_swap_max_pct,
            self.zram_pool_disksize_bytes,
        ) {
            return Some(bounded);
        }
        (self.explicit_swap_max_override && self.preset.cgroup_memory_swap_max_pct == 0)
            .then_some(0)
    }

    /// Returns the detected or overridden host `zram` pool disksize in bytes.
    #[must_use]
    pub const fn zram_pool_disksize_bytes(&self) -> u64 {
        self.zram_pool_disksize_bytes
    }

    /// Persists a Track A detached sandbox record atomically.
    ///
    /// # Errors
    ///
    /// Returns an [`std::io::Error`] if writing the ledger record fails.
    pub fn record_detached(&self, record: &DetachedSandboxRecord) -> std::io::Result<()> {
        self.reattach_ledger.record(record)
    }

    /// Removes a Track A detached sandbox record when a sandbox is destroyed.
    pub fn remove_detached(&self, sandbox_id: &str) {
        self.reattach_ledger.remove(sandbox_id);
    }

    /// Commits an arbitrary directory (e.g., `runsc checkpoint` directory or
    /// `overlayfs` `upperdir`) locally into CAS and schedules background remote
    /// replication.
    ///
    /// # Errors
    ///
    /// Returns a descriptive error string on packing or local CAS failure.
    pub fn publish_dir_async(&self, label: &str, src_dir: &Path) -> Result<Digest, String> {
        let staging = self.work_dir.join(".cas-staging");
        self.async_cas.publish_dir_async(label, src_dir, &staging)
    }

    /// Hydrates a directory from local or remote CAS.
    ///
    /// # Errors
    ///
    /// Returns a descriptive error string on CAS fetch or tar unpack failure.
    pub fn hydrate_dir_from_cas(&self, digest: &Digest, dest_dir: &Path) -> Result<(), String> {
        self.async_cas.hydrate_dir_from_cas(digest, dest_dir)
    }

    /// Waits for all pending background remote CAS uploads to finish.
    pub fn flush_async_uploads(&self, timeout: Duration) -> bool {
        self.async_cas.flush_all(timeout)
    }

    /// Gracefully stops background pool & writeback workers.
    pub fn shutdown(&self) {
        if let Some(pool) = &self.net_pool {
            pool.shutdown();
        }
        self.async_cas.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mabox_storage::{
        ArtifactBackend, FilesystemObjectStore, LayerStoreConfig, ObjectArtifactBackend,
    };
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "mabox-engine-platform-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn minimal_new_engine_gets_all_five_optimizations_out_of_the_box() {
        let dir = temp_dir("mock-engine");
        let remote: Arc<dyn ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(
            FilesystemObjectStore::new(dir.join("remote")),
        ));
        let storage = LayerStore::with_backend(
            dir.join("cas"),
            LayerStoreConfig::default(),
            Arc::clone(&remote),
        );

        let mut cfg = EnginePlatformConfig::new(
            "kata-demo",
            RuntimeBackendKind::Crun,
            dir.join("work"),
            storage,
        );
        cfg.host_preset = HostPreset::AgentDensity;
        cfg.pin_physical_cores = Some(true);
        cfg.net_pool = Some(VethPoolConfig {
            engine_tag: "kata".to_owned(),
            iface_prefix: "mbxk".to_owned(),
            subnet_prefix: (10, 202),
            nft_table: "mbx_kata_fw".to_owned(),
            prewarm_target: 2,
            max_slots: 64,
            backend: VethPoolBackend::DryRun,
        });

        let platform = EnginePlatform::new(cfg);

        // 1. Pre-warmed netns + single-table nftables slot acquisition.
        let bundle = dir.join("work/bundles/sb-1");
        fs::create_dir_all(&bundle).expect("mkdir bundle");
        let net = platform
            .acquire_network(&NetworkPolicy::default(), Some(18080), &bundle)
            .expect("acquire pooled slot");
        assert_eq!(net.nft_table, "mbx_kata_fw");
        let rules = fs::read_to_string(&net.ruleset_path).expect("read nft rules");
        assert!(rules.contains("169.254.169.254"));

        // 2. SMT/NUMA CPU pinning + cgroup v2 soft memory overcommit.
        let cpus = platform.pin_cpus(1000).expect("pin 1 core");
        assert_ne!(cpus.cpuset_cpus(), "");
        assert_eq!(
            platform.cgroup_memory_high_bytes(1024 * 1024 * 1024),
            Some(80 * 1024 * 1024 * 1024 / 100)
        );

        // 3. Track A 0ms hot-upgrade reattach ledger.
        let rec = DetachedSandboxRecord {
            sandbox_id: "sb-1".to_owned(),
            engine: "kata-demo".to_owned(),
            tenant: Some("tenant-a".to_owned()),
            bundle_dir: bundle.clone(),
            rootfs_dir: bundle.join("rootfs"),
            overlay_mounted: false,
            net_slot: Some(net.slot),
            host_ip: Some(net.host_ip),
            container_ip: Some(net.container_ip),
            netns_name: Some(net.netns_name.clone()),
            host_veth: Some(net.host_veth.clone()),
            container_veth: Some(net.container_veth.clone()),
            nft_table: Some(net.nft_table.clone()),
            proxy_port: Some(18080),
            share_host_network: false,
            pinned_cpus: cpus.logical_cpus().to_vec(),
            cpu_millicores: 1000,
            memory_mib: 512,
            allocated_gpus: Vec::new(),
            service_port: None,
            nvproxy_enabled: false,
            started_unix_ms: 1,
        };
        platform.record_detached(&rec).expect("record detached");
        let scan = platform
            .reattach_ledger()
            .scan(|id| id == "sb-1", |_| true)
            .expect("scan reattach ledger");
        assert_eq!(scan.live.len(), 1);

        // 4. Async local-first CAS commit + remote replication.
        let data_dir = dir.join("work/checkpoints/data");
        fs::create_dir_all(&data_dir).expect("mkdir checkpoint data");
        fs::write(data_dir.join("hello.txt"), b"from-kata").expect("write checkpoint data");
        let digest = platform
            .publish_dir_async("checkpoint-data", &data_dir)
            .expect("publish dir async");
        assert_eq!(digest.as_str().len(), 64);
        assert!(platform.flush_async_uploads(Duration::from_secs(5)));

        // 5. Async slot recycle & clean shutdown.
        platform.release_network(&net);
        platform.remove_detached("sb-1");
        platform.shutdown();

        let _ = fs::remove_dir_all(&dir);
    }
}
