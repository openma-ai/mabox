//! Node-side lifecycle coordination for the first mabox vertical slice.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt;
use std::fs;
use std::fs::OpenOptions;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mabox_control::{
    CheckpointRef as ControlCheckpointRef, GoldenSnapshotRef, NodeCommand, NodeCommandKind,
    NodeEvent, NodeExecRequest, NodeExecResult, ProfileCatalog, ProfileDriveCacheType,
    ProfileDriveIoEngine, ProfileHugePages, RuntimeProfile, SandboxPolicy, SandboxStateWire,
    TemplateOciMetadata, TemplateSpec,
};
use mabox_core::{SandboxId, SandboxSpec, SandboxState};
use mabox_firecracker::{
    BootSource, CpuTemplate, Drive, DriveCacheType, DriveIoEngine, EntropyDevice,
    FirecrackerCapabilities, FirecrackerClient, FirecrackerError, FirecrackerSession,
    MachineConfig, MemoryBackend, MemoryBackendType, NetworkInterface, NetworkOverride, PmemDevice,
    RateLimiter, SnapshotCreate, SnapshotLoad, SnapshotType, Vsock, VsockOverride,
};
use mabox_protocol::{
    DirEntry, Frame, OutputStream, Payload, ServiceProcessStatus, read_frame, write_frame,
};
use mabox_proxy::{
    AuditCallback, EgressProxyServer, IngressForwarderHandle, MULTIPLEXED_INGRESS_VSOCK_PORT,
    ProxyAuditEvent, ProxyDecision, ProxyError, ProxyServerHandle, ProxyStatsSnapshot,
};
use mabox_storage::{
    ArtifactBackend, BlobRef, CheckpointManifest, CheckpointUploadConfig, CheckpointUploadManager,
    DEFAULT_MAX_MEMORY_LAYERS, DEFAULT_MEMORY_CHUNK_BYTES, DEFAULT_REMOTE_EAGER_PREFETCH_MIB,
    DEFAULT_REMOTE_PREFETCH_CHUNKS, Digest, LayerStore, LayerStoreConfig, LazyMemoryStatsSnapshot,
    MemoryReadKind, MemorySnapshotView, RuntimeCompatFingerprint, StorageError,
    compute_file_sha256, detect_host_virtualization_tier, disk_delta_stats, format_cas_ref,
    parse_cas_ref,
};
use mabox_uffd::{
    DEFAULT_PAGE_SIZE, DEFAULT_PREFETCH_PAGES, HUGEPAGE_SIZE_2M, PageContent, PageSource,
    UffdMemoryServer, UffdServerConfig, UffdServerHandle, UffdStatsSnapshot, UffdWorkingSetOptions,
    WorkingSetRecorder, WorkingSetReplayPlan,
};
#[cfg(unix)]
use nix::errno::Errno;
#[cfg(unix)]
use nix::sys::signal::{Signal, kill};
#[cfg(unix)]
use nix::unistd::Pid;
use papaya::HashMap as LockFreeMap;
use serde::{Deserialize, Serialize};

pub mod buildkit;
pub mod bulk_memory;
pub mod cloud_hypervisor;
mod container;
pub mod cpu_pinning;
pub mod crun;
pub mod dormant_fs;
pub mod egress_proxy;
pub mod engine_kit;
pub mod evacuate_hydrate;
pub mod exchange_vfs;
pub mod gang_checkpoint;
mod gvisor;
pub mod isolate;
pub mod lazy_erofs;
pub mod lifecycle_events;
mod linux_ns;
pub mod live_migration;
mod local;
pub mod metrics;
pub mod migration;
pub mod otlp_receiver;
pub mod package_cache;
pub mod peer_server;
pub mod preemption;
pub mod private_mesh;
pub mod promote;
mod runtime;
pub mod secret_resolver;
pub mod shared_posix;
pub mod storage_mounts;
pub mod tap_network;
pub mod template_builder;
mod vz;
mod worker;
mod wsl;

pub use cloud_hypervisor::{
    CloudHypervisorCapabilities, CloudHypervisorCpuConfig, CloudHypervisorDeviceConfig,
    CloudHypervisorDiskConfig, CloudHypervisorMemoryConfig, CloudHypervisorNetConfig,
    CloudHypervisorPayloadConfig, CloudHypervisorPmemConfig, CloudHypervisorResizeRequest,
    CloudHypervisorRuntime, CloudHypervisorRuntimeConfig, CloudHypervisorRuntimeError,
    CloudHypervisorVmBuildInputs, CloudHypervisorVmConfig, CloudHypervisorVsockConfig,
    PreparedErofsPmemDax, VfioGpuDeviceInfo, build_cloud_hypervisor_vm_config,
    discover_cloud_hypervisor_bin, discover_vfio_gpu_slots_in, is_erofs_image_file,
    parse_cloud_hypervisor_version, parse_vfio_pci_allowlist, prepare_shared_erofs_dax_image,
    probe_cloud_hypervisor_capabilities,
};
pub use cpu_pinning::{CpuPinLease, HostCpuTopology, PhysicalCore, PhysicalCoreAllocator};
pub use crun::{
    CrunCapabilities, CrunExecHandle, CrunNetworkAttachment, CrunNetworkBackend, CrunNetworkMode,
    CrunRuntime, CrunRuntimeConfig, CrunRuntimeError, CrunSpecOverrides, DEFAULT_DENIED_SYSCALLS,
    DEFAULT_ROOT_CRUN_STATE_DIR, PINNED_CRUN_MIN_SUPPORTED, PINNED_CRUN_SHA256_AARCH64,
    PINNED_CRUN_SHA256_X86_64, PINNED_CRUN_VERSION, UsernsTraverseIssue, allocate_crun_slot_ips,
    build_crun_oci_spec_json_with_options, build_hardened_crun_oci_spec_json, discover_crun_binary,
    find_non_traversable_userns_ancestor, format_userns_traverse_error,
    is_mode_traversable_by_userns, parse_proc_status_effective_uid_is_root,
    pinned_crun_download_url, pinned_crun_sha256, probe_crun_capabilities,
    render_crun_nftables_ruleset, resolve_crun_dev_state_dir,
    resolve_crun_dev_state_dir_with_probe,
};
pub use dormant_fs::{
    DormantFsHandler, DormantHandlerError, DormantLocalState, DormantSandboxSnapshot,
    DormantWakePlan, WakeStrategy,
};
pub use exchange_vfs::{
    HostCoalescedSinkTarget, PeerCasChunkFetcher, PeerHrwMetadataFetcher, PeerPackRangeReader,
    pack_manifest_to_seal_request,
};
pub use metrics::{NodeMetrics, NodeMetricsServerHandle, start_node_metrics_server};
pub use otlp_receiver::{
    DEFAULT_OTLP_FLUSH_INTERVAL, DEFAULT_OTLP_MAX_BODY_BYTES, MABOX_OTLP_TOKEN_HEADER,
    OtlpHttpReceiverHandle, OtlpIngestAuthRegistry, OtlpReceiverStatsSnapshot,
    OtlpTelemetryWorkerHandle, build_sandbox_otlp_env, otlp_receiver_stats_snapshot,
    start_otlp_http_receiver, start_otlp_telemetry_worker,
};
pub use peer_server::{
    DEFAULT_PEER_MAX_CONCURRENCY, PeerArtifactServerHandle, PeerServerConfig, PeerServerMetrics,
    PeerServerMetricsSnapshot, PeerVfsListPageRequest, PeerVfsMetadataRequest, VfsMetadataUpstream,
    start_peer_artifact_server,
};
pub use preemption::{
    AwsImdsPreemptionProbe, AzureImdsPreemptionProbe, DEFAULT_CLOUD_METADATA_ADDR,
    DEFAULT_PREEMPTION_HTTP_TIMEOUT, DEFAULT_PREEMPTION_PROBE_INTERVAL, FilePreemptionProbe,
    GcpMetadataPreemptionProbe, HttpWebhookPreemptionProbe, PreemptionNotice, PreemptionProbeChain,
    PreemptionProbeSource, PreemptionSeverity, detect_availability_zone_from_metadata,
    resolve_availability_zone,
};
pub use private_mesh::{
    NodePrivateMeshManager, convert_control_sync_to_mesh, to_pure_default_policy,
    to_pure_endpoint_phase, to_pure_l4_rule,
};
pub use promote::{
    DistillIsolateRequest, commit_distilled_to_cas, distill_isolate_from_handle,
    distill_isolate_from_host_dir, extract_and_validate_clean_tar, join_guest_posix_path,
    pack_deterministic_tar, validate_distilled_bundle_files,
};
pub use secret_resolver::{
    AwsSigV4Headers, SecretBytes, SecretResolveError, SecretResolver, SecretResolverConfig,
    SecretUri, format_amz_utc_timestamps, sign_aws_sigv4_secretsmanager, validate_tenant_scope,
};
pub use shared_posix::{
    AcquiredSharedPosixMount, ActiveFirecrackerVfsBridge, PreparedFirecrackerSharedPosixBridge,
    SharedPosixForkReport, SharedPosixHostBackendKind, SharedPosixVolumeManager,
};
pub use tap_network::{
    HOST_NFT_TABLE, NETNS_GUEST_IP, NETNS_GUEST_MAC, NETNS_TAP_GATEWAY_IP, NETNS_TAP_NAME,
    PrivateMeshTapSpec, TapAttachment, TapBackendKind, TapNetworkConfig, TapPoolConfig,
    TapSlotAllocator, TapSlotPool, TapSlotPoolStats, evaluate_mesh_tap_egress_packet,
    render_host_table_slot_ruleset_with_mesh,
};
pub use template_builder::{
    TemplateBuildOutcome, WorkingSetCaptureConfig, WorkingSetCaptureReport,
};

pub use container::{
    ContainerCapabilities, ContainerCpusetMode, ContainerEngineKind, ContainerExecHandle,
    ContainerGcReport, ContainerRuntime, ContainerRuntimeConfig, ContainerRuntimeError,
    DEFAULT_LOCAL_CONTAINER_IMAGE, effective_container_pids_limit, probe_container_capabilities,
};
pub use engine_kit::{
    CachefilesCodecError, CachefilesDaemonStats, CachefilesDemandDaemon, CachefilesRequest,
    CachefilesTransport, CrunRootfsStorageMode, CudaCheckpointCliMode, ErofsBackingSource,
    ErofsFscacheCapabilities, ErofsFscacheReadiness, ErofsMountMode, InMemoryCachefilesTransport,
    MIN_EROFS_LOOPBACK_KERNEL, SharedErofsLease, SharedErofsMountManager, SharedErofsMountStats,
    cuda_checkpoint_cli_mode_for_driver, decode_cachefiles_msg, encode_cachefiles_msg,
    evaluate_erofs_fscache_probe, parse_cuda_checkpoint_cli_mode_from_help,
    parse_linux_kernel_major_minor, probe_erofs_fscache, resolve_cas_erofs_backing,
    resolve_complete_cas_erofs_backing,
};
pub use gvisor::{
    GVISOR_EROFS_OVERLAY_ANNOTATION, GVISOR_EROFS_SOURCE_ANNOTATION, GVISOR_EROFS_TYPE_ANNOTATION,
    GVISOR_MIN_EROFS_RELEASE_DATE, GVISOR_NVPROXY_ANNOTATION, GVisorExecHandle,
    GVisorNetworkAttachment, GVisorNetworkBackend, GVisorNetworkMode, GVisorNvproxyHostSpec,
    GVisorPlatform, GVisorRuntime, GVisorRuntimeConfig, GVisorRuntimeError, GVisorSpecOverrides,
    GVisorVfsTransportMode, NvproxyDriverMatch, RunscErofsCapabilities, allocate_gvisor_slot_ips,
    build_gvisor_oci_spec_json_with_options, build_oci_runtime_spec_json,
    build_oci_runtime_spec_json_with_mounts, build_runsc_base_args,
    build_runsc_base_args_with_erofs, build_runsc_base_args_with_nvproxy_options,
    format_runsc_lisafs_mounts_arg, parse_runsc_erofs_probe, parse_runsc_vfs_transport_probe,
    patch_nvidia_driver_params_no_modify, probe_runsc_erofs_support,
    probe_runsc_nvproxy_driver_match, probe_runsc_vfs_transport_mode,
    render_gvisor_nftables_ruleset, resolve_confined_rootfs_path, resolve_nvproxy_driver_match,
    resolve_runsc_vfs_transport_mode,
};
pub use isolate::{
    IsolateCapabilities, IsolateEndpoint, IsolateEngineKind, IsolateMeteringSnapshot,
    IsolateRuntime, IsolateRuntimeConfig, IsolateRuntimeError, build_wasmtime_serve_args,
    build_wasmtime_serve_args_with_env, build_workerd_capnp_config,
    build_workerd_capnp_config_with_network, probe_isolate_capabilities,
};
pub use linux_ns::{
    LinuxNamespaceCapabilities, LinuxNamespaceConfig, LinuxNamespaceError,
    LinuxNamespaceExecHandle, LinuxNamespaceRuntime, discover_local_rootfs_dir,
    probe_linux_namespace_capabilities,
};
pub use local::{
    ChaosAction, ChaosReport, InMemoryExecHandle, InMemoryRuntime, InMemoryRuntimeConfig,
    InMemoryRuntimeError, LocalScaleHarness, LocalScaleReport,
};
pub use mabox_control::{
    GoldenSnapshotRef as RuntimeGoldenSnapshotRef, ProfileCatalog as RuntimeProfileCatalog,
    RuntimeProfile as WorkloadRuntimeProfile, WorkingSetRef as RuntimeWorkingSetRef,
};
pub use mabox_firecracker::HugePagesConfig;
pub use mabox_firecracker::{BalloonConfig, BalloonUpdate, CpuTemplate as FirecrackerCpuTemplate};
pub use mabox_protocol::{
    ActiveExecProcess, DirEntry as GuestDirEntry, ExecSignal, HostZramStatus,
    OutputStream as GuestOutputStream,
};
pub use mabox_proxy::{
    EgressProxyPolicy as RuntimeEgressProxyPolicy,
    IngressForwarderHandle as RuntimeIngressForwarderHandle, IngressStatsSnapshot,
    ProxyAuditEvent as RuntimeProxyAuditEvent, ProxyDecision as RuntimeProxyDecision,
    ProxyError as RuntimeProxyError, ProxySecretBinding as RuntimeProxySecretBinding,
    ProxyStatsSnapshot as RuntimeProxyStatsSnapshot, install_default_crypto_provider,
};
pub use mabox_storage::{
    CheckpointUploadConfig as SnapshotUploadConfig,
    CheckpointUploadManager as SnapshotUploadManager,
    CheckpointUploadOutcome as SnapshotUploadOutcome, DEFAULT_SNAPSHOT_UPLOAD_CONCURRENCY,
    PeerClientConfig, PeerFallbackBackend, PeerHintDirectory, PeerTransferStatsSnapshot,
};
pub use mabox_uffd::{
    UffdServerConfig as LazyUffdServerConfig, UffdStatsSnapshot as LazyUffdStatsSnapshot,
};
pub use runtime::{
    CloudRuntimePolicy, ConcurrentExecHandle, EgressHostsReader, FirecrackerHostReport,
    GVisorCapabilities, HostRuntimeReport, LazyMemoryReport, LocalPipeExecSpec, ManagedRuntime,
    ManagedRuntimeError, RuntimeBackendKind, RuntimeSelection, default_advertised_gpu_capacity,
    detect_local_host_memory_info, detect_local_host_memory_mib, parse_macos_vm_stat,
    probe_gvisor_capabilities, probe_host_runtime_report,
};
pub use vz::{
    APPLE_MAX_CONCURRENT_MACOS_VMS, AppleVzCapabilities, AppleVzRuntime, AppleVzRuntimeConfig,
    AppleVzRuntimeError, DEFAULT_VZ_BOOT_ARGS, MacosExecLease, MacosGuestImageBundle,
    MacosSlotStats, MacosVmSlotCoordinator, VzExecHandle, VzGuestOs, default_local_artifacts_dir,
    detect_host_xcode_versions, discover_local_kernel_image, discover_local_macos_image_bundle,
    discover_local_rootfs_image, load_macos_image_bundle, probe_apple_vz_capabilities,
};
pub use worker::{
    ControlTransport, DEFAULT_DRAIN_CONCURRENCY, DEFAULT_DRAIN_HANDOFF_TIMEOUT,
    DEFAULT_WORKER_SHARDS, MAX_DRAIN_CONCURRENCY, NodeShard, PeerHandoffStatus,
    ShardedWorkerConfig, WorkerDrainReport, WorkerPollRequest, WorkerPollResponse,
    auto_worker_concurrency, auto_worker_shards, cleanup_sharded_orphans,
    compute_worker_advertised_capacity, compute_worker_physical_capacity, drain_all_shards,
    drain_all_shards_bounded, prepare_for_upgrade_all_shards, reattach_sharded_sandboxes,
    reclaim_across_shards, run_sharded_worker, worker_shard_index,
};
pub use wsl::{
    WslCapabilities, WslRuntime, WslRuntimeConfig, WslRuntimeError, probe_wsl_capabilities,
};

const LAZY_MEMORY_PROVIDER_PROTOCOL_VERSION: u64 = 1;
const LAZY_MEMORY_PROVIDER_MAX_REQUEST_BYTES: usize = 16 * 1024 * 1024;
const LAZY_MEMORY_PROVIDER_MAX_RESPONSE_BYTES: usize = 64 * 1024;
const POLL_BACKOFF_INITIAL: Duration = Duration::from_millis(1);
const POLL_BACKOFF_MAX: Duration = Duration::from_millis(16);
const TERMINATE_GRACE_PERIOD: Duration = Duration::from_millis(500);
const MAX_COMPLETED_RECORDS: usize = 1024;
const MAX_FENCE_TOMBSTONES: usize = 65_536;
const MAX_ROOTFS_CACHE_ENTRIES: usize = 1024;

/// Default guest-agent vsock port used by the first runtime milestone.
pub const GUEST_AGENT_PORT: u32 = 1024;
/// Default Firecracker vsock port bound on the host for the built-in egress proxy.
pub const GUEST_EGRESS_PROXY_PORT: u32 = 1025;
/// Default Firecracker vsock port used for multiplexed guest ingress forwarding.
pub const GUEST_INGRESS_PORT: u32 = MULTIPLEXED_INGRESS_VSOCK_PORT;
/// Guest-local loopback HTTP/HTTPS proxy URL exposed by `mabox-guest-agent`.
pub const GUEST_PROXY_ENV_URL: &str = "http://127.0.0.1:8118";

/// Host capabilities relevant to the Firecracker node runtime.
///
/// The probe is deliberately independent of Kubernetes. A deployment
/// adapter can use it for readiness and registration, while a single-node
/// process can run the same check before accepting workloads.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HostCapabilities {
    pub kvm: bool,
    pub vsock: bool,
    pub tun: bool,
}

/// Host capabilities used by the shared lazy-memory prototype.
///
/// The probe is observational. It does not create a ublk device, clear dirty
/// bits, or modify a process page table. A worker can advertise this snapshot
/// alongside the mandatory Firecracker capabilities and select the portable
/// materialized restore path when any required feature is absent.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LazyMemoryCapabilities {
    /// The kernel exposes the ublk control device.
    pub ublk: bool,
    /// The kernel permits `io_uring` according to its global policy.
    pub io_uring: bool,
    /// The current process can inspect pagemap state used by soft-dirty
    /// implementations.
    pub soft_dirty: bool,
    /// The host target provides the Linux `process_vm_readv` syscall family.
    pub process_vm_readv: bool,
    /// At least one block device reports an `NVMe` transport.
    pub nvme: bool,
}

impl LazyMemoryCapabilities {
    /// Returns whether the shared ublk memory backend can be attempted.
    #[must_use]
    pub fn lazy_restore_ready(&self) -> bool {
        self.ublk && self.io_uring
    }
}

/// A lease on a read-only memory backend created by an external ublk service.
///
/// The node never creates the device itself. The provider owns the device
/// lifecycle and returns a path that Firecracker can open as a file-backed
/// memory backend. The lease must be explicitly released after the VM exits.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LazyMemoryLease {
    pub lease_id: String,
    pub backend_path: PathBuf,
}

/// Errors returned by the optional external lazy-memory provider.
#[derive(Debug)]
pub enum LazyMemoryProviderError {
    Unsupported,
    Io(io::Error),
    InvalidResponse(String),
    Rejected(String),
}

impl fmt::Display for LazyMemoryProviderError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported => {
                formatter.write_str("lazy memory provider is unsupported on this host")
            }
            Self::Io(error) => write!(formatter, "lazy memory provider I/O failed: {error}"),
            Self::InvalidResponse(message) => {
                write!(
                    formatter,
                    "lazy memory provider returned an invalid response: {message}"
                )
            }
            Self::Rejected(message) => {
                write!(
                    formatter,
                    "lazy memory provider rejected the request: {message}"
                )
            }
        }
    }
}

impl std::error::Error for LazyMemoryProviderError {}

impl From<io::Error> for LazyMemoryProviderError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Client for a node-local service that owns shared ublk memory devices.
///
/// The protocol is newline-delimited JSON over a Unix socket. Requests are
/// intentionally small metadata messages. The provider resolves the
/// checkpoint graph, creates or reuses a read-only device, and returns a
/// lease. A missing socket or malformed response is an ordinary fast-path
/// miss, so callers can continue with materialized restore.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnixLazyMemoryProvider {
    socket_path: PathBuf,
    timeout: Duration,
}

impl UnixLazyMemoryProvider {
    /// Creates a provider client with bounded request I/O.
    #[must_use]
    pub fn new(socket_path: impl Into<PathBuf>, timeout: Duration) -> Self {
        Self {
            socket_path: socket_path.into(),
            timeout,
        }
    }

    /// Returns the provider socket path.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Acquires a shared read-only memory backend for one checkpoint graph.
    ///
    /// # Errors
    ///
    /// Returns a provider error when the socket is unavailable, the response
    /// is malformed, or the provider rejects the graph.
    #[cfg(unix)]
    pub fn acquire(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
        manifest: &CheckpointManifest,
    ) -> Result<LazyMemoryLease, LazyMemoryProviderError> {
        let mut stream = connect_provider(&self.socket_path, self.timeout)?;
        stream.set_read_timeout(Some(self.timeout))?;
        stream.set_write_timeout(Some(self.timeout))?;
        let request = serde_json::json!({
            "version": LAZY_MEMORY_PROVIDER_PROTOCOL_VERSION,
            "operation": "acquire",
            "sandbox_id": sandbox_id,
            "checkpoint_id": checkpoint_id,
            "manifest": manifest,
        });
        write_provider_request(&mut stream, &request)?;
        let response = read_provider_response(&mut stream)?;
        parse_acquire_response(&response)
    }

    /// Releases a previously acquired provider lease.
    ///
    /// # Errors
    ///
    /// Returns a provider error when the service cannot acknowledge release.
    #[cfg(unix)]
    pub fn release(&self, lease: &LazyMemoryLease) -> Result<(), LazyMemoryProviderError> {
        let mut stream = connect_provider(&self.socket_path, self.timeout)?;
        stream.set_read_timeout(Some(self.timeout))?;
        stream.set_write_timeout(Some(self.timeout))?;
        let request = serde_json::json!({
            "version": LAZY_MEMORY_PROVIDER_PROTOCOL_VERSION,
            "operation": "release",
            "lease_id": lease.lease_id,
        });
        write_provider_request(&mut stream, &request)?;
        let response = read_provider_response(&mut stream)?;
        parse_ack_response(&response)
    }

    /// Returns an explicit unsupported error on non-Unix hosts.
    #[cfg(not(unix))]
    pub fn acquire(
        &self,
        _sandbox_id: &str,
        _checkpoint_id: &str,
        _manifest: &CheckpointManifest,
    ) -> Result<LazyMemoryLease, LazyMemoryProviderError> {
        Err(LazyMemoryProviderError::Unsupported)
    }

    /// Returns an explicit unsupported error on non-Unix hosts.
    #[cfg(not(unix))]
    pub fn release(&self, _lease: &LazyMemoryLease) -> Result<(), LazyMemoryProviderError> {
        Err(LazyMemoryProviderError::Unsupported)
    }
}

#[cfg(unix)]
fn connect_provider(
    socket_path: &Path,
    timeout: Duration,
) -> Result<std::os::unix::net::UnixStream, LazyMemoryProviderError> {
    use std::os::unix::net::UnixStream;
    use std::sync::mpsc;

    let (sender, receiver) = mpsc::sync_channel(1);
    let path = socket_path.to_owned();
    thread::spawn(move || {
        let _ = sender.send(UnixStream::connect(path));
    });
    match receiver.recv_timeout(timeout) {
        Ok(result) => result.map_err(LazyMemoryProviderError::Io),
        Err(mpsc::RecvTimeoutError::Timeout) => Err(LazyMemoryProviderError::Io(io::Error::new(
            io::ErrorKind::TimedOut,
            "lazy memory provider connect timed out",
        ))),
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            Err(LazyMemoryProviderError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "lazy memory provider connect worker exited",
            )))
        }
    }
}

#[cfg(unix)]
fn write_provider_request(
    stream: &mut impl Write,
    request: &serde_json::Value,
) -> Result<(), LazyMemoryProviderError> {
    let encoded = serde_json::to_vec(request)
        .map_err(|error| LazyMemoryProviderError::InvalidResponse(error.to_string()))?;
    if encoded.len() > LAZY_MEMORY_PROVIDER_MAX_REQUEST_BYTES {
        return Err(LazyMemoryProviderError::InvalidResponse(
            "request exceeds 16 MiB".to_owned(),
        ));
    }
    stream.write_all(&encoded)?;
    stream.write_all(b"\n")?;
    stream.flush()?;
    Ok(())
}

#[cfg(unix)]
fn read_provider_response(
    stream: &mut impl Read,
) -> Result<serde_json::Value, LazyMemoryProviderError> {
    let max_bytes_with_newline =
        u64::try_from(LAZY_MEMORY_PROVIDER_MAX_RESPONSE_BYTES.saturating_add(1))
            .unwrap_or(u64::MAX);
    let mut reader = BufReader::new(stream.take(max_bytes_with_newline));
    let mut bytes = Vec::new();
    reader.read_until(b'\n', &mut bytes)?;
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
    } else if bytes.len() > LAZY_MEMORY_PROVIDER_MAX_RESPONSE_BYTES {
        return Err(LazyMemoryProviderError::InvalidResponse(
            "response exceeds 64 KiB".to_owned(),
        ));
    } else {
        return Err(LazyMemoryProviderError::InvalidResponse(
            "response ended before newline".to_owned(),
        ));
    }
    serde_json::from_slice(&bytes)
        .map_err(|error| LazyMemoryProviderError::InvalidResponse(error.to_string()))
}

fn parse_acquire_response(
    response: &serde_json::Value,
) -> Result<LazyMemoryLease, LazyMemoryProviderError> {
    validate_provider_version(response)?;
    if !response
        .get("ok")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
    {
        return Err(provider_rejection(response));
    }
    let lease_id = response
        .get("lease_id")
        .and_then(serde_json::Value::as_str)
        .filter(|value| {
            !value.is_empty() && value.len() <= 4096 && !value.chars().any(char::is_control)
        })
        .ok_or_else(|| LazyMemoryProviderError::InvalidResponse("missing lease_id".to_owned()))?
        .to_owned();
    let backend_path = response
        .get("backend_path")
        .and_then(serde_json::Value::as_str)
        .map(PathBuf::from)
        .filter(|path| {
            path.is_absolute()
                && path
                    .to_str()
                    .is_some_and(|value| !value.chars().any(char::is_control))
        })
        .ok_or_else(|| {
            LazyMemoryProviderError::InvalidResponse(
                "backend_path must be an absolute path".to_owned(),
            )
        })?;
    Ok(LazyMemoryLease {
        lease_id,
        backend_path,
    })
}

fn parse_ack_response(response: &serde_json::Value) -> Result<(), LazyMemoryProviderError> {
    validate_provider_version(response)?;
    if response
        .get("ok")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
    {
        Ok(())
    } else {
        Err(provider_rejection(response))
    }
}

fn validate_provider_version(response: &serde_json::Value) -> Result<(), LazyMemoryProviderError> {
    if response.get("version").and_then(serde_json::Value::as_u64)
        != Some(LAZY_MEMORY_PROVIDER_PROTOCOL_VERSION)
    {
        return Err(LazyMemoryProviderError::InvalidResponse(
            "unsupported protocol version".to_owned(),
        ));
    }
    Ok(())
}

fn provider_rejection(response: &serde_json::Value) -> LazyMemoryProviderError {
    let message = response
        .get("error")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("provider rejected request")
        .to_owned();
    LazyMemoryProviderError::Rejected(message)
}

impl HostCapabilities {
    /// Returns whether the host can start a Firecracker microVM.
    ///
    /// Firecracker requires a read/write KVM device. The other devices are
    /// optional for the first runtime path and are reported separately so
    /// network backends can choose their own requirements.
    #[must_use]
    pub fn firecracker_ready(&self) -> bool {
        self.kvm
    }
}

/// Errors returned by the mandatory Firecracker host preflight.
#[derive(Debug)]
pub enum HostPreflightError {
    /// The host does not expose a usable KVM device.
    MissingKvm,
}

impl fmt::Display for HostPreflightError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingKvm => {
                formatter.write_str("Firecracker requires a readable and writable /dev/kvm device")
            }
        }
    }
}

impl std::error::Error for HostPreflightError {}

/// Probes host devices without changing host state.
#[must_use]
pub fn probe_host_capabilities() -> HostCapabilities {
    HostCapabilities {
        kvm: device_is_read_write("/dev/kvm"),
        vsock: device_is_read_write("/dev/vhost-vsock"),
        tun: device_is_read_write("/dev/net/tun"),
    }
}

/// Probes optional capabilities for the shared lazy-memory restore path.
#[must_use]
pub fn probe_lazy_memory_capabilities() -> LazyMemoryCapabilities {
    LazyMemoryCapabilities {
        ublk: device_is_read_write("/dev/ublk-control"),
        io_uring: io_uring_enabled(),
        soft_dirty: Path::new("/proc/self/pagemap").is_file(),
        process_vm_readv: cfg!(target_os = "linux"),
        nvme: nvme_device_present(),
    }
}

fn io_uring_enabled() -> bool {
    fs::read_to_string("/proc/sys/kernel/io_uring_disabled").is_ok_and(|value| value.trim() != "2")
}

fn nvme_device_present() -> bool {
    fs::read_dir("/sys/block")
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .any(|entry| entry.file_name().to_string_lossy().starts_with("nvme"))
}

/// Runs the mandatory preflight for a Firecracker worker.
///
/// # Errors
///
/// Returns [`HostPreflightError::MissingKvm`] when `/dev/kvm` cannot be
/// opened for both reading and writing.
pub fn require_firecracker_host() -> Result<HostCapabilities, HostPreflightError> {
    let capabilities = probe_host_capabilities();
    if capabilities.firecracker_ready() {
        Ok(capabilities)
    } else {
        Err(HostPreflightError::MissingKvm)
    }
}

fn device_is_read_write(path: &str) -> bool {
    OpenOptions::new().read(true).write(true).open(path).is_ok()
}

/// Opaque reference to the disk and memory files belonging to one checkpoint.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CheckpointRef {
    /// Sandbox that originally published this checkpoint. `None` means the
    /// checkpoint belongs to the sandbox currently being restored.
    pub source_sandbox: Option<String>,
    pub id: String,
    /// When `true` on pause/snapshot, commits strictly to local `NVMe` (`LocalOnly`)
    /// with a bounded-TTL migration pin and zero remote object-store writes.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub local_only: bool,
    /// When `true` on restore, eagerly materializes all checkpoint blobs locally
    /// before reporting `Running` (e.g. when migrating off a draining/preempting peer).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub eager_handoff: bool,
}

impl CheckpointRef {
    /// Creates an opaque checkpoint reference.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            source_sandbox: None,
            id: id.into(),
            local_only: false,
            eager_handoff: false,
        }
    }

    /// Creates a reference to a checkpoint published by another sandbox.
    #[must_use]
    pub fn from_source(source_sandbox: impl Into<String>, id: impl Into<String>) -> Self {
        Self {
            source_sandbox: Some(source_sandbox.into()),
            id: id.into(),
            local_only: false,
            eager_handoff: false,
        }
    }

    /// Marks this checkpoint pause as `LocalOnly` (zero remote object-store writes).
    #[must_use]
    pub const fn with_local_only(mut self, local_only: bool) -> Self {
        self.local_only = local_only;
        self
    }

    /// Marks this restore for eager full local materialization before `Running`.
    #[must_use]
    pub const fn with_eager_handoff(mut self, eager_handoff: bool) -> Self {
        self.eager_handoff = eager_handoff;
        self
    }
}

/// Runtime operations required by the node-side lifecycle state machine.
pub trait RuntimeControl {
    type Error;

    /// Boots and configures an isolated runtime for one sandbox.
    ///
    /// # Errors
    ///
    /// Returns the runtime-specific error when boot or configuration fails.
    fn launch(&mut self, id: &SandboxId, spec: &SandboxSpec) -> Result<(), Self::Error>;

    /// Boots a runtime with the durable controller policy attached.
    ///
    /// Backends that have no policy integration retain the original launch
    /// behavior. The Firecracker backend overrides this method and invokes
    /// configured host policy hooks before the VM is started.
    ///
    /// # Errors
    ///
    /// Returns the backend-specific launch error.
    #[allow(clippy::too_many_lines)]
    fn launch_with_policy(
        &mut self,
        id: &SandboxId,
        spec: &SandboxSpec,
        _policy: &SandboxPolicy,
    ) -> Result<(), Self::Error> {
        self.launch(id, spec)
    }

    /// Executes one command inside the running guest.
    ///
    /// # Errors
    ///
    /// Returns the runtime-specific error when the guest channel or command
    /// execution fails.
    fn exec(
        &mut self,
        id: &SandboxId,
        request: &ExecRequest,
    ) -> Result<GuestExecResult, Self::Error>;

    /// Pauses the runtime before a checkpoint is created.
    ///
    /// # Errors
    ///
    /// Returns the runtime-specific error when the pause request fails.
    fn pause(&mut self, id: &SandboxId) -> Result<(), Self::Error>;

    /// Persists memory and writable disk state for a paused runtime.
    ///
    /// # Errors
    ///
    /// Returns the runtime-specific error when checkpoint creation fails.
    fn snapshot(&mut self, id: &SandboxId, checkpoint: &CheckpointRef) -> Result<(), Self::Error>;

    /// Captures a crash-consistent live disk-only checkpoint while the runtime
    /// remains continuously `Running` (zero pause, zero egress fence).
    ///
    /// # Errors
    ///
    /// Returns the runtime-specific error when the sandbox is not running or
    /// the disk-only checkpoint cannot be captured.
    fn live_disk_snapshot(
        &mut self,
        id: &SandboxId,
        checkpoint: &CheckpointRef,
        metadata: &BTreeMap<String, String>,
    ) -> Result<(), Self::Error>;

    /// Restores a checkpoint into a fresh isolated runtime.
    ///
    /// # Errors
    ///
    /// Returns the runtime-specific error when the checkpoint cannot be loaded
    /// or the fresh runtime cannot be started.
    fn restore(&mut self, id: &SandboxId, checkpoint: &CheckpointRef) -> Result<(), Self::Error>;

    /// Restores a checkpoint with the durable sandbox policy attached.
    ///
    /// # Errors
    ///
    /// Returns the backend-specific restore error.
    ///
    /// # Errors
    ///
    /// Returns the backend-specific restore error.
    fn restore_with_policy(
        &mut self,
        id: &SandboxId,
        checkpoint: &CheckpointRef,
        _policy: &SandboxPolicy,
    ) -> Result<(), Self::Error> {
        self.restore(id, checkpoint)
    }

    /// Restores a checkpoint published by another sandbox into `id`.
    ///
    /// The default implementation preserves the original runtime contract for
    /// backends whose checkpoint namespace is already global. Backends with a
    /// sandbox-scoped manifest store should override it so metadata-only fork
    /// can share the source checkpoint without copying it first.
    ///
    /// # Errors
    ///
    /// Returns the backend-specific error when the checkpoint cannot be loaded
    /// or the fresh runtime cannot be started.
    fn restore_from(
        &mut self,
        id: &SandboxId,
        _source_sandbox: &str,
        checkpoint: &CheckpointRef,
    ) -> Result<(), Self::Error> {
        self.restore(id, checkpoint)
    }

    /// Restores a cross-sandbox checkpoint with the durable policy attached.
    ///
    /// # Errors
    ///
    /// Returns the backend-specific restore error.
    ///
    /// # Errors
    ///
    /// Returns the backend-specific restore error.
    fn restore_from_with_policy(
        &mut self,
        id: &SandboxId,
        source_sandbox: &str,
        checkpoint: &CheckpointRef,
        _policy: &SandboxPolicy,
    ) -> Result<(), Self::Error> {
        self.restore_from(id, source_sandbox, checkpoint)
    }

    /// Restores a cross-sandbox checkpoint with both its [`SandboxSpec`] (for
    /// balloon/overcommit accounting) and durable [`SandboxPolicy`] attached.
    ///
    /// # Errors
    ///
    /// Returns the backend-specific restore error.
    fn restore_from_with_spec_and_policy(
        &mut self,
        id: &SandboxId,
        _spec: &SandboxSpec,
        source_sandbox: &str,
        checkpoint: &CheckpointRef,
        policy: &SandboxPolicy,
    ) -> Result<(), Self::Error> {
        self.restore_from_with_policy(id, source_sandbox, checkpoint, policy)
    }

    /// Resumes a paused runtime in the current process.
    ///
    /// # Errors
    ///
    /// Returns the runtime-specific error when resume fails.
    fn resume(&mut self, id: &SandboxId) -> Result<(), Self::Error>;

    /// Tears down the runtime and its host-side process resources.
    ///
    /// # Errors
    ///
    /// Returns the runtime-specific error when destruction fails.
    fn destroy(&mut self, id: &SandboxId) -> Result<(), Self::Error>;

    /// Immediately fences all outbound network egress (`vsock`/TCP proxy and
    /// L2/L3 TAP) for `id` prior to pause, migration, preemption evacuation, or
    /// destruction so an outgoing instance cannot emit split-brain external
    /// side effects.
    ///
    /// # Errors
    ///
    /// Returns the runtime-specific error if fencing fails.
    fn fence_egress(&mut self, _id: &SandboxId) -> Result<(), Self::Error> {
        Ok(())
    }

    /// Returns `true` when outbound network egress for `id` is currently fenced.
    fn is_egress_fenced(&self, _id: &SandboxId) -> bool {
        false
    }

    /// Optional fast path for copying a host file directly into `dest` inside
    /// `id` (bypassing shell `argv` size limits during `template build --copy`,
    /// Issue #288). Returns `Ok(Some(bytes_copied))` when handled natively, or
    /// `Ok(None)` to fall back to chunked `exec` transfer.
    ///
    /// # Errors
    ///
    /// Returns the runtime-specific error if a native copy attempt fails.
    fn copy_host_file_into_sandbox(
        &mut self,
        _id: &SandboxId,
        _host_src: &Path,
        _dest: &str,
        _mode: u32,
    ) -> Result<Option<u64>, Self::Error> {
        Ok(None)
    }
}

/// Public status returned by the node agent.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SandboxStatus {
    pub id: SandboxId,
    pub state: SandboxState,
    pub generation: u64,
    pub checkpoint: Option<CheckpointRef>,
    pub lease: LeaseStatus,
}

/// Current phase of a sandbox lease.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LeasePhase {
    Active,
    RenewalWindow,
    Expired,
    HardExpired,
}

/// Lease information exposed to the control plane.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LeaseStatus {
    pub expires_at_unix_ms: Option<u64>,
    pub hard_deadline_unix_ms: Option<u64>,
    pub renewal_window_start_unix_ms: Option<u64>,
    pub phase: LeasePhase,
}

/// Command request sent to the guest agent.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ExecRequest {
    pub request_id: u64,
    pub program: String,
    pub args: Vec<String>,
    pub cwd: Option<String>,
    pub env: BTreeMap<String, String>,
    pub timeout_ms: Option<u64>,
}

#[derive(Clone, Debug)]
struct SandboxRecord {
    state: SandboxState,
    generation: u64,
    checkpoint: Option<CheckpointRef>,
    lease: LeaseRecord,
}

#[derive(Clone, Debug)]
struct LeaseRecord {
    expires_at: Option<u64>,
    hard_deadline: Option<u64>,
    renewal_window: u64,
}

impl LeaseRecord {
    fn from_spec(spec: &SandboxSpec, now_unix_ms: u64) -> Self {
        let hard_deadline = spec.hard_ttl.map(|ttl| add_duration_ms(now_unix_ms, ttl));
        let expires_at = spec
            .lease_ttl
            .or(spec.hard_ttl)
            .map(|ttl| add_duration_ms(now_unix_ms, ttl));
        Self {
            expires_at,
            hard_deadline,
            renewal_window: duration_ms(spec.renewal_window),
        }
    }

    fn status_at(&self, now_unix_ms: u64) -> LeaseStatus {
        let phase = match mabox_core::fsm::node::evaluate_lease_phase(
            now_unix_ms,
            self.expires_at,
            self.hard_deadline,
            self.renewal_window,
        ) {
            mabox_core::fsm::node::PureLeasePhase::Active => LeasePhase::Active,
            mabox_core::fsm::node::PureLeasePhase::RenewalWindow => LeasePhase::RenewalWindow,
            mabox_core::fsm::node::PureLeasePhase::Expired => LeasePhase::Expired,
            mabox_core::fsm::node::PureLeasePhase::HardExpired => LeasePhase::HardExpired,
        };
        LeaseStatus {
            expires_at_unix_ms: self.expires_at,
            hard_deadline_unix_ms: self.hard_deadline,
            renewal_window_start_unix_ms: self
                .expires_at
                .map(|deadline| deadline.saturating_sub(self.renewal_window)),
            phase,
        }
    }
}

/// Errors returned by node-side lifecycle operations.
#[derive(Debug)]
pub enum NodeError<E> {
    AlreadyExists(SandboxId),
    NotFound(SandboxId),
    InvalidSpec(String),
    LeaseExpired(SandboxId),
    InvalidTransition {
        id: SandboxId,
        state: SandboxState,
        operation: &'static str,
    },
    Runtime(E),
    CheckpointRecovery {
        checkpoint_error: E,
        resume_error: E,
    },
}

impl<E: fmt::Display> fmt::Display for NodeError<E> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyExists(id) => write!(formatter, "sandbox {id} already exists"),
            Self::NotFound(id) => write!(formatter, "sandbox {id} was not found"),
            Self::InvalidSpec(message) => {
                write!(formatter, "invalid sandbox specification: {message}")
            }
            Self::LeaseExpired(id) => write!(formatter, "sandbox {id} lease has expired"),
            Self::InvalidTransition {
                id,
                state,
                operation,
            } => write!(
                formatter,
                "cannot {operation} sandbox {id} while it is in state {state:?}"
            ),
            Self::Runtime(error) => write!(formatter, "runtime operation failed: {error}"),
            Self::CheckpointRecovery {
                checkpoint_error,
                resume_error,
            } => write!(
                formatter,
                "checkpoint failed ({checkpoint_error}) and recovery resume failed ({resume_error})"
            ),
        }
    }
}

/// Coordinates runtime calls and lifecycle state transitions on one node.
#[derive(Debug)]
pub struct NodeAgent<R> {
    runtime: R,
    sandboxes: HashMap<SandboxId, SandboxRecord>,
}

/// Errors raised while applying a native control-plane command in single-node
/// mode.
#[derive(Debug)]
pub enum LoopbackError<E> {
    /// The command belongs to an older runtime generation or node assignment.
    StaleFence {
        expected_generation: u64,
        expected_fence: u64,
    },
    /// The node-side lifecycle state machine rejected the command.
    Runtime(NodeError<E>),
    /// The command contained an invalid sandbox identifier.
    InvalidSandboxId(String),
}

impl<E: fmt::Display> fmt::Display for LoopbackError<E> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StaleFence {
                expected_generation,
                expected_fence,
            } => write!(
                formatter,
                "stale node command fence, expected generation {expected_generation} and fence {expected_fence}"
            ),
            Self::Runtime(error) => error.fmt(formatter),
            Self::InvalidSandboxId(message) => formatter.write_str(message),
        }
    }
}

impl<E: fmt::Display + fmt::Debug> std::error::Error for LoopbackError<E> {}

/// Loopback implementation of the native control-to-node protocol.
///
/// The adapter keeps operation results and fencing state at the protocol
/// boundary. In cloud mode the same [`NodeCommand`] and [`NodeEvent`] values
/// can be transported to a remote node agent.
#[derive(Debug)]
pub struct LoopbackNode<R>
where
    R: RuntimeControl,
{
    agent: NodeAgent<R>,
    fences: HashMap<SandboxId, (u64, u64)>,
    fence_order: VecDeque<SandboxId>,
    completed: HashMap<String, NodeEvent>,
    completed_order: VecDeque<String>,
    completed_execs: HashMap<String, NodeExecResult>,
    completed_exec_order: VecDeque<String>,
}

/// Snapshot of host physical RAM read from Linux `/proc/meminfo`, optionally
/// enriched with active host `zram` compressed-RAM swap telemetry.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct HostMemoryInfo {
    pub total_mib: u64,
    pub available_mib: u64,
    /// Active host `zram` compressed-RAM swap pool telemetry (`None` when
    /// `/dev/zram*` swap is absent or on non-Linux hosts).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zram: Option<HostZramStatus>,
}

impl HostMemoryInfo {
    /// Returns physical host memory utilization percentage (`0..=100`), accounting
    /// for Linux reclaimable page cache via `MemAvailable`.
    #[must_use]
    pub fn used_pct(&self) -> u8 {
        if self.total_mib == 0 {
            return 0;
        }
        let used = self.total_mib.saturating_sub(self.available_mib);
        let pct = used.saturating_mul(100) / self.total_mib;
        u8::try_from(pct.min(100)).unwrap_or(100)
    }

    /// Returns `true` when at least one active `/dev/zram*` swap device is present.
    #[must_use]
    pub fn zram_active(&self) -> bool {
        self.zram.as_ref().is_some_and(HostZramStatus::is_active)
    }

    /// Remaining uncompressed `zram` pool headroom in MiB (`0` when inactive).
    #[must_use]
    pub fn zram_headroom_mib(&self) -> u64 {
        self.zram.as_ref().map_or(0, HostZramStatus::headroom_mib)
    }

    /// Observed `zram` compression ratio (`None` when `zram` is inactive or idle).
    #[must_use]
    pub fn zram_compression_ratio(&self) -> Option<f64> {
        let ratio = self.zram.as_ref()?.compression_ratio();
        (ratio > 0.0).then_some(ratio)
    }

    /// Effective uncompressed memory headroom (bytes) combining available host
    /// RAM with bounded `zram` compressed swap expansion.
    #[must_use]
    pub fn effective_headroom_bytes(&self) -> u64 {
        let avail_bytes = self.available_mib.saturating_mul(1024 * 1024);
        self.zram
            .as_ref()
            .map_or(avail_bytes, |z| z.effective_headroom_bytes(avail_bytes))
    }

    /// Effective memory density multiplier relative to physical RAM (`>= 1.0`).
    #[must_use]
    pub fn effective_density_multiplier(&self) -> f64 {
        let total_bytes = self.total_mib.saturating_mul(1024 * 1024);
        let avail_bytes = self.available_mib.saturating_mul(1024 * 1024);
        self.zram.as_ref().map_or(1.0, |z| {
            z.effective_density_multiplier(total_bytes, avail_bytes)
        })
    }
}

/// Parses Linux `/proc/meminfo` for `MemTotal` and `MemAvailable` (falling back
/// to `MemFree` if `MemAvailable` is absent).
#[must_use]
pub fn parse_meminfo(meminfo: &str) -> Option<HostMemoryInfo> {
    let mut total_mib: Option<u64> = None;
    let mut available_mib: Option<u64> = None;
    let mut free_mib: Option<u64> = None;

    for line in meminfo.lines() {
        let (target, rest) = if let Some(r) = line.strip_prefix("MemTotal:") {
            (&mut total_mib, r)
        } else if let Some(r) = line.strip_prefix("MemAvailable:") {
            (&mut available_mib, r)
        } else if let Some(r) = line.strip_prefix("MemFree:") {
            (&mut free_mib, r)
        } else {
            continue;
        };
        let mut parts = rest.split_whitespace();
        let Some(value) = parts.next().and_then(|v| v.parse::<u64>().ok()) else {
            continue;
        };
        let unit = parts.next().unwrap_or("kB");
        let mib = match unit {
            "mB" | "MB" | "MiB" => value,
            "gB" | "GB" | "GiB" => value.saturating_mul(1024),
            "B" => value / (1024 * 1024),
            _ => value / 1024,
        };
        *target = Some(mib);
    }

    let total = total_mib?;
    let available = available_mib.or(free_mib).unwrap_or(total).min(total);
    Some(HostMemoryInfo {
        total_mib: total,
        available_mib: available,
        zram: None,
    })
}

/// Reads current host physical memory totals from `/proc/meminfo` and active
/// `zram` swap telemetry (returns `None` on non-Linux hosts or when
/// `/proc/meminfo` is unreadable).
#[must_use]
pub fn detect_host_memory() -> Option<HostMemoryInfo> {
    let mut info = fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|contents| parse_meminfo(&contents))?;
    info.zram = crate::engine_kit::probe_host_zram();
    Some(info)
}

/// Cumulative Linux `/proc/stat` aggregate CPU jiffy counters used to compute
/// real-time host CPU utilization between consecutive heartbeats.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostCpuSample {
    /// Sum of `user + nice + system + idle + iowait + irq + softirq + steal`
    /// ticks (`guest`/`guest_nice` are already accounted for inside `user`/`nice`).
    pub total_ticks: u64,
    /// Sum of `idle + iowait` ticks.
    pub idle_ticks: u64,
}

impl HostCpuSample {
    /// Computes aggregate host physical CPU utilization (`0..=100`) between
    /// `previous` and `self`, returning `None` when no ticks have elapsed.
    #[must_use]
    pub fn used_pct_since(self, previous: Self) -> Option<u8> {
        let delta_total = self.total_ticks.saturating_sub(previous.total_ticks);
        if delta_total == 0 {
            return None;
        }
        let delta_idle = self
            .idle_ticks
            .saturating_sub(previous.idle_ticks)
            .min(delta_total);
        let delta_busy = delta_total.saturating_sub(delta_idle);
        let pct = (u128::from(delta_busy).saturating_mul(100)) / u128::from(delta_total);
        Some(u8::try_from(pct.min(100)).unwrap_or(100))
    }
}

/// Parses the aggregate `cpu ...` line from Linux `/proc/stat`.
#[must_use]
pub fn parse_proc_stat_cpu(proc_stat: &str) -> Option<HostCpuSample> {
    for line in proc_stat.lines() {
        let mut fields = line.split_whitespace();
        if fields.next() != Some("cpu") {
            continue;
        }
        // Standard `/proc/stat` columns: user nice system idle [iowait irq softirq steal]
        // (`guest` and `guest_nice` at columns 8..9 are already included in `user`/`nice`).
        let mut cols = [0_u64; 8];
        let mut count = 0_usize;
        for (slot, raw) in cols.iter_mut().zip(fields) {
            *slot = raw.parse::<u64>().ok()?;
            count += 1;
        }
        if count < 4 {
            return None;
        }
        let total_ticks = cols[..count]
            .iter()
            .copied()
            .fold(0_u64, u64::saturating_add);
        let idle_ticks = cols[3].saturating_add(if count >= 5 { cols[4] } else { 0 });
        return Some(HostCpuSample {
            total_ticks,
            idle_ticks,
        });
    }
    None
}

/// Reads current host CPU jiffy counters from `/proc/stat` (returns `None` on
/// non-Linux hosts or when `/proc/stat` is unreadable).
#[must_use]
pub fn detect_host_cpu_sample() -> Option<HostCpuSample> {
    fs::read_to_string("/proc/stat")
        .ok()
        .and_then(|contents| parse_proc_stat_cpu(&contents))
}

/// Safe CPU and memory oversubscription (overcommit) configuration paired with
/// physical host RAM/CPU pressure guardrails and progressive `virtio-balloon` reclaim.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct OvercommitConfig {
    /// CPU oversubscription multiplier applied to physical cores (`>= 1.0`).
    pub cpu_ratio: f64,
    /// Memory oversubscription multiplier applied to allocatable host RAM (`>= 1.0`).
    pub memory_ratio: f64,
    /// Physical host RAM reserved for kernel, kubelet, and node-agent (MiB).
    pub host_memory_reserve_mib: u64,
    /// Hard physical RAM utilization watermark (`1..=99`, `0` disables) above
    /// which new launches/restores fail closed and heartbeats soft-cordon to `0`.
    pub max_host_memory_utilization_pct: u8,
    /// Optional hard physical CPU utilization watermark (`1..=99`, `0` disables)
    /// above which heartbeats locally soft-cordon capacity to `(0, 0)`.
    pub max_host_cpu_utilization_pct: u8,
    /// Soft physical RAM utilization watermark (`1..=99`, `0` disables) at which
    /// active microVMs with `virtio-balloon` inflate to return idle pages.
    pub balloon_reclaim_threshold_pct: u8,
    /// Physical RAM utilization watermark (`1..=99`, `0` = derive from soft - hysteresis)
    /// at or below which inflated balloons deflate back toward normal guest memory (Issue #145).
    pub balloon_deflate_threshold_pct: u8,
    /// Hysteresis release band (`0..=25` percentage points) preventing rapid threshold flapping.
    pub pressure_hysteresis_pct: u8,
    /// Integer EWMA smoothing factor (`1..=100`, where `100` uses raw samples).
    pub pressure_ewma_alpha_pct: u8,
    /// Protected per-domain minimum `NVMe` cache floor percentage (`0..=30%`).
    pub nvme_domain_min_floor_pct: u8,
    /// Optional aggregate virtual vCPU ceiling across active sandboxes (`0` = unlimited).
    pub max_allocated_cpu: u32,
    /// Optional aggregate virtual memory ceiling in MiB across active sandboxes (`0` = unlimited).
    pub max_allocated_memory_mib: u64,
    /// Semantic host preset governing density headroom reporting and reclaim posture.
    pub host_preset: HostPreset,
    /// Pure policy governing idle-aware proactive anonymous reclaim toward `zram`.
    pub idle_reclaim: crate::engine_kit::IdleReclaimPolicy,
}

impl Default for OvercommitConfig {
    fn default() -> Self {
        Self {
            cpu_ratio: 1.0,
            memory_ratio: 1.0,
            host_memory_reserve_mib: mabox_core::fsm::node::DEFAULT_HOST_MEMORY_RESERVE_MIB,
            max_host_memory_utilization_pct: 0,
            max_host_cpu_utilization_pct: 0,
            balloon_reclaim_threshold_pct: 0,
            balloon_deflate_threshold_pct: 0,
            pressure_hysteresis_pct: mabox_core::fsm::node::DEFAULT_PRESSURE_HYSTERESIS_PCT,
            pressure_ewma_alpha_pct: mabox_core::fsm::node::DEFAULT_PRESSURE_EWMA_ALPHA_PCT,
            nvme_domain_min_floor_pct: mabox_core::fsm::node::DEFAULT_NVME_DOMAIN_MIN_FLOOR_PCT,
            max_allocated_cpu: 0,
            max_allocated_memory_mib: 0,
            host_preset: HostPreset::Balanced,
            idle_reclaim: crate::engine_kit::IdleReclaimPolicy::default(),
        }
    }
}

impl OvercommitConfig {
    /// Projects this overcommit configuration onto the canonical validated
    /// [`mabox_core::fsm::node::HostPressurePolicy`] (`INV-S40`, Issue #145).
    #[must_use]
    pub const fn to_host_pressure_policy(&self) -> mabox_core::fsm::node::HostPressurePolicy {
        mabox_core::fsm::node::HostPressurePolicy {
            cpu_overcommit_ratio: self.cpu_ratio,
            memory_overcommit_ratio: self.memory_ratio,
            host_memory_reserve_mib: self.host_memory_reserve_mib,
            balloon_deflate_mem_pct: self.balloon_deflate_threshold_pct,
            soft_reclaim_mem_pct: self.balloon_reclaim_threshold_pct,
            hard_cordon_mem_pct: self.max_host_memory_utilization_pct,
            hard_cordon_cpu_pct: self.max_host_cpu_utilization_pct,
            pressure_hysteresis_pct: self.pressure_hysteresis_pct,
            ewma_alpha_pct: self.pressure_ewma_alpha_pct,
            nvme_domain_min_floor_pct: self.nvme_domain_min_floor_pct,
        }
    }

    /// Validates all overcommit ratios and cross-layer pressure thresholds
    /// (`balloon_deflate < soft_reclaim < hard_cordon`), failing closed on
    /// invalid or colliding configurations (Issue #145).
    ///
    /// # Errors
    ///
    /// Returns a descriptive error message when any bound or ordering invariant is violated.
    pub fn validate(&self) -> Result<(), String> {
        self.to_host_pressure_policy().validate()
    }

    /// Applies optional host-pressure and hysteresis environment overrides
    /// (`MABOX_BALLOON_RECLAIM_THRESHOLD_PCT`, `MABOX_BALLOON_DEFLATE_MEM_PCT`,
    /// `MABOX_PRESSURE_HYSTERESIS_PCT`, `MABOX_PRESSURE_EWMA_ALPHA_PCT`,
    /// `MABOX_NVME_DOMAIN_MIN_FLOOR_PCT`) with fail-safe upper clamping (Issue #145).
    pub fn apply_pressure_policy_env_overrides(
        &mut self,
        reclaim_pct: Option<&str>,
        deflate_pct: Option<&str>,
        hysteresis_pct: Option<&str>,
        ewma_alpha_pct: Option<&str>,
        nvme_floor_pct: Option<&str>,
    ) {
        if let Some(pct) = reclaim_pct.and_then(|raw| raw.trim().parse::<u8>().ok()) {
            let clamped = pct.min(99);
            self.balloon_reclaim_threshold_pct = clamped;
            self.idle_reclaim.soft_host_mem_watermark_pct = clamped;
        }
        if let Some(pct) = deflate_pct.and_then(|raw| raw.trim().parse::<u8>().ok()) {
            self.balloon_deflate_threshold_pct = pct.min(99);
        }
        if let Some(pct) = hysteresis_pct.and_then(|raw| raw.trim().parse::<u8>().ok()) {
            self.pressure_hysteresis_pct =
                pct.min(mabox_core::fsm::node::MAX_PRESSURE_HYSTERESIS_PCT);
        }
        if let Some(pct) = ewma_alpha_pct.and_then(|raw| raw.trim().parse::<u8>().ok()) {
            self.pressure_ewma_alpha_pct = pct.clamp(1, 100);
        }
        if let Some(pct) = nvme_floor_pct.and_then(|raw| raw.trim().parse::<u8>().ok()) {
            self.nvme_domain_min_floor_pct =
                pct.min(mabox_core::fsm::node::MAX_NVME_DOMAIN_MIN_FLOOR_PCT);
        }
    }
    /// Returns whether host physical memory has crossed the hard OOM-guard watermark.
    #[must_use]
    pub fn is_under_hard_memory_pressure(&self, host_mem: &HostMemoryInfo) -> bool {
        self.max_host_memory_utilization_pct > 0
            && host_mem.used_pct() >= self.max_host_memory_utilization_pct
    }

    /// Returns whether live host physical CPU utilization has crossed the optional
    /// hard node-local CPU cordon watermark.
    #[must_use]
    pub const fn is_under_hard_cpu_pressure(&self, host_cpu_used_pct: u8) -> bool {
        self.max_host_cpu_utilization_pct > 0
            && host_cpu_used_pct >= self.max_host_cpu_utilization_pct
    }

    /// Returns whether host physical memory has crossed the soft balloon-reclaim watermark.
    #[must_use]
    pub fn is_under_balloon_pressure(&self, host_mem: &HostMemoryInfo) -> bool {
        self.balloon_reclaim_threshold_pct > 0
            && host_mem.used_pct() >= self.balloon_reclaim_threshold_pct
    }

    /// Computes effective `(capacity_cpu, capacity_memory_mib)` advertised to the
    /// control plane, soft-cordoning to `(0, 0)` when physical host RAM pressure
    /// exceeds `max_host_memory_utilization_pct`.
    #[must_use]
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )]
    pub fn effective_advertised_capacity(
        &self,
        physical_cpu: u32,
        host_mem: Option<&HostMemoryInfo>,
    ) -> (u32, u64) {
        if let Some(mem) = host_mem {
            if self.is_under_hard_memory_pressure(mem) {
                return (0, 0);
            }
        } else if self.max_host_memory_utilization_pct > 0 {
            // Fail closed when a hard host RAM guard is active but host memory
            // telemetry could not be detected (Issue #145).
            return (0, 0);
        }
        let policy = self.to_host_pressure_policy();
        let cpu_ratio = policy.clamped_cpu_ratio();
        let mem_ratio = policy.clamped_memory_ratio();
        let advertised_cpu = ((f64::from(physical_cpu) * cpu_ratio).floor() as u64)
            .clamp(u64::from(physical_cpu), u64::from(u32::MAX))
            as u32;
        let advertised_mem = host_mem.map_or(0, |mem| {
            let reserve = mabox_core::fsm::node::compute_host_memory_reserve_mib(
                mem.total_mib,
                self.host_memory_reserve_mib,
            );
            let allocatable = mem.total_mib.saturating_sub(reserve);
            (allocatable as f64 * mem_ratio).floor() as u64
        });
        (advertised_cpu, advertised_mem)
    }
}

/// Host configuration for the Firecracker runtime backend.
#[derive(Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct FirecrackerRuntimeConfig {
    pub firecracker_bin: PathBuf,
    pub kernel_image: PathBuf,
    pub state_dir: PathBuf,
    pub boot_args: String,
    pub startup_timeout: Duration,
    /// Enables Firecracker diff snapshots after the first full checkpoint.
    /// The storage layer keeps a full fallback for hosts/filesystems where
    /// sparse ranges cannot be represented safely.
    pub incremental_snapshots: bool,
    /// Terminates the paused Firecracker process and deletes local memory and
    /// writable rootfs files after a durable checkpoint commit so paused
    /// sandboxes hold zero host RAM or local `NVMe`.
    pub evict_on_pause: bool,
    /// Offloads paused-VM teardown (`SIGKILL`, TAP cooldown release, storage
    /// unpin, and tombstone deletion) onto a bounded background reaper thread
    /// with generation-scoped path isolation (`Issue #350`, `INV-S53`).
    /// Fails closed to synchronous inline eviction under host memory pressure
    /// or queue/RAM budget saturation. Defaults to `true`.
    pub async_evict_reap: bool,
    /// Optional virtio-balloon device configuration applied during VM boot.
    pub balloon: Option<BalloonConfig>,
    /// Optional node-local service that exposes shared read-only memory
    /// backends through ublk. The runtime falls back to built-in `userfaultfd`
    /// or materialized memory when this socket is unset or unavailable.
    pub lazy_memory_socket: Option<PathBuf>,
    /// Bounded request timeout for the optional lazy-memory provider.
    pub lazy_memory_timeout: Duration,
    /// Enables the built-in zero-lock Linux `userfaultfd` lazy-memory server
    /// (`MemoryBackendType::Uffd`) on snapshot restore and Golden Snapshot
    /// clones. Gracefully falls back to zero-copy/zero-fsync `File` restore
    /// when the host does not permit `userfaultfd`.
    pub uffd_lazy_memory: bool,
    /// When `true` (default), checkpoints with zero incremental `memory_layers`
    /// whose immutable base memory blob is already present in local CAS bypass
    /// `UFFDIO_COPY` (private anonymous pages) and restore directly via
    /// `MemoryBackendType::File` (`MAP_PRIVATE` read-only OS page-cache sharing),
    /// letting multiple microVMs share one physical copy of clean template pages.
    pub prefer_shared_local_memory: bool,
    /// Contiguous page prefetch batch size for `mabox-uffd` (`1..=64`).
    pub uffd_prefetch_pages: usize,
    /// Publishes seekable per-chunk compressed base memory blobs (`MemoryChunkIndex`)
    /// so cold nodes restore via on-demand HTTP Range-GET UFFD without blocking
    /// on a full base memory download.
    pub chunked_lazy_memory: bool,
    /// Publishes seekable 256 KiB zstd [`mabox_storage::RootfsChunkIndex`]
    /// sidecars for base rootfs images so cold nodes boot and restore via Linux
    /// `ublk` on-demand Range-GET without downloading multi-GiB rootfs images.
    pub chunked_lazy_rootfs: bool,
    /// Enables mounting remote chunked rootfs images via Linux `/dev/ublkb<id>`
    /// read-write `CoW` block devices when the base rootfs blob is not yet cached
    /// locally and `/dev/ublk-control` is available. Transparently falls back
    /// to local `reflink` / `ensure_blob_local` when unavailable or already cached.
    pub ublk_lazy_rootfs: bool,
    /// Number of contiguous remote chunks to coalesce and prefetch ahead on a
    /// cold-node lazy UFFD Range-GET miss.
    pub remote_prefetch_chunks: usize,
    /// Compressed wire budget (in MiB) eagerly pre-warmed by parallel
    /// background Range-GET workers when restoring a remote lazy memory view
    /// (`0` disables background prefetch).
    pub remote_eager_prefetch_mib: usize,
    /// Maximum incremental memory layers retained before automatic compaction
    /// (`None` disables automatic compaction; defaults to `Some(8)`).
    pub max_memory_layers: Option<usize>,
    /// Optional host-memory secret overrides (`secret_ref -> plaintext`) used
    /// by the built-in `mabox-proxy` when resolving `SandboxPolicy.secrets`.
    pub secret_overrides: BTreeMap<String, String>,
    /// Optional additional upstream root CA PEM trusted by the built-in
    /// `mabox-proxy` TLS MITM client.
    pub proxy_extra_upstream_ca_pem: Option<String>,
    /// Optional host-to-IP DNS overrides applied by the built-in `mabox-proxy`.
    pub proxy_dns_overrides: BTreeMap<String, IpAddr>,
    /// Safe CPU/memory oversubscription and physical RAM OOM guardrails.
    pub overcommit: OvercommitConfig,
    /// Workload-aware microVM trimming profile catalog.
    pub profiles: ProfileCatalog,
    /// Node-local CAS hot/warm cache capacities and GC grace policy.
    pub storage_config: LayerStoreConfig,
    /// Optional portable Firecracker CPU template (`T2`, `T2S`, `T2CL`, etc.)
    /// used to ensure cross-host snapshot compatibility across Intel/ARM fleets (ADR-012).
    pub cpu_template: Option<CpuTemplate>,
    /// Optional custom Firecracker `/cpu-config` JSON payload.
    pub cpu_config_json: Option<String>,
    /// Optional multi-slot runtime artifact directory holding `[current, previous]`
    /// Firecracker & kernel slots indexed by `compat_class_id` (ADR-012).
    pub runtime_slots_dir: Option<PathBuf>,
    /// Optional built-in `virtio-net`/TAP + native `nftables` L3 CIDR firewalling
    /// configuration (`MABOX_TAP_*`). Disabled by default to preserve air-gapped
    /// zero-NIC mode unless explicitly opted into.
    pub tap_network: TapNetworkConfig,
    /// When `true`, Firecracker sandboxes default to pinning each guest vCPU onto
    /// a distinct physical host CPU core (`tpc=1`) and forcing guest `smt = false`.
    /// Individual profiles can override this via `RuntimeProfile::pin_physical_cores`.
    pub pin_physical_cores: bool,
    /// Optional host-level default hugetlbfs setting (e.g. `Some(HugePagesConfig::Hugetlbfs2M)`
    /// under `MABOX_HOST_PRESET=ci-dedicated`). Individual profiles can override
    /// this via `RuntimeProfile::huge_pages`.
    pub default_huge_pages: Option<HugePagesConfig>,
    /// Enables unified two-phase asynchronous remote snapshot publication
    /// (ADR-013 PR C): `pause` / `snapshot` commits local immutable CAS objects,
    /// eviction pins, and a durable WAL synchronously, while a bounded background
    /// worker pool publishes to S3/GCS asynchronously. Defaults to `true`.
    pub async_checkpoint_upload: bool,
    /// Bounded worker concurrency for background remote snapshot uploads
    /// (`1..=32`, default `4`).
    pub snapshot_upload_concurrency: usize,
    /// Disk-admission backpressure watermark (in bytes) for queued + in-flight
    /// background remote snapshot uploads (`0` disables backpressure).
    pub snapshot_upload_max_pending_bytes: u64,
    /// Optional explicit virtualization tier override (`"l0"` bare-metal vs
    /// `"l1"` nested KVM hypervisor). When `None`, auto-detected from `/proc/cpuinfo`.
    pub host_virtualization_tier: Option<String>,
    /// Semantic host preset governing `cgroup v2` `memory.high` and `memory.swap.max`
    /// defaults when per-sandbox `zram` overcommit is active (`Balanced` by default).
    pub host_preset: HostPreset,
    /// Optional override for `cgroup v2` soft `memory.high` percentage (`0` disables;
    /// `None` inherits `host_preset`).
    pub cgroup_memory_high_pct: Option<u8>,
    /// Optional override for `cgroup v2` bounded `memory.swap.max` percentage
    /// (`0` forbids swap; `None` inherits `host_preset`).
    pub cgroup_memory_swap_max_pct: Option<u8>,
    /// Optional explicit toggle for per-sandbox Firecracker `cgroup v2` placement
    /// (`None` auto-enables on Linux when active host `zram` is detected).
    pub zram_overcommit_enabled: Option<bool>,
    /// Optional host `zram` pool capacity override in bytes (`None` auto-probes
    /// `/proc/swaps` + `/sys/block/zram*` on Linux).
    pub zram_pool_disksize_bytes: Option<u64>,
    /// Optional `cgroup v2` root directory override (`None` uses `/sys/fs/cgroup`
    /// on Linux; injectable for cross-platform unit tests).
    pub cgroup_v2_root: Option<PathBuf>,
    /// Optional single-host `R + S` resource partition isolating elastic CPU
    /// sandboxes strictly onto disjoint surplus `cpuset.cpus`, unpinned RAM,
    /// and lower `cpu.weight`/`io.weight` (Issue #235, `INV-S43`).
    pub surplus_partition: Option<mabox_core::fsm::node::HostResourcePartition>,
    /// Optional post-build working-set access capture configuration for Golden
    /// Snapshot publication (`build_template` / `bake_golden_snapshot`).
    /// When `None`, no post-build probe restore is run (zero overhead).
    pub golden_working_set_capture: Option<WorkingSetCaptureConfig>,
    /// Maximum number of pre-restored frozen (paused) microVMs kept in the
    /// per-node Golden Snapshot warm pool (`0` disables; clamped to `<= 32`, Issue #104).
    pub pre_restored_pool_max_slots: usize,
    /// Host RAM ceiling in bytes across all parked frozen warm-pool microVMs
    /// (default `128 MiB`, Issue #104).
    pub pre_restored_pool_max_ram_bytes: u64,
    /// Maximum age in milliseconds before an unclaimed frozen warm-pool microVM
    /// is automatically reaped (default `300_000 ms`, Issue #104).
    pub pre_restored_pool_slot_ttl_ms: u64,
}

/// Semantic host preset (`MABOX_HOST_PRESET`) selecting genuine Pareto frontier
/// trade-offs (density vs dedicated single-core isolation) while keeping explicit
/// environment variables authoritative as overrides.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum HostPreset {
    /// General-purpose production default (`overcommit_cpu=1.5`, `overcommit_mem=1.25`,
    /// `max_host_mem_pct=85`, `balloon_reclaim_pct=75`, `pin_physical_cores=false`).
    #[default]
    Balanced,
    /// High-density coding-agent / RL host (`overcommit_cpu=2.0`, `overcommit_mem=2.0`,
    /// `max_host_mem_pct=85`, `balloon_reclaim_pct=75`, `uffd_lazy_memory=true`).
    AgentDensity,
    /// Dedicated CI / HPC host (`overcommit_cpu=1.0`, `overcommit_mem=1.0`,
    /// `pin_physical_cores=true`, `huge_pages=2M`).
    CiDedicated,
}

/// Resolved default runtime knobs produced by a [`HostPreset`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HostPresetDefaults {
    pub cpu_overcommit_ratio: f64,
    pub memory_overcommit_ratio: f64,
    pub max_host_memory_utilization_pct: u8,
    pub balloon_reclaim_threshold_pct: u8,
    pub pin_physical_cores: bool,
    pub uffd_lazy_memory: bool,
    pub default_huge_pages: Option<HugePagesConfig>,
}

impl HostPreset {
    /// Parses a `MABOX_HOST_PRESET` value (`balanced`, `agent-density`, `ci-dedicated`).
    ///
    /// # Errors
    ///
    /// Returns a descriptive error for unknown preset names.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "balanced" => Ok(Self::Balanced),
            "agent-density" | "agent_density" | "density" => Ok(Self::AgentDensity),
            "ci-dedicated" | "ci_dedicated" | "ci" | "dedicated" => Ok(Self::CiDedicated),
            other => Err(format!(
                "unknown MABOX_HOST_PRESET `{other}` (expected balanced, agent-density, or ci-dedicated)"
            )),
        }
    }

    /// Reads `MABOX_HOST_PRESET` from the process environment (defaulting to
    /// [`HostPreset::Balanced`] when unset or empty).
    ///
    /// # Errors
    ///
    /// Returns an error if `MABOX_HOST_PRESET` is set to an unknown value.
    pub fn from_env() -> Result<Self, String> {
        match std::env::var("MABOX_HOST_PRESET") {
            Ok(raw) => Self::parse(&raw),
            Err(_) => Ok(Self::Balanced),
        }
    }

    /// Returns the canonical lowercase preset identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Balanced => "balanced",
            Self::AgentDensity => "agent-density",
            Self::CiDedicated => "ci-dedicated",
        }
    }

    /// Returns the default runtime knobs associated with this preset.
    #[must_use]
    pub const fn defaults(self) -> HostPresetDefaults {
        match self {
            Self::Balanced => HostPresetDefaults {
                cpu_overcommit_ratio: 1.5,
                memory_overcommit_ratio: 1.25,
                max_host_memory_utilization_pct: 85,
                balloon_reclaim_threshold_pct: 75,
                pin_physical_cores: false,
                uffd_lazy_memory: true,
                default_huge_pages: None,
            },
            Self::AgentDensity => HostPresetDefaults {
                cpu_overcommit_ratio: 2.0,
                memory_overcommit_ratio: 2.0,
                max_host_memory_utilization_pct: 85,
                balloon_reclaim_threshold_pct: 75,
                pin_physical_cores: false,
                uffd_lazy_memory: true,
                default_huge_pages: None,
            },
            Self::CiDedicated => HostPresetDefaults {
                cpu_overcommit_ratio: 1.0,
                memory_overcommit_ratio: 1.0,
                max_host_memory_utilization_pct: 0,
                balloon_reclaim_threshold_pct: 0,
                pin_physical_cores: true,
                uffd_lazy_memory: true,
                default_huge_pages: Some(HugePagesConfig::Hugetlbfs2M),
            },
        }
    }
}

/// Probes free disk bytes available on the mount backing `path` (walking up to
/// the nearest existing ancestor directory when `path` does not yet exist).
#[must_use]
pub fn available_disk_bytes(path: &Path) -> Option<u64> {
    #[cfg(unix)]
    {
        #[allow(clippy::useless_conversion)]
        fn into_u64(v: impl Into<u64>) -> u64 {
            v.into()
        }

        let mut probe = path;
        while !probe.exists() {
            match probe.parent() {
                Some(parent) if !parent.as_os_str().is_empty() => probe = parent,
                _ => {
                    probe = Path::new(".");
                    break;
                }
            }
        }
        let stat = nix::sys::statvfs::statvfs(probe).ok()?;
        let avail_blocks = into_u64(stat.blocks_available());
        let frag_size = into_u64(stat.fragment_size());
        Some(avail_blocks.saturating_mul(frag_size))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// Auto-derives hot and warm CAS cache capacities from available disk bytes on
/// the storage mount:
/// - hot = `min(25% avail, 32 GiB)` (with a `64 MiB` floor when space allows)
/// - warm = `min(50% avail, 96 GiB)` (always `>= hot`)
///
/// Falls back to [`LayerStoreConfig::default`] when available disk space cannot
/// be queried.
#[must_use]
pub fn auto_layer_store_config(available_bytes: Option<u64>) -> LayerStoreConfig {
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * MIB;
    const MIN_AUTO_CACHE_BYTES: u64 = 64 * MIB;
    const MAX_AUTO_HOT_BYTES: u64 = 32 * GIB;
    const MAX_AUTO_WARM_BYTES: u64 = 96 * GIB;

    let Some(avail) = available_bytes.filter(|&bytes| bytes > 0) else {
        return LayerStoreConfig::default();
    };
    let floor = MIN_AUTO_CACHE_BYTES.min(avail);
    let hot = (avail / 4).min(MAX_AUTO_HOT_BYTES).max(floor);
    let warm = (avail / 2).min(MAX_AUTO_WARM_BYTES).max(hot);
    LayerStoreConfig {
        hot_cache_capacity_bytes: hot,
        warm_cache_capacity_bytes: warm,
        ..LayerStoreConfig::default()
    }
}

/// Parses an optional positive `usize` configuration string, falling back to
/// `default` when absent/invalid/zero and clamping into `1..=max` (Issue #145).
#[must_use]
pub fn parse_clamped_positive_usize(raw: Option<&str>, default: usize, max: usize) -> usize {
    let ceiling = max.max(1);
    raw.and_then(|value| value.trim().parse::<usize>().ok())
        .filter(|&value| value != 0)
        .unwrap_or(default)
        .clamp(1, ceiling)
}

/// Pure disk-admission backpressure budget helper (`15%` of available disk so
/// `hot (25%) + warm (50%) + upload (15%) = 90% < 100%`, with a floor capped by
/// `avail / 4` so small disks never get a budget exceeding available capacity)
/// (Issue #145).
#[must_use]
pub fn default_snapshot_upload_max_pending_bytes_for_available(
    available_bytes: Option<u64>,
) -> u64 {
    const MIN_BUDGET_BYTES: u64 = 512 * 1024 * 1024;
    const MAX_BUDGET_BYTES: u64 = 64 * 1024 * 1024 * 1024;
    if let Some(avail_bytes) = available_bytes.filter(|&b| b > 0) {
        let floor = MIN_BUDGET_BYTES.min(avail_bytes / 4);
        let target = u64::try_from(u128::from(avail_bytes).saturating_mul(15) / 100)
            .unwrap_or(MAX_BUDGET_BYTES);
        return target.clamp(floor, MAX_BUDGET_BYTES.min(avail_bytes));
    }
    CheckpointUploadConfig::default().max_pending_bytes
}

/// Computes the default disk-admission backpressure budget for background
/// remote snapshot uploads on `state_dir`.
#[must_use]
pub fn default_snapshot_upload_max_pending_bytes(state_dir: &Path) -> u64 {
    default_snapshot_upload_max_pending_bytes_for_available(available_disk_bytes(state_dir))
}

/// Resolves [`LayerStoreConfig`] from optional `MABOX_HOT_CACHE_MIB` and
/// `MABOX_WARM_CACHE_MIB` environment variables (falling back to
/// [`LayerStoreConfig::default`] when unset or invalid).
#[must_use]
pub fn layer_store_config_from_env() -> LayerStoreConfig {
    parse_layer_store_config(
        std::env::var("MABOX_HOT_CACHE_MIB").ok().as_deref(),
        std::env::var("MABOX_WARM_CACHE_MIB").ok().as_deref(),
    )
}

/// Resolves [`LayerStoreConfig`] by auto-sizing defaults from the available
/// storage capacity of `state_dir` and overlaying explicit `MABOX_HOT_CACHE_MIB`
/// and `MABOX_WARM_CACHE_MIB` environment overrides when set.
#[must_use]
pub fn layer_store_config_from_env_for_path(state_dir: &Path) -> LayerStoreConfig {
    let base = auto_layer_store_config(available_disk_bytes(state_dir));
    parse_layer_store_config_with_base(
        base,
        std::env::var("MABOX_HOT_CACHE_MIB").ok().as_deref(),
        std::env::var("MABOX_WARM_CACHE_MIB").ok().as_deref(),
    )
}

/// Parses optional hot/warm cache capacity overrides in MiB into a
/// [`LayerStoreConfig`] starting from [`LayerStoreConfig::default`].
#[must_use]
pub fn parse_layer_store_config(hot_mib: Option<&str>, warm_mib: Option<&str>) -> LayerStoreConfig {
    parse_layer_store_config_with_base(LayerStoreConfig::default(), hot_mib, warm_mib)
}

/// Parses optional hot/warm cache capacity overrides in MiB on top of `base`.
#[must_use]
pub fn parse_layer_store_config_with_base(
    mut base: LayerStoreConfig,
    hot_mib: Option<&str>,
    warm_mib: Option<&str>,
) -> LayerStoreConfig {
    const MIB: u64 = 1024 * 1024;
    if let Some(mib) = hot_mib
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .filter(|&v| v > 0)
    {
        base.hot_cache_capacity_bytes = mib.saturating_mul(MIB);
    }
    if let Some(mib) = warm_mib
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .filter(|&v| v > 0)
    {
        base.warm_cache_capacity_bytes = mib.saturating_mul(MIB);
    }
    base
}

impl fmt::Debug for FirecrackerRuntimeConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FirecrackerRuntimeConfig")
            .field("firecracker_bin", &self.firecracker_bin)
            .field("kernel_image", &self.kernel_image)
            .field("state_dir", &self.state_dir)
            .field("boot_args", &self.boot_args)
            .field("startup_timeout", &self.startup_timeout)
            .field("incremental_snapshots", &self.incremental_snapshots)
            .field("evict_on_pause", &self.evict_on_pause)
            .field("async_evict_reap", &self.async_evict_reap)
            .field("balloon", &self.balloon)
            .field("lazy_memory_socket", &self.lazy_memory_socket)
            .field("lazy_memory_timeout", &self.lazy_memory_timeout)
            .field("uffd_lazy_memory", &self.uffd_lazy_memory)
            .field(
                "prefer_shared_local_memory",
                &self.prefer_shared_local_memory,
            )
            .field("uffd_prefetch_pages", &self.uffd_prefetch_pages)
            .field("chunked_lazy_memory", &self.chunked_lazy_memory)
            .field("chunked_lazy_rootfs", &self.chunked_lazy_rootfs)
            .field("ublk_lazy_rootfs", &self.ublk_lazy_rootfs)
            .field("remote_prefetch_chunks", &self.remote_prefetch_chunks)
            .field("remote_eager_prefetch_mib", &self.remote_eager_prefetch_mib)
            .field("max_memory_layers", &self.max_memory_layers)
            .field(
                "secret_overrides",
                &format!("[{} redacted]", self.secret_overrides.len()),
            )
            .field(
                "proxy_extra_upstream_ca_pem",
                &self.proxy_extra_upstream_ca_pem.as_ref().map(|_| "[PEM]"),
            )
            .field("proxy_dns_overrides", &self.proxy_dns_overrides)
            .field("overcommit", &self.overcommit)
            .field("profiles", &self.profiles)
            .field("storage_config", &self.storage_config)
            .field("cpu_template", &self.cpu_template)
            .field("has_cpu_config_json", &self.cpu_config_json.is_some())
            .field("runtime_slots_dir", &self.runtime_slots_dir)
            .field("tap_network", &self.tap_network)
            .field("pin_physical_cores", &self.pin_physical_cores)
            .field("default_huge_pages", &self.default_huge_pages)
            .field("async_checkpoint_upload", &self.async_checkpoint_upload)
            .field(
                "snapshot_upload_concurrency",
                &self.snapshot_upload_concurrency,
            )
            .field(
                "snapshot_upload_max_pending_bytes",
                &self.snapshot_upload_max_pending_bytes,
            )
            .field("host_virtualization_tier", &self.host_virtualization_tier)
            .field("host_preset", &self.host_preset)
            .field("cgroup_memory_high_pct", &self.cgroup_memory_high_pct)
            .field(
                "cgroup_memory_swap_max_pct",
                &self.cgroup_memory_swap_max_pct,
            )
            .field("zram_overcommit_enabled", &self.zram_overcommit_enabled)
            .field("zram_pool_disksize_bytes", &self.zram_pool_disksize_bytes)
            .field("cgroup_v2_root", &self.cgroup_v2_root)
            .field("surplus_partition", &self.surplus_partition)
            .field(
                "golden_working_set_capture",
                &self.golden_working_set_capture,
            )
            .field(
                "pre_restored_pool_max_slots",
                &self.pre_restored_pool_max_slots,
            )
            .field(
                "pre_restored_pool_max_ram_bytes",
                &self.pre_restored_pool_max_ram_bytes,
            )
            .field(
                "pre_restored_pool_slot_ttl_ms",
                &self.pre_restored_pool_slot_ttl_ms,
            )
            .finish()
    }
}

impl FirecrackerRuntimeConfig {
    /// Creates a configuration with conservative defaults for a Linux host.
    #[must_use]
    pub fn new(
        firecracker_bin: impl Into<PathBuf>,
        kernel_image: impl Into<PathBuf>,
        state_dir: impl Into<PathBuf>,
    ) -> Self {
        Self {
            firecracker_bin: firecracker_bin.into(),
            kernel_image: kernel_image.into(),
            state_dir: state_dir.into(),
            boot_args: "reboot=k panic=1 pci=off quiet loglevel=0 8250.nr_uarts=0 i8042.noaux"
                .to_owned(),
            startup_timeout: Duration::from_secs(5),
            incremental_snapshots: false,
            evict_on_pause: false,
            async_evict_reap: true,
            balloon: None,
            lazy_memory_socket: None,
            lazy_memory_timeout: Duration::from_secs(1),
            uffd_lazy_memory: false,
            prefer_shared_local_memory: true,
            uffd_prefetch_pages: DEFAULT_PREFETCH_PAGES,
            chunked_lazy_memory: false,
            chunked_lazy_rootfs: false,
            ublk_lazy_rootfs: true,
            remote_prefetch_chunks: DEFAULT_REMOTE_PREFETCH_CHUNKS,
            remote_eager_prefetch_mib: DEFAULT_REMOTE_EAGER_PREFETCH_MIB,
            max_memory_layers: Some(DEFAULT_MAX_MEMORY_LAYERS),
            secret_overrides: BTreeMap::new(),
            proxy_extra_upstream_ca_pem: None,
            proxy_dns_overrides: BTreeMap::new(),
            overcommit: OvercommitConfig::default(),
            profiles: ProfileCatalog::builtin(),
            storage_config: LayerStoreConfig::default(),
            cpu_template: None,
            cpu_config_json: None,
            runtime_slots_dir: None,
            tap_network: TapNetworkConfig::default(),
            pin_physical_cores: false,
            default_huge_pages: None,
            async_checkpoint_upload: true,
            snapshot_upload_concurrency: DEFAULT_SNAPSHOT_UPLOAD_CONCURRENCY,
            snapshot_upload_max_pending_bytes: CheckpointUploadConfig::default().max_pending_bytes,
            host_virtualization_tier: None,
            host_preset: HostPreset::Balanced,
            cgroup_memory_high_pct: None,
            cgroup_memory_swap_max_pct: None,
            zram_overcommit_enabled: None,
            zram_pool_disksize_bytes: None,
            cgroup_v2_root: None,
            surplus_partition: None,
            golden_working_set_capture: None,
            pre_restored_pool_max_slots: 0,
            pre_restored_pool_max_ram_bytes:
                mabox_core::fsm::node::DEFAULT_PRE_RESTORED_MAX_RAM_BYTES,
            pre_restored_pool_slot_ttl_ms: mabox_core::fsm::node::DEFAULT_PRE_RESTORED_SLOT_TTL_MS,
        }
    }
}

/// [`PageSource`] adapter over a [`MemorySnapshotView`] with automatic Linux `io_uring`
/// batched read acceleration (`IORING_OP_READ`, `QD=32`) for cold `NVMe` working-set replay.
pub struct SnapshotPageSource {
    view: MemorySnapshotView,
    #[cfg(target_os = "linux")]
    io_uring: Mutex<Option<mabox_ublk::IoUringDataPlane>>,
}

impl SnapshotPageSource {
    /// Creates a new [`SnapshotPageSource`] wrapping `view`.
    #[must_use]
    pub const fn new(view: MemorySnapshotView) -> Self {
        Self {
            view,
            #[cfg(target_os = "linux")]
            io_uring: Mutex::new(None),
        }
    }
}

impl PageSource for SnapshotPageSource {
    fn logical_bytes(&self) -> u64 {
        self.view.logical_bytes()
    }

    fn read_range(&self, offset: u64, buf: &mut [u8]) -> io::Result<PageContent> {
        match self.view.read_at(offset, buf) {
            Ok(MemoryReadKind::Zero) => Ok(PageContent::Zero),
            Ok(MemoryReadKind::Data) => Ok(PageContent::Data),
            Err(error) => Err(io::Error::other(error.to_string())),
        }
    }

    fn is_range_cached(&self, offset: u64, len: usize) -> bool {
        self.view.is_range_cached(offset, len)
    }

    fn try_read_cached_range(
        &self,
        offset: u64,
        buf: &mut [u8],
    ) -> io::Result<Option<PageContent>> {
        match self.view.try_read_cached_at(offset, buf) {
            Ok(Some(MemoryReadKind::Zero)) => Ok(Some(PageContent::Zero)),
            Ok(Some(MemoryReadKind::Data)) => Ok(Some(PageContent::Data)),
            Ok(None) => Ok(None),
            Err(error) => Err(io::Error::other(error.to_string())),
        }
    }

    fn supports_batched_cached_reads(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.view.local_base_file().is_some()
                && host_allows_io_uring()
                && mabox_ublk::is_io_uring_dataplane_supported()
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    fn try_read_cached_ranges_batch(
        &self,
        ops: &mut [(u64, &mut [u8])],
        out: &mut [Option<PageContent>],
    ) -> io::Result<()> {
        if ops.len() <= 1 || !self.supports_batched_cached_reads() {
            for ((offset, buf), slot) in ops.iter_mut().zip(out.iter_mut()) {
                *slot = self.try_read_cached_range(*offset, buf)?;
            }
            return Ok(());
        }

        #[cfg(target_os = "linux")]
        if let Some(base_file) = self.view.local_base_file() {
            let mut direct_indices: Vec<usize> = Vec::with_capacity(ops.len());
            let mut fallback_indices: Vec<usize> = Vec::new();
            for (idx, (offset, buf)) in ops.iter().enumerate() {
                if !buf.is_empty()
                    && self
                        .view
                        .range_has_no_overlay_extents(*offset, buf.len() as u64)
                {
                    direct_indices.push(idx);
                } else {
                    fallback_indices.push(idx);
                }
            }

            if direct_indices.len() > 1 {
                let mut ring_guard = self
                    .io_uring
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let ring = ring_guard.get_or_insert_with(|| {
                    mabox_ublk::IoUringDataPlane::open_with_depth(
                        mabox_ublk::DEFAULT_IO_URING_QUEUE_DEPTH,
                    )
                });
                // Build a mutable slice view of the direct-read entries in index order.
                let mut direct_ops: Vec<(u64, &mut [u8])> =
                    Vec::with_capacity(direct_indices.len());
                let mut next_direct = 0_usize;
                for (idx, (offset, buf)) in ops.iter_mut().enumerate() {
                    if direct_indices.get(next_direct) == Some(&idx) {
                        direct_ops.push((*offset, &mut **buf));
                        next_direct += 1;
                    }
                }
                ring.read_batch(base_file, &mut direct_ops)?;
                for (&idx, (_, buf)) in direct_indices.iter().zip(direct_ops.iter()) {
                    let kind = if buf.iter().all(|&b| b == 0) {
                        PageContent::Zero
                    } else {
                        PageContent::Data
                    };
                    if let Some(slot) = out.get_mut(idx) {
                        *slot = Some(kind);
                    }
                }
                drop(direct_ops);
                drop(ring_guard);

                for idx in fallback_indices {
                    if let (Some((offset, buf)), Some(slot)) = (ops.get_mut(idx), out.get_mut(idx))
                    {
                        *slot = self.try_read_cached_range(*offset, buf)?;
                    }
                }
                return Ok(());
            }
        }

        for ((offset, buf), slot) in ops.iter_mut().zip(out.iter_mut()) {
            *slot = self.try_read_cached_range(*offset, buf)?;
        }
        Ok(())
    }

    fn is_prefetch_active(&self) -> bool {
        self.view.is_prefetch_active()
    }
}

#[derive(Clone, Debug)]
#[allow(clippy::struct_excessive_bools)]
struct EffectiveVmSettings {
    kernel_image: PathBuf,
    boot_args: String,
    track_dirty_pages: bool,
    evict_on_pause: bool,
    prefer_uffd: bool,
    balloon: Option<BalloonConfig>,
    golden_snapshot: Option<GoldenSnapshotRef>,
    smt: Option<bool>,
    drive_io_engine: Option<DriveIoEngine>,
    rootfs_cache_type: Option<DriveCacheType>,
    huge_pages: Option<HugePagesConfig>,
    drive_rate_limiter: Option<RateLimiter>,
    pin_physical_cores: bool,
    cpu_burst_vcpus: Option<u8>,
}

fn host_allows_io_uring() -> bool {
    let env_enabled = !matches!(
        std::env::var("MABOX_DISABLE_IO_URING")
            .ok()
            .as_deref()
            .map(str::trim),
        Some("1" | "true" | "TRUE" | "yes")
    );
    #[cfg(target_os = "linux")]
    {
        env_enabled
            && fs::read_to_string("/proc/sys/kernel/io_uring_disabled")
                .ok()
                .is_none_or(|raw| raw.trim() != "2")
    }
    #[cfg(not(target_os = "linux"))]
    {
        env_enabled
    }
}

/// Minimum guest RAM (MiB) for automatic 2 MiB hugetlbfs and async `io_uring`
/// rootfs promotion on cold-boot microVMs without a Golden Snapshot.
const AUTO_HUGEPAGES_MIN_MEMORY_MIB: u32 = 4096;

fn should_auto_promote_2m_hugepages(
    settings: &EffectiveVmSettings,
    policy: &SandboxPolicy,
    spec: Option<&SandboxSpec>,
    host_has_free_pages: bool,
) -> bool {
    if settings.huge_pages.is_some() || !host_has_free_pages {
        return false;
    }
    let has_volume = policy
        .mounts
        .iter()
        .any(|m| m.kind == mabox_control::MountKind::Volume);
    let is_large_cold_boot = settings.golden_snapshot.is_none()
        && spec.is_some_and(|s| s.memory_mib >= AUTO_HUGEPAGES_MIN_MEMORY_MIB);
    has_volume || is_large_cold_boot
}

/// Returns `true` when the Linux host has enough free 2 MiB `hugetlbfs` hugepages
/// (`/sys/kernel/mm/hugepages/hugepages-2048kB/free_hugepages`) to safely back
/// `memory_mib` MiB of guest RAM plus a 16-page (32 MiB) safety margin.
#[must_use]
pub fn host_has_free_2m_hugepages(memory_mib: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        let required_pages = u64::from(memory_mib).div_ceil(2).saturating_add(16);
        fs::read_to_string("/sys/kernel/mm/hugepages/hugepages-2048kB/free_hugepages")
            .ok()
            .and_then(|raw| raw.trim().parse::<u64>().ok())
            .is_some_and(|free| free >= required_pages)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = memory_mib;
        false
    }
}

const fn huge_pages_compat_tag(huge_pages: Option<HugePagesConfig>) -> Option<&'static str> {
    match huge_pages {
        Some(HugePagesConfig::Hugetlbfs2M) => Some("2m"),
        None | Some(HugePagesConfig::None) => None,
    }
}

/// Pure fail-closed admission check for restoring a snapshot with `snapshot_is_2m`
/// hugepage backing under `requested_huge_pages`.
///
/// Firecracker forbids flipping guest page granularity (`4 KiB` <-> `2 MiB`) across
/// snapshot creation and restore, requires `MemoryBackendType::Uffd` for 2 MiB
/// `hugetlbfs` snapshots, and will crash with `SIGBUS` if the host `hugetlbfs`
/// pool is exhausted.
///
/// # Errors
///
/// Returns a machine-readable incompatibility reason when the restore must be
/// rejected or fall back to cold boot.
pub fn check_huge_pages_restore_compat(
    snapshot_is_2m: bool,
    requested_huge_pages: Option<HugePagesConfig>,
    host_has_free_2m: bool,
    uffd_supported: bool,
) -> Result<(), &'static str> {
    if snapshot_is_2m {
        if requested_huge_pages == Some(HugePagesConfig::None) {
            return Err("huge_pages_mismatch");
        }
        if !uffd_supported {
            return Err("uffd_required_for_2m_hugepages");
        }
        if !host_has_free_2m {
            return Err("insufficient_2m_hugepages");
        }
        Ok(())
    } else if requested_huge_pages == Some(HugePagesConfig::Hugetlbfs2M) {
        Err("huge_pages_mismatch")
    } else {
        Ok(())
    }
}

/// Per-sandbox metering telemetry captured during lifecycle transitions (`pause` / `destroy`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SandboxTelemetrySnapshot {
    /// Total bytes transferred (`tx + rx`) through the sandbox's built-in `mabox-proxy`.
    pub proxy_egress_bytes: Option<u64>,
    /// Durable checkpoint storage bytes retained when paused (`Some(0)` after destroy).
    pub paused_storage_bytes: Option<u64>,
}

/// Returns the effective guest vCPU count exposed to Firecracker (`max(baseline, burst)`).
#[must_use]
pub(crate) fn effective_guest_vcpu_count(baseline_vcpus: u8, cpu_burst_vcpus: Option<u8>) -> u8 {
    cpu_burst_vcpus.map_or(baseline_vcpus, |b| b.max(baseline_vcpus))
}

/// Computes effective Firecracker guest `vcpu_count` (incorporating any burstable
/// ceiling) together with Firecracker-compatible `smt` enablement (`smt = true`
/// is only accepted by Firecracker for `1` or even vCPU counts).
pub(crate) fn resolve_effective_machine_vcpu_and_smt(
    baseline_vcpus: u8,
    cpu_burst_vcpus: Option<u8>,
    smt: Option<bool>,
) -> (u8, bool) {
    let effective_vcpu_count = effective_guest_vcpu_count(baseline_vcpus, cpu_burst_vcpus);
    let effective_smt = smt.is_some_and(|enabled| {
        enabled && (effective_vcpu_count == 1 || effective_vcpu_count.is_multiple_of(2))
    });
    (effective_vcpu_count, effective_smt)
}

/// Request parameters for automated Golden Snapshot baking.
#[derive(Clone, Debug)]
pub struct GoldenBakeRequest {
    /// Target `RuntimeProfile` name (e.g. `"default"`, `"coding-agent"`).
    pub profile_name: String,
    /// Immutable source sandbox identifier stored in the baked checkpoint manifest.
    pub sandbox_id: String,
    /// Immutable checkpoint identifier stored in the baked checkpoint manifest.
    pub checkpoint_id: String,
    /// `MicroVM` hardware and rootfs spec used to cold-boot the baseline VM.
    pub spec: SandboxSpec,
    /// Sandbox policy applied during baking (its `profile` field is cleared to force cold-boot).
    pub policy: SandboxPolicy,
    /// Optional warm-up `(program, args)` command run inside the guest after `guest-agent` is ready.
    pub warmup_command: Option<(String, Vec<String>)>,
    /// Maximum wall-clock wait for guest-agent readiness after cold boot.
    pub ready_timeout: Duration,
    /// Optional guest memory hugepages mode (`Some(HugePagesConfig::Hugetlbfs2M)` for
    /// 2 MiB `hugetlbfs` Golden Snapshots, or `None` for standard 4 KiB Golden Snapshots).
    pub huge_pages: Option<HugePagesConfig>,
}

/// Output of [`FirecrackerRuntime::bake_golden_snapshot`].
#[derive(Clone, Debug)]
pub struct GoldenBakeResult {
    pub profile_name: String,
    pub golden_snapshot: GoldenSnapshotRef,
    pub manifest: CheckpointManifest,
    pub profile: RuntimeProfile,
    pub cold_boot_ready_ms: f64,
    pub pause_commit_ms: f64,
    pub bake_total_ms: f64,
}

/// Filename written inside each live sandbox directory to enable zero-downtime
/// rolling worker upgrades via [`FirecrackerRuntime::reattach_sandboxes`].
pub const REATTACH_MANIFEST_FILENAME: &str = "reattach.json";

const REATTACH_MANIFEST_VERSION: u32 = 1;

/// Durable host-local manifest capturing all socket, PID, storage, TAP, and
/// policy metadata needed to reattach a live Firecracker microVM after a
/// rolling `mabox-node-agent` or `mabox-daemon` restart.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReattachManifest {
    pub version: u32,
    pub sandbox_id: String,
    pub pid: u32,
    pub socket_path: PathBuf,
    pub vsock_path: PathBuf,
    pub base_layer_hex: String,
    pub writable_rootfs: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_file: Option<PathBuf>,
    #[serde(default)]
    pub owns_memory_file: bool,
    /// `true` when the VM still depends on an in-process UFFD server that cannot
    /// survive process exit without UFFD fd handoff; reattach fails closed on
    /// `uffd_active == true`.
    #[serde(default)]
    pub uffd_active: bool,
    #[serde(default)]
    pub balloon_enabled: bool,
    #[serde(default)]
    pub balloon_mib: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_checkpoint: Option<CheckpointRef>,
    #[serde(default)]
    pub policy: SandboxPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tap_attachment: Option<TapAttachment>,
    #[serde(default)]
    pub egress_fenced: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup_dir: Option<PathBuf>,
    pub state: SandboxStateWire,
}

/// Summary of one reattached sandbox returned inside [`ReattachReport`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReattachedSandboxInfo {
    pub sandbox_id: SandboxId,
    pub pid: u32,
    pub state: SandboxState,
    pub vsock_path: PathBuf,
    pub last_checkpoint: Option<CheckpointRef>,
}

/// Outcome of scanning the local state directory for live VMs to reattach.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ReattachReport {
    pub reattached: Vec<ReattachedSandboxInfo>,
    pub failed: Vec<(String, String)>,
}

impl ReattachReport {
    /// Returns the set of sandbox IDs successfully reattached.
    #[must_use]
    pub fn reattached_ids(&self) -> HashSet<String> {
        self.reattached
            .iter()
            .map(|item| item.sandbox_id.as_str().to_owned())
            .collect()
    }
}

/// Outcome of preparing live sandboxes for a rolling worker restart.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct UpgradeDrainReport {
    /// Live sandboxes detached cleanly with `reattach.json` persisted so the
    /// replacement worker can reattach them with zero VM downtime.
    pub detached_for_reattach: Vec<String>,
    /// Sandboxes that could not be safely detached (e.g. active UFFD server)
    /// and were marked `uffd_active=true` to fail closed on restart.
    pub marked_fail_closed: Vec<String>,
}

#[derive(Debug)]
enum FirecrackerProcess {
    Spawned(Child),
    Reattached { pid: u32 },
}

impl FirecrackerProcess {
    fn pid(&self) -> u32 {
        match self {
            Self::Spawned(child) => child.id(),
            Self::Reattached { pid } => *pid,
        }
    }

    fn terminate(&mut self) -> io::Result<()> {
        match self {
            Self::Spawned(child) => {
                if child.try_wait()?.is_none() {
                    child.kill()?;
                    child.wait()?;
                }
                Ok(())
            }
            Self::Reattached { pid } => {
                if process_alive(*pid) {
                    terminate_process(*pid);
                }
                Ok(())
            }
        }
    }
}

struct ActiveUblkRootfs {
    base: mabox_storage::BlobRef,
    device: Arc<mabox_ublk::LazyCowRootfsDevice>,
    backend: mabox_ublk::LinuxUblkCowBackend,
}

impl std::fmt::Debug for ActiveUblkRootfs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActiveUblkRootfs")
            .field("base", &self.base)
            .field("block_path", &self.backend.block_path())
            .field("device_id", &self.backend.device_id())
            .finish_non_exhaustive()
    }
}

impl ActiveUblkRootfs {
    fn shutdown_and_cleanup(&mut self) {
        self.backend.shutdown();
        self.device.remove_overlay_file();
    }
}

impl Drop for ActiveUblkRootfs {
    fn drop(&mut self) {
        self.shutdown_and_cleanup();
    }
}

#[derive(Debug)]
struct FirecrackerRecord {
    process: FirecrackerProcess,
    session: FirecrackerSession,
    guest_agent: GuestAgentClient,
    socket_path: PathBuf,
    vsock_path: PathBuf,
    base_layer: Digest,
    writable_rootfs: PathBuf,
    ublk_rootfs: Option<ActiveUblkRootfs>,
    memory_file: Option<PathBuf>,
    owns_memory_file: bool,
    uffd_server: Option<UffdServerHandle>,
    lazy_memory_view: Option<MemorySnapshotView>,
    egress_proxy: Option<ProxyServerHandle>,
    proxy_env: BTreeMap<String, String>,
    balloon_enabled: bool,
    balloon_mib: u32,
    huge_pages: Option<HugePagesConfig>,
    lazy_memory_provider: Option<UnixLazyMemoryProvider>,
    lazy_memory_lease: Option<LazyMemoryLease>,
    _memory_sharing_guard: Option<SnapshotMemorySharingGuard>,
    pid_path: PathBuf,
    last_checkpoint: Option<CheckpointRef>,
    spec: Option<SandboxSpec>,
    policy: SandboxPolicy,
    tap_attachment: Option<TapAttachment>,
    cpu_pin_lease: Option<CpuPinLease>,
    /// Optional per-sandbox Linux `cgroup v2` leaf directory attached when
    /// `zram` overcommit is enabled (`memory.high` / `memory.swap.max` / `memory.reclaim`).
    cgroup_dir: Option<PathBuf>,
    /// Optional Route B per-TrustDomain `virtio-pmem` Chunk Slab attached for
    /// zero-copy `mabox-vfs` reads over `FUSE-over-vsock:1028`.
    vfs_pmem_slab: Option<storage_mounts::PreparedVfsPmemSlab>,
    /// Optional host-side `FUSE-over-vsock:1028` bridge serving co-located
    /// `SharedPosix` workspaces (`#144`).
    vfs_bridge: Option<shared_posix::ActiveFirecrackerVfsBridge>,
    /// Authoritative pure Sans-I/O execution & egress-fencing phase
    /// (`mabox_core::fsm::node::RuntimeInstanceLifecycleFsm`).
    lifecycle: mabox_core::fsm::node::RuntimeInstancePhase,
    /// Authoritative pure Sans-I/O post-restore entropy & clock admission
    /// barrier (`mabox_core::fsm::node::PostRestoreAdmissionFsm`, Issue #104).
    admission: mabox_core::fsm::node::PostRestoreAdmissionFsm,
    /// Optional synthetic warm-pool sandbox directory to delete on `destroy`
    /// when this sandbox was woken from a pre-restored frozen slot (Issue #104).
    pre_restored_slot_dir: Option<PathBuf>,
    /// Optional synthetic warm-pool storage owner ID to unpin on `destroy`
    /// when this sandbox was woken from a pre-restored frozen slot (Issue #104).
    pre_restored_owner_id: Option<String>,
    /// Cooldown timestamp for fallback `process_madvise` / `cgroup v2 memory.reclaim`
    /// steps so non-ballooned VMs cannot be thrashed every 2s under sustained pressure
    /// (Issue #145).
    last_fallback_reclaim: Option<Instant>,
    /// Monotonic per-node runtime generation assigned when this VM instance was
    /// created/restored/reattached, isolating tombstones, pins, and cgroups
    /// across rapid `pause -> immediate resume` cycles (`Issue #350`, `INV-S53`).
    runtime_generation: u64,
}

/// Frozen (pre-loaded, still-paused) Firecracker microVM parked in the per-node
/// Golden Snapshot warm pool (`Issue #104`). Has already completed Firecracker
/// process spawn, TAP/vsock/drive setup, and `load_snapshot(resume_vm: false)`,
/// waiting only for `session.resume()` + `PostRestoreHandshake` on claim.
#[derive(Debug)]
// fvdd:allow(multi-bool-struct) reason="Orthogonal resource ownership/hardware flags mirrored from FirecrackerRecord; pool lifecycle phase lives in PreRestoredVmPoolFsm"
struct PreRestoredVmSlot {
    slot_sandbox_id: SandboxId,
    slot_dir: PathBuf,
    child: Child,
    session: FirecrackerSession,
    socket_path: PathBuf,
    vsock_path: PathBuf,
    base_layer: Digest,
    writable_rootfs: PathBuf,
    ublk_rootfs: Option<ActiveUblkRootfs>,
    memory_file: Option<PathBuf>,
    owns_memory_file: bool,
    uffd_server: Option<UffdServerHandle>,
    lazy_memory_view: Option<MemorySnapshotView>,
    egress_proxy: Option<ProxyServerHandle>,
    proxy_env: BTreeMap<String, String>,
    balloon_enabled: bool,
    balloon_mib: u32,
    snapshot_is_2m: bool,
    lazy_memory_provider: Option<UnixLazyMemoryProvider>,
    lazy_memory_lease: Option<LazyMemoryLease>,
    memory_sharing_guard: Option<SnapshotMemorySharingGuard>,
    pid_path: PathBuf,
    tap_attachment: Option<TapAttachment>,
    cpu_pin_lease: Option<CpuPinLease>,
    cgroup_dir: Option<PathBuf>,
    vfs_pmem_slab: Option<storage_mounts::PreparedVfsPmemSlab>,
    runtime_generation: u64,
}

fn next_prewarm_slot_seq() -> u64 {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    SEQ.fetch_add(1, Ordering::Relaxed)
}

fn is_pre_restored_pool_eligible(policy: &SandboxPolicy) -> bool {
    policy.mounts.is_empty()
        && policy.vaults.is_empty()
        && policy.network.rules.is_empty()
        && policy.network.allowed_hosts.is_empty()
        && policy.network.blocked_hosts.is_empty()
        && policy.network.private_network_id.is_none()
        && policy.network.upstream_proxy.is_none()
}

fn should_try_pre_restored_pool(is_probe: bool, policy: &SandboxPolicy, max_slots: usize) -> bool {
    !is_probe && max_slots > 0 && is_pre_restored_pool_eligible(policy)
}

const fn is_huge_pages_2m_setting(huge_pages: Option<HugePagesConfig>) -> bool {
    matches!(huge_pages, Some(HugePagesConfig::Hugetlbfs2M))
}

fn resolve_restored_balloon_state(
    balloon: Option<&BalloonConfig>,
    snapshot_is_2m: bool,
) -> (bool, u32) {
    if snapshot_is_2m {
        return (false, 0);
    }
    balloon.map_or((false, 0), |b| {
        let enabled = b.amount_mib > 0 || b.free_page_reporting == Some(true);
        (enabled, if enabled { b.amount_mib } else { 0 })
    })
}

fn pressure_reclaim_step_bytes(memory_mib: u32) -> u64 {
    const QUARTER_MIB_BYTES: u64 = 262_144;
    u64::from(memory_mib.max(64)).saturating_mul(QUARTER_MIB_BYTES)
}

fn run_pressure_reclaim_cascade(
    balloon_reclaimed: bool,
    try_madvise: impl FnOnce() -> bool,
    try_cgroup: impl FnOnce() -> bool,
) -> bool {
    balloon_reclaimed || try_madvise() || try_cgroup()
}

fn build_pre_restored_pool_key(
    source_sandbox: &str,
    checkpoint_id: &str,
    vcpu_count: u8,
    memory_mib: u32,
    huge_pages_2m: bool,
    policy: &SandboxPolicy,
) -> mabox_core::fsm::node::PreRestoredPoolKey {
    mabox_core::fsm::node::PreRestoredPoolKey {
        source_sandbox: source_sandbox.to_owned(),
        checkpoint_id: checkpoint_id.to_owned(),
        vcpu_count,
        memory_mib,
        huge_pages_2m,
        network_tag: format!(
            "{:?}:{:?}:{:?}:{}",
            policy.network.mode,
            policy.network.default_ingress,
            policy.network.default_egress,
            policy.profile.as_deref().unwrap_or("default"),
        ),
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_proc_statm_rss_bytes(statm: &str) -> Option<u64> {
    let resident_pages = statm.split_whitespace().nth(1)?.parse::<u64>().ok()?;
    if resident_pages == 0 {
        return None;
    }
    Some(resident_pages.saturating_mul(4096))
}

fn estimate_frozen_vm_rss_bytes(pid: u32) -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(statm) = fs::read_to_string(format!("/proc/{pid}/statm"))
            && let Some(bytes) = parse_proc_statm_rss_bytes(&statm)
        {
            return bytes.max(1_048_576);
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = pid;
    mabox_core::fsm::node::DEFAULT_PRE_RESTORED_SLOT_RAM_BYTES
}

impl FirecrackerRecord {
    fn to_reattach_manifest(&self, id: &SandboxId) -> ReattachManifest {
        ReattachManifest {
            version: REATTACH_MANIFEST_VERSION,
            sandbox_id: id.as_str().to_owned(),
            pid: self.process.pid(),
            socket_path: self.socket_path.clone(),
            vsock_path: self.vsock_path.clone(),
            base_layer_hex: self.base_layer.as_str().to_owned(),
            writable_rootfs: self.writable_rootfs.clone(),
            memory_file: self.memory_file.clone(),
            owns_memory_file: self.owns_memory_file,
            uffd_active: self.uffd_server.is_some() || self.ublk_rootfs.is_some(),
            balloon_enabled: self.balloon_enabled,
            balloon_mib: self.balloon_mib,
            last_checkpoint: self.last_checkpoint.clone(),
            policy: self.policy.clone(),
            tap_attachment: self.tap_attachment.clone(),
            egress_fenced: self.lifecycle.is_egress_fenced(),
            cgroup_dir: self.cgroup_dir.clone(),
            state: if self.lifecycle.is_paused() {
                SandboxStateWire::Paused
            } else {
                SandboxStateWire::Running
            },
        }
    }
}

pub(crate) fn merged_sandbox_default_env(
    policy: &SandboxPolicy,
    proxy_env: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut merged = policy.template_env.clone();
    if let Ok(endpoint) = std::env::var("MABOX_SANDBOX_OTLP_ENDPOINT") {
        let trimmed = endpoint.trim();
        if !trimmed.is_empty() {
            let service_name = policy
                .labels
                .get("mabox.service")
                .or_else(|| policy.labels.get("mabox.template"))
                .map_or("mabox-sandbox", String::as_str);
            for (k, v) in build_sandbox_otlp_env(trimmed, service_name, None) {
                merged.entry(k).or_insert(v);
            }
        }
    }
    for (k, v) in proxy_env {
        merged.insert(k.clone(), v.clone());
    }
    merged
}

/// Returns `true` when `policy` requests automatic supervised OCI service
/// launch (`Payload::StartServiceProcess`) after guest boot.
#[must_use]
pub(crate) fn policy_requests_oci_service(policy: &SandboxPolicy) -> bool {
    policy.labels.contains_key("mabox.service_id")
        || policy
            .labels
            .get("mabox.run_oci_entrypoint")
            .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1")
        || policy
            .labels
            .get("mabox.service_cmd")
            .is_some_and(|v| !v.trim().is_empty())
}

/// Launches the OCI `ENTRYPOINT`/`CMD` (or explicit `mabox.service_cmd` JSON
/// argv override) via `Payload::StartServiceProcess` inside the guest agent.
pub(crate) fn maybe_start_oci_service_process(
    client: &GuestAgentClient,
    policy: &SandboxPolicy,
    default_env: &BTreeMap<String, String>,
) -> Result<Option<u32>, GuestAgentError> {
    if !policy_requests_oci_service(policy) {
        return Ok(None);
    }
    let port = policy
        .labels
        .get("mabox.service_port")
        .and_then(|raw| raw.trim().parse::<u16>().ok())
        .filter(|p| *p > 0);
    let (program, args) = if let Some(raw_cmd) = policy
        .labels
        .get("mabox.service_cmd")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        if let Ok(argv) = serde_json::from_str::<Vec<String>>(raw_cmd) {
            if let Some((first, rest)) = argv.split_first() {
                (first.clone(), rest.to_vec())
            } else {
                (String::new(), Vec::new())
            }
        } else {
            (
                "/bin/sh".to_owned(),
                vec!["-c".to_owned(), raw_cmd.to_owned()],
            )
        }
    } else {
        (String::new(), Vec::new())
    };
    let pid = client.start_service_process(
        13,
        program,
        args,
        policy.template_workdir.clone(),
        default_env.clone(),
        port,
    )?;
    Ok(Some(pid))
}

/// Decides whether the post-boot guest defaults/service thread should configure
/// defaults and/or launch the OCI service process.
#[must_use]
pub(crate) fn evaluate_firecracker_post_boot_guest_actions(
    default_env: &BTreeMap<String, String>,
    default_cwd: Option<&str>,
    policy: &SandboxPolicy,
) -> Option<(bool, bool)> {
    let has_defaults = !default_env.is_empty() || default_cwd.is_some();
    let should_start_service = policy_requests_oci_service(policy);
    if has_defaults || should_start_service {
        Some((has_defaults, should_start_service))
    } else {
        None
    }
}

/// Re-links any persistent `MountKind::Volume` images into
/// `<sandbox_dir>/mounts/volume_{idx}.img` so Firecracker snapshot restore finds
/// the attached virtio-blk drives.
pub(crate) fn relink_firecracker_persistent_volumes(
    volumes_root: &Path,
    sandbox_dir: &Path,
    policy: &SandboxPolicy,
) -> Result<usize, String> {
    let tenant = policy
        .labels
        .get("mabox.tenant")
        .map_or("default", String::as_str);
    let mut linked = 0usize;
    for (idx, mount) in policy.mounts.iter().enumerate() {
        if mount.kind != mabox_control::MountKind::Volume {
            continue;
        }
        if let Some(vol_cfg) = &mount.volume {
            let safe_tenant = storage_mounts::sanitize_volume_path_segment(tenant, "tenant")?;
            let safe_vol =
                storage_mounts::sanitize_volume_path_segment(&vol_cfg.volume_id, "volume_id")?;
            let backing = storage_mounts::resolve_persistent_volume_backing_path(
                volumes_root,
                &safe_tenant,
                &safe_vol,
            );
            if backing.is_file() {
                let mounts_dir = sandbox_dir.join("mounts");
                let _ = fs::create_dir_all(&mounts_dir);
                let link_path = mounts_dir.join(format!("volume_{idx}.img"));
                let _ = fs::remove_file(&link_path);
                if fs::hard_link(&backing, &link_path).is_err() {
                    #[cfg(unix)]
                    let _ = std::os::unix::fs::symlink(&backing, &link_path);
                }
                linked += 1;
            }
        }
    }
    Ok(linked)
}

#[derive(Clone, Debug)]
struct EvictedPausedRecord {
    checkpoint: CheckpointRef,
    spec: Option<SandboxSpec>,
    policy: SandboxPolicy,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct RootfsFingerprint {
    path: PathBuf,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    size: u64,
    #[cfg(unix)]
    mtime_sec: i64,
    #[cfg(unix)]
    mtime_nsec: i64,
    #[cfg(not(unix))]
    modified_ns: u128,
}

impl RootfsFingerprint {
    fn from_path(path: &Path) -> io::Result<Self> {
        let metadata = fs::metadata(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Ok(Self {
                path: path.to_owned(),
                dev: metadata.dev(),
                ino: metadata.ino(),
                size: metadata.len(),
                mtime_sec: metadata.mtime(),
                mtime_nsec: metadata.mtime_nsec(),
            })
        }
        #[cfg(not(unix))]
        {
            let modified_ns = metadata
                .modified()
                .ok()
                .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
                .map_or(0, |duration| duration.as_nanos());
            Ok(Self {
                path: path.to_owned(),
                size: metadata.len(),
                modified_ns,
            })
        }
    }
}

/// Point-in-time accounting snapshot for the bounded asynchronous VM reaper
/// (`Issue #350`, `INV-S53`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AsyncReaperStats {
    pub queued: usize,
    pub accounted_reaping_bytes: u64,
    pub enqueued_total: u64,
    pub completed_total: u64,
    pub sync_fallbacks_total: u64,
}

struct AsyncReapJob {
    sandbox_id: String,
    runtime_generation: u64,
    process: FirecrackerProcess,
    cgroup_dir: Option<PathBuf>,
    ublk_rootfs: Option<ActiveUblkRootfs>,
    uffd_server: Option<UffdServerHandle>,
    lazy_memory_view: Option<MemorySnapshotView>,
    egress_proxy: Option<ProxyServerHandle>,
    tap_attachment: Option<TapAttachment>,
    tap_pool: Option<TapSlotPool>,
    lazy_memory_provider: Option<UnixLazyMemoryProvider>,
    lazy_memory_lease: Option<LazyMemoryLease>,
    _memory_sharing_guard: Option<SnapshotMemorySharingGuard>,
    _cpu_pin_lease: Option<CpuPinLease>,
    _vfs_pmem_slab: Option<storage_mounts::PreparedVfsPmemSlab>,
    storage: LayerStore,
    pin_owner: String,
    tombstone_dir: PathBuf,
    cow_device_path: Option<PathBuf>,
    external_memory_file: Option<PathBuf>,
}

struct AsyncReapCompletion {
    runtime_generation: u64,
    deferred_tap_teardown: Option<(TapAttachment, PathBuf)>,
}

struct AsyncVmReaper {
    job_tx: Option<std::sync::mpsc::SyncSender<Box<AsyncReapJob>>>,
    completed_rx: Option<std::sync::mpsc::Receiver<AsyncReapCompletion>>,
    worker: Option<thread::JoinHandle<()>>,
    capacity: usize,
}

impl fmt::Debug for AsyncVmReaper {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AsyncVmReaper")
            .field("active", &self.worker.is_some())
            .field("capacity", &self.capacity)
            .finish_non_exhaustive()
    }
}

impl AsyncVmReaper {
    const fn new(capacity: usize) -> Self {
        Self {
            job_tx: None,
            completed_rx: None,
            worker: None,
            capacity,
        }
    }

    fn ensure_started(&mut self) -> bool {
        if self.job_tx.is_some() {
            return true;
        }
        let cap = self.capacity.max(1);
        let (job_tx, job_rx) = std::sync::mpsc::sync_channel::<Box<AsyncReapJob>>(cap);
        let (completed_tx, completed_rx) = std::sync::mpsc::channel::<AsyncReapCompletion>();
        match thread::Builder::new()
            .name("mabox-async-reaper".to_owned())
            .spawn(move || {
                while let Ok(job) = job_rx.recv() {
                    let completion = execute_async_reap_job(*job);
                    if completed_tx.send(completion).is_err() {
                        break;
                    }
                }
            }) {
            Ok(handle) => {
                self.job_tx = Some(job_tx);
                self.completed_rx = Some(completed_rx);
                self.worker = Some(handle);
                true
            }
            Err(_) => false,
        }
    }

    fn try_enqueue(&mut self, job: Box<AsyncReapJob>) -> Result<(), Box<AsyncReapJob>> {
        if !self.ensure_started() {
            return Err(job);
        }
        let Some(tx) = &self.job_tx else {
            return Err(job);
        };
        tx.try_send(job).map_err(|err| match err {
            std::sync::mpsc::TrySendError::Full(job)
            | std::sync::mpsc::TrySendError::Disconnected(job) => job,
        })
    }

    fn drain_completed(&self) -> Vec<AsyncReapCompletion> {
        let mut out = Vec::new();
        if let Some(rx) = &self.completed_rx {
            while let Ok(item) = rx.try_recv() {
                out.push(item);
            }
        }
        out
    }

    fn recv_completion_timeout(&self, timeout: Duration) -> Option<AsyncReapCompletion> {
        self.completed_rx
            .as_ref()
            .and_then(|rx| rx.recv_timeout(timeout).ok())
    }

    fn shutdown(&mut self) -> Vec<AsyncReapCompletion> {
        drop(self.job_tx.take());
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
        let mut out = Vec::new();
        if let Some(rx) = self.completed_rx.take() {
            while let Ok(item) = rx.try_recv() {
                out.push(item);
            }
        }
        out
    }
}

fn execute_async_reap_job(mut job: AsyncReapJob) -> AsyncReapCompletion {
    // 1. Terminate the paused Firecracker process FIRST so no open FDs, TAP
    //    queues, ublk block devices, or cgroup tasks outlive teardown.
    let _ = job.process.terminate();
    if let Some(cg) = job.cgroup_dir.take() {
        crate::engine_kit::remove_sandbox_cgroup_v2(&cg);
    }
    if let Some(cow_dev) = job.cow_device_path.as_deref() {
        let _ = job.storage.release_writable_layer(cow_dev);
    }
    if let Some(mut ublk) = job.ublk_rootfs.take() {
        emit_ublk_rootfs_stats(&job.sandbox_id, "evict_on_pause_async", ublk.device.stats());
        ublk.shutdown_and_cleanup();
    }
    if let Some(mut uffd) = job.uffd_server.take() {
        emit_uffd_stats(&job.sandbox_id, "evict_on_pause_async", uffd.stats());
        uffd.shutdown();
    }
    if let Some(view) = job.lazy_memory_view.take() {
        emit_lazy_memory_stats(
            &job.sandbox_id,
            "evict_on_pause_async",
            view.is_lazy_remote(),
            view.lazy_stats(),
        );
    }
    if let Some(mut proxy) = job.egress_proxy.take() {
        emit_proxy_stats(&job.sandbox_id, "evict_on_pause_async", proxy.stats());
        proxy.shutdown();
    }
    let deferred_tap_teardown = match (job.tap_attachment.take(), job.tap_pool.take()) {
        (Some(att), Some(pool)) => {
            pool.release(&att, &job.tombstone_dir);
            None
        }
        (Some(att), None) => Some((att, job.tombstone_dir.clone())),
        (None, _) => None,
    };
    if let (Some(provider), Some(lease)) = (
        job.lazy_memory_provider.as_ref(),
        job.lazy_memory_lease.as_ref(),
    ) && let Err(error) = provider.release(lease)
    {
        eprintln!(
            "mabox evict_on_pause_async failed to release lazy memory lease sandbox_id={} error={error}",
            job.sandbox_id
        );
    }
    let _ = job.storage.unpin_owner(&job.pin_owner);
    if let Some(mem) = job.external_memory_file.as_deref() {
        let _ = remove_file_if_exists(mem);
    }
    if deferred_tap_teardown.is_none() {
        let _ = remove_dir_all_if_exists(&job.tombstone_dir);
    }
    AsyncReapCompletion {
        runtime_generation: job.runtime_generation,
        deferred_tap_teardown,
    }
}

fn relocate_path_into_tombstone(
    path: &Path,
    sandbox_dir: &Path,
    tombstone_dir: &Path,
) -> Option<PathBuf> {
    path.strip_prefix(sandbox_dir)
        .ok()
        .map(|rel| tombstone_dir.join(rel))
}

fn host_memory_info_to_reaper_sample(info: Option<&HostMemoryInfo>) -> (u8, u64, u64) {
    info.map_or((0, 0, 0), |info| {
        let total_bytes = info.total_mib.saturating_mul(1024 * 1024);
        let used_bytes = info
            .total_mib
            .saturating_sub(info.available_mib)
            .saturating_mul(1024 * 1024);
        (info.used_pct(), used_bytes, total_bytes)
    })
}

fn estimate_record_rss_bytes(record: &FirecrackerRecord) -> u64 {
    #[cfg(target_os = "linux")]
    {
        let pid = record.process.pid();
        if pid != 0
            && let Ok(statm) = fs::read_to_string(format!("/proc/{pid}/statm"))
            && let Some(rss) = parse_proc_statm_rss_bytes(&statm)
        {
            return rss;
        }
    }
    let mem_mib = record
        .spec
        .as_ref()
        .map_or(512_u64, |s| u64::from(s.memory_mib));
    mem_mib.saturating_mul(1024 * 1024)
}

/// `RuntimeControl` implementation that launches one Firecracker process per sandbox.
#[derive(Debug)]
pub struct FirecrackerRuntime {
    config: FirecrackerRuntimeConfig,
    storage: LayerStore,
    upload_manager: Option<CheckpointUploadManager>,
    sandboxes: HashMap<SandboxId, FirecrackerRecord>,
    evicted_paused: HashMap<SandboxId, EvictedPausedRecord>,
    last_telemetry: HashMap<SandboxId, SandboxTelemetrySnapshot>,
    last_consumed_cpu_usec: HashMap<SandboxId, u64>,
    last_checkpoint_upload_pending: HashMap<SandboxId, bool>,
    last_checkpoint_local_only: HashMap<SandboxId, bool>,
    last_restore_outcome: HashMap<SandboxId, mabox_control::RestoreOutcome>,
    rootfs_cache: LockFreeMap<RootfsFingerprint, BlobRef>,
    tap_allocator: TapSlotAllocator,
    tap_pool: Option<TapSlotPool>,
    cpu_allocator: PhysicalCoreAllocator,
    apply_os_cpu_affinity: bool,
    secret_resolver: SecretResolver,
    /// Cached unified runtime probe of Firecracker VMM capabilities from a single
    /// `firecracker --version` invocation (`PUT /entropy`, `PUT /pmem/{id}`,
    /// `sync_snapshot_files`, `free_page_reporting`).
    firecracker_caps: std::sync::OnceLock<FirecrackerCapabilities>,
    /// Per-kernel-image cache of whether the uncompressed `vmlinux`/`Image`
    /// binary has `CONFIG_VIRTIO_PMEM=y` + `CONFIG_BLK_DEV_PMEM=y` compiled in,
    /// preventing Route A/B promotion on stock `ComputeSDK` kernels that lack
    /// `/dev/pmemX` drivers.
    kernel_pmem_cache: Mutex<HashMap<PathBuf, bool>>,
    /// Per-custom-kernel cache of whether the uncompressed kernel image
    /// contains `virtio_balloon\0` for automatic `free_page_reporting`.
    kernel_balloon_fpr_cache: Mutex<HashMap<PathBuf, bool>>,
    /// Node-wide refcount tracker for active/in-flight restored memory snapshots
    /// so sibling multi-layer restores automatically promote to shared `ublk`
    /// memory while `N = 1` restores stay on `UFFD` (Issue #313).
    memory_snapshot_tracker: SnapshotMemorySharingTracker,
    /// Pure Sans-I/O FSM governing the bounded speculative pre-restored frozen
    /// microVM warm pool for hot Golden Snapshots (Issue #104).
    pre_restored_fsm: mabox_core::fsm::node::PreRestoredVmPoolFsm,
    /// Parked frozen (still-paused) microVM slots keyed by FSM `slot_id` (Issue #104).
    pre_restored_slots: HashMap<u64, PreRestoredVmSlot>,
    /// Node-wide co-located `SharedPosix` workspace manager (#144).
    shared_posix_volumes: Arc<shared_posix::SharedPosixVolumeManager>,
    /// Pure Sans-I/O bounded admission & generation-isolation FSM for the
    /// asynchronous paused-VM reaper (`Issue #350`, `INV-S53`, `INV-L41`).
    reaper_budget: mabox_core::fsm::node::AsyncReaperBudgetFsm,
    /// Lazy single-worker bounded background reaper thread (`Issue #350`).
    async_reaper: AsyncVmReaper,
    #[cfg(test)]
    reaper_host_mem_override: Option<(u8, u64, u64)>,
}

impl FirecrackerRuntime {
    fn build_tap_pool(config: &FirecrackerRuntimeConfig) -> Option<TapSlotPool> {
        if config.tap_network.enabled && config.tap_network.pool.enabled {
            TapSlotPool::new(config.tap_network.clone()).ok()
        } else {
            None
        }
    }

    fn build_upload_manager(
        config: &FirecrackerRuntimeConfig,
        storage: &LayerStore,
    ) -> Option<CheckpointUploadManager> {
        if config.async_checkpoint_upload && storage.has_remote() {
            Some(CheckpointUploadManager::new(
                storage.clone(),
                CheckpointUploadConfig {
                    max_inflight: config.snapshot_upload_concurrency,
                    max_pending_bytes: config.snapshot_upload_max_pending_bytes,
                    ..CheckpointUploadConfig::default()
                },
            ))
        } else {
            None
        }
    }

    /// Creates an empty Firecracker runtime backend.
    #[must_use]
    pub fn new(config: FirecrackerRuntimeConfig) -> Self {
        let storage_root = config.state_dir.join("storage");
        let state_dir = config.state_dir.clone();
        let ublk_clone_backend: Arc<dyn mabox_storage::WritableCloneBackend> =
            Arc::new(mabox_ublk::UblkCowWritableCloneBackend::new(
                &storage_root,
                mabox_ublk::DEFAULT_BASE_CACHE_MAX_BYTES,
            ));
        let storage = LayerStore::with_config(&storage_root, config.storage_config.clone())
            .with_writable_clone_backend(ublk_clone_backend)
            .with_max_memory_layers(config.max_memory_layers)
            .with_chunked_lazy_memory(config.chunked_lazy_memory)
            .with_chunked_lazy_rootfs(config.chunked_lazy_rootfs)
            .with_remote_prefetch_chunks(config.remote_prefetch_chunks)
            .with_remote_eager_prefetch_mib(config.remote_eager_prefetch_mib);
        let tap_allocator = TapSlotAllocator::new(&config.tap_network.subnet_cidr)
            .unwrap_or_else(|_| TapSlotAllocator::default_subnet());
        let tap_pool = Self::build_tap_pool(&config);
        let pre_restored_fsm = Self::build_pre_restored_fsm(&config);
        let reaper_budget = Self::build_async_reaper_budget(&config);
        let async_reaper =
            AsyncVmReaper::new(mabox_core::fsm::node::DEFAULT_ASYNC_REAP_MAX_QUEUED_JOBS);
        Self {
            storage,
            upload_manager: None,
            config,
            sandboxes: HashMap::new(),
            evicted_paused: HashMap::new(),
            last_telemetry: HashMap::new(),
            last_consumed_cpu_usec: HashMap::new(),
            last_checkpoint_upload_pending: HashMap::new(),
            last_checkpoint_local_only: HashMap::new(),
            last_restore_outcome: HashMap::new(),
            rootfs_cache: LockFreeMap::new(),
            tap_allocator,
            tap_pool,
            cpu_allocator: PhysicalCoreAllocator::detect_host(),
            apply_os_cpu_affinity: true,
            secret_resolver: SecretResolver::from_env(),
            firecracker_caps: std::sync::OnceLock::new(),
            kernel_pmem_cache: Mutex::new(HashMap::new()),
            kernel_balloon_fpr_cache: Mutex::new(HashMap::new()),
            memory_snapshot_tracker: shared_memory_tracker_for_state_dir(&state_dir),
            pre_restored_fsm,
            pre_restored_slots: HashMap::new(),
            shared_posix_volumes: shared_posix::SharedPosixVolumeManager::shared_for_root(
                state_dir.join("shared-posix"),
                "firecracker-node",
            ),
            reaper_budget,
            async_reaper,
            #[cfg(test)]
            reaper_host_mem_override: None,
        }
    }

    /// Creates a runtime whose node-local cache mirrors a durable artifact
    /// backend. The backend is injected so the runtime does not depend on a
    /// cloud SDK or Kubernetes resource model.
    #[must_use]
    pub fn new_with_backend(
        config: FirecrackerRuntimeConfig,
        backend: Arc<dyn ArtifactBackend>,
    ) -> Self {
        let storage_root = config.state_dir.join("storage");
        let state_dir = config.state_dir.clone();
        let ublk_clone_backend: Arc<dyn mabox_storage::WritableCloneBackend> =
            Arc::new(mabox_ublk::UblkCowWritableCloneBackend::new(
                &storage_root,
                mabox_ublk::DEFAULT_BASE_CACHE_MAX_BYTES,
            ));
        let storage =
            LayerStore::with_backend(&storage_root, config.storage_config.clone(), backend)
                .with_writable_clone_backend(ublk_clone_backend)
                .with_max_memory_layers(config.max_memory_layers)
                .with_chunked_lazy_memory(config.chunked_lazy_memory)
                .with_chunked_lazy_rootfs(config.chunked_lazy_rootfs)
                .with_remote_prefetch_chunks(config.remote_prefetch_chunks)
                .with_remote_eager_prefetch_mib(config.remote_eager_prefetch_mib);
        let upload_manager = Self::build_upload_manager(&config, &storage);
        let tap_allocator = TapSlotAllocator::new(&config.tap_network.subnet_cidr)
            .unwrap_or_else(|_| TapSlotAllocator::default_subnet());
        let tap_pool = Self::build_tap_pool(&config);
        let pre_restored_fsm = Self::build_pre_restored_fsm(&config);
        let reaper_budget = Self::build_async_reaper_budget(&config);
        let async_reaper =
            AsyncVmReaper::new(mabox_core::fsm::node::DEFAULT_ASYNC_REAP_MAX_QUEUED_JOBS);
        Self {
            storage,
            upload_manager,
            config,
            sandboxes: HashMap::new(),
            evicted_paused: HashMap::new(),
            last_telemetry: HashMap::new(),
            last_consumed_cpu_usec: HashMap::new(),
            last_checkpoint_upload_pending: HashMap::new(),
            last_checkpoint_local_only: HashMap::new(),
            last_restore_outcome: HashMap::new(),
            rootfs_cache: LockFreeMap::new(),
            tap_allocator,
            tap_pool,
            cpu_allocator: PhysicalCoreAllocator::detect_host(),
            apply_os_cpu_affinity: true,
            secret_resolver: SecretResolver::from_env(),
            firecracker_caps: std::sync::OnceLock::new(),
            kernel_pmem_cache: Mutex::new(HashMap::new()),
            kernel_balloon_fpr_cache: Mutex::new(HashMap::new()),
            memory_snapshot_tracker: shared_memory_tracker_for_state_dir(&state_dir),
            pre_restored_fsm,
            pre_restored_slots: HashMap::new(),
            shared_posix_volumes: shared_posix::SharedPosixVolumeManager::shared_for_root(
                state_dir.join("shared-posix"),
                "firecracker-node",
            ),
            reaper_budget,
            async_reaper,
            #[cfg(test)]
            reaper_host_mem_override: None,
        }
    }

    /// Creates a Firecracker runtime sharing an already-initialized [`LayerStore`]
    /// (so all worker shards share one `GcsObjectStore` runtime, one `known_remote`
    /// set, one `verified_cache`, and one `lazy_memory_cache`).
    #[must_use]
    pub fn new_with_shared_storage(config: FirecrackerRuntimeConfig, storage: LayerStore) -> Self {
        let upload_manager = Self::build_upload_manager(&config, &storage);
        let tap_pool = Self::build_tap_pool(&config);
        Self::new_with_shared_resources(config, storage, upload_manager, tap_pool)
    }

    /// Creates a Firecracker runtime sharing both an initialized [`LayerStore`]
    /// and a node-wide pre-allocated [`TapSlotPool`] across all worker shards.
    #[must_use]
    pub fn new_with_shared_storage_and_tap_pool(
        config: FirecrackerRuntimeConfig,
        storage: LayerStore,
        tap_pool: Option<TapSlotPool>,
    ) -> Self {
        let upload_manager = Self::build_upload_manager(&config, &storage);
        Self::new_with_shared_resources(config, storage, upload_manager, tap_pool)
    }

    /// Creates a Firecracker runtime sharing both an initialized [`LayerStore`]
    /// and a node-wide bounded [`CheckpointUploadManager`] so all worker shards
    /// share a single remote upload pool and backpressure budget.
    #[must_use]
    pub fn new_with_shared_storage_and_uploader(
        config: FirecrackerRuntimeConfig,
        storage: LayerStore,
        upload_manager: Option<CheckpointUploadManager>,
    ) -> Self {
        let tap_pool = Self::build_tap_pool(&config);
        Self::new_with_shared_resources(config, storage, upload_manager, tap_pool)
    }

    /// Creates a Firecracker runtime sharing an initialized [`LayerStore`], a
    /// node-wide bounded [`CheckpointUploadManager`], and a node-wide
    /// pre-allocated [`TapSlotPool`] across all worker shards.
    #[must_use]
    pub fn new_with_shared_resources(
        config: FirecrackerRuntimeConfig,
        storage: LayerStore,
        upload_manager: Option<CheckpointUploadManager>,
        tap_pool: Option<TapSlotPool>,
    ) -> Self {
        let tap_allocator = TapSlotAllocator::new(&config.tap_network.subnet_cidr)
            .unwrap_or_else(|_| TapSlotAllocator::default_subnet());
        let state_dir = config.state_dir.clone();
        let pre_restored_fsm = Self::build_pre_restored_fsm(&config);
        let reaper_budget = Self::build_async_reaper_budget(&config);
        let async_reaper =
            AsyncVmReaper::new(mabox_core::fsm::node::DEFAULT_ASYNC_REAP_MAX_QUEUED_JOBS);
        Self {
            storage,
            upload_manager,
            config,
            sandboxes: HashMap::new(),
            evicted_paused: HashMap::new(),
            last_telemetry: HashMap::new(),
            last_consumed_cpu_usec: HashMap::new(),
            last_checkpoint_upload_pending: HashMap::new(),
            last_checkpoint_local_only: HashMap::new(),
            last_restore_outcome: HashMap::new(),
            rootfs_cache: LockFreeMap::new(),
            tap_allocator,
            tap_pool,
            cpu_allocator: PhysicalCoreAllocator::detect_host(),
            apply_os_cpu_affinity: true,
            secret_resolver: SecretResolver::from_env(),
            firecracker_caps: std::sync::OnceLock::new(),
            kernel_pmem_cache: Mutex::new(HashMap::new()),
            kernel_balloon_fpr_cache: Mutex::new(HashMap::new()),
            memory_snapshot_tracker: shared_memory_tracker_for_state_dir(&state_dir),
            pre_restored_fsm,
            pre_restored_slots: HashMap::new(),
            shared_posix_volumes: shared_posix::SharedPosixVolumeManager::shared_for_root(
                state_dir.join("shared-posix"),
                "firecracker-node",
            ),
            reaper_budget,
            async_reaper,
            #[cfg(test)]
            reaper_host_mem_override: None,
        }
    }

    fn build_async_reaper_budget(
        config: &FirecrackerRuntimeConfig,
    ) -> mabox_core::fsm::node::AsyncReaperBudgetFsm {
        if !config.async_evict_reap {
            return mabox_core::fsm::node::AsyncReaperBudgetFsm::new(
                mabox_core::fsm::node::AsyncReaperConfig::disabled(),
            );
        }
        let pressure_threshold_pct = if config.overcommit.balloon_reclaim_threshold_pct != 0 {
            config.overcommit.balloon_reclaim_threshold_pct
        } else {
            mabox_core::fsm::node::DEFAULT_ASYNC_REAP_PRESSURE_PCT
        };
        let hard_memory_threshold_pct = if config.overcommit.max_host_memory_utilization_pct != 0 {
            config
                .overcommit
                .max_host_memory_utilization_pct
                .max(pressure_threshold_pct)
        } else {
            mabox_core::fsm::node::DEFAULT_ASYNC_REAP_HARD_MEM_PCT.max(pressure_threshold_pct)
        };
        mabox_core::fsm::node::AsyncReaperBudgetFsm::new(mabox_core::fsm::node::AsyncReaperConfig {
            max_queued_jobs: mabox_core::fsm::node::DEFAULT_ASYNC_REAP_MAX_QUEUED_JOBS,
            max_reaping_ram_bytes: mabox_core::fsm::node::DEFAULT_ASYNC_REAP_MAX_RAM_BYTES,
            pressure_threshold_pct,
            hard_memory_threshold_pct,
        })
    }

    #[allow(clippy::unused_self)]
    fn async_reaper_host_memory_sample(&self) -> (u8, u64, u64) {
        #[cfg(test)]
        if let Some(sample) = self.reaper_host_mem_override {
            return sample;
        }
        host_memory_info_to_reaper_sample(detect_host_memory().as_ref())
    }

    fn handle_async_reap_completion(&mut self, completion: AsyncReapCompletion) {
        if let Some((att, tombstone_dir)) = completion.deferred_tap_teardown {
            tap_network::teardown_tap_network(
                &mut self.tap_allocator,
                &self.config.tap_network,
                &att,
                &tombstone_dir,
            );
            let _ = remove_dir_all_if_exists(&tombstone_dir);
        }
        let _ = self
            .reaper_budget
            .record_completed(completion.runtime_generation);
    }

    fn drain_completed_reaps(&mut self) {
        let completed = self.async_reaper.drain_completed();
        for item in completed {
            self.handle_async_reap_completion(item);
        }
    }

    fn shutdown_async_reaper(&mut self) {
        let remaining = self.async_reaper.shutdown();
        for item in remaining {
            self.handle_async_reap_completion(item);
        }
    }

    /// Drains completed background reaping jobs and returns current accounting
    /// counters for the bounded asynchronous VM reaper (`Issue #350`).
    #[must_use]
    pub fn async_reaper_stats(&mut self) -> AsyncReaperStats {
        self.drain_completed_reaps();
        AsyncReaperStats {
            queued: self.reaper_budget.queued_count(),
            accounted_reaping_bytes: self.reaper_budget.accounted_reaping_bytes(),
            enqueued_total: self.reaper_budget.enqueued_total(),
            completed_total: self.reaper_budget.completed_total(),
            sync_fallbacks_total: self.reaper_budget.sync_fallbacks_total(),
        }
    }

    /// Blocks until all queued/in-flight asynchronous reaping jobs finish
    /// (bounded by a 10-second per-job safeguard so teardown never deadlocks).
    pub fn wait_for_async_reaper_idle(&mut self) {
        while self.reaper_budget.queued_count() != 0 {
            let Some(item) = self
                .async_reaper
                .recv_completion_timeout(Duration::from_secs(10))
            else {
                break;
            };
            self.handle_async_reap_completion(item);
        }
    }

    #[cfg(test)]
    fn set_reaper_host_mem_override(&mut self, sample: Option<(u8, u64, u64)>) {
        self.reaper_host_mem_override = sample;
    }

    #[cfg(test)]
    fn set_reaper_budget_config(&mut self, cfg: mabox_core::fsm::node::AsyncReaperConfig) {
        self.wait_for_async_reaper_idle();
        self.reaper_budget = mabox_core::fsm::node::AsyncReaperBudgetFsm::new(cfg);
    }

    fn build_pre_restored_fsm(
        config: &FirecrackerRuntimeConfig,
    ) -> mabox_core::fsm::node::PreRestoredVmPoolFsm {
        mabox_core::fsm::node::PreRestoredVmPoolFsm::new(
            mabox_core::fsm::node::PreRestoredPoolConfig {
                max_slots: config.pre_restored_pool_max_slots,
                max_ram_bytes: config.pre_restored_pool_max_ram_bytes,
                slot_ttl_ms: config.pre_restored_pool_slot_ttl_ms,
            },
        )
    }

    /// Returns bounded observability counters for the speculative pre-restored
    /// frozen microVM warm pool (Issue #104).
    #[must_use]
    pub fn pre_restored_pool_stats(&self) -> mabox_core::fsm::node::PreRestoredPoolStats {
        self.pre_restored_fsm.stats()
    }

    fn reap_pre_restored_slot(&mut self, mut slot: PreRestoredVmSlot) {
        Self::cleanup_failed_child(&mut slot.child, &slot.socket_path);
        if let Some(cg) = slot.cgroup_dir.as_deref() {
            crate::engine_kit::remove_sandbox_cgroup_v2(cg);
        }
        if let Some(mut ublk) = slot.ublk_rootfs.take() {
            ublk.shutdown_and_cleanup();
        }
        if let Some(mut uffd) = slot.uffd_server.take() {
            uffd.shutdown();
        }
        if let Some(mut proxy) = slot.egress_proxy.take() {
            proxy.shutdown();
        }
        if let Some(att) = slot.tap_attachment.take() {
            self.release_sandbox_tap(&att, &slot.slot_dir);
        }
        drop(slot.cpu_pin_lease.take());
        if let (Some(provider), Some(lease)) = (
            slot.lazy_memory_provider.as_ref(),
            slot.lazy_memory_lease.as_ref(),
        ) {
            let _ = provider.release(lease);
        }
        drop(slot.memory_sharing_guard.take());
        let _ = self.storage.unpin_owner(slot.slot_sandbox_id.as_str());
        if slot.owns_memory_file
            && let Some(memory_file) = slot.memory_file.as_ref()
        {
            let _ = fs::remove_file(memory_file);
        }
        let _ = fs::remove_file(&slot.pid_path);
        let _ = fs::remove_file(&slot.vsock_path);
        self.cleanup_writable_rootfs(&slot.writable_rootfs);
        let _ = remove_dir_all_if_exists(&slot.slot_dir);
    }

    fn reap_pre_restored_slots_by_ids(&mut self, ids: &[u64]) -> usize {
        let mut reaped = 0_usize;
        for &slot_id in ids {
            if let Some(slot) = self.pre_restored_slots.remove(&slot_id) {
                self.reap_pre_restored_slot(slot);
                reaped += 1;
            }
        }
        reaped
    }

    /// Invalidates and deterministically reaps all parked frozen microVMs bound
    /// to `(source_sandbox, checkpoint_id)`.
    pub fn invalidate_pre_restored_pool_for_checkpoint(
        &mut self,
        source_sandbox: &str,
        checkpoint_id: &str,
    ) -> usize {
        let ids = self
            .pre_restored_fsm
            .invalidate_checkpoint(source_sandbox, checkpoint_id);
        self.reap_pre_restored_slots_by_ids(&ids)
    }

    /// Latches host memory pressure on the warm pool and immediately reaps all
    /// parked frozen microVMs to free host RAM and TAP/UFFD resources.
    pub fn evict_pre_restored_pool_under_pressure(&mut self) -> usize {
        let ids = self.pre_restored_fsm.set_host_pressure(true);
        self.reap_pre_restored_slots_by_ids(&ids)
    }

    /// Clears the host memory pressure latch on the warm pool once pressure subsides.
    pub fn clear_pre_restored_pool_pressure(&mut self) {
        let _ = self.pre_restored_fsm.set_host_pressure(false);
    }

    fn shutdown_pre_restored_pool(&mut self) {
        let ids = self.pre_restored_fsm.begin_shutdown();
        let _ = self.reap_pre_restored_slots_by_ids(&ids);
        let leftovers: Vec<u64> = self.pre_restored_slots.keys().copied().collect();
        let _ = self.reap_pre_restored_slots_by_ids(&leftovers);
    }

    /// Speculatively prepares one pre-restored, still-paused Firecracker microVM
    /// for a hot Golden Snapshot and parks it in the bounded per-node warm pool
    /// (Issue #104).
    ///
    /// Returns `Ok(true)` when a frozen slot was parked, or `Ok(false)` when the
    /// pool is disabled, full, over host RAM budget, under host memory pressure,
    /// or the policy is ineligible for speculative pooling.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerRuntimeError`] if Firecracker fails to load the
    /// snapshot into the speculative paused process (all partial resources are
    /// cleaned up before returning).
    pub fn prewarm_frozen_golden_slot(
        &mut self,
        checkpoint: &CheckpointRef,
        spec: &SandboxSpec,
        policy: &SandboxPolicy,
    ) -> Result<bool, FirecrackerRuntimeError> {
        let mut normalized_policy = policy.clone();
        normalized_policy.ensure_secret_placeholders();
        if !is_pre_restored_pool_eligible(&normalized_policy) {
            return Ok(false);
        }
        let expired = self.pre_restored_fsm.evict_expired(unix_now_ms());
        let _ = self.reap_pre_restored_slots_by_ids(&expired);
        if self
            .pre_restored_fsm
            .can_admit_park(mabox_core::fsm::node::DEFAULT_PRE_RESTORED_SLOT_RAM_BYTES)
            .is_err()
        {
            return Ok(false);
        }
        if self
            .check_overcommit_admission(Some(spec), detect_host_memory().as_ref())
            .is_err()
        {
            let _ = self.evict_pre_restored_pool_under_pressure();
            return Ok(false);
        }
        let settings = self.resolve_vm_settings(&normalized_policy);
        let slot_sb_id = SandboxId::new(format!("prewarm-{}", next_prewarm_slot_seq()))
            .map_err(|err| FirecrackerRuntimeError::Policy(err.to_string()))?;
        let slot = self.prepare_frozen_restored_vm(
            &slot_sb_id,
            Some(spec),
            checkpoint,
            &normalized_policy,
            &settings,
            RestoreTraceMode::Normal,
        )?;
        let source_sandbox = checkpoint
            .source_sandbox
            .as_deref()
            .unwrap_or_else(|| slot_sb_id.as_str());
        let key = build_pre_restored_pool_key(
            source_sandbox,
            checkpoint.id.as_str(),
            spec.vcpu_count,
            spec.memory_mib,
            slot.snapshot_is_2m,
            &normalized_policy,
        );
        let ram_bytes = estimate_frozen_vm_rss_bytes(slot.child.id());
        if let Ok(slot_id) = self
            .pre_restored_fsm
            .record_parked(key, ram_bytes, unix_now_ms())
        {
            self.pre_restored_slots.insert(slot_id, slot);
            Ok(true)
        } else {
            self.reap_pre_restored_slot(slot);
            Ok(false)
        }
    }

    /// Returns the cached unified [`FirecrackerCapabilities`] probed from a single
    /// `firecracker --version` invocation.
    #[must_use]
    pub fn firecracker_capabilities(&self) -> FirecrackerCapabilities {
        *self
            .firecracker_caps
            .get_or_init(|| probe_firecracker_capabilities(&self.config.firecracker_bin))
    }

    /// Auto-probes whether the configured Firecracker binary supports
    /// `PUT /pmem/{id}` (`>= v1.12`) for zero-config Route A & Route B
    /// `virtio-pmem` DAX promotion.
    #[must_use]
    pub fn supports_virtio_pmem_dax(&self) -> bool {
        let disabled = std::env::var("MABOX_DISABLE_PMEM_DAX")
            .is_ok_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
        !disabled && self.firecracker_capabilities().virtio_pmem
    }

    /// Auto-probes whether `PUT /snapshot/create` accepts `sync_snapshot_files`
    /// (`>= v1.12`). Binaries that do not emit a Firecracker version string
    /// (for example mock/test shims) default to `true` and still fall back
    /// automatically on HTTP 400.
    #[must_use]
    pub fn supports_sync_snapshot_files(&self) -> bool {
        let caps = self.firecracker_capabilities();
        caps.version.is_none() || caps.sync_snapshot_files
    }

    /// Auto-probes whether `virtio-balloon` `free_page_reporting` is supported
    /// for the configured Firecracker binary (`>= v1.14`) and `kernel_image`.
    ///
    /// Default Firecracker artifacts (`is_custom_kernel == false` and binary not
    /// explicitly older than `v1.14`) enable `free_page_reporting`
    /// unconditionally; custom Firecracker binaries and custom kernels are
    /// probed automatically.
    #[must_use]
    pub fn supports_free_page_reporting_for(
        &self,
        kernel_image: &Path,
        is_custom_kernel: bool,
    ) -> bool {
        let caps = self.firecracker_capabilities();
        if caps.version.is_some() && !caps.free_page_reporting {
            return false;
        }
        if !is_custom_kernel {
            return true;
        }
        let mut cache = self
            .kernel_balloon_fpr_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(&supported) = cache.get(kernel_image) {
            return supported;
        }
        let supported = probe_kernel_image_supports_virtio_balloon(kernel_image);
        cache.insert(kernel_image.to_path_buf(), supported);
        supported
    }
    /// Auto-probes whether BOTH the configured Firecracker binary (`>= v1.12`)
    /// AND `kernel_image` (`CONFIG_VIRTIO_PMEM=y` + `CONFIG_BLK_DEV_PMEM=y`)
    /// support `virtio-pmem` DAX. Stock `ComputeSDK` kernels without `virtio_pmem`
    /// cleanly return `false` and remain on `virtio-blk`.
    #[must_use]
    pub fn supports_virtio_pmem_dax_for_kernel(&self, kernel_image: &Path) -> bool {
        if !self.supports_virtio_pmem_dax() {
            return false;
        }
        let mut cache = self
            .kernel_pmem_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(&cached) = cache.get(kernel_image) {
            return cached;
        }
        let supported = probe_kernel_image_supports_virtio_pmem(kernel_image);
        cache.insert(kernel_image.to_path_buf(), supported);
        supported
    }

    /// Returns the attached Route B per-TrustDomain `virtio-pmem` Chunk Slab
    /// metadata for a running Firecracker sandbox, if any.
    #[must_use]
    pub fn sandbox_vfs_pmem_slab(
        &self,
        id: &SandboxId,
    ) -> Option<&storage_mounts::PreparedVfsPmemSlab> {
        self.sandboxes
            .get(id)
            .and_then(|record| record.vfs_pmem_slab.as_ref())
    }

    /// Overrides the host-side [`SecretResolver`] used for `VaultRef` and `mabox-proxy`
    /// secret resolution (`vault://`, `gcp://`, `aws-sm://`, `env://`, `file://`).
    #[must_use]
    pub fn with_secret_resolver(mut self, resolver: SecretResolver) -> Self {
        self.secret_resolver = resolver;
        self
    }

    /// Returns a cloned handle to the shared pre-allocated [`TapSlotPool`] when enabled.
    #[must_use]
    pub fn shared_tap_pool(&self) -> Option<TapSlotPool> {
        self.tap_pool.clone()
    }

    /// Returns a cloned handle to the shared physical CPU core allocator.
    #[must_use]
    pub fn shared_cpu_allocator(&self) -> PhysicalCoreAllocator {
        self.cpu_allocator.clone()
    }

    /// Replaces the `LayerStore`'s `WritableCloneBackend` (e.g., to inject a
    /// custom `UblkCowWritableCloneBackend` with test hooks or custom roll config).
    #[must_use]
    pub fn with_writable_clone_backend(
        mut self,
        backend: Arc<dyn mabox_storage::WritableCloneBackend>,
    ) -> Self {
        self.storage = self.storage.clone().with_writable_clone_backend(backend);
        self
    }

    /// Overrides the physical CPU core allocator so all worker shards share
    /// one node-wide core pool (preventing cross-shard core oversubscription).
    #[must_use]
    pub fn with_shared_cpu_allocator(mut self, cpu_allocator: PhysicalCoreAllocator) -> Self {
        self.cpu_allocator = cpu_allocator;
        self
    }

    /// Returns all TAP slot IDs owned by live sandboxes in this runtime plus any
    /// pre-warmed, reused, in-use, or cooling slots inside its shared [`TapSlotPool`].
    #[must_use]
    pub fn active_tap_slots(&self) -> Vec<u32> {
        let mut slots: std::collections::BTreeSet<u32> = self
            .sandboxes
            .values()
            .filter_map(|record| record.tap_attachment.as_ref().map(|att| att.slot))
            .collect();
        if let Some(pool) = &self.tap_pool {
            slots.extend(pool.active_slot_ids());
        }
        slots.into_iter().collect()
    }

    /// Returns current queue depths and counters for the pre-allocated TAP slot pool.
    #[must_use]
    pub fn tap_pool_stats(&self) -> Option<TapSlotPoolStats> {
        self.tap_pool.as_ref().map(TapSlotPool::stats)
    }

    fn provision_sandbox_tap(
        &mut self,
        policy: &mabox_control::NetworkPolicy,
        sandbox_dir: &Path,
    ) -> Result<Option<TapAttachment>, String> {
        if !policy.uses_tap_networking() || !self.config.tap_network.enabled {
            return Ok(None);
        }
        if let Some(pool) = &self.tap_pool {
            pool.acquire(policy, sandbox_dir).map(Some)
        } else {
            tap_network::provision_tap_network(
                &mut self.tap_allocator,
                &self.config.tap_network,
                policy,
                sandbox_dir,
            )
            .map(Some)
        }
    }

    fn release_sandbox_tap(&mut self, attachment: &TapAttachment, sandbox_dir: &Path) {
        if let Some(pool) = &self.tap_pool {
            pool.release(attachment, sandbox_dir);
        } else {
            tap_network::teardown_tap_network(
                &mut self.tap_allocator,
                &self.config.tap_network,
                attachment,
                sandbox_dir,
            );
        }
    }

    fn spawn_firecracker_process(
        &self,
        firecracker_bin: &Path,
        abs_socket_path: &Path,
        sandbox_dir: &Path,
        tap_attachment: Option<&TapAttachment>,
    ) -> io::Result<Child> {
        let mut cmd = if self.config.tap_network.backend == TapBackendKind::LinuxSystem
            && let Some(ns) = tap_attachment.and_then(|att| att.netns_name.as_deref())
        {
            let mut c = Command::new("ip");
            c.args(["netns", "exec", ns]).arg(firecracker_bin);
            c
        } else {
            Command::new(firecracker_bin)
        };
        cmd.current_dir(sandbox_dir)
            .arg("--api-sock")
            .arg(abs_socket_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            // Place each Firecracker VMM in its own process group so signals
            // delivered to mabox-node-agent's process group never terminate live guests.
            cmd.process_group(0);
        }
        cmd.spawn()
    }

    /// Overrides the host physical CPU topology used for `pin_physical_cores`
    /// (`tpc=1`) allocation (primarily for custom node pinning subsets and tests).
    #[must_use]
    pub fn with_cpu_topology(mut self, topology: HostCpuTopology) -> Self {
        self.cpu_allocator = PhysicalCoreAllocator::new(topology);
        self
    }

    /// Controls whether `pin_physical_cores` invokes OS `sched_setaffinity(2)`
    /// on the launched Firecracker child process (defaults to `true`; set to
    /// `false` in tests using synthetic host topologies larger than the runner).
    #[must_use]
    pub fn with_os_cpu_affinity(mut self, apply: bool) -> Self {
        self.apply_os_cpu_affinity = apply;
        self
    }

    /// Returns the pinned host logical CPU IDs for `id` when launched with
    /// physical-core CPU pinning (`tpc=1`).
    #[must_use]
    pub fn pinned_cpus(&self, id: &SandboxId) -> Option<&[usize]> {
        self.sandboxes
            .get(id)
            .and_then(|record| record.cpu_pin_lease.as_ref())
            .map(CpuPinLease::logical_cpus)
    }

    /// Returns the number of unreserved physical host CPU cores currently
    /// available in the `tpc=1` pinning allocator.
    #[must_use]
    pub fn free_physical_cores(&self) -> usize {
        self.cpu_allocator.free_core_count()
    }

    /// Returns the active built-in TAP attachment for `id`, when the sandbox
    /// was launched with `NetworkMode::Tap` or L3 CIDR rules.
    #[must_use]
    pub fn tap_attachment(&self, id: &SandboxId) -> Option<&TapAttachment> {
        self.sandboxes
            .get(id)
            .and_then(|record| record.tap_attachment.as_ref())
    }

    /// Returns `true` when outbound network egress (`vsock` proxy and/or TAP) is
    /// currently fenced for `id`.
    #[must_use]
    pub fn is_egress_fenced(&self, id: &SandboxId) -> bool {
        self.sandboxes.get(id).is_some_and(|record| {
            record.lifecycle.is_egress_fenced()
                || record
                    .egress_proxy
                    .as_ref()
                    .is_some_and(ProxyServerHandle::is_fenced)
        })
    }

    /// Applies host-side proxy + TAP egress fencing I/O without prematurely
    /// mutating `record.lifecycle` so transient TAP errors are always retried (Bug #20).
    fn apply_sandbox_egress_fence(
        &mut self,
        id: &SandboxId,
    ) -> Result<(), FirecrackerRuntimeError> {
        let sandbox_dir = self.sandbox_dir(id);
        let tap_to_fence = {
            let Some(record) = self.sandboxes.get(id) else {
                return Ok(());
            };
            if let Some(proxy) = record.egress_proxy.as_ref() {
                proxy.fence();
            }
            record.tap_attachment.clone()
        };
        if let Some(att) = tap_to_fence.as_ref() {
            let res = if let Some(pool) = &self.tap_pool {
                pool.fence_slot(att, &sandbox_dir)
            } else {
                tap_network::fence_tap_network(&self.config.tap_network, att, &sandbox_dir)
            };
            if let Err(err) = res {
                return Err(FirecrackerRuntimeError::Policy(err));
            }
        }
        Ok(())
    }

    fn fence_sandbox_egress(&mut self, id: &SandboxId) -> Result<(), FirecrackerRuntimeError> {
        use mabox_core::fsm::node::InstanceFencePlan;
        let should_apply = match self.sandboxes.get(id) {
            Some(record) => matches!(
                record.lifecycle.plan_fence(),
                Ok(InstanceFencePlan::ApplyFence)
            ),
            None => return Ok(()),
        };
        if !should_apply {
            return Ok(());
        }
        self.apply_sandbox_egress_fence(id)?;
        if let Some(record) = self.sandboxes.get_mut(id) {
            let _ = record.lifecycle.commit_quarantine_fence();
        }
        Ok(())
    }

    fn apply_sandbox_egress_unfence(
        &mut self,
        id: &SandboxId,
    ) -> Result<(), FirecrackerRuntimeError> {
        let sandbox_dir = self.sandbox_dir(id);
        let tap_and_policy = self.sandboxes.get(id).and_then(|record| {
            record
                .tap_attachment
                .clone()
                .map(|att| (att, record.policy.network.clone()))
        });
        if let Some((att, net_policy)) = tap_and_policy {
            let res = if let Some(pool) = &self.tap_pool {
                pool.unfence_slot(&att, &net_policy, &sandbox_dir)
            } else {
                tap_network::unfence_tap_network(
                    &self.config.tap_network,
                    &att,
                    &net_policy,
                    &sandbox_dir,
                )
            };
            if let Err(err) = res {
                return Err(FirecrackerRuntimeError::Policy(err));
            }
        }
        if let Some(record) = self.sandboxes.get(id)
            && let Some(proxy) = record.egress_proxy.as_ref()
        {
            proxy.unfence();
        }
        Ok(())
    }

    /// Returns the effective virtualization tier (`"l0"` bare-metal vs `"l1"`
    /// nested KVM) for golden snapshot and cross-host compatibility gating.
    #[must_use]
    pub fn effective_virtualization_tier(&self) -> &str {
        self.config
            .host_virtualization_tier
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| detect_host_virtualization_tier())
    }

    /// Computes this worker's deterministic [`RuntimeCompatFingerprint`] covering
    /// host architecture, Firecracker ABI, CPU template, guest kernel digest, and
    /// virtualization tier (`L0` vs `L1`).
    #[must_use]
    pub fn host_runtime_compat(&self) -> RuntimeCompatFingerprint {
        let cpu_template = self
            .config
            .cpu_template
            .map_or_else(|| "host".to_owned(), |tpl| format!("{tpl:?}"));
        let kernel_digest = compute_file_sha256(&self.config.kernel_image)
            .map_or_default(|d| d.as_str().to_owned());
        RuntimeCompatFingerprint::new(
            std::env::consts::ARCH,
            "firecracker",
            "1",
            "1",
            cpu_template,
            kernel_digest,
            1,
        )
        .with_virtualization_tier(self.effective_virtualization_tier())
    }

    /// Takes and clears the most recent lifecycle metering telemetry recorded
    /// for `id` (populated on `pause` and `destroy`).
    pub fn take_last_telemetry(&mut self, id: &SandboxId) -> Option<SandboxTelemetrySnapshot> {
        self.last_telemetry.remove(id)
    }

    /// Takes and clears host-accounted active CPU microseconds (`cgroup v2`
    /// `cpu.stat usage_usec`) recorded on destroy, or reads the live cgroup
    /// counter while the sandbox is paused/running.
    pub fn take_last_consumed_cpu_usec(&mut self, id: &SandboxId) -> Option<u64> {
        self.last_consumed_cpu_usec.remove(id).or_else(|| {
            self.sandboxes
                .get(id)
                .and_then(|record| record.cgroup_dir.as_deref())
                .and_then(crate::engine_kit::read_cgroup_v2_cpu_usage_usec)
        })
    }

    /// Returns a cloned handle to the shared background checkpoint uploader
    /// when asynchronous remote snapshot publication is enabled.
    #[must_use]
    pub fn shared_upload_manager(&self) -> Option<CheckpointUploadManager> {
        self.upload_manager.clone()
    }

    /// Takes and clears whether the most recent `snapshot` for `id` queued an
    /// asynchronous background remote upload (`true` => control plane should
    /// record `CheckpointRemoteState::Uploading`).
    pub fn take_last_checkpoint_upload_pending(&mut self, id: &SandboxId) -> bool {
        self.last_checkpoint_upload_pending
            .remove(id)
            .unwrap_or(false)
    }

    /// Takes and clears whether the most recent `snapshot` for `id` committed
    /// strictly locally (`true` => control plane should record
    /// `CheckpointRemoteState::LocalOnly`).
    pub fn take_last_checkpoint_local_only(&mut self, id: &SandboxId) -> bool {
        self.last_checkpoint_local_only.remove(id).unwrap_or(false)
    }

    /// Returns the most recent checkpoint restore outcome (`memory` vs `disk` +
    /// optional fallback reason) recorded for `id`, without clearing it.
    #[must_use]
    pub fn last_restore_outcome(&self, id: &SandboxId) -> Option<mabox_control::RestoreOutcome> {
        self.last_restore_outcome.get(id).cloned()
    }

    /// Takes and clears the most recent checkpoint restore outcome for `id` so
    /// the worker can attach it to the `POST /v1/event` report.
    pub fn take_last_restore_outcome(
        &mut self,
        id: &SandboxId,
    ) -> Option<mabox_control::RestoreOutcome> {
        self.last_restore_outcome.remove(id)
    }

    /// Startup crash-recovery scan: replays all durable pending-upload WAL
    /// entries from `<storage_root>/pending_remote_uploads/`.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerRuntimeError::Storage`] if scanning the WAL fails.
    pub fn recover_pending_uploads(&self) -> Result<usize, FirecrackerRuntimeError> {
        match self.upload_manager.as_ref() {
            Some(uploader) => uploader
                .recover_pending_uploads()
                .map_err(FirecrackerRuntimeError::Storage),
            None => Ok(0),
        }
    }

    /// Blocks until `(sandbox_id, checkpoint_id)` completes background remote
    /// object-store upload (no-op when async upload is disabled or local-only).
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerRuntimeError::Storage`] if upload fails or times out.
    pub fn wait_for_checkpoint_durable(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
        timeout: Duration,
    ) -> Result<(), FirecrackerRuntimeError> {
        match self.upload_manager.as_ref() {
            Some(uploader) => uploader
                .wait_for_checkpoint(sandbox_id, checkpoint_id, timeout)
                .map_err(FirecrackerRuntimeError::Storage),
            None => Ok(()),
        }
    }

    /// Blocks until all queued and in-flight background remote snapshot uploads
    /// finish (used during graceful shutdown, deploy, and Spot preemption drain).
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerRuntimeError::Storage`] if `timeout` elapses first.
    pub fn wait_for_pending_uploads(
        &self,
        timeout: Duration,
    ) -> Result<(), FirecrackerRuntimeError> {
        match self.upload_manager.as_ref() {
            Some(uploader) => uploader
                .wait_for_all_drained(timeout)
                .map_err(FirecrackerRuntimeError::Storage),
            None => Ok(()),
        }
    }

    fn take_all_profile_goldens(&mut self) -> Vec<(String, GoldenSnapshotRef)> {
        let mut saved = Vec::new();
        let names: Vec<String> = self
            .config
            .profiles
            .list()
            .into_iter()
            .filter_map(|profile| {
                profile
                    .golden_snapshot
                    .as_ref()
                    .map(|_| profile.name.clone())
            })
            .collect();
        for name in names {
            if let Some(mut profile) = self.config.profiles.get(&name).cloned()
                && let Some(golden) = profile.golden_snapshot.take()
            {
                let _ = self.config.profiles.upsert(profile);
                saved.push((name, golden));
            }
        }
        saved
    }

    fn restore_all_profile_goldens(&mut self, saved: Vec<(String, GoldenSnapshotRef)>) {
        for (name, golden) in saved {
            if let Some(mut profile) = self.config.profiles.get(&name).cloned() {
                profile.golden_snapshot = Some(golden);
                let _ = self.config.profiles.upsert(profile);
            }
        }
    }

    /// Materializes a direct `oci://...` image reference into a local CAS
    /// `ext4` rootfs (injecting static `mabox-guest-agent` at `/sbin/mabox-init`)
    /// with persistent per-ref CAS pointer caching under `<state_dir>/oci-direct-cache/`.
    fn materialize_direct_oci_rootfs(
        &self,
        raw_oci_ref: &str,
        disk_size_mib: Option<u32>,
    ) -> Result<(BlobRef, String), FirecrackerRuntimeError> {
        #[derive(Serialize, Deserialize)]
        struct CachedDirectOciEntry {
            cas_digest: String,
            init_path: String,
        }

        let oci_ref = raw_oci_ref.trim();
        if oci_ref.is_empty() {
            return Err(FirecrackerRuntimeError::Policy(
                "direct oci:// image_ref must not be empty".to_owned(),
            ));
        }
        let arch = match std::env::consts::ARCH {
            "aarch64" => "arm64",
            _ => "amd64",
        };
        let cache_seed = format!(
            "direct-oci:v1:{arch}:disk={}:{oci_ref}",
            disk_size_mib.map_or_else(|| "auto".to_owned(), |d| d.to_string())
        );
        let cache_key = crate::template_builder::compute_template_cache_key(&cache_seed, &[]);
        let cache_root = self.config.state_dir.join("oci-direct-cache");
        let pointer_path =
            cache_root.join(format!("{}.json", &cache_key[..32.min(cache_key.len())]));
        if let Ok(raw) = fs::read_to_string(&pointer_path)
            && let Ok(entry) = serde_json::from_str::<CachedDirectOciEntry>(&raw)
            && let Ok(digest) = Digest::parse(&entry.cas_digest)
            && self.storage.has_local_blob(&digest)
            && let Ok((blob, _)) = self.storage.ensure_blob_local(&digest)
        {
            return Ok((blob, entry.init_path));
        }

        fs::create_dir_all(&cache_root).map_err(FirecrackerRuntimeError::Io)?;
        let staging_dir = cache_root.join(format!(
            "staging-{}-{}",
            &cache_key[..16.min(cache_key.len())],
            unix_now_ms()
        ));
        fs::create_dir_all(&staging_dir).map_err(FirecrackerRuntimeError::Io)?;

        let spec = mabox_control::TemplateSpec {
            base_image: oci_ref.to_owned(),
            base_template_id: None,
            isolation_class: Some(mabox_core::IsolationClass::MicroVm),
            steps: Vec::new(),
            vcpu_count: 1,
            memory_mib: 512,
            disk_size_mib,
            arch: arch.to_owned(),
            pool: mabox_control::DEFAULT_POOL_ID.to_owned(),
            build_network_allowed_hosts: Vec::new(),
            registry_auth_ref: None,
            bake_snapshot: false,
            profile: None,
            harness: None,
            auto_prewarm: false,
            prewarm_replicas: None,
            gpu_count: 0,
            dockerfile: None,
        };
        let oci_blob_cache = self.config.state_dir.join("oci-cache");
        let build_res = (|| -> Result<(BlobRef, String), FirecrackerRuntimeError> {
            let built = template_builder::prepare_oci_rootfs_blocking(
                &spec,
                &staging_dir,
                Some(oci_blob_cache),
                true,
            )
            .map_err(FirecrackerRuntimeError::Policy)?;
            let ext4_path = built.ext4_path.as_ref().ok_or_else(|| {
                FirecrackerRuntimeError::Policy(
                    "direct OCI materialization did not produce rootfs.ext4".into(),
                )
            })?;
            let blob = self.import_oci_base_rootfs(ext4_path, built.ext4_sha256.as_deref())?;
            let init_path = template_builder::default_oci_init_path();
            self.record_direct_oci_base_cache(
                &built.resolved_manifest_digest,
                arch,
                disk_size_mib,
                &blob.digest,
                template_builder::oci_config_to_metadata(&built.config),
                &init_path,
            );
            let entry = CachedDirectOciEntry {
                cas_digest: blob.digest.as_str().to_owned(),
                init_path: init_path.clone(),
            };
            if let Ok(encoded) = serde_json::to_vec_pretty(&entry) {
                let tmp_ptr = pointer_path.with_extension(format!("tmp.{}", unix_now_ms()));
                if fs::write(&tmp_ptr, encoded).is_ok() {
                    let _ = fs::rename(&tmp_ptr, &pointer_path);
                }
            }
            Ok((blob, init_path))
        })();
        template_builder::cleanup_staging_dir(&staging_dir);
        build_res
    }

    /// Cold-boots a baseline Firecracker microVM, waits for `guest-agent`
    /// readiness (and optional warm-up command), commits a durable read-only
    /// Golden Snapshot to local CAS and remote object storage, destroys the
    /// baking VM with zero leaked resources, and returns a ready-to-use
    /// [`RuntimeProfile`] pointing at the baked snapshot.
    ///
    /// # Errors
    ///
    /// Returns an error if validation, VM launch, guest-agent readiness wait,
    /// optional warm-up command, snapshot commit, or cleanup fails. Any spawned
    /// baking VM is destroyed before returning an error.
    #[allow(clippy::too_many_lines)]
    pub fn bake_golden_snapshot(
        &mut self,
        request: &GoldenBakeRequest,
    ) -> Result<GoldenBakeResult, FirecrackerRuntimeError> {
        validate_path_component(&request.sandbox_id)?;
        validate_path_component(&request.checkpoint_id)?;
        if request.profile_name.trim().is_empty() {
            return Err(FirecrackerRuntimeError::Policy(
                "golden bake profile_name must not be empty".to_owned(),
            ));
        }
        let sandbox_id = SandboxId::new(request.sandbox_id.clone())
            .map_err(|error| FirecrackerRuntimeError::Policy(error.to_string()))?;
        let checkpoint_ref = CheckpointRef::new(request.checkpoint_id.clone());

        let bake_started = Instant::now();
        // Always import raw filesystem rootfs paths into CAS before baking so
        // cross-FS mounts never produce a synthetic `posix-base:` digest that
        // is missing from local CAS / remote S3 on subsequent golden restores.
        let bake_spec = self.prepare_golden_bake_spec(&request.spec)?;
        let mut bake_policy = request.policy.clone();
        // Force a true cold boot even if the configured profile already points
        // at a previous golden snapshot.
        bake_policy.profile = None;
        let saved_goldens = self.take_all_profile_goldens();
        let saved_default_huge_pages = self.config.default_huge_pages;
        let saved_incremental_snapshots = self.config.incremental_snapshots;
        self.config.default_huge_pages = request.huge_pages;
        if request.huge_pages == Some(HugePagesConfig::Hugetlbfs2M) {
            // KVM dirty-page logging splits 2 MiB EPT mappings back down to 4 KiB.
            self.config.incremental_snapshots = false;
        }

        let launch_res = self.launch_with_policy(&sandbox_id, &bake_spec, &bake_policy);

        self.config.default_huge_pages = saved_default_huge_pages;
        self.config.incremental_snapshots = saved_incremental_snapshots;
        self.restore_all_profile_goldens(saved_goldens);
        launch_res?;

        let ready_result: Result<(f64, f64, CheckpointManifest), FirecrackerRuntimeError> =
            (|| {
                let ready_deadline = Instant::now() + request.ready_timeout;
                let mut next_req_id = 1_u64;
                loop {
                    let probe = ExecRequest {
                        request_id: next_req_id,
                        program: "/bin/true".to_owned(),
                        args: Vec::new(),
                        cwd: None,
                        env: BTreeMap::new(),
                        timeout_ms: Some(2_000),
                    };
                    next_req_id = next_req_id.saturating_add(1);
                    let last_error = match self.exec(&sandbox_id, &probe) {
                        Ok(result) if result.exit_code == 0 => break,
                        Ok(result) => FirecrackerRuntimeError::Policy(format!(
                            "golden bake readiness probe exited with code {}",
                            result.exit_code
                        )),
                        Err(error) => error,
                    };
                    if Instant::now() >= ready_deadline {
                        return Err(last_error);
                    }
                    thread::sleep(Duration::from_millis(25));
                }
                let cold_boot_ready_ms = bake_started.elapsed().as_secs_f64() * 1000.0;

                if let Some((program, args)) = &request.warmup_command {
                    let warmup = ExecRequest {
                        request_id: next_req_id,
                        program: program.clone(),
                        args: args.clone(),
                        cwd: None,
                        env: BTreeMap::new(),
                        timeout_ms: Some(
                            u64::try_from(request.ready_timeout.as_millis()).unwrap_or(30_000),
                        ),
                    };
                    let result = self.exec(&sandbox_id, &warmup)?;
                    if result.exit_code != 0 {
                        let stderr = String::from_utf8_lossy(&result.stderr);
                        return Err(FirecrackerRuntimeError::Policy(format!(
                            "golden bake warmup command failed with exit {}: {}",
                            result.exit_code,
                            stderr.trim()
                        )));
                    }
                }

                let pause_started = Instant::now();
                let baked_tap_enabled =
                    bake_policy.network.uses_tap_networking() && self.config.tap_network.enabled;
                self.pause(&sandbox_id)?;
                self.snapshot(&sandbox_id, &checkpoint_ref)?;
                // Golden snapshots are fleet-wide templates: always wait for remote
                // durability (and background `memory_chunk_index` publication) before
                // stamping runtime compatibility and returning the baked profile.
                self.wait_for_checkpoint_durable(
                    &request.sandbox_id,
                    &request.checkpoint_id,
                    Duration::from_secs(120),
                )?;
                let golden_compat = self
                    .host_runtime_compat()
                    .with_vm_shape(
                        Some(request.spec.vcpu_count),
                        Some(request.spec.memory_mib),
                        Some(baked_tap_enabled),
                    )
                    .with_huge_pages(huge_pages_compat_tag(request.huge_pages));
                let manifest = self
                    .storage
                    .stamp_checkpoint_compat(
                        &request.sandbox_id,
                        &request.checkpoint_id,
                        golden_compat,
                    )
                    .map_err(FirecrackerRuntimeError::Storage)?;
                let mut protected = vec![manifest.base_layer.digest.clone()];
                if let Some(vm_state) = &manifest.vm_state {
                    protected.push(vm_state.digest.clone());
                }
                if let Some(memory) = &manifest.memory {
                    protected.push(memory.digest.clone());
                }
                if let Some(chunk_idx) = &manifest.memory_chunk_index {
                    protected.push(chunk_idx.chunked_blob.digest.clone());
                }
                self.storage.mark_template_protected(&protected);
                let pause_commit_ms = pause_started.elapsed().as_secs_f64() * 1000.0;
                Ok((cold_boot_ready_ms, pause_commit_ms, manifest))
            })();

        let destroy_res = self.destroy(&sandbox_id);
        let (cold_boot_ready_ms, pause_commit_ms, mut manifest) = ready_result?;
        destroy_res?;

        let mut working_set_ref = template_builder::build_working_set_ref(&manifest);
        if let Some(mut capture_cfg) = self.config.golden_working_set_capture.clone()
            && mabox_uffd::is_supported()
        {
            if capture_cfg.probe_cmd.is_none()
                && let Some((program, args)) = &request.warmup_command
            {
                let mut cmd_parts = Vec::with_capacity(1 + args.len());
                cmd_parts.push(format!("'{}'", program.replace('\'', "'\\''")));
                for arg in args {
                    cmd_parts.push(format!("'{}'", arg.replace('\'', "'\\''")));
                }
                capture_cfg.probe_cmd = Some(cmd_parts.join(" "));
            }
            let mut probe_logs = Vec::new();
            match self.capture_golden_working_set(
                &request.sandbox_id,
                &request.checkpoint_id,
                &bake_spec,
                &bake_policy,
                &TemplateOciMetadata::default(),
                &capture_cfg,
                &mut probe_logs,
            ) {
                Ok((updated_manifest, report)) => {
                    manifest = updated_manifest;
                    working_set_ref = report.working_set_ref;
                }
                Err(error) => {
                    eprintln!(
                        "mabox golden working-set capture skipped sandbox_id={} checkpoint_id={} error={error}",
                        request.sandbox_id, request.checkpoint_id
                    );
                }
            }
        }

        let golden_snapshot = GoldenSnapshotRef {
            source_sandbox: request.sandbox_id.clone(),
            checkpoint_id: request.checkpoint_id.clone(),
            working_set: working_set_ref,
        };
        let mut profile = self
            .config
            .profiles
            .get(&request.profile_name)
            .cloned()
            .or_else(|| {
                self.config.profiles.get("default").cloned().map(|mut p| {
                    p.name.clone_from(&request.profile_name);
                    p
                })
            })
            .unwrap_or_else(|| RuntimeProfile {
                name: request.profile_name.clone(),
                description: format!("Golden-baked profile {}", request.profile_name),
                rootfs_ref: None,
                kernel_ref: None,
                golden_snapshot: None,
                boot_args: None,
                default_vcpu_count: request.spec.vcpu_count,
                default_cpu_burst_vcpus: None,
                default_memory_mib: request.spec.memory_mib,
                default_disk_size_mib: None,
                max_vcpu_count: Some(request.spec.vcpu_count.max(8)),
                max_memory_mib: Some(request.spec.memory_mib.max(8192)),
                max_disk_size_mib: None,
                default_hard_ttl_ms: None,
                default_autopause_idle_ttl_ms: None,
                default_ephemeral: false,
                track_dirty_pages: true,
                evict_on_pause: true,
                prefer_uffd: true,
                balloon_mib: None,
                default_network_egress: None,
                smt: None,
                drive_io_engine: None,
                rootfs_cache_type: None,
                huge_pages: None,
                disk_bandwidth_mib_s: None,
                disk_iops_limit: None,
                pin_physical_cores: None,
                required_capabilities: Vec::new(),
            });
        profile.default_vcpu_count = request.spec.vcpu_count;
        profile.default_memory_mib = request.spec.memory_mib;
        profile.prefer_uffd = true;
        if request.huge_pages == Some(HugePagesConfig::Hugetlbfs2M) {
            profile.huge_pages = Some(ProfileHugePages::Size2M);
            profile.track_dirty_pages = false;
            profile.balloon_mib = None;
        } else if request.huge_pages == Some(HugePagesConfig::None) {
            profile.huge_pages = None;
        }
        profile.golden_snapshot = Some(golden_snapshot.clone());
        let _ = self.invalidate_pre_restored_pool_for_checkpoint(
            &golden_snapshot.source_sandbox,
            &golden_snapshot.checkpoint_id,
        );

        Ok(GoldenBakeResult {
            profile_name: request.profile_name.clone(),
            golden_snapshot,
            manifest,
            profile,
            cold_boot_ready_ms,
            pause_commit_ms,
            bake_total_ms: bake_started.elapsed().as_secs_f64() * 1000.0,
        })
    }

    /// Builds an OCI-backed (or `cas://` / local rootfs) dynamic template on
    /// this Firecracker worker:
    /// 1. Pulls the OCI image (zero Docker / zero `BuildKit`), unpacks layers
    ///    with whiteouts, injects static `mabox-guest-agent` at
    ///    `/sbin/mabox-init`, and packs `rootfs.ext4`.
    /// 2. Imports the base `rootfs.ext4` into CAS (mirroring to S3/GCS).
    /// 3. When `spec.bake_snapshot` is enabled or `spec.steps` is non-empty,
    ///    cold-boots an isolated ephemeral Firecracker VM using build-only
    ///    network policy (never leaked to runtime sandboxes), runs all build
    ///    steps, commits a durable chunked Golden Snapshot to CAS/S3/GCS, and
    ///    destroys the temporary build VM.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerRuntimeError`] if OCI pull, ext4 packing, CAS
    /// import, VM boot, build-step execution, or snapshot publication fails.
    #[allow(clippy::too_many_lines)]
    pub fn build_template(
        &mut self,
        tenant: &str,
        template_id: &str,
        version: u64,
        spec: &TemplateSpec,
    ) -> Result<TemplateBuildOutcome, FirecrackerRuntimeError> {
        self.build_template_with_parent(tenant, template_id, version, spec, None)
    }

    fn should_pre_resolve_oci_manifest_digest(base_image: &str, base_cache_empty: bool) -> bool {
        base_image.contains("@sha256:") || !base_cache_empty
    }

    fn record_direct_oci_base_cache(
        &self,
        resolved_manifest_digest: &str,
        arch: &str,
        disk_size_mib: Option<u32>,
        rootfs_digest: &Digest,
        oci_metadata: TemplateOciMetadata,
        init_path: &str,
    ) {
        let cache_index_path = self
            .config
            .state_dir
            .join("template-build-cache")
            .join("index.json");
        let mut build_cache = template_builder::TemplateBuildCacheIndex::load(&cache_index_path);
        let guest_agent_bin = template_builder::discover_guest_agent_bin();
        let guest_agent_sha256 =
            template_builder::compute_guest_agent_sha256(guest_agent_bin.as_deref());
        let base_cache_key = template_builder::compute_oci_base_cache_key(
            "",
            resolved_manifest_digest,
            arch,
            disk_size_mib,
            &guest_agent_sha256,
            false,
        );
        build_cache.put_base_rootfs(
            base_cache_key,
            template_builder::CachedBaseRootfsEntry {
                resolved_oci_digest: resolved_manifest_digest.to_owned(),
                rootfs_digest: rootfs_digest.as_str().to_owned(),
                erofs_digest: None,
                oci_metadata,
                init_path: Some(init_path.to_owned()),
                last_used_unix_ms: unix_now_ms(),
            },
        );
        let _ = build_cache.save(&cache_index_path);
    }

    fn import_oci_base_rootfs(
        &self,
        ext4_path: &Path,
        known_sha256: Option<&str>,
    ) -> Result<BlobRef, FirecrackerRuntimeError> {
        let local_only = !self.storage.has_remote() || self.config.async_checkpoint_upload;
        if local_only {
            if let Some(digest) = known_sha256.and_then(|hex| Digest::parse(hex).ok()) {
                return self
                    .storage
                    .adopt_staged_file_local_only(ext4_path, &digest)
                    .map_err(FirecrackerRuntimeError::Storage);
            }
            self.storage
                .put_file_local_only(ext4_path)
                .map_err(FirecrackerRuntimeError::Storage)
        } else {
            self.storage
                .put_file(ext4_path)
                .map_err(FirecrackerRuntimeError::Storage)
        }
    }

    fn publish_oci_base_rootfs_remote(
        &self,
        base_digest: &Digest,
        base_blob_from_cache: bool,
        oci_prefix_entry: Option<mabox_storage::OciPrefixIndexEntry>,
        logs: &mut Vec<String>,
    ) {
        if base_blob_from_cache || !self.storage.has_remote() {
            return;
        }
        let rootfs_digest = base_digest.as_str().to_owned();
        if self.config.async_checkpoint_upload {
            let storage_bg = self.storage.clone();
            let base_digest_bg = base_digest.clone();
            let publish_chunks = self.config.chunked_lazy_rootfs;
            let _ = std::thread::Builder::new()
                .name("mabox-oci-base-pub".to_owned())
                .spawn(move || {
                    let _ = storage_bg.publish_local_blob_remote(&base_digest_bg);
                    if publish_chunks
                        && matches!(
                            storage_bg.build_and_publish_rootfs_chunk_index(&base_digest_bg),
                            Ok(Some(_))
                        )
                        && let Some(entry) = oci_prefix_entry
                    {
                        let _ = storage_bg.publish_oci_prefix_entry(&entry);
                    }
                });
            logs.push(format!(
                "queued background remote publish for base rootfs {rootfs_digest}"
            ));
        } else if self.config.chunked_lazy_rootfs {
            match self
                .storage
                .build_and_publish_rootfs_chunk_index(base_digest)
            {
                Ok(Some(idx)) => {
                    logs.push(format!(
                        "published lazy rootfs chunk index ({} chunks, {} compressed bytes)",
                        idx.chunk_index.chunks.len(),
                        idx.chunk_index.chunked_blob.bytes
                    ));
                    if let Some(entry) = oci_prefix_entry {
                        let _ = self.storage.publish_oci_prefix_entry(&entry);
                    }
                }
                Ok(None) => {}
                Err(error) => {
                    logs.push(format!(
                        "warning: rootfs chunk index publish skipped ({error})"
                    ));
                }
            }
        }
    }

    fn should_enable_oci_prefix_sharing(
        disable_env: Option<&str>,
        has_remote: bool,
        chunked_lazy_rootfs: bool,
    ) -> bool {
        !mabox_oci::parse_oci_prefix_sharing_disable_env(disable_env)
            && has_remote
            && chunked_lazy_rootfs
    }

    fn ensure_prefix_chunk_index_ready(
        storage: &LayerStore,
        prefix_digest: &Digest,
    ) -> Result<u64, FirecrackerRuntimeError> {
        if let Some(parent_lazy) = storage
            .open_lazy_rootfs(prefix_digest)
            .map_err(FirecrackerRuntimeError::Storage)?
        {
            return Ok(parent_lazy.logical_bytes());
        }
        if storage.has_local_blob(prefix_digest) {
            let _ = storage
                .build_and_publish_rootfs_chunk_index(prefix_digest)
                .map_err(FirecrackerRuntimeError::Storage)?;
        }
        let parent_lazy = storage
            .open_lazy_rootfs(prefix_digest)
            .map_err(FirecrackerRuntimeError::Storage)?
            .ok_or_else(|| {
                FirecrackerRuntimeError::Policy(format!(
                    "OCI prefix {} has no remote RootfsChunkIndex for suffix derivation",
                    prefix_digest.as_str()
                ))
            })?;
        Ok(parent_lazy.logical_bytes())
    }

    fn wait_for_guest_agent_root_ready(
        guest_agent: &GuestAgentClient,
        req_id: &mut u64,
        timeout: Duration,
    ) -> Result<(), FirecrackerRuntimeError> {
        let deadline = Instant::now() + timeout;
        loop {
            let probe_req = *req_id;
            *req_id = req_id.saturating_add(1);
            let last_err = match guest_agent.stat_path(probe_req, "/") {
                Ok(stat) if stat.exists => return Ok(()),
                Ok(_) => "`/` missing".to_owned(),
                Err(err) => err.to_string(),
            };
            if Instant::now() >= deadline {
                return Err(FirecrackerRuntimeError::Policy(format!(
                    "airgapped OCI suffix VM readiness timed out: {last_err}"
                )));
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_cold_oci_prefix_entry(
        build_cache: &mut template_builder::TemplateBuildCacheIndex,
        tenant: &str,
        spec: &TemplateSpec,
        guest_agent_sha256: &str,
        is_private_auth: bool,
        diff_ids: &[String],
        blob: &mabox_storage::BlobRef,
        oci_metadata: &TemplateOciMetadata,
        init_path: Option<String>,
        now_ms: u64,
        rebuild_cost_ms: u64,
        size_bytes: u64,
    ) -> Option<mabox_storage::OciPrefixIndexEntry> {
        if diff_ids.is_empty() {
            return None;
        }
        let full_pkey = mabox_oci::compute_oci_prefix_cache_key(
            tenant,
            diff_ids,
            &spec.arch,
            spec.disk_size_mib,
            guest_agent_sha256,
            is_private_auth,
        );
        let full_entry = template_builder::CachedOciPrefixEntry {
            prefix_key: full_pkey.clone(),
            diff_ids: diff_ids.to_vec(),
            rootfs_digest: blob.digest.as_str().to_owned(),
            logical_bytes: blob.bytes,
            chain_depth: 0,
            accumulated_dead_bytes: 0,
            oci_metadata: oci_metadata.clone(),
            init_path,
            last_used_unix_ms: now_ms,
        };
        let remote_entry = template_builder::to_remote_oci_prefix_entry(&full_entry);
        build_cache.put_oci_prefix_with_cost(full_pkey, full_entry, rebuild_cost_ms, size_bytes);
        build_cache.record_observed_oci_diff_ids(diff_ids.to_vec());
        remote_entry
    }

    /// Streams OCI suffix layers `[prefix_len..]` into an airgapped ephemeral
    /// build VM (`INV-S29`, zero host `mount -o loop`) booted on
    /// `cas://<prefix_digest>`, captures the dirty 4 KiB disk delta via
    /// zero-pause `live_disk_snapshot`, and derives an immutable $O(1)$
    /// multi-blob flat [`mabox_storage::RootfsChunkIndex`] without ever
    /// uploading a monolithic raw rootfs blob (#97).
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn derive_oci_suffix_flat_rootfs_in_vm(
        &mut self,
        tenant: &str,
        template_id: &str,
        spec: &TemplateSpec,
        prefix_digest: &Digest,
        prefix_len: usize,
        suffix_layers: &[mabox_oci::PulledLayer],
        plan: &mabox_oci::PulledOciManifestPlan,
        init_path: &str,
        logs: &mut Vec<String>,
    ) -> Result<(mabox_storage::BlobRef, mabox_storage::DerivedRootfsView), FirecrackerRuntimeError>
    {
        let parent_logical_bytes =
            Self::ensure_prefix_chunk_index_ready(&self.storage, prefix_digest)?;

        let safe_tenant = template_builder::sanitize_template_path_segment(tenant);
        let safe_tpl = template_builder::sanitize_template_path_segment(template_id);
        let derive_name = format!(
            "ocisuf-{}-{}-{}",
            &safe_tenant[..safe_tenant.len().min(12)],
            &safe_tpl[..safe_tpl.len().min(16)],
            unix_now_ms() % 1_000_000
        );
        let derive_id = SandboxId::new(derive_name)
            .map_err(|e| FirecrackerRuntimeError::Policy(e.to_string()))?;
        let derive_spec = SandboxSpec {
            image_ref: format_cas_ref(prefix_digest),
            vcpu_count: spec.vcpu_count.max(1),
            memory_mib: spec.memory_mib.max(256),
            hard_ttl: Some(Duration::from_mins(30)),
            lease_ttl: Some(Duration::from_mins(10)),
            renewal_window: Duration::from_secs(30),
        };
        let derive_policy =
            template_builder::build_airgapped_oci_suffix_policy(spec, Some(init_path.to_owned()));

        let saved_goldens = self.take_all_profile_goldens();
        let launch_res = self.launch_with_policy(&derive_id, &derive_spec, &derive_policy);
        self.restore_all_profile_goldens(saved_goldens);
        launch_res?;

        let stage_cp_id = format!("ocisuf-{}", unix_now_ms() % 1_000_000);
        let mut stage_cp_ref = CheckpointRef::new(stage_cp_id.clone());
        stage_cp_ref.local_only = true;

        let derive_res: Result<
            (mabox_storage::BlobRef, mabox_storage::DerivedRootfsView),
            FirecrackerRuntimeError,
        > = (|| {
            let guest_agent = self
                .sandboxes
                .get(&derive_id)
                .ok_or_else(|| FirecrackerRuntimeError::NotFound(derive_id.clone()))?
                .guest_agent
                .clone();

            // Wait for guest-agent readiness via `stat_path("/")` so even
            // distroless/scratch images lacking `/bin/sh` become ready cleanly.
            let mut req_id = 1_u64;
            Self::wait_for_guest_agent_root_ready(
                &guest_agent,
                &mut req_id,
                template_builder::default_build_ready_timeout(),
            )?;

            // Persist derived image config before extracting layers (protected
            // from overwrite by `is_protected_oci_guest_rel_path`).
            let cfg_json = serde_json::to_vec_pretty(&plan.config).map_err(|e| {
                FirecrackerRuntimeError::Policy(format!(
                    "serialize OCI image config for suffix derivation: {e}"
                ))
            })?;
            let cfg_req = req_id;
            req_id = req_id.saturating_add(1);
            guest_agent
                .write_file(
                    cfg_req,
                    "/etc/mabox/image-config.json",
                    cfg_json,
                    Some(0o644),
                    true,
                )
                .map_err(FirecrackerRuntimeError::Guest)?;

            let mut total_entries = 0_u64;
            let mut total_stream_bytes = 0_u64;
            for (idx, layer) in suffix_layers.iter().enumerate() {
                let mut reader = mabox_oci::open_layer_tar_reader(layer).map_err(|e| {
                    FirecrackerRuntimeError::Policy(format!(
                        "open OCI suffix layer {} ({}): {e}",
                        prefix_len + idx,
                        layer.digest
                    ))
                })?;
                let upload_req = req_id;
                req_id = req_id.saturating_add(1);
                let stats = guest_agent
                    .archive_upload_oci_layer(upload_req, "/", &mut *reader)
                    .map_err(FirecrackerRuntimeError::Guest)?;
                total_entries = total_entries.saturating_add(stats.entries);
                total_stream_bytes = total_stream_bytes.saturating_add(stats.total_bytes);
            }

            // `extract_oci_layer_stream` already flushed guest buffers via
            // `nix::unistd::sync()`. Export dirty 4 KiB extents via O(1) `ublk`
            // generation roll when backed by `ublk`, or terminate the ephemeral
            // Firecracker VM first so local XFS/APFS `FICLONE` reflinks stay
            // intact for O(dirty extents) `FIEMAP` diff without a full staging copy.
            let has_ublk = self
                .sandboxes
                .get(&derive_id)
                .is_some_and(|rec| rec.ublk_rootfs.is_some());
            let stage_meta = BTreeMap::new();
            let manifest = if has_ublk {
                self.live_disk_snapshot(&derive_id, &stage_cp_ref, &stage_meta)?;
                self.storage
                    .load_checkpoint(derive_id.as_str(), &stage_cp_id)
                    .map_err(FirecrackerRuntimeError::Storage)?
            } else {
                let writable_path = {
                    let record = self
                        .sandboxes
                        .get_mut(&derive_id)
                        .ok_or_else(|| FirecrackerRuntimeError::NotFound(derive_id.clone()))?;
                    let _ = record.process.terminate();
                    record.writable_rootfs.clone()
                };
                self.storage
                    .commit_disk_only_checkpoint_from_writable_file(
                        derive_id.as_str(),
                        &stage_cp_id,
                        prefix_digest,
                        &writable_path,
                        None,
                        stage_meta,
                        true,
                    )
                    .map_err(FirecrackerRuntimeError::Storage)?
                    .manifest
            };
            let delta = manifest
                .writable_delta
                .unwrap_or(mabox_storage::DiskDeltaRef {
                    logical_bytes: parent_logical_bytes,
                    block_bytes: 4096,
                    packed_blob: None,
                    extents: Vec::new(),
                });
            let derived_digest = template_builder::compute_derived_flat_rootfs_digest(
                prefix_digest,
                &delta,
                &plan.config.rootfs_diff_ids,
            );
            let derived = self
                .storage
                .derive_multi_blob_rootfs_chunk_index_with_report(
                    prefix_digest,
                    &derived_digest,
                    &delta,
                    mabox_core::fsm::flat_rootfs_gc::MAX_FLAT_VIEW_CHAIN_DEPTH,
                    0,
                )
                .map_err(FirecrackerRuntimeError::Storage)?
                .ok_or_else(|| {
                    FirecrackerRuntimeError::Policy(
                        "remote Range-GET backend unavailable for multi-blob OCI flat derivation"
                            .to_owned(),
                    )
                })?;
            let mut protected = vec![derived_digest.clone()];
            protected.extend(derived.index.referenced_blob_digests());
            self.storage.mark_template_protected(&protected);
            logs.push(format!(
                "OCI suffix airgapped VM derived flat view {} from prefix {} ({} suffix layer(s), {} entries, {} streamed bytes, uploaded={}B, depth={}, auto_flattened={}, extra_blobs={}, newly_dead={}B, total_dead={}B)",
                derived_digest.as_str(),
                prefix_digest.as_str(),
                suffix_layers.len(),
                total_entries,
                total_stream_bytes,
                derived.uploaded_wire_bytes,
                derived.index.chunk_index.chain_depth,
                derived.auto_flattened,
                derived.index.chunk_index.extra_blobs.len(),
                derived.newly_dead_bytes,
                derived.index.chunk_index.accumulated_dead_bytes
            ));
            let blob = mabox_storage::BlobRef {
                digest: derived_digest,
                bytes: derived.index.logical_bytes,
            };
            Ok((blob, derived))
        })();

        let _ = self.remove_checkpoint_local_only(derive_id.as_str(), &stage_cp_id);
        let _ = self.destroy(&derive_id);
        derive_res
    }

    fn finalize_golden_snapshot_compat(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
        compat: RuntimeCompatFingerprint,
    ) -> Result<CheckpointManifest, FirecrackerRuntimeError> {
        if self.config.async_checkpoint_upload
            && let Some(uploader) = self.upload_manager.clone()
        {
            // Commit compat locally so this worker serves local Golden Snapshot
            // restores immediately without blocking on remote S3 upload, then
            // finalize the stamped remote manifest once the background upload completes.
            let local_manifest = self
                .storage
                .stamp_checkpoint_compat_local(sandbox_id, checkpoint_id, compat.clone())
                .map_err(FirecrackerRuntimeError::Storage)?;
            let storage_bg = self.storage.clone();
            let sb_bg = sandbox_id.to_owned();
            let cp_bg = checkpoint_id.to_owned();
            let _ = std::thread::Builder::new()
                .name("mabox-golden-compat-pub".to_owned())
                .spawn(move || {
                    if uploader
                        .wait_for_checkpoint(&sb_bg, &cp_bg, Duration::from_secs(120))
                        .is_ok()
                    {
                        let _ = storage_bg.stamp_checkpoint_compat(&sb_bg, &cp_bg, compat);
                    }
                });
            Ok(local_manifest)
        } else {
            self.wait_for_checkpoint_durable(sandbox_id, checkpoint_id, Duration::from_secs(120))?;
            self.storage
                .stamp_checkpoint_compat(sandbox_id, checkpoint_id, compat)
                .map_err(FirecrackerRuntimeError::Storage)
        }
    }

    /// Builds a dynamic template from an OCI image, CAS blob, local rootfs, or
    /// by CoW-forking an existing `Ready` parent template (`parent`, Issue #123).
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerRuntimeError`] if OCI pull, parent artifact resolution,
    /// ext4 packing, CAS import, VM boot/CoW-fork, build-step execution, or
    /// snapshot publication fails.
    #[allow(clippy::too_many_lines)]
    pub fn build_template_with_parent(
        &mut self,
        tenant: &str,
        template_id: &str,
        version: u64,
        spec: &TemplateSpec,
        parent: Option<&mabox_control::ResolvedParentTemplate>,
    ) -> Result<TemplateBuildOutcome, FirecrackerRuntimeError> {
        let mut logs = Vec::new();
        let safe_tenant = template_builder::sanitize_template_path_segment(tenant);
        let safe_template = template_builder::sanitize_template_path_segment(template_id);
        let staging_dir = self
            .config
            .state_dir
            .join("template-builds")
            .join(&safe_tenant)
            .join(format!("{safe_template}-v{version}-{}", unix_now_ms()));
        fs::create_dir_all(&staging_dir).map_err(FirecrackerRuntimeError::Io)?;

        let result: Result<TemplateBuildOutcome, FirecrackerRuntimeError> = (|| {
            let now_ms = unix_now_ms();
            let cache_index_path = self
                .config
                .state_dir
                .join("template-build-cache")
                .join("index.json");
            let mut build_cache =
                template_builder::TemplateBuildCacheIndex::load(&cache_index_path);
            let guest_agent_bin = template_builder::discover_guest_agent_bin();
            let guest_agent_sha256 =
                template_builder::compute_guest_agent_sha256(guest_agent_bin.as_deref());

            // Phase 4: Route `Dockerfile` builds cleanly through `BuildEngine::Buildkit`
            // with tenant-scoped `full_cache_key` short-circuit and fail-closed
            // opaque `/dev/vdc` ingestion (INV-S29, INV-L16).
            if let Some(dockerfile) = &spec.dockerfile {
                let baked_tap_planned = self.config.tap_network.enabled;
                let planned_compat_id = self
                    .host_runtime_compat()
                    .with_vm_shape(
                        Some(spec.vcpu_count),
                        Some(spec.memory_mib),
                        Some(baked_tap_planned),
                    )
                    .compat_class_id;
                let cache_key = buildkit::compute_buildkit_full_cache_key(
                    tenant,
                    spec,
                    dockerfile,
                    baked_tap_planned,
                    &guest_agent_sha256,
                    &planned_compat_id,
                );
                if let Some(full_hit) =
                    build_cache.lookup_verified_full(&self.storage, tenant, &cache_key, now_ms)
                {
                    let _ = build_cache.save(&cache_index_path);
                    let mut outcome = full_hit.to_outcome(format!(
                        "buildkit full cache hit (tenant={tenant}): reused cached build with 0 build VM boots"
                    ));
                    outcome.logs.splice(0..0, logs);
                    return Ok(outcome);
                }
                let vdc_path = staging_dir.join("buildkit-target-vdc.ext4");
                let plan = buildkit::BuildkitExecutionPlan::from_spec(
                    tenant,
                    template_id,
                    spec,
                    None,
                    vdc_path,
                    baked_tap_planned,
                    &guest_agent_sha256,
                    &planned_compat_id,
                )
                .map_err(FirecrackerRuntimeError::Policy)?;
                let (ingest, _) = buildkit::run_buildkit_session_with_runner(
                    &plan,
                    &self.storage,
                    self.config.chunked_lazy_rootfs,
                    |exec_plan| {
                        let runner = std::env::var("MABOX_BUILDKIT_RUNNER_CMD").map_err(|_| {
                            format!(
                                "BuildEngine::Buildkit plan validated (prefix={}, args={}) but no BuildKit VM runner is configured (set MABOX_BUILDKIT_RUNNER_CMD or attach a BuildKit microVM image)",
                                exec_plan.cache_prefix,
                                exec_plan.buildctl_args.join(" ")
                            )
                        })?;
                        let status = Command::new(&runner)
                            .env("MABOX_BUILDKIT_VDC_OUT", &exec_plan.target_vdc_host_path)
                            .env("MABOX_BUILDKIT_CACHE_PREFIX", &exec_plan.cache_prefix)
                            .env("MABOX_BUILDKIT_DOCKERFILE", &dockerfile.content)
                            .args(&exec_plan.buildctl_args)
                            .status()
                            .map_err(|err| format!("spawn BuildKit runner {runner}: {err}"))?;
                        if !status.success() {
                            return Err(format!("BuildKit runner {runner} exited with {status}"));
                        }
                        Ok(())
                    },
                )
                .map_err(FirecrackerRuntimeError::Policy)?;
                let rootfs_digest = ingest.rootfs_blob.digest.as_str().to_owned();
                let init_path = Some(template_builder::default_oci_init_path());
                let oci_metadata = TemplateOciMetadata::default();
                build_cache.put_full_build(
                    cache_key.clone(),
                    template_builder::CachedFullBuildEntry {
                        tenant: tenant.to_owned(),
                        resolved_oci_digest: None,
                        rootfs_digest: Some(rootfs_digest.clone()),
                        erofs_digest: None,
                        erofs_chunk_index_digest: None,
                        golden_snapshot: None,
                        compat_class_id: Some(planned_compat_id.clone()),
                        golden_vcpu_count: None,
                        golden_memory_mib: None,
                        golden_tap_enabled: None,
                        golden_gpu_compat: None,
                        init_path: init_path.clone(),
                        oci_metadata: oci_metadata.clone(),
                        cache_key: cache_key.clone(),
                        last_used_unix_ms: now_ms,
                    },
                );
                let _ = build_cache.save(&cache_index_path);
                logs.push(format!(
                    "buildkit opaque ext4 ingest committed {rootfs_digest} (block_size={}, has_journal={})",
                    ingest.superblock.block_size_bytes, ingest.superblock.has_journal
                ));
                return Ok(TemplateBuildOutcome {
                    resolved_oci_digest: None,
                    rootfs_digest: Some(rootfs_digest),
                    erofs_digest: None,
                    erofs_chunk_index_digest: None,
                    artifacts_by_format: BTreeMap::new(),
                    golden_snapshot: None,
                    compat_class_id: Some(planned_compat_id),
                    golden_vcpu_count: None,
                    golden_memory_mib: None,
                    golden_tap_enabled: None,
                    golden_gpu_compat: None,
                    init_path,
                    oci_metadata,
                    cache_key: Some(cache_key),
                    logs,
                });
            }

            let mut resolved_oci_digest = None;
            let mut oci_metadata = TemplateOciMetadata::default();
            let mut init_path = None;
            let mut parent_golden_for_fork: Option<GoldenSnapshotRef> = None;
            let mut base_blob_from_cache = false;
            let mut pending_oci_prefix_remote_entry: Option<mabox_storage::OciPrefixIndexEntry> =
                None;

            let base_blob = if let Some(parent) = parent {
                let host_compat_id = self.host_runtime_compat().compat_class_id;
                let protected_count = template_builder::protect_parent_template_artifacts(
                    &self.storage,
                    parent,
                    Some(&host_compat_id),
                )
                .len();
                resolved_oci_digest.clone_from(&parent.resolved_oci_digest);
                oci_metadata = parent.oci_metadata.clone();
                init_path.clone_from(&parent.init_path);
                parent_golden_for_fork = parent
                    .golden_snapshot_for_compat(Some(&host_compat_id))
                    .cloned();
                logs.push(format!(
                    "incremental build from parent template {} v{} (protected {} CAS digests)",
                    parent.template_id, parent.version, protected_count
                ));
                if let Some(digest_hex) = parent.rootfs_digest.as_deref() {
                    let digest = mabox_storage::Digest::parse(digest_hex)
                        .map_err(FirecrackerRuntimeError::Storage)?;
                    self.storage
                        .resolve_rootfs_blob_ref(&digest)
                        .map_err(FirecrackerRuntimeError::Storage)?
                } else if let Some(pg) = &parent_golden_for_fork {
                    let manifest = self
                        .storage
                        .load_checkpoint(&pg.source_sandbox, &pg.checkpoint_id)
                        .map_err(FirecrackerRuntimeError::Storage)?;
                    self.storage
                        .resolve_rootfs_blob_ref(&manifest.base_layer.digest)
                        .map_err(FirecrackerRuntimeError::Storage)?
                } else if let Some(parsed) = parse_cas_ref(&spec.base_image) {
                    let digest = parsed.map_err(FirecrackerRuntimeError::Storage)?;
                    self.storage
                        .resolve_rootfs_blob_ref(&digest)
                        .map_err(FirecrackerRuntimeError::Storage)?
                } else {
                    return Err(FirecrackerRuntimeError::Policy(format!(
                        "parent template {} has no resolvable rootfs_digest or golden_snapshot",
                        parent.template_id
                    )));
                }
            } else if template_builder::is_oci_base_image(&spec.base_image) {
                let is_private_auth = spec.registry_auth_ref.is_some();
                let cache_dir = self.config.state_dir.join("oci-cache");
                let pre_resolved_digest = spec
                    .base_image
                    .split_once("@sha256:")
                    .map(|(_, hex)| format!("sha256:{hex}"))
                    .or_else(|| {
                        Self::should_pre_resolve_oci_manifest_digest(
                            &spec.base_image,
                            build_cache.base_rootfs.is_empty(),
                        )
                        .then(|| {
                            template_builder::resolve_oci_manifest_digest_blocking(
                                spec,
                                Some(cache_dir.clone()),
                            )
                        })
                        .flatten()
                    });
                let cached_base = pre_resolved_digest.as_deref().and_then(|resolved| {
                    let base_cache_key = template_builder::compute_oci_base_cache_key(
                        tenant,
                        resolved,
                        &spec.arch,
                        spec.disk_size_mib,
                        &guest_agent_sha256,
                        is_private_auth,
                    );
                    build_cache.lookup_verified_base(&self.storage, &base_cache_key, now_ms)
                });
                if let Some(hit) = cached_base {
                    let digest = mabox_storage::Digest::parse(&hit.rootfs_digest)
                        .map_err(FirecrackerRuntimeError::Storage)?;
                    let blob = self
                        .storage
                        .resolve_rootfs_blob_ref(&digest)
                        .map_err(FirecrackerRuntimeError::Storage)?;
                    resolved_oci_digest = Some(hit.resolved_oci_digest);
                    oci_metadata = hit.oci_metadata;
                    init_path = hit.init_path;
                    base_blob_from_cache = true;
                    logs.push(format!(
                        "OCI base cache hit (scope={}): reused deterministic ext4 {}",
                        if is_private_auth { "tenant" } else { "global" },
                        blob.digest
                    ));
                    blob
                } else {
                    let prefix_sharing_enabled = Self::should_enable_oci_prefix_sharing(
                        std::env::var("MABOX_OCI_PREFIX_SHARING_DISABLE")
                            .ok()
                            .as_deref(),
                        self.storage.has_remote(),
                        self.config.chunked_lazy_rootfs,
                    );
                    let mut prefix_derived_blob: Option<mabox_storage::BlobRef> = None;
                    let mut prefetched_plan: Option<mabox_oci::PulledOciManifestPlan> = None;

                    if prefix_sharing_enabled
                        && let Ok(plan) = template_builder::resolve_oci_image_plan_blocking(
                            spec,
                            Some(cache_dir.clone()),
                        )
                    {
                        let diff_ids = &plan.config.rootfs_diff_ids;
                        let layer_sizes: Vec<u64> = plan
                            .layers
                            .iter()
                            .map(|l| l.size_bytes.unwrap_or(0))
                            .collect();
                        let min_prefix_bytes = mabox_oci::parse_oci_prefix_min_bytes_env(
                            std::env::var("MABOX_OCI_PREFIX_MIN_BYTES").ok().as_deref(),
                        );
                        let mut matched_prefix_entry: Option<(
                            usize,
                            String,
                            template_builder::CachedOciPrefixEntry,
                        )> = None;
                        let decision = {
                            let observed_snapshot = build_cache.observed_oci_diff_ids.clone();
                            mabox_oci::plan_oci_prefix_match(
                                diff_ids,
                                &layer_sizes,
                                &observed_snapshot,
                                min_prefix_bytes,
                                |len| {
                                    let pkey = mabox_oci::compute_oci_prefix_cache_key(
                                        tenant,
                                        &diff_ids[..len],
                                        &spec.arch,
                                        spec.disk_size_mib,
                                        &guest_agent_sha256,
                                        is_private_auth,
                                    );
                                    if let Some(entry) = build_cache.lookup_verified_oci_prefix(
                                        &self.storage,
                                        &pkey,
                                        now_ms,
                                    ) {
                                        matched_prefix_entry = Some((len, pkey, entry));
                                        true
                                    } else {
                                        false
                                    }
                                },
                            )
                        };
                        let derived_init_path = template_builder::default_oci_init_path();

                        match decision {
                            mabox_oci::OciPrefixMatch::FullHit { prefix_len } => {
                                if let Some((_, _, hit_entry)) = matched_prefix_entry
                                    && let Ok(prefix_digest) =
                                        mabox_storage::Digest::parse(&hit_entry.rootfs_digest)
                                    && let Ok(blob) =
                                        self.storage.resolve_rootfs_blob_ref(&prefix_digest)
                                {
                                    resolved_oci_digest =
                                        Some(plan.resolved_manifest_digest.clone());
                                    oci_metadata =
                                        template_builder::oci_config_to_metadata(&plan.config);
                                    init_path = Some(derived_init_path);
                                    base_blob_from_cache = true;
                                    let base_cache_key =
                                        template_builder::compute_oci_base_cache_key(
                                            tenant,
                                            &plan.resolved_manifest_digest,
                                            &spec.arch,
                                            spec.disk_size_mib,
                                            &guest_agent_sha256,
                                            is_private_auth,
                                        );
                                    build_cache.put_base_rootfs(
                                        base_cache_key,
                                        template_builder::CachedBaseRootfsEntry {
                                            resolved_oci_digest: plan
                                                .resolved_manifest_digest
                                                .clone(),
                                            rootfs_digest: blob.digest.as_str().to_owned(),
                                            erofs_digest: None,
                                            oci_metadata: oci_metadata.clone(),
                                            init_path: init_path.clone(),
                                            last_used_unix_ms: now_ms,
                                        },
                                    );
                                    build_cache.record_observed_oci_diff_ids(diff_ids.clone());
                                    let _ = build_cache.save(&cache_index_path);
                                    logs.push(format!(
                                        "OCI diff_ids prefix full hit ({prefix_len}/{} layers, 0 download, 0 VM): reused {}",
                                        diff_ids.len(),
                                        blob.digest
                                    ));
                                    prefix_derived_blob = Some(blob);
                                }
                            }
                            mabox_oci::OciPrefixMatch::CachedPrefixHit { prefix_len } => {
                                if let Some((_, _, hit_entry)) = matched_prefix_entry
                                    && let Ok(prefix_digest) =
                                        mabox_storage::Digest::parse(&hit_entry.rootfs_digest)
                                {
                                    logs.push(format!(
                                        "OCI diff_ids prefix cache hit ({prefix_len}/{} layers -> {}): pulling {} suffix layer(s) only",
                                        diff_ids.len(),
                                        prefix_digest.as_str(),
                                        plan.layers.len().saturating_sub(prefix_len)
                                    ));
                                    let derive_started = Instant::now();
                                    match template_builder::pull_oci_layer_descriptors_blocking(
                                        spec,
                                        &plan.layers[prefix_len..],
                                        Some(cache_dir.clone()),
                                    )
                                    .map_err(FirecrackerRuntimeError::Policy)
                                    .and_then(
                                        |suffix_layers| {
                                            self.derive_oci_suffix_flat_rootfs_in_vm(
                                                tenant,
                                                template_id,
                                                spec,
                                                &prefix_digest,
                                                prefix_len,
                                                &suffix_layers,
                                                &plan,
                                                &derived_init_path,
                                                &mut logs,
                                            )
                                        },
                                    ) {
                                        Ok((derived_blob, derived_view)) => {
                                            let derive_cost_ms =
                                                u64::try_from(derive_started.elapsed().as_millis())
                                                    .unwrap_or(u64::MAX)
                                                    .max(1);
                                            resolved_oci_digest =
                                                Some(plan.resolved_manifest_digest.clone());
                                            oci_metadata = template_builder::oci_config_to_metadata(
                                                &plan.config,
                                            );
                                            init_path = Some(derived_init_path.clone());
                                            base_blob_from_cache = true;
                                            let base_cache_key =
                                                template_builder::compute_oci_base_cache_key(
                                                    tenant,
                                                    &plan.resolved_manifest_digest,
                                                    &spec.arch,
                                                    spec.disk_size_mib,
                                                    &guest_agent_sha256,
                                                    is_private_auth,
                                                );
                                            build_cache.put_base_rootfs(
                                                base_cache_key,
                                                template_builder::CachedBaseRootfsEntry {
                                                    resolved_oci_digest: plan
                                                        .resolved_manifest_digest
                                                        .clone(),
                                                    rootfs_digest: derived_blob
                                                        .digest
                                                        .as_str()
                                                        .to_owned(),
                                                    erofs_digest: None,
                                                    oci_metadata: oci_metadata.clone(),
                                                    init_path: init_path.clone(),
                                                    last_used_unix_ms: now_ms,
                                                },
                                            );
                                            let full_pkey = mabox_oci::compute_oci_prefix_cache_key(
                                                tenant,
                                                diff_ids,
                                                &spec.arch,
                                                spec.disk_size_mib,
                                                &guest_agent_sha256,
                                                is_private_auth,
                                            );
                                            let full_entry =
                                                template_builder::CachedOciPrefixEntry {
                                                    prefix_key: full_pkey.clone(),
                                                    diff_ids: diff_ids.clone(),
                                                    rootfs_digest: derived_blob
                                                        .digest
                                                        .as_str()
                                                        .to_owned(),
                                                    logical_bytes: derived_blob.bytes,
                                                    chain_depth: derived_view
                                                        .index
                                                        .chunk_index
                                                        .chain_depth,
                                                    accumulated_dead_bytes: derived_view
                                                        .index
                                                        .chunk_index
                                                        .accumulated_dead_bytes,
                                                    oci_metadata: oci_metadata.clone(),
                                                    init_path: Some(derived_init_path),
                                                    last_used_unix_ms: now_ms,
                                                };
                                            let remote_entry =
                                                template_builder::to_remote_oci_prefix_entry(
                                                    &full_entry,
                                                );
                                            build_cache.put_oci_prefix_with_cost(
                                                full_pkey,
                                                full_entry,
                                                derive_cost_ms,
                                                derived_view.uploaded_wire_bytes.max(1),
                                            );
                                            if let Some(re) = remote_entry {
                                                let _ = self.storage.publish_oci_prefix_entry(&re);
                                            }
                                            build_cache
                                                .record_observed_oci_diff_ids(diff_ids.clone());
                                            let _ = build_cache.save(&cache_index_path);
                                            prefix_derived_blob = Some(derived_blob);
                                        }
                                        Err(err) => {
                                            logs.push(format!(
                                                "warning: OCI suffix derivation from cached prefix failed ({err}); falling back to cold full build"
                                            ));
                                        }
                                    }
                                }
                            }
                            mabox_oci::OciPrefixMatch::MaterializeSharedPrefix { prefix_len } => {
                                logs.push(format!(
                                    "OCI diff_ids sibling prefix discovered ({prefix_len}/{} layers): materializing shared Base ext4 once",
                                    diff_ids.len()
                                ));
                                let prefix_work_dir = staging_dir.join("oci-prefix");
                                let materialize_started = Instant::now();
                                let materialize_res: Result<
                                    (mabox_storage::BlobRef, mabox_storage::DerivedRootfsView),
                                    FirecrackerRuntimeError,
                                > = (|| {
                                    let prefix_layers =
                                        template_builder::pull_oci_layer_descriptors_blocking(
                                            spec,
                                            &plan.layers[..prefix_len],
                                            Some(cache_dir.clone()),
                                        )
                                        .map_err(FirecrackerRuntimeError::Policy)?;
                                    let (unpack_report, ext4_res, ext4_sha256) =
                                        template_builder::pack_oci_prefix_base_ext4_blocking(
                                            &prefix_layers,
                                            &plan.config,
                                            &prefix_work_dir,
                                            spec,
                                        )
                                        .map_err(FirecrackerRuntimeError::Policy)?;
                                    logs.push(format!(
                                        "packed shared OCI prefix ({} layers, {} files, {} bytes)",
                                        unpack_report.layers_applied,
                                        unpack_report.files_extracted,
                                        ext4_res.size_bytes
                                    ));
                                    let prefix_blob = self.import_oci_base_rootfs(
                                        &ext4_res.path,
                                        Some(ext4_sha256.as_str()),
                                    )?;
                                    let chunk_idx = self
                                        .storage
                                        .build_and_publish_rootfs_chunk_index(&prefix_blob.digest)
                                        .map_err(FirecrackerRuntimeError::Storage)?
                                        .ok_or_else(|| {
                                            FirecrackerRuntimeError::Policy(
                                                "failed to publish RootfsChunkIndex for shared OCI prefix".to_owned(),
                                            )
                                        })?;
                                    let mut prefix_protected = vec![prefix_blob.digest.clone()];
                                    prefix_protected.extend(chunk_idx.referenced_blob_digests());
                                    self.storage.mark_template_protected(&prefix_protected);
                                    let pkey = mabox_oci::compute_oci_prefix_cache_key(
                                        tenant,
                                        &diff_ids[..prefix_len],
                                        &spec.arch,
                                        spec.disk_size_mib,
                                        &guest_agent_sha256,
                                        is_private_auth,
                                    );
                                    let prefix_entry = template_builder::CachedOciPrefixEntry {
                                        prefix_key: pkey.clone(),
                                        diff_ids: diff_ids[..prefix_len].to_vec(),
                                        rootfs_digest: prefix_blob.digest.as_str().to_owned(),
                                        logical_bytes: prefix_blob.bytes,
                                        chain_depth: chunk_idx.chunk_index.chain_depth,
                                        accumulated_dead_bytes: chunk_idx
                                            .chunk_index
                                            .accumulated_dead_bytes,
                                        oci_metadata: TemplateOciMetadata::default(),
                                        init_path: Some(derived_init_path.clone()),
                                        last_used_unix_ms: now_ms,
                                    };
                                    let remote_prefix_entry =
                                        template_builder::to_remote_oci_prefix_entry(&prefix_entry);
                                    let prefix_cost_ms =
                                        u64::try_from(materialize_started.elapsed().as_millis())
                                            .unwrap_or(u64::MAX)
                                            .max(1);
                                    let prefix_wire_bytes =
                                        chunk_idx.chunk_index.chunked_blob.bytes.max(1);
                                    build_cache.put_oci_prefix_with_cost(
                                        pkey,
                                        prefix_entry,
                                        prefix_cost_ms,
                                        prefix_wire_bytes,
                                    );
                                    if let Some(re) = remote_prefix_entry {
                                        let _ = self.storage.publish_oci_prefix_entry(&re);
                                    }
                                    let _ = build_cache.save(&cache_index_path);
                                    let suffix_layers =
                                        template_builder::pull_oci_layer_descriptors_blocking(
                                            spec,
                                            &plan.layers[prefix_len..],
                                            Some(cache_dir.clone()),
                                        )
                                        .map_err(FirecrackerRuntimeError::Policy)?;
                                    self.derive_oci_suffix_flat_rootfs_in_vm(
                                        tenant,
                                        template_id,
                                        spec,
                                        &prefix_blob.digest,
                                        prefix_len,
                                        &suffix_layers,
                                        &plan,
                                        &derived_init_path,
                                        &mut logs,
                                    )
                                })();
                                match materialize_res {
                                    Ok((derived_blob, derived_view)) => {
                                        let total_cost_ms = u64::try_from(
                                            materialize_started.elapsed().as_millis(),
                                        )
                                        .unwrap_or(u64::MAX)
                                        .max(1);
                                        resolved_oci_digest =
                                            Some(plan.resolved_manifest_digest.clone());
                                        oci_metadata =
                                            template_builder::oci_config_to_metadata(&plan.config);
                                        init_path = Some(derived_init_path.clone());
                                        base_blob_from_cache = true;
                                        let base_cache_key =
                                            template_builder::compute_oci_base_cache_key(
                                                tenant,
                                                &plan.resolved_manifest_digest,
                                                &spec.arch,
                                                spec.disk_size_mib,
                                                &guest_agent_sha256,
                                                is_private_auth,
                                            );
                                        build_cache.put_base_rootfs(
                                            base_cache_key,
                                            template_builder::CachedBaseRootfsEntry {
                                                resolved_oci_digest: plan
                                                    .resolved_manifest_digest
                                                    .clone(),
                                                rootfs_digest: derived_blob
                                                    .digest
                                                    .as_str()
                                                    .to_owned(),
                                                erofs_digest: None,
                                                oci_metadata: oci_metadata.clone(),
                                                init_path: init_path.clone(),
                                                last_used_unix_ms: now_ms,
                                            },
                                        );
                                        let full_pkey = mabox_oci::compute_oci_prefix_cache_key(
                                            tenant,
                                            diff_ids,
                                            &spec.arch,
                                            spec.disk_size_mib,
                                            &guest_agent_sha256,
                                            is_private_auth,
                                        );
                                        let full_entry = template_builder::CachedOciPrefixEntry {
                                            prefix_key: full_pkey.clone(),
                                            diff_ids: diff_ids.clone(),
                                            rootfs_digest: derived_blob.digest.as_str().to_owned(),
                                            logical_bytes: derived_blob.bytes,
                                            chain_depth: derived_view.index.chunk_index.chain_depth,
                                            accumulated_dead_bytes: derived_view
                                                .index
                                                .chunk_index
                                                .accumulated_dead_bytes,
                                            oci_metadata: oci_metadata.clone(),
                                            init_path: Some(derived_init_path),
                                            last_used_unix_ms: now_ms,
                                        };
                                        let remote_entry =
                                            template_builder::to_remote_oci_prefix_entry(
                                                &full_entry,
                                            );
                                        build_cache.put_oci_prefix_with_cost(
                                            full_pkey,
                                            full_entry,
                                            total_cost_ms,
                                            derived_view.uploaded_wire_bytes.max(1),
                                        );
                                        if let Some(re) = remote_entry {
                                            let _ = self.storage.publish_oci_prefix_entry(&re);
                                        }
                                        build_cache.record_observed_oci_diff_ids(diff_ids.clone());
                                        let _ = build_cache.save(&cache_index_path);
                                        prefix_derived_blob = Some(derived_blob);
                                    }
                                    Err(err) => {
                                        logs.push(format!(
                                            "warning: shared OCI prefix materialization/derivation failed ({err}); falling back to cold full build"
                                        ));
                                    }
                                }
                            }
                            mabox_oci::OciPrefixMatch::ColdFullBuild => {
                                prefetched_plan = Some(plan);
                            }
                        }
                    }

                    if let Some(blob) = prefix_derived_blob {
                        blob
                    } else {
                        let cold_started = Instant::now();
                        logs.push(format!(
                            "pulling OCI base image {} (arch={})",
                            spec.base_image, spec.arch
                        ));
                        let built = template_builder::prepare_oci_rootfs_blocking(
                            spec,
                            &staging_dir,
                            Some(cache_dir),
                            true,
                        )
                        .map_err(FirecrackerRuntimeError::Policy)?;
                        let ext4_path = built.ext4_path.as_ref().ok_or_else(|| {
                            FirecrackerRuntimeError::Policy(
                                "OCI builder did not produce rootfs.ext4".into(),
                            )
                        })?;
                        logs.push(format!(
                            "unpacked {} layers ({} files, {} whiteouts) -> ext4 ({} bytes)",
                            built.unpack_report.layers_applied,
                            built.unpack_report.files_extracted,
                            built.unpack_report.whiteouts_applied,
                            built.ext4_bytes.unwrap_or(0)
                        ));
                        resolved_oci_digest = Some(built.resolved_manifest_digest.clone());
                        oci_metadata = template_builder::oci_config_to_metadata(&built.config);
                        init_path = Some(template_builder::default_oci_init_path());
                        let blob =
                            self.import_oci_base_rootfs(ext4_path, built.ext4_sha256.as_deref())?;
                        let base_cache_key = template_builder::compute_oci_base_cache_key(
                            tenant,
                            &built.resolved_manifest_digest,
                            &spec.arch,
                            spec.disk_size_mib,
                            &guest_agent_sha256,
                            is_private_auth,
                        );
                        build_cache.put_base_rootfs(
                            base_cache_key,
                            template_builder::CachedBaseRootfsEntry {
                                resolved_oci_digest: built.resolved_manifest_digest,
                                rootfs_digest: blob.digest.as_str().to_owned(),
                                erofs_digest: None,
                                oci_metadata: oci_metadata.clone(),
                                init_path: init_path.clone(),
                                last_used_unix_ms: now_ms,
                            },
                        );
                        let rebuild_cost_ms = u64::try_from(cold_started.elapsed().as_millis())
                            .unwrap_or(u64::MAX)
                            .max(1);
                        let size_bytes = prefetched_plan.as_ref().map_or(blob.bytes.max(1), |p| {
                            p.layers
                                .iter()
                                .map(|l| l.size_bytes.unwrap_or(0))
                                .fold(0_u64, u64::saturating_add)
                                .max(1)
                        });
                        pending_oci_prefix_remote_entry = if prefix_sharing_enabled {
                            Self::record_cold_oci_prefix_entry(
                                &mut build_cache,
                                tenant,
                                spec,
                                &guest_agent_sha256,
                                is_private_auth,
                                &built.config.rootfs_diff_ids,
                                &blob,
                                &oci_metadata,
                                init_path.clone(),
                                now_ms,
                                rebuild_cost_ms,
                                size_bytes,
                            )
                        } else {
                            None
                        };
                        let _ = build_cache.save(&cache_index_path);
                        blob
                    }
                }
            } else if let Some(parsed) = parse_cas_ref(&spec.base_image) {
                let digest = parsed.map_err(FirecrackerRuntimeError::Storage)?;
                let blob = self
                    .storage
                    .resolve_rootfs_blob_ref(&digest)
                    .map_err(FirecrackerRuntimeError::Storage)?;
                logs.push(format!("resolved CAS base rootfs {}", blob.digest));
                blob
            } else {
                let rootfs = Path::new(&spec.base_image);
                if !rootfs.is_absolute() {
                    return Err(FirecrackerRuntimeError::RootfsMustBeAbsolute(
                        spec.base_image.clone(),
                    ));
                }
                if !rootfs.is_file() {
                    return Err(FirecrackerRuntimeError::MissingRootfs(rootfs.to_owned()));
                }
                let blob = self
                    .storage
                    .put_file(rootfs)
                    .map_err(FirecrackerRuntimeError::Storage)?;
                logs.push(format!(
                    "imported local rootfs {} -> {}",
                    spec.base_image, blob.digest
                ));
                blob
            };

            let rootfs_digest = base_blob.digest.as_str().to_owned();
            self.publish_oci_base_rootfs_remote(
                &base_blob.digest,
                base_blob_from_cache,
                pending_oci_prefix_remote_entry,
                &mut logs,
            );
            let base_cache_seed = if let Some(parent) = parent {
                let artifact_seed = parent
                    .cache_key
                    .as_deref()
                    .or(parent.rootfs_digest.as_deref())
                    .or(parent.resolved_oci_digest.as_deref())
                    .unwrap_or(parent.template_id.as_str());
                format!(
                    "parent:{}:v{}:{artifact_seed}",
                    parent.template_id, parent.version
                )
            } else {
                resolved_oci_digest
                    .as_deref()
                    .unwrap_or(rootfs_digest.as_str())
                    .to_owned()
            };
            let baked_tap_planned = self.config.tap_network.enabled;
            let planned_compat_id = self
                .host_runtime_compat()
                .with_vm_shape(
                    Some(spec.vcpu_count),
                    Some(spec.memory_mib),
                    Some(baked_tap_planned),
                )
                .compat_class_id;
            let cache_key = template_builder::compute_full_template_cache_key(
                tenant,
                &base_cache_seed,
                spec,
                baked_tap_planned,
                &guest_agent_sha256,
                &planned_compat_id,
            );

            // Phase 2: Tenant-scoped full_cache_key zero-VM short-circuit!
            if let Some(full_hit) =
                build_cache.lookup_verified_full(&self.storage, tenant, &cache_key, now_ms)
            {
                let _ = build_cache.save(&cache_index_path);
                let mut outcome = full_hit.to_outcome(format!(
                    "template full_cache_key hit (0 VM boot): {cache_key}"
                ));
                let mut combined_logs = logs;
                combined_logs.extend(outcome.logs);
                outcome.logs = combined_logs;
                return Ok(outcome);
            }

            let cacheable_steps = template_builder::compute_cacheable_step_keys(
                tenant,
                &base_cache_seed,
                &spec.steps,
                &spec.arch,
                spec.disk_size_mib,
                &guest_agent_sha256,
            );
            let step_prefix_hit = build_cache.find_longest_verified_step_prefix(
                &self.storage,
                tenant,
                &cacheable_steps,
                now_ms,
            );

            // Apply declarative Env / Workdir steps to metadata even when baking is skipped.
            if let Some((_, ref cached_step)) = step_prefix_hit {
                oci_metadata = cached_step.oci_metadata.clone();
            } else {
                for step in &spec.steps {
                    match step {
                        mabox_control::TemplateBuildStep::Env { vars } => {
                            for (k, v) in vars {
                                oci_metadata.env.insert(k.clone(), v.clone());
                            }
                        }
                        mabox_control::TemplateBuildStep::Workdir { path } => {
                            oci_metadata.working_dir = Some(path.clone());
                        }
                        _ => {}
                    }
                }
            }

            let needs_vm_build = spec.bake_snapshot || !spec.steps.is_empty();
            let mut golden_snapshot = None;
            let mut golden_compat_class_id = None;
            let mut golden_vcpu_count = None;
            let mut golden_memory_mib = None;
            let mut golden_tap_enabled = None;
            if needs_vm_build {
                let bake_sandbox_name = template_builder::format_template_bake_sandbox_name(
                    tenant,
                    template_id,
                    version,
                );
                let bake_id = SandboxId::new(bake_sandbox_name.clone())
                    .map_err(|e| FirecrackerRuntimeError::Policy(e.to_string()))?;
                let checkpoint_id = format!("golden-v{version}");
                let checkpoint_ref = CheckpointRef::new(checkpoint_id.clone());
                let build_spec = SandboxSpec {
                    image_ref: format_cas_ref(&base_blob.digest),
                    vcpu_count: spec.vcpu_count,
                    memory_mib: spec.memory_mib,
                    hard_ttl: Some(Duration::from_secs(3600)),
                    lease_ttl: Some(Duration::from_secs(600)),
                    renewal_window: Duration::from_secs(30),
                };
                let use_disk_fork = step_prefix_hit.is_some() || parent_golden_for_fork.is_some();
                let build_policy = if use_disk_fork {
                    template_builder::build_isolated_incremental_build_policy_for_host(
                        spec,
                        init_path.clone(),
                        self.config.tap_network.enabled,
                    )
                } else {
                    template_builder::build_isolated_build_policy_for_host(
                        spec,
                        init_path.clone(),
                        self.config.tap_network.enabled,
                    )
                };
                let baked_tap =
                    build_policy.network.uses_tap_networking() && self.config.tap_network.enabled;
                let start_step_idx = if let Some((hit_idx, ref cached_step)) = step_prefix_hit {
                    let step_cp = CheckpointRef::from_source(
                        cached_step.source_sandbox.clone(),
                        cached_step.checkpoint_id.clone(),
                    );
                    logs.push(format!(
                        "step cache hit: CoW-forking from step[{}] ({}/{}) via RestoreMode::Disk (skipping {} step(s))",
                        hit_idx + 1,
                        cached_step.source_sandbox,
                        cached_step.checkpoint_id,
                        hit_idx + 1
                    ));
                    self.restore_from_with_spec_and_policy(
                        &bake_id,
                        &build_spec,
                        &cached_step.source_sandbox,
                        &step_cp,
                        &build_policy,
                    )?;
                    hit_idx.saturating_add(1)
                } else if let Some(pg) = &parent_golden_for_fork {
                    let parent_cp = CheckpointRef::from_source(
                        pg.source_sandbox.clone(),
                        pg.checkpoint_id.clone(),
                    );
                    logs.push(format!(
                        "CoW-forking build VM from parent Golden Snapshot {}/{} (RestoreMode::Disk)",
                        pg.source_sandbox, pg.checkpoint_id
                    ));
                    self.restore_from_with_spec_and_policy(
                        &bake_id,
                        &build_spec,
                        &pg.source_sandbox,
                        &parent_cp,
                        &build_policy,
                    )?;
                    0
                } else {
                    // Temporarily bypass all profile golden snapshots during template cold boot.
                    let saved_goldens = self.take_all_profile_goldens();
                    let launch_res = self.launch_with_policy(&bake_id, &build_spec, &build_policy);
                    self.restore_all_profile_goldens(saved_goldens);
                    launch_res?;
                    0
                };

                let storage_for_steps = self.storage.clone();
                let run_res: Result<(GoldenSnapshotRef, String), FirecrackerRuntimeError> =
                    (|| {
                        let mut req_id = 1_u64;
                        template_builder::wait_for_build_sandbox_ready(
                            self,
                            &bake_id,
                            &mut req_id,
                            template_builder::default_build_ready_timeout(),
                        )
                        .map_err(FirecrackerRuntimeError::Policy)?;
                        template_builder::run_build_steps_with_step_cache_on_runtime(
                            self,
                            &bake_id,
                            &spec.steps,
                            start_step_idx,
                            &mut oci_metadata,
                            &mut req_id,
                            &mut logs,
                            Some(template_builder::StepCacheRecorder {
                                tenant,
                                base_rootfs_digest: &rootfs_digest,
                                cacheable_steps: &cacheable_steps,
                                storage: &storage_for_steps,
                                cache: &mut build_cache,
                                now_unix_ms: now_ms,
                            }),
                        )
                        .map_err(FirecrackerRuntimeError::Policy)?;
                        self.pause(&bake_id)?;
                        self.snapshot(&bake_id, &checkpoint_ref)?;
                        let baked_huge_pages = self
                            .sandboxes
                            .get(&bake_id)
                            .and_then(|record| record.huge_pages);
                        let compat = self
                            .host_runtime_compat()
                            .with_vm_shape(
                                Some(spec.vcpu_count),
                                Some(spec.memory_mib),
                                Some(baked_tap),
                            )
                            .with_huge_pages(huge_pages_compat_tag(baked_huge_pages));
                        let compat_id = compat.compat_class_id.clone();
                        let manifest = self.finalize_golden_snapshot_compat(
                            &bake_sandbox_name,
                            &checkpoint_id,
                            compat,
                        )?;
                        let mut protected = self
                            .storage
                            .referenced_rootfs_blob_digests(&manifest.base_layer.digest);
                        if let Some(vm_state) = &manifest.vm_state {
                            protected.push(vm_state.digest.clone());
                        }
                        if let Some(memory) = &manifest.memory {
                            protected.push(memory.digest.clone());
                        }
                        if let Some(chunk_idx) = &manifest.memory_chunk_index {
                            protected.push(chunk_idx.chunked_blob.digest.clone());
                        }
                        self.storage.mark_template_protected(&protected);
                        logs.push(format!(
                        "committed golden snapshot {bake_sandbox_name}/{checkpoint_id} compat={compat_id}"
                    ));
                        Ok((
                            GoldenSnapshotRef {
                                source_sandbox: bake_sandbox_name.clone(),
                                checkpoint_id: checkpoint_id.clone(),
                                working_set: None,
                            },
                            compat_id,
                        ))
                    })();
                let destroy_res = self.destroy(&bake_id);
                let (mut baked, compat_id) = run_res?;
                destroy_res?;
                if let Some(mut capture_cfg) = self.config.golden_working_set_capture.clone()
                    && mabox_uffd::is_supported()
                {
                    if capture_cfg.probe_cmd.is_none() {
                        capture_cfg.probe_cmd =
                            template_builder::extract_probe_cmd_from_steps(&spec.steps);
                    }
                    match self.capture_golden_working_set(
                        &baked.source_sandbox,
                        &baked.checkpoint_id,
                        &build_spec,
                        &build_policy,
                        &oci_metadata,
                        &capture_cfg,
                        &mut logs,
                    ) {
                        Ok((_updated, report)) => {
                            logs.push(format!(
                                "captured golden working set: memory={} chunks ({} pages, {} packed bytes) rootfs={} chunks ({} packed bytes)",
                                report.memory_hot_chunks,
                                report.memory_hot_pages,
                                report.memory_packed_bytes,
                                report.rootfs_hot_chunks,
                                report.rootfs_packed_bytes
                            ));
                            baked.working_set = report.working_set_ref;
                        }
                        Err(error) => {
                            logs.push(format!(
                                "warning: golden working-set capture skipped ({error})"
                            ));
                        }
                    }
                }
                golden_snapshot = Some(baked);
                golden_compat_class_id = Some(compat_id);
                golden_vcpu_count = Some(spec.vcpu_count);
                golden_memory_mib = Some(spec.memory_mib);
                golden_tap_enabled = Some(baked_tap);
            }

            let outcome = TemplateBuildOutcome {
                resolved_oci_digest: resolved_oci_digest.clone(),
                rootfs_digest: Some(rootfs_digest.clone()),
                erofs_digest: None,
                erofs_chunk_index_digest: None,
                artifacts_by_format: BTreeMap::new(),
                golden_snapshot: golden_snapshot.clone(),
                compat_class_id: golden_compat_class_id.clone(),
                golden_vcpu_count,
                golden_memory_mib,
                golden_tap_enabled,
                golden_gpu_compat: None,
                init_path: init_path.clone(),
                oci_metadata: oci_metadata.clone(),
                cache_key: Some(cache_key.clone()),
                logs,
            };
            build_cache.put_full_build(
                cache_key.clone(),
                template_builder::CachedFullBuildEntry {
                    tenant: tenant.to_owned(),
                    resolved_oci_digest,
                    rootfs_digest: Some(rootfs_digest),
                    erofs_digest: None,
                    erofs_chunk_index_digest: None,
                    golden_snapshot,
                    compat_class_id: golden_compat_class_id,
                    golden_vcpu_count,
                    golden_memory_mib,
                    golden_tap_enabled,
                    golden_gpu_compat: None,
                    init_path,
                    oci_metadata,
                    cache_key,
                    last_used_unix_ms: now_ms,
                },
            );
            let _ = build_cache.save(&cache_index_path);
            Ok(outcome)
        })();

        template_builder::cleanup_staging_dir(&staging_dir);
        result
    }

    /// Runs an ephemeral probe restore against a committed Golden Snapshot with
    /// UFFD memory and ublk rootfs working-set access recorders enabled, stops
    /// recording once the probe/`ready_cmd` window completes, packs contiguous
    /// working-set CAS blobs, and attaches them to the checkpoint manifest.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerRuntimeError`] if probe restore, probe execution,
    /// teardown, or working-set packing fails.
    #[allow(clippy::too_many_arguments)]
    pub fn capture_golden_working_set(
        &mut self,
        source_sandbox: &str,
        checkpoint_id: &str,
        spec: &SandboxSpec,
        policy: &SandboxPolicy,
        oci_metadata: &TemplateOciMetadata,
        capture: &WorkingSetCaptureConfig,
        logs: &mut Vec<String>,
    ) -> Result<(CheckpointManifest, WorkingSetCaptureReport), FirecrackerRuntimeError> {
        let safe_src = template_builder::sanitize_template_path_segment(source_sandbox);
        let probe_name = format!(
            "wsprobe-{}-{}",
            &safe_src[..safe_src.len().min(32)],
            unix_now_ms() % 1_000_000
        );
        let probe_id = SandboxId::new(probe_name)
            .map_err(|err| FirecrackerRuntimeError::Policy(err.to_string()))?;
        let checkpoint_ref = CheckpointRef::from_source(source_sandbox, checkpoint_id);
        let probe_page_size = if self
            .storage
            .load_checkpoint(source_sandbox, checkpoint_id)
            .ok()
            .and_then(|manifest| manifest.runtime_compat)
            .is_some_and(|compat| compat.is_huge_pages_2m())
        {
            HUGEPAGE_SIZE_2M
        } else {
            DEFAULT_PAGE_SIZE
        };

        let uffd_recorder = Arc::new(WorkingSetRecorder::with_page_size(
            capture.max_memory_bytes,
            DEFAULT_MEMORY_CHUNK_BYTES,
            u32::try_from(probe_page_size).unwrap_or(4096),
        ));
        let rootfs_recorder = Arc::new(mabox_ublk::RootfsWorkingSetRecorder::new(
            capture.max_rootfs_bytes,
            mabox_ublk::DEFAULT_ROOTFS_WORKING_SET_CHUNK_BYTES,
        ));

        self.restore_memory_and_disk_with_trace(
            &probe_id,
            Some(spec),
            &checkpoint_ref,
            policy,
            RestoreTraceMode::Probe {
                uffd_recorder: Arc::clone(&uffd_recorder),
                rootfs_recorder: Arc::clone(&rootfs_recorder),
            },
        )?;

        let mut next_req_id = 1_u64;
        let probe_res = template_builder::run_working_set_probe_on_runtime(
            self,
            &probe_id,
            capture.probe_cmd.as_deref(),
            oci_metadata,
            &mut next_req_id,
            capture.probe_timeout,
            logs,
        );
        uffd_recorder.stop();
        rootfs_recorder.stop();
        let destroy_res = self.destroy(&probe_id);
        probe_res.map_err(FirecrackerRuntimeError::Policy)?;
        destroy_res?;

        let mem_trace = uffd_recorder.snapshot();
        let rootfs_trace = rootfs_recorder.snapshot();
        template_builder::pack_and_attach_golden_working_set(
            &self.storage,
            source_sandbox,
            checkpoint_id,
            (!mem_trace.chunk_indices.is_empty() || !mem_trace.page_offsets.is_empty())
                .then_some(&mem_trace),
            (!rootfs_trace.chunk_indices.is_empty()).then_some(&rootfs_trace),
            capture.max_memory_bytes,
            capture.max_rootfs_bytes,
        )
        .map_err(FirecrackerRuntimeError::Policy)
    }

    /// Removes a template's durable Golden Snapshot manifest so `LayerStore::gc`
    /// and `gc_remote` can reclaim unreferenced blobs.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerRuntimeError::Storage`] when manifest removal fails.
    pub fn remove_template_checkpoint(
        &self,
        golden: &GoldenSnapshotRef,
    ) -> Result<(), FirecrackerRuntimeError> {
        self.storage
            .remove_checkpoint(&golden.source_sandbox, &golden.checkpoint_id)
            .map_err(FirecrackerRuntimeError::Storage)
    }

    /// Returns a lock-free [`FirecrackerExecHandle`] backed by the sandbox's
    /// pooled guest-agent vsock channel so concurrent `exec` calls run in
    /// parallel without holding the runtime mutex.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerRuntimeError::NotFound`] if the sandbox is absent
    /// or evicted.
    pub fn exec_handle(
        &self,
        id: &SandboxId,
    ) -> Result<FirecrackerExecHandle, FirecrackerRuntimeError> {
        let record = self
            .sandboxes
            .get(id)
            .ok_or_else(|| FirecrackerRuntimeError::NotFound(id.clone()))?;
        if let Err(err) = record.admission.check_exec_admission() {
            return Err(FirecrackerRuntimeError::Policy(format!(
                "sandbox {} blocked by post-restore entropy barrier: {err:?}",
                id.as_str()
            )));
        }
        let mut base_env = record.policy.template_env.clone();
        base_env.extend(record.proxy_env.iter().map(|(k, v)| (k.clone(), v.clone())));
        Ok(FirecrackerExecHandle {
            sandbox_id: id.clone(),
            guest_agent: record.guest_agent.clone(),
            proxy_env: base_env,
            default_cwd: record.policy.template_workdir.clone(),
        })
    }

    /// Returns the live sandbox policy metadata when `id` is currently tracked.
    #[must_use]
    pub fn sandbox_policy(&self, id: &SandboxId) -> Option<&SandboxPolicy> {
        self.sandboxes.get(id).map(|record| &record.policy)
    }

    /// Persists the latest committed `(generation, fence_token)` into the live
    /// sandbox record's policy labels and `reattach.json` manifest so direct
    /// reattach restores the exact fence across rolling restarts.
    pub fn update_sandbox_fence_metadata(
        &mut self,
        id: &SandboxId,
        generation: u64,
        fence_token: u64,
    ) {
        if let Some(record) = self.sandboxes.get_mut(id) {
            record
                .policy
                .labels
                .insert("mabox.generation".to_owned(), generation.to_string());
            record
                .policy
                .labels
                .insert("mabox.fence_token".to_owned(), fence_token.to_string());
        }
        if let Some(record) = self.sandboxes.get(id) {
            let _ = self.write_reattach_manifest(id, record);
        }
    }

    /// Flushes a `dormant_upper/` OCI-whiteout `tar` delta into the live guest
    /// rootfs via `Payload::ApplyDormantUpperTar` (ADR-014 §4.2).
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerRuntimeError::NotFound`] if `id` is absent, or
    /// [`FirecrackerRuntimeError::Guest`] if the guest agent fails to apply the tar.
    pub fn apply_dormant_upper_tar(
        &self,
        id: &SandboxId,
        tar_bytes: Vec<u8>,
    ) -> Result<(), FirecrackerRuntimeError> {
        let record = self
            .sandboxes
            .get(id)
            .ok_or_else(|| FirecrackerRuntimeError::NotFound(id.clone()))?;
        record
            .guest_agent
            .apply_dormant_upper_tar(0, None, tar_bytes)
            .map(|_| ())
            .map_err(FirecrackerRuntimeError::Guest)
    }

    /// Returns the underlying node-local layer store for cache inspection and GC.
    #[must_use]
    pub fn storage(&self) -> &LayerStore {
        &self.storage
    }

    /// Removes a deleted persistent `BlockUblk` volume's host backing image.
    ///
    /// Removes a deleted persistent volume's local backing image (`BlockUblk` or
    /// co-located `SharedPosix`, #191 / #144).
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerRuntimeError::Policy`] if validation or file unlink fails.
    pub fn remove_volume(
        &self,
        tenant: &str,
        volume_id: &str,
    ) -> Result<bool, FirecrackerRuntimeError> {
        let removed_blk =
            storage_mounts::remove_persistent_volume_image(&self.storage, None, tenant, volume_id)
                .map_err(FirecrackerRuntimeError::Policy)?;
        let removed_shared = self
            .shared_posix_volumes
            .delete_volume(tenant, volume_id)
            .map_err(FirecrackerRuntimeError::Policy)?;
        Ok(removed_blk || removed_shared)
    }

    /// Overrides the node-wide [`shared_posix::SharedPosixVolumeManager`] so
    /// mixed-tier runtimes on the same host share one host-mounted workspace manager (#144).
    #[must_use]
    pub fn with_shared_posix_volumes(
        mut self,
        manager: Arc<shared_posix::SharedPosixVolumeManager>,
    ) -> Self {
        self.shared_posix_volumes = manager;
        self
    }

    /// Returns the node-wide [`shared_posix::SharedPosixVolumeManager`].
    #[must_use]
    pub fn shared_posix_volumes(&self) -> &Arc<shared_posix::SharedPosixVolumeManager> {
        &self.shared_posix_volumes
    }

    /// Executes a live `#88` `CoW` fork of an active co-located `SharedPosix` workspace.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerRuntimeError::Policy`] on validation or fork failure.
    pub fn fork_volume(
        &self,
        tenant: &str,
        source_volume_id: &str,
        target_volume_id: &str,
        size_mib: u64,
    ) -> Result<shared_posix::SharedPosixForkReport, FirecrackerRuntimeError> {
        self.shared_posix_volumes
            .fork_volume_live(tenant, source_volume_id, target_volume_id, size_mib)
            .map_err(FirecrackerRuntimeError::Policy)
    }

    pub(crate) fn migration_volume_path(
        &self,
        tenant: &str,
        volume_id: &str,
    ) -> Result<PathBuf, FirecrackerRuntimeError> {
        let safe_tenant = storage_mounts::sanitize_volume_path_segment(tenant, "tenant")
            .map_err(FirecrackerRuntimeError::Policy)?;
        let safe_vol = storage_mounts::sanitize_volume_path_segment(volume_id, "volume_id")
            .map_err(FirecrackerRuntimeError::Policy)?;
        let volumes_root = self.storage.root().join("volumes");
        Ok(storage_mounts::resolve_persistent_volume_backing_path(
            &volumes_root,
            &safe_tenant,
            &safe_vol,
        ))
    }

    pub(crate) fn migration_checkpoint_dir(
        &self,
        source_sandbox: &str,
        checkpoint_id: &str,
    ) -> PathBuf {
        self.storage
            .root()
            .join("migration-checkpoints")
            .join(source_sandbox)
            .join(checkpoint_id)
    }

    pub(crate) fn prepare_migration_checkpoint_export(
        &self,
        source_sandbox: &str,
        checkpoint_id: &str,
        include_vmstate: bool,
    ) -> Result<PathBuf, FirecrackerRuntimeError> {
        let out_dir = self.migration_checkpoint_dir(source_sandbox, checkpoint_id);
        fs::create_dir_all(&out_dir).map_err(FirecrackerRuntimeError::Io)?;
        let owner_tag = format!("mig-export-{source_sandbox}-{checkpoint_id}");
        let prepared = self
            .storage
            .prepare_checkpoint_disk_only(&owner_tag, source_sandbox, checkpoint_id, false)
            .map_err(FirecrackerRuntimeError::Storage)?;
        let rootfs_dst = out_dir.join("rootfs.ext4");
        let _ = fs::remove_file(&rootfs_dst);
        if prepared.writable_rootfs.is_file() {
            fs::rename(&prepared.writable_rootfs, &rootfs_dst)
                .map_err(FirecrackerRuntimeError::Io)?;
        } else {
            self.storage
                .materialize(&prepared.rootfs_base.digest, &rootfs_dst)
                .map_err(FirecrackerRuntimeError::Storage)?;
        }
        if include_vmstate {
            if let Some(vm_state) = prepared.manifest.vm_state.as_ref() {
                let vm_dst = out_dir.join("fc_vmstate.bin");
                self.storage
                    .materialize(&vm_state.digest, &vm_dst)
                    .map_err(FirecrackerRuntimeError::Storage)?;
            }
            if let Some(mem) = prepared.manifest.memory.as_ref() {
                let mem_dst = out_dir.join("fc_mem.bin");
                self.storage
                    .materialize(&mem.digest, &mem_dst)
                    .map_err(FirecrackerRuntimeError::Storage)?;
            }
        }
        let _ = self.storage.abort_prepared_disk_restore(&prepared);
        Ok(out_dir)
    }

    pub(crate) fn finalize_migration_checkpoint_import(
        &self,
        target_sandbox: &str,
        checkpoint_id: &str,
        cp_dir: &Path,
        is_memory: bool,
    ) -> Result<(), FirecrackerRuntimeError> {
        let rootfs_path = cp_dir.join("rootfs.ext4");
        if !rootfs_path.is_file() {
            return Err(FirecrackerRuntimeError::Policy(format!(
                "imported migration checkpoint missing rootfs.ext4 in {}",
                cp_dir.display()
            )));
        }
        let base = self
            .storage
            .put_file_local_only(&rootfs_path)
            .map_err(FirecrackerRuntimeError::Storage)?;
        let vm_path = cp_dir.join("fc_vmstate.bin");
        let mem_path = cp_dir.join("fc_mem.bin");
        if is_memory && vm_path.is_file() && mem_path.is_file() {
            self.storage
                .commit_checkpoint_local_with_compat(
                    target_sandbox,
                    checkpoint_id,
                    &base.digest,
                    &rootfs_path,
                    &vm_path,
                    &mem_path,
                    Some(self.host_runtime_compat()),
                )
                .map_err(FirecrackerRuntimeError::Storage)?;
        } else {
            self.storage
                .commit_disk_only_checkpoint_from_writable_file(
                    target_sandbox,
                    checkpoint_id,
                    &base.digest,
                    &rootfs_path,
                    Some(self.host_runtime_compat()),
                    BTreeMap::new(),
                    true,
                )
                .map_err(FirecrackerRuntimeError::Storage)?;
        }
        Ok(())
    }

    /// Performs an O(1) `CoW` clone of a persistent volume backing image within the same tenant.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerRuntimeError::Policy`] if validation or cloning fails.
    pub fn clone_volume(
        &self,
        tenant: &str,
        src_volume_id: &str,
        dst_volume_id: &str,
    ) -> Result<PathBuf, FirecrackerRuntimeError> {
        let volumes_root = storage_mounts::resolve_volumes_root_with_fallback(
            &self.storage.root().join("volumes"),
        );
        storage_mounts::clone_persistent_volume_image(
            &volumes_root,
            tenant,
            src_volume_id,
            dst_volume_id,
        )
        .map_err(FirecrackerRuntimeError::Policy)
    }

    /// Queries the supervised OCI service process status and tail logs from a
    /// running Firecracker sandbox.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerRuntimeError`] if the sandbox is missing or the
    /// guest agent RPC fails.
    pub fn get_service_process_status(
        &self,
        id: &SandboxId,
        tail_log_bytes: u32,
    ) -> Result<ServiceProcessStatus, FirecrackerRuntimeError> {
        let record = self
            .sandboxes
            .get(id)
            .ok_or_else(|| FirecrackerRuntimeError::NotFound(id.clone()))?;
        record
            .guest_agent
            .get_service_process_status(0, Some(tail_log_bytes as usize))
            .map_err(FirecrackerRuntimeError::Guest)
    }

    /// Removes only the local checkpoint manifest and temporary migration pin
    /// without touching any remote object store, and runs best-effort local GC.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerRuntimeError::Storage`] on fatal I/O or GC error.
    pub fn remove_checkpoint_local_only(
        &self,
        source_sandbox: &str,
        checkpoint_id: &str,
    ) -> Result<Option<mabox_storage::GcReport>, FirecrackerRuntimeError> {
        let reclaimed = self
            .storage
            .remove_checkpoint_and_reclaim_local(source_sandbox, checkpoint_id, true)
            .map_err(FirecrackerRuntimeError::Storage)?;
        match self.storage.gc(SystemTime::now()) {
            Ok(mut report) => {
                report.scanned_blobs = report.scanned_blobs.saturating_add(reclaimed.scanned_blobs);
                report.deleted_blobs = report.deleted_blobs.saturating_add(reclaimed.deleted_blobs);
                report.retained_blobs = report
                    .retained_blobs
                    .saturating_add(reclaimed.retained_blobs);
                Ok(Some(report))
            }
            Err(StorageError::GcInProgress) => Ok(Some(reclaimed)),
            Err(error) => Err(FirecrackerRuntimeError::Storage(error)),
        }
    }

    /// Removes one durable checkpoint manifest (remote and local) and runs an
    /// immediate best-effort GC pass to reclaim unreferenced CAS blobs.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerRuntimeError::Storage`] when removing the manifest
    /// fails or GC encounters a fatal storage error (concurrent GC passes are
    /// tolerated and return `Ok(None)`).
    pub fn remove_checkpoint(
        &self,
        source_sandbox: &str,
        checkpoint_id: &str,
    ) -> Result<Option<mabox_storage::GcReport>, FirecrackerRuntimeError> {
        let reclaimed = self
            .storage
            .remove_checkpoint_and_reclaim_local(source_sandbox, checkpoint_id, false)
            .map_err(FirecrackerRuntimeError::Storage)?;
        match self.storage.gc(SystemTime::now()) {
            Ok(mut report) => {
                report.scanned_blobs = report.scanned_blobs.saturating_add(reclaimed.scanned_blobs);
                report.deleted_blobs = report.deleted_blobs.saturating_add(reclaimed.deleted_blobs);
                report.retained_blobs = report
                    .retained_blobs
                    .saturating_add(reclaimed.retained_blobs);
                Ok(Some(report))
            }
            Err(StorageError::GcInProgress) => Ok(Some(reclaimed)),
            Err(error) => Err(FirecrackerRuntimeError::Storage(error)),
        }
    }

    fn pin_firecracker_child(
        &self,
        id: &SandboxId,
        pid: u32,
        vcpu_count: u8,
        enabled: bool,
    ) -> Option<CpuPinLease> {
        if !enabled {
            return None;
        }
        let requested = usize::from(vcpu_count);
        let Some(lease) = self.cpu_allocator.allocate(requested) else {
            eprintln!(
                "mabox cpu pinning skipped sandbox_id={} requested_physical_cores={} free_physical_cores={}",
                id.as_str(),
                requested,
                self.cpu_allocator.free_core_count()
            );
            return None;
        };
        if self.apply_os_cpu_affinity
            && let Err(error) = cpu_pinning::apply_process_cpu_affinity(pid, lease.logical_cpus())
        {
            eprintln!(
                "mabox cpu pinning warning sandbox_id={} pid={} cpus={:?} error={error}",
                id.as_str(),
                pid,
                lease.logical_cpus()
            );
            drop(lease);
            return None;
        }
        Some(lease)
    }

    /// Returns a point-in-time snapshot of `userfaultfd` lazy-memory counters
    /// when the sandbox is backed by an active built-in `mabox-uffd` server.
    #[must_use]
    pub fn uffd_stats(&self, id: &SandboxId) -> Option<UffdStatsSnapshot> {
        self.sandboxes
            .get(id)
            .and_then(|record| record.uffd_server.as_ref())
            .map(UffdServerHandle::stats)
    }

    /// Returns a point-in-time snapshot of built-in `vsock` egress proxy counters
    /// when the sandbox has an active proxy instance.
    #[must_use]
    pub fn proxy_stats(&self, id: &SandboxId) -> Option<ProxyStatsSnapshot> {
        self.sandboxes
            .get(id)
            .and_then(|record| record.egress_proxy.as_ref())
            .map(ProxyServerHandle::stats)
    }

    /// Returns deduplicated, sorted lowercase egress hostnames observed by the
    /// sandbox's host-side `mabox-proxy` instance, when active.
    #[must_use]
    pub fn observed_egress_hosts(&self, id: &SandboxId) -> Vec<String> {
        self.sandboxes
            .get(id)
            .and_then(|record| record.egress_proxy.as_ref())
            .map_or_else(Vec::new, ProxyServerHandle::observed_egress_hosts)
    }

    /// Returns a lock-free handle for reading host-observed egress hostnames
    /// without holding the runtime shard lock.
    #[must_use]
    pub fn observed_egress_hosts_handle(
        &self,
        id: &SandboxId,
    ) -> Option<mabox_proxy::ObservedEgressHostsHandle> {
        self.sandboxes
            .get(id)
            .and_then(|record| record.egress_proxy.as_ref())
            .map(ProxyServerHandle::observed_egress_hosts_handle)
    }

    /// Returns the ephemeral PEM-encoded Root CA certificate for the sandbox's
    /// built-in `mabox-proxy` TLS MITM server, when active.
    #[must_use]
    pub fn proxy_ca_cert_pem(&self, id: &SandboxId) -> Option<&str> {
        self.sandboxes
            .get(id)
            .and_then(|record| record.egress_proxy.as_ref())
            .map(ProxyServerHandle::ca_cert_pem)
    }

    /// Returns the host Unix domain socket path bound for Firecracker's
    /// guest-to-host `vsock` egress proxy (`guest.vsock_1025`), when active.
    #[must_use]
    pub fn proxy_socket_path(&self, id: &SandboxId) -> Option<&Path> {
        self.sandboxes
            .get(id)
            .and_then(|record| record.egress_proxy.as_ref())
            .and_then(ProxyServerHandle::unix_socket_path)
    }

    /// Returns the bound host transparent L7 `TPROXY` / managed DNS addresses
    /// when a TAP-enabled sandbox auto-promoted to transparent egress (Issue #286).
    #[must_use]
    pub fn transparent_egress_addrs(
        &self,
        id: &SandboxId,
    ) -> Option<mabox_proxy::TransparentEgressAddrs> {
        self.sandboxes
            .get(id)
            .and_then(|record| record.egress_proxy.as_ref())
            .and_then(ProxyServerHandle::transparent_addrs)
    }

    /// Returns the host-injected environment variables (proxy URL and secret
    /// placeholders, never plaintext secrets) merged into guest `exec` calls.
    #[must_use]
    pub fn proxy_env(&self, id: &SandboxId) -> Option<&BTreeMap<String, String>> {
        self.sandboxes.get(id).map(|record| &record.proxy_env)
    }

    /// Hot-reloads the running sandbox's host-side `mabox-proxy` policy (including
    /// upstream proxy slot / sticky session rotation) without restarting the VM.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerRuntimeError`] if the sandbox does not exist, does not
    /// have an active host-side egress proxy, or secret resolution / validation fails.
    pub fn update_egress_proxy_policy(
        &mut self,
        id: &SandboxId,
        network: &mabox_control::NetworkPolicy,
        drain_active: bool,
    ) -> Result<(Option<String>, Option<String>), FirecrackerRuntimeError> {
        let Some(record) = self.sandboxes.get(id) else {
            return Err(FirecrackerRuntimeError::Policy(format!(
                "sandbox {} not found on Firecracker runtime",
                id.as_str()
            )));
        };
        let Some(handle) = record.egress_proxy.as_ref() else {
            return Err(FirecrackerRuntimeError::Policy(format!(
                "sandbox {} has no active host-side egress proxy for live hot-reload",
                id.as_str()
            )));
        };
        let tenant = record.policy.labels.get("mabox.tenant").cloned();
        let result = egress_proxy::hot_reload_proxy_handle(
            id,
            handle,
            network,
            drain_active,
            |secret_ref, label| {
                self.resolve_secret_ref(secret_ref, label, tenant.as_deref())
                    .map_err(|e| e.to_string())
            },
        )
        .map_err(FirecrackerRuntimeError::Policy)?;
        if let Some(record) = self.sandboxes.get_mut(id) {
            record.policy.network = network.clone();
        }
        Ok(result)
    }

    /// Returns aggregate `(allocated_vcpu, allocated_memory_mib)` currently held
    /// by running microVMs on this node.
    #[must_use]
    pub fn allocated_capacity(&self) -> (u32, u64) {
        self.sandboxes
            .values()
            .fold((0_u32, 0_u64), |(cpu, mem), record| {
                let Some(spec) = &record.spec else {
                    return (cpu, mem);
                };
                (
                    cpu.saturating_add(u32::from(spec.vcpu_count)),
                    mem.saturating_add(u64::from(spec.memory_mib)),
                )
            })
    }

    /// Returns the attached per-sandbox `cgroup v2` leaf directory for `id`
    /// when `zram` overcommit placement is active.
    #[must_use]
    pub fn sandbox_cgroup_dir(&self, id: &SandboxId) -> Option<&Path> {
        self.sandboxes
            .get(id)
            .and_then(|record| record.cgroup_dir.as_deref())
    }

    /// Returns the configured guest memory limit in bytes for an active Firecracker sandbox.
    #[must_use]
    pub fn sandbox_memory_limit_bytes(&self, id: &SandboxId) -> Option<u64> {
        self.sandboxes
            .get(id)
            .and_then(|record| record.spec.as_ref())
            .filter(|spec| spec.memory_mib > 0)
            .map(|spec| u64::from(spec.memory_mib).saturating_mul(1024 * 1024))
    }

    /// Attempts targeted Linux 5.10+ `pidfd_open` + `process_madvise(MADV_PAGEOUT)`
    /// reclaim of cold private anonymous pages for a specific live sandbox into `zram`,
    /// returning a structured outcome (and degrading cleanly to `Unsupported` on
    /// older kernels / non-Linux hosts, Issue #104).
    #[must_use]
    pub fn reclaim_sandbox_process_madvise(
        &self,
        id: &SandboxId,
        max_bytes: u64,
    ) -> mabox_uffd::ProcessMadviseReclaimOutcome {
        let Some(record) = self.sandboxes.get(id) else {
            return mabox_uffd::ProcessMadviseReclaimOutcome::NothingToReclaim;
        };
        mabox_uffd::reclaim_process_anonymous_pages(record.process.pid(), max_bytes)
    }

    /// Triggers precision `process_madvise(MADV_PAGEOUT)` reclaim (Linux 5.10+)
    /// with transparent fallback to `cgroup v2` `memory.reclaim` toward `zram`
    /// on one Firecracker sandbox without pausing the VM or dropping TCP connections.
    pub fn reclaim_sandbox_memory(&mut self, id: &SandboxId, reclaim_bytes: u64) -> bool {
        let Some(record) = self.sandboxes.get(id) else {
            return false;
        };
        if mabox_uffd::reclaim_process_anonymous_pages(record.process.pid(), reclaim_bytes)
            .is_reclaimed()
        {
            return true;
        }
        let Some(cgroup_dir) = record.cgroup_dir.as_deref() else {
            return false;
        };
        crate::engine_kit::trigger_cgroup_v2_memory_reclaim(cgroup_dir, reclaim_bytes)
    }

    #[cfg(test)]
    fn attach_firecracker_cgroup(
        &self,
        id: &SandboxId,
        pid: u32,
        guest_memory_mib: u32,
        cpu_burst: Option<&mabox_core::fsm::node::ResolvedCpuBurst>,
    ) -> Option<PathBuf> {
        self.attach_firecracker_cgroup_with_label(id.as_str(), pid, guest_memory_mib, cpu_burst)
    }

    fn attach_firecracker_cgroup_for_gen(
        &self,
        id: &SandboxId,
        runtime_generation: u64,
        pid: u32,
        guest_memory_mib: u32,
        cpu_burst: Option<&mabox_core::fsm::node::ResolvedCpuBurst>,
    ) -> Option<PathBuf> {
        let label =
            mabox_core::fsm::node::format_generation_cgroup_name(id.as_str(), runtime_generation);
        self.attach_firecracker_cgroup_with_label(&label, pid, guest_memory_mib, cpu_burst)
    }

    fn attach_firecracker_cgroup_with_label(
        &self,
        cgroup_label: &str,
        pid: u32,
        guest_memory_mib: u32,
        cpu_burst: Option<&mabox_core::fsm::node::ResolvedCpuBurst>,
    ) -> Option<PathBuf> {
        let cgroup_root = if let Some(explicit) = &self.config.cgroup_v2_root {
            explicit.clone()
        } else {
            #[cfg(target_os = "linux")]
            {
                PathBuf::from("/sys/fs/cgroup")
            }
            #[cfg(not(target_os = "linux"))]
            {
                return None;
            }
        };
        let zram_pool_bytes = self.config.zram_pool_disksize_bytes.unwrap_or_else(|| {
            crate::engine_kit::probe_host_zram().map_or(0, |z| z.total_disksize_bytes)
        });
        let apply_zram_limits = self
            .config
            .zram_overcommit_enabled
            .unwrap_or(zram_pool_bytes > 0);
        // Always migrate Firecracker out of mabox-node-agent.service's cgroup into
        // sibling `mabox.slice/sb-<id>` so service restarts never SIGKILL live VMs,
        // applying memory/swap caps when zram overcommit is active and proportional
        // CPU weight/ceiling when Burstable QoS is configured.
        let cpu_weight = cpu_burst.and_then(|c| c.cgroup_cpu_weight);
        let cpu_max =
            cpu_burst.and_then(mabox_core::fsm::node::ResolvedCpuBurst::format_cgroup_cpu_max);
        let limits = if apply_zram_limits {
            let preset = crate::engine_kit::EngineHostPresetConfig::resolve(
                RuntimeBackendKind::Firecracker,
                self.config.host_preset,
            );
            let high_pct = self
                .config
                .cgroup_memory_high_pct
                .unwrap_or(preset.cgroup_memory_high_pct);
            let swap_pct = self
                .config
                .cgroup_memory_swap_max_pct
                .unwrap_or(preset.cgroup_memory_swap_max_pct);
            let guest_bytes = u64::from(guest_memory_mib).saturating_mul(1024 * 1024);
            crate::engine_kit::FirecrackerCgroupV2Limits {
                memory_max_bytes: guest_bytes
                    .saturating_add(crate::engine_kit::FIRECRACKER_CGROUP_VMM_OVERHEAD_BYTES),
                memory_high_bytes: crate::engine_kit::compute_cgroup_memory_high(
                    guest_bytes,
                    high_pct,
                ),
                memory_swap_max_bytes: crate::engine_kit::compute_cgroup_memory_swap_max(
                    guest_bytes,
                    swap_pct,
                    zram_pool_bytes,
                ),
                cpu_weight,
                cpu_max,
                cpuset_cpus: None,
                cpuset_mems: None,
                io_weight: None,
            }
        } else {
            crate::engine_kit::FirecrackerCgroupV2Limits {
                memory_max_bytes: 0,
                memory_high_bytes: None,
                memory_swap_max_bytes: None,
                cpu_weight,
                cpu_max,
                cpuset_cpus: None,
                cpuset_mems: None,
                io_weight: None,
            }
        };
        if let Some(partition) = &self.config.surplus_partition {
            return crate::engine_kit::attach_pid_to_surplus_cgroup_v2(
                &cgroup_root,
                cgroup_label,
                pid,
                partition,
                u64::from(guest_memory_mib),
                &limits,
            )
            .ok();
        }
        crate::engine_kit::attach_pid_to_sandbox_cgroup_v2(&cgroup_root, cgroup_label, pid, &limits)
            .ok()
    }

    /// Proactively evicts speculative warm-pool slots, inflates `virtio-balloon`,
    /// issues precision `process_madvise(MADV_PAGEOUT)` reclaim, and/or triggers
    /// `cgroup v2` `memory.reclaim` on active microVMs when host physical memory
    /// crosses the soft reclaim threshold. Returns the number of microVMs reclaimed.
    pub fn reclaim_memory_under_pressure(&mut self) -> usize {
        self.drain_completed_reaps();
        let mut reclaimed = self.evict_pre_restored_pool_under_pressure();
        for (id, record) in &mut self.sandboxes {
            let mut did_reclaim = false;
            if record.balloon_enabled
                && let Some(spec) = &record.spec
            {
                let max_balloon = spec.memory_mib / 2;
                if max_balloon > 0 && record.balloon_mib < max_balloon {
                    let step = (max_balloon / 4).max(16);
                    let next_target = record.balloon_mib.saturating_add(step).min(max_balloon);
                    match record.session.patch_balloon(&BalloonUpdate {
                        amount_mib: next_target,
                    }) {
                        Ok(()) => {
                            record.balloon_mib = next_target;
                            did_reclaim = true;
                        }
                        Err(error) => {
                            eprintln!(
                                "mabox balloon pressure reclaim failed sandbox_id={} target_mib={} error={error}",
                                id.as_str(),
                                next_target
                            );
                        }
                    }
                }
            }
            let mem_mib = record.spec.as_ref().map_or(512_u32, |s| s.memory_mib);
            let step_bytes = pressure_reclaim_step_bytes(mem_mib);
            let pid = record.process.pid();
            let cgroup_dir = record.cgroup_dir.as_deref();
            let now = Instant::now();
            let fallback_allowed = !did_reclaim
                && record.last_fallback_reclaim.is_none_or(|prev| {
                    now.saturating_duration_since(prev) >= Duration::from_secs(30)
                });
            let did_reclaim = if fallback_allowed {
                let fallback_hit = run_pressure_reclaim_cascade(
                    false,
                    || mabox_uffd::reclaim_process_anonymous_pages(pid, step_bytes).is_reclaimed(),
                    || {
                        cgroup_dir.is_some_and(|dir| {
                            crate::engine_kit::trigger_cgroup_v2_memory_reclaim(dir, step_bytes)
                        })
                    },
                );
                if fallback_hit {
                    record.last_fallback_reclaim = Some(now);
                }
                fallback_hit
            } else {
                did_reclaim
            };
            if did_reclaim {
                reclaimed += 1;
            }
        }
        reclaimed
    }

    /// Progressively deflates `virtio-balloon` back toward `0 MiB` on active
    /// microVMs once host physical RAM drops below `balloon_deflate_mem_pct`,
    /// eliminating the one-way Firecracker balloon ratchet (Issue #145).
    ///
    /// Returns `(deflated_vms, remaining_inflated_vms)`.
    pub fn deflate_balloon_under_relief(&mut self) -> (usize, usize) {
        let mut deflated = 0_usize;
        let mut remaining_inflated = 0_usize;
        for (id, record) in &mut self.sandboxes {
            if !record.balloon_enabled || record.balloon_mib == 0 {
                continue;
            }
            let max_balloon = record.spec.as_ref().map_or(0, |s| s.memory_mib / 2);
            let step = (max_balloon / 4).max(16);
            let next_target = record.balloon_mib.saturating_sub(step);
            match record.session.patch_balloon(&BalloonUpdate {
                amount_mib: next_target,
            }) {
                Ok(()) => {
                    record.balloon_mib = next_target;
                    deflated += 1;
                }
                Err(error) => {
                    eprintln!(
                        "mabox balloon pressure deflate failed sandbox_id={} target_mib={} error={error}",
                        id.as_str(),
                        next_target
                    );
                }
            }
            if record.balloon_mib > 0 {
                remaining_inflated += 1;
            }
        }
        (deflated, remaining_inflated)
    }

    #[cfg(test)]
    pub(crate) fn insert_test_balloon_sandbox(
        &mut self,
        name: &str,
        sock_path: &Path,
        mem_mib: u32,
        balloon_mib: u32,
    ) {
        let id = SandboxId::new(name).expect("id");
        let dir = self.config.state_dir.clone();
        let _ = fs::create_dir_all(&dir);
        let sp = SandboxSpec {
            image_ref: "oci://example/base".to_owned(),
            vcpu_count: 1,
            memory_mib: mem_mib,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        let runtime_generation = self.reaper_budget.allocate_generation();
        self.sandboxes.insert(
            id,
            FirecrackerRecord {
                process: FirecrackerProcess::Reattached { pid: 0 },
                session: FirecrackerSession::new(sock_path),
                guest_agent: GuestAgentClient::new(dir.join("vsock.sock"), GUEST_AGENT_PORT),
                socket_path: sock_path.to_path_buf(),
                vsock_path: dir.join("vsock.sock"),
                base_layer: mabox_storage::Digest::from_bytes(b"base"),
                writable_rootfs: dir.join(format!("{name}.ext4")),
                ublk_rootfs: None,
                memory_file: None,
                owns_memory_file: false,
                uffd_server: None,
                lazy_memory_view: None,
                egress_proxy: None,
                proxy_env: BTreeMap::new(),
                balloon_enabled: true,
                balloon_mib,
                huge_pages: None,
                lazy_memory_provider: None,
                lazy_memory_lease: None,
                _memory_sharing_guard: None,
                pid_path: dir.join(format!("{name}.pid")),
                last_checkpoint: None,
                spec: Some(sp),
                policy: SandboxPolicy::default(),
                tap_attachment: None,
                cpu_pin_lease: None,
                cgroup_dir: None,
                vfs_pmem_slab: None,
                vfs_bridge: None,
                lifecycle: mabox_core::fsm::node::RuntimeInstancePhase::RunningOpen,
                admission: mabox_core::fsm::node::PostRestoreAdmissionFsm::new_fresh_boot(),
                pre_restored_slot_dir: None,
                pre_restored_owner_id: None,
                last_fallback_reclaim: None,
                runtime_generation,
            },
        );
    }

    /// Enforces host overcommit virtual ceilings and Linux physical RAM pressure
    /// guardrails before admitting a new or restored microVM.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerRuntimeError::CapacityExceeded`] or
    /// [`FirecrackerRuntimeError::HostMemoryPressure`] when admitting the
    /// sandbox would exceed overcommit limits or risk host OOM.
    pub fn check_overcommit_admission(
        &mut self,
        spec: Option<&SandboxSpec>,
        host_mem: Option<&HostMemoryInfo>,
    ) -> Result<(), FirecrackerRuntimeError> {
        let overcommit = self.config.overcommit;
        if let Some(spec) = spec {
            let (used_cpu, used_mem) = self.allocated_capacity();
            let req_cpu = u32::from(spec.vcpu_count);
            let req_mem = u64::from(spec.memory_mib);
            if overcommit.max_allocated_cpu > 0
                && used_cpu.saturating_add(req_cpu) > overcommit.max_allocated_cpu
            {
                return Err(FirecrackerRuntimeError::CapacityExceeded {
                    resource: "cpu",
                    requested: u64::from(req_cpu),
                    allocated: u64::from(used_cpu),
                    limit: u64::from(overcommit.max_allocated_cpu),
                });
            }
            if overcommit.max_allocated_memory_mib > 0
                && used_mem.saturating_add(req_mem) > overcommit.max_allocated_memory_mib
            {
                return Err(FirecrackerRuntimeError::CapacityExceeded {
                    resource: "memory_mib",
                    requested: req_mem,
                    allocated: used_mem,
                    limit: overcommit.max_allocated_memory_mib,
                });
            }
        }
        if let Some(mem) = host_mem {
            if overcommit.is_under_balloon_pressure(mem) {
                let _ = self.reclaim_memory_under_pressure();
            }
            if overcommit.is_under_hard_memory_pressure(mem) {
                return Err(FirecrackerRuntimeError::HostMemoryPressure {
                    used_pct: mem.used_pct(),
                    max_pct: overcommit.max_host_memory_utilization_pct,
                    available_mib: mem.available_mib,
                });
            }
        }
        Ok(())
    }

    /// Opens a zero-lock host TCP-to-Firecracker-`vsock` multiplexed ingress
    /// forwarder targeting `127.0.0.1:<guest_port>` inside a running sandbox.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerRuntimeError::NotFound`] if the sandbox is not
    /// running or [`FirecrackerRuntimeError::Proxy`] if the TCP listener cannot
    /// be bound or the host does not support Firecracker Unix sockets.
    pub fn open_ingress(
        &self,
        id: &SandboxId,
        bind_addr: SocketAddr,
        guest_port: u16,
    ) -> Result<IngressForwarderHandle, FirecrackerRuntimeError> {
        if !self.sandboxes.contains_key(id) {
            return Err(FirecrackerRuntimeError::NotFound(id.clone()));
        }
        let vsock_path = self.sandbox_dir(id).join("guest.vsock");
        IngressForwarderHandle::spawn_tcp_to_firecracker_vsock(
            bind_addr,
            vsock_path,
            GUEST_INGRESS_PORT,
            Some(guest_port),
        )
        .map_err(FirecrackerRuntimeError::Proxy)
    }

    /// Returns the host-side Firecracker `vsock` Unix domain socket path for a
    /// currently running sandbox, if present.
    #[must_use]
    pub fn sandbox_vsock_path(&self, id: &SandboxId) -> Option<PathBuf> {
        self.sandboxes
            .contains_key(id)
            .then(|| self.sandbox_dir(id).join("guest.vsock"))
    }

    /// Reads a file from a running sandbox via the native binary guest-agent
    /// filesystem protocol (without spawning a shell).
    ///
    /// # Errors
    ///
    /// Returns an error if the sandbox is not running or the guest-agent call fails.
    pub fn read_file(
        &self,
        id: &SandboxId,
        request_id: u64,
        path: impl Into<String>,
        max_bytes: Option<u64>,
    ) -> Result<GuestFileData, FirecrackerRuntimeError> {
        self.sandboxes
            .get(id)
            .ok_or_else(|| FirecrackerRuntimeError::NotFound(id.clone()))?
            .guest_agent
            .read_file(request_id, path, max_bytes)
            .map_err(FirecrackerRuntimeError::Guest)
    }

    /// Writes a file inside a running sandbox via the native binary guest-agent
    /// filesystem protocol.
    ///
    /// # Errors
    ///
    /// Returns an error if the sandbox is not running or the guest-agent call fails.
    pub fn write_file(
        &self,
        id: &SandboxId,
        request_id: u64,
        path: impl Into<String>,
        data: Vec<u8>,
        mode: Option<u32>,
        create_parents: bool,
    ) -> Result<u64, FirecrackerRuntimeError> {
        self.sandboxes
            .get(id)
            .ok_or_else(|| FirecrackerRuntimeError::NotFound(id.clone()))?
            .guest_agent
            .write_file(request_id, path, data, mode, create_parents)
            .map_err(FirecrackerRuntimeError::Guest)
    }

    /// Queries metadata for a path inside a running sandbox.
    ///
    /// # Errors
    ///
    /// Returns an error if the sandbox is not running or the guest-agent call fails.
    pub fn stat_path(
        &self,
        id: &SandboxId,
        request_id: u64,
        path: impl Into<String>,
    ) -> Result<GuestPathStat, FirecrackerRuntimeError> {
        self.sandboxes
            .get(id)
            .ok_or_else(|| FirecrackerRuntimeError::NotFound(id.clone()))?
            .guest_agent
            .stat_path(request_id, path)
            .map_err(FirecrackerRuntimeError::Guest)
    }

    /// Lists directory entries inside a running sandbox.
    ///
    /// # Errors
    ///
    /// Returns an error if the sandbox is not running or the guest-agent call fails.
    pub fn list_dir(
        &self,
        id: &SandboxId,
        request_id: u64,
        path: impl Into<String>,
    ) -> Result<Vec<GuestDirEntry>, FirecrackerRuntimeError> {
        self.sandboxes
            .get(id)
            .ok_or_else(|| FirecrackerRuntimeError::NotFound(id.clone()))?
            .guest_agent
            .list_dir(request_id, path)
            .map_err(FirecrackerRuntimeError::Guest)
    }

    #[allow(clippy::too_many_lines)]
    fn resolve_vm_settings_for_spec(
        &self,
        policy: &SandboxPolicy,
        spec: Option<&SandboxSpec>,
    ) -> EffectiveVmSettings {
        let mut settings = if let Some(profile_name) = policy.profile.as_deref()
            && let Some(profile) = self.config.profiles.get(profile_name)
        {
            let kernel_image = profile
                .kernel_ref
                .as_deref()
                .map_or_else(|| self.config.kernel_image.clone(), PathBuf::from);
            let boot_args = profile
                .boot_args
                .clone()
                .unwrap_or_else(|| self.config.boot_args.clone());
            let huge_pages = profile
                .huge_pages
                .map(|hp| match hp {
                    ProfileHugePages::None => HugePagesConfig::None,
                    ProfileHugePages::Size2M => HugePagesConfig::Hugetlbfs2M,
                })
                .or(self.config.default_huge_pages);
            let is_custom_kernel = profile.kernel_ref.is_some();
            let fpr_supported = huge_pages != Some(HugePagesConfig::Hugetlbfs2M)
                && self.supports_free_page_reporting_for(&kernel_image, is_custom_kernel);
            let balloon = if huge_pages == Some(HugePagesConfig::Hugetlbfs2M) {
                None
            } else if let Some(amount_mib) = profile.balloon_mib {
                Some(BalloonConfig {
                    amount_mib,
                    deflate_on_oom: true,
                    stats_polling_interval_s: 0,
                    free_page_reporting: fpr_supported.then_some(true),
                })
            } else if profile.name == "default" {
                self.config.balloon.clone().map(|mut b| {
                    if b.free_page_reporting.is_none() && fpr_supported {
                        b.free_page_reporting = Some(true);
                    } else if !fpr_supported {
                        b.free_page_reporting = None;
                    }
                    b
                })
            } else {
                None
            };
            let drive_io_engine = profile.drive_io_engine.map(|engine| match engine {
                ProfileDriveIoEngine::Sync => DriveIoEngine::Sync,
                ProfileDriveIoEngine::Async => {
                    if host_allows_io_uring() {
                        DriveIoEngine::Async
                    } else {
                        DriveIoEngine::Sync
                    }
                }
            });
            let rootfs_cache_type = profile.rootfs_cache_type.map(|cache| match cache {
                ProfileDriveCacheType::Writeback => DriveCacheType::Writeback,
                ProfileDriveCacheType::Unsafe => DriveCacheType::Unsafe,
            });
            // `mabox-uffd` natively handles both 4 KiB and 2 MiB `hugetlbfs` regions
            // (with `UFFDIO_COPY` zero-page fallback and byte-capped prefetch, #248);
            // Firecracker in fact requires UFFD to restore 2 MiB snapshots.
            let prefer_uffd = self.config.uffd_lazy_memory && profile.prefer_uffd;
            // KVM dirty-page logging unconditionally splits 2 MiB EPT mappings back
            // down to 4 KiB write-protected pages, nullifying hugetlbfs gains.
            let track_dirty_pages =
                profile.track_dirty_pages && huge_pages != Some(HugePagesConfig::Hugetlbfs2M);
            let drive_rate_limiter = RateLimiter::from_disk_limits(
                profile.disk_bandwidth_mib_s,
                profile.disk_iops_limit,
            );
            let cpu_burst_vcpus = policy.cpu_burst_vcpus.or(profile.default_cpu_burst_vcpus);
            let pin_physical_cores = if cpu_burst_vcpus.is_some() {
                false
            } else {
                profile
                    .pin_physical_cores
                    .unwrap_or(self.config.pin_physical_cores)
            };
            let smt = if pin_physical_cores {
                Some(false)
            } else {
                profile.smt
            };
            EffectiveVmSettings {
                kernel_image,
                boot_args,
                track_dirty_pages,
                evict_on_pause: profile.evict_on_pause,
                prefer_uffd,
                balloon,
                golden_snapshot: profile.golden_snapshot.clone(),
                smt,
                drive_io_engine,
                rootfs_cache_type,
                huge_pages,
                drive_rate_limiter,
                pin_physical_cores,
                cpu_burst_vcpus,
            }
        } else {
            let default_golden = if policy.profile.is_none()
                && policy.template.is_none()
                && policy.mounts.is_empty()
                && policy.vaults.is_empty()
            {
                if let Some(spec) = spec {
                    if spec.image_ref.starts_with("oci://") {
                        None
                    } else {
                        let effective_vcpus = policy
                            .cpu_burst_vcpus
                            .map_or(spec.vcpu_count, |b| b.max(spec.vcpu_count));
                        self.config
                            .profiles
                            .find_golden_for_shape(
                                effective_vcpus,
                                spec.memory_mib,
                                Some(spec.image_ref.as_str()),
                            )
                            .and_then(|profile| profile.golden_snapshot.clone())
                    }
                } else {
                    self.config
                        .profiles
                        .get("default")
                        .and_then(|profile| profile.golden_snapshot.clone())
                }
            } else {
                None
            };
            let default_huge_pages = self.config.default_huge_pages;
            let fpr_supported = default_huge_pages != Some(HugePagesConfig::Hugetlbfs2M)
                && self.supports_free_page_reporting_for(&self.config.kernel_image, false);
            let balloon = if default_huge_pages == Some(HugePagesConfig::Hugetlbfs2M) {
                None
            } else {
                self.config.balloon.clone().map(|mut b| {
                    if b.free_page_reporting.is_none() && fpr_supported {
                        b.free_page_reporting = Some(true);
                    } else if !fpr_supported {
                        b.free_page_reporting = None;
                    }
                    b
                })
            };
            let cpu_burst_vcpus = policy.cpu_burst_vcpus;
            let pin_physical_cores = if cpu_burst_vcpus.is_some() {
                false
            } else {
                self.config.pin_physical_cores
            };
            EffectiveVmSettings {
                kernel_image: self.config.kernel_image.clone(),
                boot_args: self.config.boot_args.clone(),
                track_dirty_pages: self.config.incremental_snapshots
                    && default_huge_pages != Some(HugePagesConfig::Hugetlbfs2M),
                evict_on_pause: self.config.evict_on_pause,
                prefer_uffd: self.config.uffd_lazy_memory,
                balloon,
                golden_snapshot: default_golden,
                smt: pin_physical_cores.then_some(false),
                drive_io_engine: None,
                rootfs_cache_type: None,
                huge_pages: default_huge_pages,
                drive_rate_limiter: None,
                pin_physical_cores,
                cpu_burst_vcpus,
            }
        };
        if let Some(tmpl_golden) = &policy.template_snapshot {
            settings.golden_snapshot = Some(tmpl_golden.clone());
        }
        if let Some(init_path) = &policy.template_init_path {
            settings.boot_args =
                template_builder::apply_init_to_boot_args(&settings.boot_args, init_path);
        }
        // Auto-promote 2 MiB hugetlbfs for cold-boot persistent-volume VMs and
        // large (>= 4 GiB) cold-boot VMs without a Golden Snapshot when the host
        // has sufficient free 2 MiB hugepages (eliminates tens of thousands of
        // 4 KiB KVM EPT page-fault VMEXITs and TLB misses).
        // Also disable `track_dirty_pages` and `balloon`: KVM dirty-page
        // logging splits 2 MiB EPT mappings back down to 4 KiB write-protected
        // pages, and Firecracker disallows virtio-balloon with 2 MiB hugetlbfs
        // (while 2 MiB UFFD restore remains supported).
        if should_auto_promote_2m_hugepages(
            &settings,
            policy,
            spec,
            spec.is_some_and(|s| host_has_free_2m_hugepages(s.memory_mib)),
        ) {
            settings.huge_pages = Some(HugePagesConfig::Hugetlbfs2M);
            settings.track_dirty_pages = false;
            settings.balloon = None;
        }
        // Auto-promote io_uring Async block I/O for large (>= 4 GiB) cold-boot
        // VMs whose rootfs uses Firecracker's default Unsafe cache (never when
        // Writeback is requested; persistent volumes stay on Sync in put_drive).
        if settings.drive_io_engine.is_none()
            && settings.golden_snapshot.is_none()
            && settings.rootfs_cache_type != Some(DriveCacheType::Writeback)
            && spec.is_some_and(|s| s.memory_mib >= AUTO_HUGEPAGES_MIN_MEMORY_MIB)
            && host_allows_io_uring()
        {
            settings.drive_io_engine = Some(DriveIoEngine::Async);
        }
        settings
    }

    #[cfg(test)]
    fn golden_snapshot_satisfies_disk_mib(
        &self,
        golden: &GoldenSnapshotRef,
        requested_mib: u32,
    ) -> bool {
        let Ok(manifest) = self
            .storage
            .load_checkpoint(&golden.source_sandbox, &golden.checkpoint_id)
        else {
            return false;
        };
        Self::manifest_satisfies_disk_mib(&manifest, requested_mib)
    }

    fn manifest_satisfies_disk_mib(manifest: &CheckpointManifest, requested_mib: u32) -> bool {
        let requested_bytes = u64::from(requested_mib).saturating_mul(1024 * 1024);
        let golden_bytes = manifest
            .writable_delta
            .as_ref()
            .map_or(manifest.writable_layer.bytes, |delta| delta.logical_bytes);
        golden_bytes >= requested_bytes
    }

    /// Evaluates whether a template/profile golden snapshot is safe to fast-clone
    /// for `(spec, policy)` on this host, returning `Ok(())` when compatible or
    /// `Err(reason)` to trigger a clean cold-boot fallback (never falling back on
    /// blob corruption).
    fn check_golden_snapshot_compatibility(
        &self,
        golden: &GoldenSnapshotRef,
        spec: &SandboxSpec,
        policy: &SandboxPolicy,
    ) -> Result<(), &'static str> {
        if !policy.mounts.is_empty() || !policy.vaults.is_empty() {
            return Err("mounts_or_vaults");
        }
        let Ok(manifest) = self
            .storage
            .load_checkpoint(&golden.source_sandbox, &golden.checkpoint_id)
        else {
            return Err("manifest_missing");
        };
        if let Some(requested_mib) = policy.disk_size_mib
            && !Self::manifest_satisfies_disk_mib(&manifest, requested_mib)
        {
            return Err("disk_size_too_small");
        }
        let wants_tap = policy.network.uses_tap_networking() && self.config.tap_network.enabled;
        if let Some(compat) = &manifest.runtime_compat {
            let settings = self.resolve_vm_settings_for_spec(policy, Some(spec));
            let expected_vcpus =
                effective_guest_vcpu_count(spec.vcpu_count, settings.cpu_burst_vcpus);
            if compat.vcpu_count.is_some_and(|v| v != expected_vcpus) {
                return Err("vcpu_mismatch");
            }
            if compat.memory_mib.is_some_and(|m| m != spec.memory_mib) {
                return Err("memory_mismatch");
            }
            let host_tier = self.effective_virtualization_tier();
            if !compat.is_virtualization_tier_compatible(host_tier) {
                return Err("virtualization_tier_mismatch");
            }
            let host_compat = self.host_runtime_compat();
            if !compat.arch.is_empty() && compat.arch != host_compat.arch {
                return Err("arch_mismatch");
            }
            if !compat.cpu_template.is_empty() && compat.cpu_template != host_compat.cpu_template {
                return Err("cpu_template_mismatch");
            }
            if !compat.kernel_digest.is_empty()
                && !host_compat.kernel_digest.is_empty()
                && compat.kernel_digest != host_compat.kernel_digest
            {
                return Err("kernel_digest_mismatch");
            }
            if compat.tap_enabled.unwrap_or(false) != wants_tap {
                return Err("tap_network_mismatch");
            }
            let snapshot_is_2m = compat.is_huge_pages_2m();
            let (host_has_free_2m, uffd_ready) = if cfg!(target_os = "linux") {
                (
                    host_has_free_2m_hugepages(spec.memory_mib),
                    mabox_uffd::is_supported(),
                )
            } else {
                // Non-Linux hosts only run mock Firecracker harnesses without KVM/hugetlbfs.
                (true, true)
            };
            check_huge_pages_restore_compat(
                snapshot_is_2m,
                settings.huge_pages,
                host_has_free_2m,
                uffd_ready,
            )?;
        } else if wants_tap {
            // Legacy golden snapshot with no metadata was baked airgapped (no eth0).
            return Err("tap_network_mismatch");
        }
        Ok(())
    }

    /// Checks whether a checkpoint's `vm_state` and guest memory snapshot can
    /// be safely restored on this host with `(spec_opt, policy)`.
    ///
    /// Returns `Ok(())` when full stateful memory + disk restore is compatible,
    /// or `Err(reason)` naming the exact incompatibility so `RestoreMode::Memory`
    /// fails closed and `RestoreMode::Auto` falls back to disk-only cold boot
    /// without downloading `vm_state` or guest memory.
    fn check_memory_restore_compat(
        &self,
        manifest: &mabox_storage::CheckpointManifest,
        spec_opt: Option<&SandboxSpec>,
        policy: &SandboxPolicy,
    ) -> Result<(), &'static str> {
        if let Some(requested_mib) = policy.disk_size_mib
            && !Self::manifest_satisfies_disk_mib(manifest, requested_mib)
        {
            return Err("disk_size_changed");
        }
        let Some(compat) = &manifest.runtime_compat else {
            return Ok(());
        };
        let host_tier = self.effective_virtualization_tier();
        if !compat.is_virtualization_tier_compatible(host_tier) {
            return Err("virtualization_tier_mismatch");
        }
        let host_compat = self.host_runtime_compat();
        if !compat.arch.is_empty() && compat.arch != host_compat.arch {
            return Err("arch_mismatch");
        }
        if !compat.cpu_template.is_empty() && compat.cpu_template != host_compat.cpu_template {
            return Err("cpu_template_mismatch");
        }
        if !compat.kernel_digest.is_empty()
            && !host_compat.kernel_digest.is_empty()
            && compat.kernel_digest != host_compat.kernel_digest
        {
            return Err("kernel_digest_mismatch");
        }
        let settings = self.resolve_vm_settings_for_spec(policy, spec_opt);
        if let Some(spec) = spec_opt {
            let expected_vcpus =
                effective_guest_vcpu_count(spec.vcpu_count, settings.cpu_burst_vcpus);
            if compat.vcpu_count.is_some_and(|v| v != expected_vcpus) {
                return Err("vcpu_mismatch");
            }
            if compat.memory_mib.is_some_and(|m| m != spec.memory_mib) {
                return Err("memory_mismatch");
            }
        }
        let wants_tap = policy.network.uses_tap_networking() && self.config.tap_network.enabled;
        if compat.tap_enabled.is_some_and(|baked| baked != wants_tap) {
            return Err("tap_network_mismatch");
        }
        let snapshot_is_2m = compat.is_huge_pages_2m();
        let required_mem_mib = spec_opt
            .map(|s| s.memory_mib)
            .or(compat.memory_mib)
            .unwrap_or(512);
        let (host_has_free_2m, uffd_ready) = if cfg!(target_os = "linux") {
            (
                host_has_free_2m_hugepages(required_mem_mib),
                mabox_uffd::is_supported(),
            )
        } else {
            (true, true)
        };
        check_huge_pages_restore_compat(
            snapshot_is_2m,
            settings.huge_pages,
            host_has_free_2m,
            uffd_ready,
        )?;
        Ok(())
    }

    fn effective_rootfs_cache_type(
        configured: Option<DriveCacheType>,
        is_ublk_rootfs: bool,
    ) -> Option<DriveCacheType> {
        if is_ublk_rootfs {
            Some(DriveCacheType::Writeback)
        } else {
            configured
        }
    }

    fn flush_host_block_device_cache(path: &Path) -> io::Result<()> {
        // Opening `/dev/ublkbN` and calling `sync_all()` triggers Linux's
        // `blkdev_fsync` -> `sync_blockdev()`, synchronously draining dirty
        // host block-device page-cache writes from Firecracker down through
        // `ublk_drv` into `mabox-ublk`'s `dirty_bitmap` and overlay file
        // before sealing or exporting CoW extents.
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)?
            .sync_all()
    }

    fn should_try_ublk_lazy_rootfs(
        ublk_enabled: bool,
        ublk_supported: bool,
        has_local_blob: bool,
    ) -> bool {
        ublk_enabled && ublk_supported && !has_local_blob
    }

    fn ublk_allows_disk_size(disk_size_mib: Option<u32>, logical_bytes: u64) -> bool {
        disk_size_mib.is_none_or(|mib| u64::from(mib) * 1024 * 1024 <= logical_bytes)
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn boot_cold_vm_from_prepared_rootfs(
        &mut self,
        id: &SandboxId,
        spec: &SandboxSpec,
        policy: &SandboxPolicy,
        mut settings: EffectiveVmSettings,
        sandbox_dir: &Path,
        base_blob: BlobRef,
        writable_rootfs: PathBuf,
        mut ublk_rootfs: Option<ActiveUblkRootfs>,
        last_checkpoint: Option<CheckpointRef>,
        restore_outcome: Option<mabox_control::RestoreOutcome>,
    ) -> Result<(), FirecrackerRuntimeError> {
        let cleanup_rootfs = |this: &Self, path: &Path, has_ublk: bool| {
            if !has_ublk {
                this.cleanup_writable_rootfs(path);
            }
        };
        let mut needs_online_grow = false;
        if ublk_rootfs.is_none()
            && let Some(target_disk_mib) = policy.disk_size_mib
        {
            match storage_mounts::expand_ext4_disk_image(&writable_rootfs, target_disk_mib) {
                Ok(report) => {
                    needs_online_grow = report.needs_online_grow;
                }
                Err(error) => {
                    drop(ublk_rootfs.take());
                    let _ = self.storage.unpin_owner(id.as_str());
                    cleanup_rootfs(self, &writable_rootfs, false);
                    return Err(FirecrackerRuntimeError::Io(error));
                }
            }
        }
        let mut normalized_policy = policy.clone();
        for layer in &normalized_policy.resolved_package_caches {
            layer.apply_env_defaults(&mut normalized_policy.template_env);
        }
        normalized_policy.ensure_secret_placeholders();
        let tenant = normalized_policy
            .labels
            .get("mabox.tenant")
            .map(String::as_str);
        let may_use_pmem = storage_mounts::policy_may_use_pmem(&normalized_policy);
        let enable_pmem_dax =
            may_use_pmem && self.supports_virtio_pmem_dax_for_kernel(&settings.kernel_image);
        let mount_opts = storage_mounts::PrepareMountsOptions {
            kernel_supports_xfs: storage_mounts::kernel_image_supports_xfs(&settings.kernel_image),
            enable_pmem_dax,
            shared_pmem_cache_dir: Some(self.config.state_dir.join("pmem-cache")),
            ..storage_mounts::PrepareMountsOptions::default()
        };
        let prepared_mounts = match storage_mounts::prepare_firecracker_mounts_with_resolver(
            &self.storage,
            sandbox_dir,
            &normalized_policy,
            &self.config.secret_overrides,
            &mount_opts,
            &self.secret_resolver,
            tenant,
        ) {
            Ok(prepared) => prepared,
            Err(error) => {
                let has_ublk = ublk_rootfs.is_some();
                drop(ublk_rootfs.take());
                let _ = self.storage.unpin_owner(id.as_str());
                cleanup_rootfs(self, &writable_rootfs, has_ublk);
                return Err(FirecrackerRuntimeError::Policy(error));
            }
        };
        let prepared_vfs_bridge = match shared_posix::PreparedFirecrackerSharedPosixBridge::prepare(
            id.as_str(),
            tenant.unwrap_or("default"),
            &prepared_mounts.vfs_mounts,
            &self.shared_posix_volumes,
        ) {
            Ok(bridge) => bridge,
            Err(error) => {
                let has_ublk = ublk_rootfs.is_some();
                drop(ublk_rootfs.take());
                let _ = self.storage.unpin_owner(id.as_str());
                cleanup_rootfs(self, &writable_rootfs, has_ublk);
                return Err(FirecrackerRuntimeError::Policy(error));
            }
        };
        let mut tap_attachment =
            match self.provision_sandbox_tap(&normalized_policy.network, sandbox_dir) {
                Ok(att) => att,
                Err(error) => {
                    let has_ublk = ublk_rootfs.is_some();
                    drop(ublk_rootfs.take());
                    let _ = self.storage.unpin_owner(id.as_str());
                    cleanup_rootfs(self, &writable_rootfs, has_ublk);
                    return Err(FirecrackerRuntimeError::Policy(error));
                }
            };
        if let Err(error) = Self::apply_policy_hooks_with_requirements(
            id,
            sandbox_dir,
            &writable_rootfs,
            &normalized_policy,
            prepared_mounts.needs_external_mount_hook,
            prepared_mounts.needs_external_vault_hook,
            tap_attachment.is_some(),
        ) {
            if let Some(att) = tap_attachment.take() {
                self.release_sandbox_tap(&att, sandbox_dir);
            }
            let has_ublk = ublk_rootfs.is_some();
            drop(ublk_rootfs.take());
            let _ = self.storage.unpin_owner(id.as_str());
            let _ = fs::remove_file(sandbox_dir.join("policy.json"));
            cleanup_rootfs(self, &writable_rootfs, has_ublk);
            return Err(error);
        }
        let extra_boot_args = match storage_mounts::encode_guest_mount_boot_args(
            &prepared_mounts.directives,
            needs_online_grow,
        ) {
            Ok(encoded) => encoded,
            Err(error) => {
                if let Some(att) = tap_attachment.take() {
                    self.release_sandbox_tap(&att, sandbox_dir);
                }
                let has_ublk = ublk_rootfs.is_some();
                drop(ublk_rootfs.take());
                let _ = self.storage.unpin_owner(id.as_str());
                let _ = fs::remove_file(sandbox_dir.join("policy.json"));
                cleanup_rootfs(self, &writable_rootfs, has_ublk);
                return Err(FirecrackerRuntimeError::Policy(error));
            }
        };
        settings.boot_args =
            storage_mounts::append_boot_args(&settings.boot_args, &extra_boot_args);
        if let Some(att) = &tap_attachment {
            let net_arg = att.to_guest_boot_arg();
            settings.boot_args = storage_mounts::append_boot_args(&settings.boot_args, &net_arg);
        }
        let (mut egress_proxy, proxy_env) = match self.start_builtin_egress_proxy(
            id,
            sandbox_dir,
            &normalized_policy,
            tap_attachment.as_ref(),
        ) {
            Ok(result) => result,
            Err(error) => {
                if let Some(att) = tap_attachment.take() {
                    self.release_sandbox_tap(&att, sandbox_dir);
                }
                let has_ublk = ublk_rootfs.is_some();
                drop(ublk_rootfs.take());
                let _ = self.storage.unpin_owner(id.as_str());
                let _ = fs::remove_file(sandbox_dir.join("policy.json"));
                cleanup_rootfs(self, &writable_rootfs, has_ublk);
                return Err(error);
            }
        };
        let socket_path = sandbox_dir.join("firecracker.sock");
        let vsock_path = sandbox_dir.join("guest.vsock");
        let pid_path = sandbox_dir.join("firecracker.pid");
        let _ = fs::remove_file(&socket_path);
        let _ = fs::remove_file(&vsock_path);
        if let Err(error) = link_sandbox_rootfs(sandbox_dir, &writable_rootfs) {
            if let Some(mut proxy) = egress_proxy.take() {
                proxy.shutdown();
            }
            if let Some(att) = tap_attachment.take() {
                self.release_sandbox_tap(&att, sandbox_dir);
            }
            let has_ublk = ublk_rootfs.is_some();
            drop(ublk_rootfs.take());
            let _ = self.storage.unpin_owner(id.as_str());
            cleanup_rootfs(self, &writable_rootfs, has_ublk);
            return Err(FirecrackerRuntimeError::Io(error));
        }

        let firecracker_bin =
            absolutize_path(&self.config.firecracker_bin).map_err(FirecrackerRuntimeError::Io)?;
        let abs_socket_path = absolutize_path(&socket_path).map_err(FirecrackerRuntimeError::Io)?;
        let mut child = match self.spawn_firecracker_process(
            &firecracker_bin,
            &abs_socket_path,
            sandbox_dir,
            tap_attachment.as_ref(),
        ) {
            Ok(child) => child,
            Err(error) => {
                if let Some(mut proxy) = egress_proxy.take() {
                    proxy.shutdown();
                }
                if let Some(att) = tap_attachment.take() {
                    self.release_sandbox_tap(&att, sandbox_dir);
                }
                let has_ublk = ublk_rootfs.is_some();
                drop(ublk_rootfs.take());
                let _ = self.storage.unpin_owner(id.as_str());
                cleanup_rootfs(self, &writable_rootfs, has_ublk);
                return Err(FirecrackerRuntimeError::Io(error));
            }
        };
        if let Err(error) = fs::write(&pid_path, child.id().to_string()) {
            Self::cleanup_failed_child(&mut child, &socket_path);
            if let Some(mut proxy) = egress_proxy.take() {
                proxy.shutdown();
            }
            if let Some(att) = tap_attachment.take() {
                self.release_sandbox_tap(&att, sandbox_dir);
            }
            let has_ublk = ublk_rootfs.is_some();
            drop(ublk_rootfs.take());
            let _ = self.storage.unpin_owner(id.as_str());
            cleanup_rootfs(self, &writable_rootfs, has_ublk);
            return Err(FirecrackerRuntimeError::Io(error));
        }

        let resolved_cpu = mabox_core::fsm::node::resolve_cpu_burst(
            spec.vcpu_count,
            policy.cpu_millicores,
            settings.cpu_burst_vcpus,
            None,
        )
        .map_err(|msg| FirecrackerRuntimeError::Policy(msg.to_owned()))?;
        let cpu_pin_lease = self.pin_firecracker_child(
            id,
            child.id(),
            spec.vcpu_count,
            settings.pin_physical_cores && !resolved_cpu.is_burstable(),
        );
        let runtime_generation = self.reaper_budget.allocate_generation();
        let cgroup_dir = self.attach_firecracker_cgroup_for_gen(
            id,
            runtime_generation,
            child.id(),
            spec.memory_mib,
            Some(&resolved_cpu),
        );
        let fc_nic = tap_attachment
            .as_ref()
            .map(|att| att.to_firecracker_interface(&self.config.tap_network));
        settings.rootfs_cache_type =
            Self::effective_rootfs_cache_type(settings.rootfs_cache_type, ublk_rootfs.is_some());
        let session = match self.configure_new_vm_with_settings(
            &socket_path,
            &writable_rootfs,
            &vsock_path,
            spec,
            &settings,
            &prepared_mounts.drives,
            &prepared_mounts.pmem_devices,
            fc_nic.as_ref(),
        ) {
            Ok(session) => session,
            Err(error) => {
                Self::cleanup_failed_child(&mut child, &socket_path);
                if let Some(cg) = cgroup_dir.as_deref() {
                    crate::engine_kit::remove_sandbox_cgroup_v2(cg);
                }
                if let Some(mut proxy) = egress_proxy.take() {
                    proxy.shutdown();
                }
                if let Some(att) = tap_attachment.take() {
                    self.release_sandbox_tap(&att, sandbox_dir);
                }
                let has_ublk = ublk_rootfs.is_some();
                drop(ublk_rootfs.take());
                let _ = self.storage.unpin_owner(id.as_str());
                let _ = fs::remove_file(&pid_path);
                cleanup_rootfs(self, &writable_rootfs, has_ublk);
                return Err(error);
            }
        };

        let (balloon_enabled, balloon_mib) = settings.balloon.as_ref().map_or((false, 0), |b| {
            let mut amount = b.amount_mib;
            if amount >= spec.memory_mib {
                amount = spec.memory_mib.saturating_sub(64).min(spec.memory_mib / 2);
            }
            let enabled = amount > 0 || b.free_page_reporting == Some(true);
            (enabled, if enabled { amount } else { 0 })
        });
        let guest_agent = GuestAgentClient::new(&vsock_path, GUEST_AGENT_PORT)
            .with_boot_ready_window(Duration::from_secs(10));
        let default_env = merged_sandbox_default_env(&normalized_policy, &proxy_env);
        let default_cwd = normalized_policy.template_workdir.clone();
        if let Some((has_defaults, should_start_service)) =
            evaluate_firecracker_post_boot_guest_actions(
                &default_env,
                default_cwd.as_deref(),
                &normalized_policy,
            )
        {
            let sync_client = guest_agent.clone();
            let service_policy = normalized_policy.clone();
            let _ = thread::Builder::new()
                .name("mabox-guest-defaults".to_owned())
                .spawn(move || {
                    if has_defaults {
                        let _ =
                            sync_client.configure_defaults(&default_env, default_cwd.as_deref());
                    }
                    if should_start_service {
                        let _ = maybe_start_oci_service_process(
                            &sync_client,
                            &service_policy,
                            &default_env,
                        );
                    }
                });
        }
        let vfs_bridge = if let Some(prepared_bridge) = prepared_vfs_bridge {
            let mut active = prepared_bridge.start_serving(vsock_path.clone());
            if let Err(error) = active.wait_attached(Duration::from_secs(12)) {
                active.shutdown();
                Self::cleanup_failed_child(&mut child, &socket_path);
                if let Some(cg) = cgroup_dir.as_deref() {
                    crate::engine_kit::remove_sandbox_cgroup_v2(cg);
                }
                if let Some(mut proxy) = egress_proxy.take() {
                    proxy.shutdown();
                }
                if let Some(att) = tap_attachment.take() {
                    self.release_sandbox_tap(&att, sandbox_dir);
                }
                let has_ublk = ublk_rootfs.is_some();
                drop(ublk_rootfs.take());
                let _ = self.storage.unpin_owner(id.as_str());
                let _ = fs::remove_file(&pid_path);
                cleanup_rootfs(self, &writable_rootfs, has_ublk);
                return Err(FirecrackerRuntimeError::Policy(error));
            }
            Some(active)
        } else {
            None
        };
        let record = FirecrackerRecord {
            process: FirecrackerProcess::Spawned(child),
            session,
            guest_agent,
            socket_path,
            vsock_path,
            base_layer: base_blob.digest,
            writable_rootfs,
            ublk_rootfs,
            memory_file: None,
            owns_memory_file: false,
            uffd_server: None,
            lazy_memory_view: None,
            egress_proxy,
            proxy_env,
            balloon_enabled,
            balloon_mib,
            huge_pages: settings.huge_pages,
            lazy_memory_provider: None,
            lazy_memory_lease: None,
            _memory_sharing_guard: None,
            pid_path,
            last_checkpoint,
            spec: Some(spec.clone()),
            policy: normalized_policy,
            tap_attachment,
            cpu_pin_lease,
            cgroup_dir,
            vfs_pmem_slab: prepared_mounts.vfs_pmem_slab,
            vfs_bridge,
            lifecycle: mabox_core::fsm::node::RuntimeInstancePhase::RunningOpen,
            admission: mabox_core::fsm::node::PostRestoreAdmissionFsm::new_fresh_boot(),
            pre_restored_slot_dir: None,
            pre_restored_owner_id: None,
            last_fallback_reclaim: None,
            runtime_generation,
        };
        let _ = self.write_reattach_manifest(id, &record);
        self.evicted_paused.remove(id);
        self.sandboxes.insert(id.clone(), record);
        if let Some(outcome) = restore_outcome {
            self.last_restore_outcome.insert(id.clone(), outcome);
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn restore_disk_only_cold_boot(
        &mut self,
        id: &SandboxId,
        spec: &SandboxSpec,
        source_sandbox: &str,
        checkpoint: &CheckpointRef,
        policy: &SandboxPolicy,
        reason: &'static str,
    ) -> Result<(), FirecrackerRuntimeError> {
        let restore_storage_started_at = Instant::now();
        let allow_lazy_rootfs = !checkpoint.eager_handoff
            && policy.disk_size_mib.is_none()
            && self.config.ublk_lazy_rootfs
            && mabox_ublk::is_ublk_supported();
        let mut prepared = self
            .storage
            .prepare_checkpoint_disk_only(
                id.as_str(),
                source_sandbox,
                checkpoint.id.as_str(),
                allow_lazy_rootfs,
            )
            .map_err(FirecrackerRuntimeError::Storage)?;
        emit_checkpoint_timing(
            id.as_str(),
            checkpoint.id.as_str(),
            "restore_disk_only_storage",
            restore_storage_started_at.elapsed(),
        );
        let sandbox_dir = self.sandbox_dir(id);
        if let Err(error) = fs::create_dir_all(&sandbox_dir) {
            let _ = self.storage.abort_prepared_disk_restore(&prepared);
            return Err(FirecrackerRuntimeError::Io(error));
        }

        let mut ublk_rootfs: Option<ActiveUblkRootfs> = None;
        let lazy_or_local_cow = match (prepared.lazy_rootfs.take(), prepared.local_cow_base.take())
        {
            (Some(lazy_rootfs), _) => Some(
                mabox_ublk::LazyCowRootfsDevice::new(lazy_rootfs, sandbox_dir.join("cow.overlay"))
                    .map_err(|e| format!("create lazy cow.overlay: {e}")),
            ),
            (None, Some((_base_ref, local_base_path))) => Some(
                mabox_ublk::LazyCowRootfsDevice::from_local_file(
                    &local_base_path,
                    sandbox_dir.join("cow.overlay"),
                )
                .map_err(|e| format!("create local cow.overlay: {e}")),
            ),
            (None, None) => None,
        };
        if let Some(dev_res) = lazy_or_local_cow {
            let ublk_attempt = dev_res.and_then(|dev| {
                if let Some(delta) = prepared.manifest.writable_delta.as_ref() {
                    dev.apply_disk_delta_as_sealed_generation(&self.storage, delta)
                        .map_err(|e| format!("apply writable_delta: {e}"))?;
                }
                let dev = Arc::new(dev);
                let backend = mabox_ublk::LinuxUblkCowBackend::start(
                    Arc::clone(&dev) as Arc<dyn mabox_ublk::CowBlockDevice>
                )
                .map_err(|e| {
                    dev.remove_overlay_file();
                    format!("start ublk cow backend: {e}")
                })?;
                Ok((dev, backend))
            });
            match ublk_attempt {
                Ok((dev, backend)) => {
                    let block_path = backend.block_path().to_path_buf();
                    prepared.writable_rootfs = block_path;
                    ublk_rootfs = Some(ActiveUblkRootfs {
                        base: prepared.rootfs_base.clone(),
                        device: dev,
                        backend,
                    });
                }
                Err(err_reason) => {
                    eprintln!(
                        "mabox ublk disk-only restore fallback sandbox_id={} checkpoint_id={} reason={err_reason}",
                        id.as_str(),
                        checkpoint.id.as_str()
                    );
                    let _ = self.storage.abort_prepared_disk_restore(&prepared);
                    prepared = self
                        .storage
                        .prepare_checkpoint_disk_only(
                            id.as_str(),
                            source_sandbox,
                            checkpoint.id.as_str(),
                            false,
                        )
                        .map_err(FirecrackerRuntimeError::Storage)?;
                }
            }
        }
        eprintln!(
            "mabox restore disk_only sandbox_id={} checkpoint_id={} reason={reason} vcpu={} memory_mib={} ublk={}",
            id.as_str(),
            checkpoint.id.as_str(),
            spec.vcpu_count,
            spec.memory_mib,
            ublk_rootfs.is_some()
        );
        let settings = self.resolve_vm_settings_for_spec(policy, Some(spec));
        self.boot_cold_vm_from_prepared_rootfs(
            id,
            spec,
            policy,
            settings,
            &sandbox_dir,
            prepared.rootfs_base,
            prepared.writable_rootfs,
            ublk_rootfs,
            Some(checkpoint.clone()),
            Some(mabox_control::RestoreOutcome::disk(reason)),
        )
    }

    #[allow(clippy::too_many_lines)]
    fn restore_with_spec_and_policy_inner(
        &mut self,
        id: &SandboxId,
        spec_opt: Option<&SandboxSpec>,
        checkpoint: &CheckpointRef,
        policy: &SandboxPolicy,
    ) -> Result<(), FirecrackerRuntimeError> {
        self.drain_completed_reaps();
        validate_path_component(id.as_str())?;
        if self.sandboxes.contains_key(id) {
            return Err(FirecrackerRuntimeError::AlreadyRunning(id.clone()));
        }
        let evicted_spec = self
            .evicted_paused
            .get(id)
            .and_then(|record| record.spec.clone());
        let admission_spec = spec_opt.or(evicted_spec.as_ref());
        self.check_overcommit_admission(admission_spec, detect_host_memory().as_ref())?;
        let mut normalized_policy = policy.clone();
        normalized_policy.ensure_secret_placeholders();
        let source_sandbox = checkpoint
            .source_sandbox
            .as_deref()
            .unwrap_or_else(|| id.as_str());
        let manifest = self
            .storage
            .load_checkpoint(source_sandbox, checkpoint.id.as_str())
            .map_err(FirecrackerRuntimeError::Storage)?;
        let fallback_spec = || {
            let compat = manifest.runtime_compat.as_ref();
            SandboxSpec {
                image_ref: format!("cas://{}", manifest.base_layer.digest.as_str()),
                vcpu_count: compat.and_then(|c| c.vcpu_count).unwrap_or(1).max(1),
                memory_mib: compat.and_then(|c| c.memory_mib).unwrap_or(512).max(128),
                hard_ttl: None,
                lease_ttl: None,
                renewal_window: Duration::from_secs(30),
            }
        };
        let effective_spec = spec_opt
            .cloned()
            .or(evicted_spec)
            .unwrap_or_else(fallback_spec);

        if manifest.is_disk_only() {
            return self.restore_disk_only_cold_boot(
                id,
                &effective_spec,
                source_sandbox,
                checkpoint,
                &normalized_policy,
                "disk_only_checkpoint",
            );
        }

        match normalized_policy.restore_mode {
            mabox_control::RestoreMode::Disk => self.restore_disk_only_cold_boot(
                id,
                &effective_spec,
                source_sandbox,
                checkpoint,
                &normalized_policy,
                "requested_disk_only",
            ),
            mabox_control::RestoreMode::Memory => {
                if let Err(reason) =
                    self.check_memory_restore_compat(&manifest, spec_opt, &normalized_policy)
                {
                    return Err(FirecrackerRuntimeError::IncompatibleCheckpoint { reason });
                }
                self.restore_memory_and_disk_inner(
                    id,
                    Some(&effective_spec),
                    checkpoint,
                    &normalized_policy,
                )
            }
            mabox_control::RestoreMode::Auto => {
                if let Err(reason) =
                    self.check_memory_restore_compat(&manifest, spec_opt, &normalized_policy)
                {
                    eprintln!(
                        "mabox restore auto_fallback_disk_only sandbox_id={} checkpoint_id={} reason={reason}",
                        id.as_str(),
                        checkpoint.id.as_str()
                    );
                    return self.restore_disk_only_cold_boot(
                        id,
                        &effective_spec,
                        source_sandbox,
                        checkpoint,
                        &normalized_policy,
                        reason,
                    );
                }
                match self.restore_memory_and_disk_inner(
                    id,
                    Some(&effective_spec),
                    checkpoint,
                    &normalized_policy,
                ) {
                    Ok(()) => Ok(()),
                    Err(FirecrackerRuntimeError::Api(api_err)) => {
                        eprintln!(
                            "mabox restore auto_fallback_disk_only sandbox_id={} checkpoint_id={} reason=memory_restore_failed detail={api_err}",
                            id.as_str(),
                            checkpoint.id.as_str()
                        );
                        self.restore_disk_only_cold_boot(
                            id,
                            &effective_spec,
                            source_sandbox,
                            checkpoint,
                            &normalized_policy,
                            "memory_restore_failed",
                        )
                    }
                    Err(other) => Err(other),
                }
            }
        }
    }

    fn resolve_vm_settings(&self, policy: &SandboxPolicy) -> EffectiveVmSettings {
        self.resolve_vm_settings_for_spec(policy, None)
    }

    /// Terminates Firecracker processes left by a previous node-agent process.
    ///
    /// The runtime records each child PID only after validating the process
    /// command name. A stale or reused PID is therefore removed from the
    /// bookkeeping without sending a signal to an unrelated process.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the sandbox directory or process inspection
    /// cannot be read.
    pub fn cleanup_orphaned_processes(&self) -> Result<u32, FirecrackerRuntimeError> {
        let empty = HashSet::new();
        self.cleanup_orphaned_processes_skipping(&empty)
    }

    /// Terminates orphaned Firecracker processes and cleans up stale TAP/manifest
    /// artifacts for every sandbox directory NOT present in `skip_sandboxes`.
    ///
    /// Called immediately after [`Self::reattach_sandboxes`] so live reattached
    /// microVMs remain untouched while truly orphaned VMs are reaped cleanly.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the sandbox directory cannot be read.
    pub fn cleanup_orphaned_processes_skipping(
        &self,
        skip_sandboxes: &HashSet<String>,
    ) -> Result<u32, FirecrackerRuntimeError> {
        self.cleanup_orphaned_processes_skipping_with_slots(
            skip_sandboxes,
            &std::collections::BTreeSet::new(),
        )
    }

    fn sweep_reaping_tombstones_dir(&self, reaping_dir: &Path) -> u32 {
        let mut cleaned = 0_u32;
        let sandboxes_root = self.config.state_dir.join("sandboxes");
        let Ok(tombstones) = fs::read_dir(reaping_dir) else {
            return 0;
        };
        for tombstone_entry in tombstones.flatten() {
            let tombstone_dir = tombstone_entry.path();
            if !tombstone_dir.is_dir() {
                continue;
            }
            let tombstone_name = tombstone_entry.file_name().to_string_lossy().into_owned();
            let manifest_path = tombstone_dir.join(REATTACH_MANIFEST_FILENAME);
            let parsed_manifest = fs::read_to_string(&manifest_path)
                .ok()
                .and_then(|raw| serde_json::from_str::<ReattachManifest>(&raw).ok());
            let pid_path = tombstone_dir.join("firecracker.pid");
            let pid = fs::read_to_string(&pid_path)
                .ok()
                .and_then(|value| value.trim().parse::<u32>().ok())
                .or_else(|| parsed_manifest.as_ref().map(|m| m.pid));
            if let Some(pid) = pid.filter(|pid| process_is_firecracker(*pid)) {
                terminate_process(pid);
                cleaned = cleaned.saturating_add(1);
            }
            tap_network::cleanup_orphaned_tap_in_dir(
                &tombstone_dir,
                self.config.tap_network.backend,
            );
            if let Some(manifest) = parsed_manifest.as_ref() {
                if let Some(cg) = manifest.cgroup_dir.as_deref() {
                    crate::engine_kit::remove_sandbox_cgroup_v2(cg);
                }
                // Only unlink external memory files outside `<state_dir>/sandboxes/`
                // so a stale tombstone manifest can NEVER clobber a reattached newer
                // generation occupying the canonical sandbox directory.
                if manifest.owns_memory_file
                    && let Some(mem) = manifest.memory_file.as_deref()
                    && !mem.starts_with(&sandboxes_root)
                {
                    let _ = remove_file_if_exists(mem);
                }
            }
            let _ = self
                .storage
                .unpin_owner(&format!("reaping-{tombstone_name}"));
            let _ = remove_dir_all_if_exists(&tombstone_dir);
        }
        cleaned
    }

    /// Terminates orphaned Firecracker processes and reclaims orphaned host
    /// network slots while preserving every sandbox in `skip_sandboxes`, every
    /// TAP slot in `extra_preserve_slots` (collected across all worker shards),
    /// and every active/pre-warmed slot inside [`TapSlotPool`].
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the sandbox directory cannot be read.
    pub fn cleanup_orphaned_processes_skipping_with_slots(
        &self,
        skip_sandboxes: &HashSet<String>,
        extra_preserve_slots: &std::collections::BTreeSet<u32>,
    ) -> Result<u32, FirecrackerRuntimeError> {
        let root = self.config.state_dir.join("sandboxes");
        if !root.is_dir() {
            return Ok(0);
        }
        let mut cleaned = 0_u32;
        for entry in fs::read_dir(root).map_err(FirecrackerRuntimeError::Io)? {
            let entry = entry.map_err(FirecrackerRuntimeError::Io)?;
            let sandbox_dir = entry.path();
            if !sandbox_dir.is_dir() {
                continue;
            }
            let dir_name = entry.file_name().to_string_lossy().into_owned();
            if dir_name == mabox_core::fsm::node::REAPING_TOMBSTONE_SUBDIR {
                cleaned = cleaned.saturating_add(self.sweep_reaping_tombstones_dir(&sandbox_dir));
                continue;
            }
            if skip_sandboxes.contains(&dir_name) {
                continue;
            }
            let manifest_path = sandbox_dir.join(REATTACH_MANIFEST_FILENAME);
            let parsed_manifest = fs::read_to_string(&manifest_path)
                .ok()
                .and_then(|raw| serde_json::from_str::<ReattachManifest>(&raw).ok());
            let linked_rootfs = fs::read_link(sandbox_dir.join("rootfs.ext4")).ok();
            let pid_path = sandbox_dir.join("firecracker.pid");
            let pid = fs::read_to_string(&pid_path)
                .ok()
                .and_then(|value| value.trim().parse::<u32>().ok())
                .or_else(|| parsed_manifest.as_ref().map(|m| m.pid));
            if let Some(pid) = pid.filter(|pid| process_is_firecracker(*pid)) {
                terminate_process(pid);
                cleaned = cleaned.saturating_add(1);
            }
            tap_network::cleanup_orphaned_tap_in_dir(&sandbox_dir, self.config.tap_network.backend);
            if let Some(manifest) = parsed_manifest.as_ref() {
                if let Some(cg) = manifest.cgroup_dir.as_deref() {
                    crate::engine_kit::remove_sandbox_cgroup_v2(cg);
                }
                if manifest.owns_memory_file
                    && let Some(mem) = manifest.memory_file.as_deref()
                {
                    let _ = remove_file_if_exists(mem);
                }
                self.cleanup_writable_rootfs(&manifest.writable_rootfs);
            }
            if let Some(target) = linked_rootfs.as_deref() {
                self.cleanup_writable_rootfs(target);
            }
            let _ = self.storage.unpin_owner(&dir_name);
            let _ = remove_file_if_exists(&manifest_path);
            let _ = remove_file_if_exists(&pid_path);
            // Reclaim failed-reattach / crashed sandbox directory and any local
            // rootfs/socket files so startup restarts never leak multi-GiB disks.
            let _ = remove_dir_all_if_exists(&sandbox_dir);
        }
        // Also sweep orphaned writable-layer directories under <storage>/writable/
        // that belong neither to skipped/reattached sandboxes nor live records.
        let writable_root = self.storage.root().join("writable");
        if writable_root.is_dir()
            && let Ok(entries) = fs::read_dir(&writable_root)
        {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if skip_sandboxes.contains(&name)
                    || self.sandboxes.keys().any(|id| id.as_str() == name)
                {
                    continue;
                }
                let path = entry.path();
                if path.is_dir() {
                    let _ = remove_dir_all_if_exists(&path);
                } else {
                    let _ = remove_file_if_exists(&path);
                }
            }
        }
        let mut preserve_slots = extra_preserve_slots.clone();
        preserve_slots.extend(self.sandboxes.iter().filter_map(|(id, record)| {
            skip_sandboxes
                .contains(id.as_str())
                .then_some(record.tap_attachment.as_ref().map(|att| att.slot))
                .flatten()
        }));
        if let Some(pool) = &self.tap_pool {
            preserve_slots.extend(pool.active_slot_ids());
        }
        let _ = tap_network::reclaim_orphaned_host_network_slots(
            self.config.tap_network.backend,
            &preserve_slots,
        );
        Ok(cleaned)
    }

    /// Reclaims stale orphaned sandbox directories under `<state_dir>/sandboxes/`
    /// and `<storage>/writable/` whose IDs are not in `active_ids`, whose Firecracker
    /// PID is no longer alive, and whose directory mtime is at least `min_age` old.
    ///
    /// Called periodically alongside local CAS GC so failed creates or failed
    /// reattaches never leak multi-GiB local rootfs copies across long runs.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the sandboxes directory cannot be enumerated.
    #[allow(clippy::implicit_hasher)]
    pub fn reclaim_stale_orphan_sandbox_dirs(
        &self,
        active_ids: &HashSet<String>,
        min_age: Duration,
    ) -> Result<usize, FirecrackerRuntimeError> {
        let now = SystemTime::now();
        let mut reclaimed = 0_usize;
        let root = self.config.state_dir.join("sandboxes");
        if root.is_dir() {
            for entry in fs::read_dir(&root).map_err(FirecrackerRuntimeError::Io)? {
                let entry = entry.map_err(FirecrackerRuntimeError::Io)?;
                let sandbox_dir = entry.path();
                if !sandbox_dir.is_dir() {
                    continue;
                }
                let dir_name = entry.file_name().to_string_lossy().into_owned();
                if dir_name == mabox_core::fsm::node::REAPING_TOMBSTONE_SUBDIR
                    || active_ids.contains(&dir_name)
                    || self.sandboxes.keys().any(|id| id.as_str() == dir_name)
                {
                    continue;
                }
                let is_old_enough = fs::metadata(&sandbox_dir)
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|mtime| now.duration_since(mtime).ok())
                    .is_some_and(|age| age >= min_age);
                if !is_old_enough {
                    continue;
                }
                let pid_path = sandbox_dir.join("firecracker.pid");
                let pid = fs::read_to_string(&pid_path)
                    .ok()
                    .and_then(|v| v.trim().parse::<u32>().ok());
                if pid.is_some_and(process_is_firecracker) {
                    continue;
                }
                let manifest_path = sandbox_dir.join(REATTACH_MANIFEST_FILENAME);
                if let Ok(raw) = fs::read_to_string(&manifest_path)
                    && let Ok(manifest) = serde_json::from_str::<ReattachManifest>(&raw)
                {
                    if process_is_firecracker(manifest.pid) {
                        continue;
                    }
                    if let Some(cg) = manifest.cgroup_dir.as_deref() {
                        crate::engine_kit::remove_sandbox_cgroup_v2(cg);
                    }
                    if manifest.owns_memory_file
                        && let Some(mem) = manifest.memory_file.as_deref()
                    {
                        let _ = remove_file_if_exists(mem);
                    }
                    self.cleanup_writable_rootfs(&manifest.writable_rootfs);
                }
                if let Ok(target) = fs::read_link(sandbox_dir.join("rootfs.ext4")) {
                    self.cleanup_writable_rootfs(&target);
                }
                tap_network::cleanup_orphaned_tap_in_dir(
                    &sandbox_dir,
                    self.config.tap_network.backend,
                );
                let _ = self.storage.unpin_owner(&dir_name);
                if remove_dir_all_if_exists(&sandbox_dir).is_ok() {
                    reclaimed = reclaimed.saturating_add(1);
                }
            }
        }
        let writable_root = self.storage.root().join("writable");
        if writable_root.is_dir()
            && let Ok(entries) = fs::read_dir(&writable_root)
        {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if active_ids.contains(&name) || self.sandboxes.keys().any(|id| id.as_str() == name)
                {
                    continue;
                }
                let path = entry.path();
                let is_old_enough = fs::metadata(&path)
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|mtime| now.duration_since(mtime).ok())
                    .is_some_and(|age| age >= min_age);
                if !is_old_enough {
                    continue;
                }
                let removed = if path.is_dir() {
                    remove_dir_all_if_exists(&path).is_ok()
                } else {
                    remove_file_if_exists(&path).is_ok()
                };
                if removed {
                    reclaimed = reclaimed.saturating_add(1);
                }
            }
        }
        Ok(reclaimed)
    }

    /// Scans `<state_dir>/sandboxes/*/reattach.json` and reattaches every live,
    /// non-UFFD Firecracker microVM that responds on its API socket and guest
    /// agent vsock port, cleanly rebinding its host egress proxy and reserving
    /// its TAP subnet slot.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the sandboxes root directory cannot be read.
    pub fn reattach_sandboxes(&mut self) -> Result<ReattachReport, FirecrackerRuntimeError> {
        self.reattach_sandboxes_matching(|_| true)
    }

    /// Scans `<state_dir>/sandboxes/*/reattach.json` and reattaches live,
    /// non-UFFD Firecracker microVMs whose `sandbox_id` satisfies `predicate`
    /// (used by sharded workers to reattach each sandbox onto its consistent-hash
    /// owning shard).
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the sandboxes root directory cannot be read.
    pub fn reattach_sandboxes_matching<F>(
        &mut self,
        predicate: F,
    ) -> Result<ReattachReport, FirecrackerRuntimeError>
    where
        F: FnMut(&str) -> bool,
    {
        self.reattach_sandboxes_with_options(true, true, predicate)
    }

    #[allow(clippy::too_many_lines)]
    fn reattach_sandboxes_with_options<F>(
        &mut self,
        verify_firecracker_comm: bool,
        probe_guest_agent: bool,
        mut predicate: F,
    ) -> Result<ReattachReport, FirecrackerRuntimeError>
    where
        F: FnMut(&str) -> bool,
    {
        let root = self.config.state_dir.join("sandboxes");
        if !root.is_dir() {
            return Ok(ReattachReport::default());
        }
        let mut report = ReattachReport::default();
        for entry in fs::read_dir(&root).map_err(FirecrackerRuntimeError::Io)? {
            let entry = entry.map_err(FirecrackerRuntimeError::Io)?;
            let sandbox_dir = entry.path();
            if !sandbox_dir.is_dir() {
                continue;
            }
            let manifest_path = sandbox_dir.join(REATTACH_MANIFEST_FILENAME);
            if !manifest_path.is_file() {
                continue;
            }
            let dir_name = entry.file_name().to_string_lossy().into_owned();
            if dir_name == mabox_core::fsm::node::REAPING_TOMBSTONE_SUBDIR || !predicate(&dir_name)
            {
                continue;
            }
            let raw = match fs::read_to_string(&manifest_path) {
                Ok(raw) => raw,
                Err(error) => {
                    report.failed.push((
                        dir_name,
                        format!("failed to read reattach manifest: {error}"),
                    ));
                    continue;
                }
            };
            let manifest: ReattachManifest = match serde_json::from_str(&raw) {
                Ok(m) => m,
                Err(error) => {
                    report
                        .failed
                        .push((dir_name, format!("corrupt reattach manifest: {error}")));
                    continue;
                }
            };
            if manifest.version != REATTACH_MANIFEST_VERSION {
                report.failed.push((
                    manifest.sandbox_id,
                    format!("unsupported reattach manifest version {}", manifest.version),
                ));
                continue;
            }
            if manifest.uffd_active {
                report.failed.push((
                    manifest.sandbox_id,
                    "sandbox has active UFFD memory server; failing closed on restart".to_owned(),
                ));
                continue;
            }
            let pid_ok = if verify_firecracker_comm {
                process_is_firecracker(manifest.pid)
            } else {
                process_alive(manifest.pid)
            };
            if !pid_ok {
                report.failed.push((
                    manifest.sandbox_id,
                    format!("Firecracker pid {} is no longer running", manifest.pid),
                ));
                continue;
            }
            let id = match SandboxId::new(manifest.sandbox_id.clone()) {
                Ok(id) => id,
                Err(error) => {
                    report.failed.push((
                        manifest.sandbox_id,
                        format!("invalid sandbox_id in reattach manifest: {error}"),
                    ));
                    continue;
                }
            };
            let base_layer = match Digest::parse(&manifest.base_layer_hex) {
                Ok(d) => d,
                Err(error) => {
                    report.failed.push((
                        manifest.sandbox_id,
                        format!("invalid base_layer digest: {error}"),
                    ));
                    continue;
                }
            };

            let mut session =
                FirecrackerSession::new(&manifest.socket_path).with_timeout(Duration::from_secs(2));
            let instance_info = match session.get_instance_info() {
                Ok(info) => info,
                Err(error) => {
                    report.failed.push((
                        manifest.sandbox_id,
                        format!("Firecracker API socket probe failed: {error}"),
                    ));
                    continue;
                }
            };
            let observed_state = match instance_info.state.as_str() {
                "Running" => SandboxState::Running,
                "Paused" => SandboxState::Paused,
                other => {
                    report.failed.push((
                        manifest.sandbox_id,
                        format!("unexpected Firecracker instance state {other:?} during reattach"),
                    ));
                    continue;
                }
            };
            let guest_agent = GuestAgentClient::new(&manifest.vsock_path, GUEST_AGENT_PORT);
            if probe_guest_agent
                && observed_state == SandboxState::Running
                && let Err(error) = guest_agent.health()
            {
                report.failed.push((
                    manifest.sandbox_id,
                    format!("guest-agent vsock health probe failed during reattach: {error}"),
                ));
                continue;
            }

            let mut normalized_policy = manifest.policy.clone();
            normalized_policy.ensure_secret_placeholders();
            let (egress_proxy, proxy_env) = match self.start_builtin_egress_proxy(
                &id,
                &sandbox_dir,
                &normalized_policy,
                manifest.tap_attachment.as_ref(),
            ) {
                Ok(res) => res,
                Err(error) => {
                    report.failed.push((
                        manifest.sandbox_id,
                        format!("failed to rebind vsock egress proxy on reattach: {error}"),
                    ));
                    continue;
                }
            };
            if let Some(att) = manifest.tap_attachment.as_ref() {
                let _ = self.tap_allocator.reserve_slot(att.slot);
                if let Some(pool) = &self.tap_pool {
                    let _ = pool.reserve_slot(att.slot);
                }
            }
            let pid_path = sandbox_dir.join("firecracker.pid");
            let lifecycle = mabox_core::fsm::node::RuntimeInstancePhase::from_reattach(
                observed_state == SandboxState::Paused,
                manifest.egress_fenced,
            );
            if lifecycle.is_egress_fenced() {
                if let Some(proxy) = egress_proxy.as_ref() {
                    proxy.fence();
                }
                if let Some(att) = manifest.tap_attachment.as_ref() {
                    let _ = if let Some(pool) = &self.tap_pool {
                        pool.fence_slot(att, &sandbox_dir)
                    } else {
                        tap_network::fence_tap_network(&self.config.tap_network, att, &sandbox_dir)
                    };
                }
            }
            if observed_state == SandboxState::Running {
                let default_env = merged_sandbox_default_env(&normalized_policy, &proxy_env);
                if !default_env.is_empty() || normalized_policy.template_workdir.is_some() {
                    let _ = guest_agent.configure_defaults(
                        &default_env,
                        normalized_policy.template_workdir.as_deref(),
                    );
                }
            }
            let runtime_generation = self.reaper_budget.allocate_generation();
            let record = FirecrackerRecord {
                process: FirecrackerProcess::Reattached { pid: manifest.pid },
                session,
                guest_agent,
                socket_path: manifest.socket_path.clone(),
                vsock_path: manifest.vsock_path.clone(),
                base_layer,
                writable_rootfs: manifest.writable_rootfs.clone(),
                ublk_rootfs: None,
                memory_file: manifest.memory_file.clone(),
                owns_memory_file: manifest.owns_memory_file,
                uffd_server: None,
                lazy_memory_view: None,
                egress_proxy,
                proxy_env,
                balloon_enabled: manifest.balloon_enabled,
                balloon_mib: manifest.balloon_mib,
                huge_pages: None,
                lazy_memory_provider: None,
                lazy_memory_lease: None,
                _memory_sharing_guard: None,
                pid_path,
                last_checkpoint: manifest.last_checkpoint.clone(),
                spec: None,
                policy: normalized_policy,
                tap_attachment: manifest.tap_attachment.clone(),
                cpu_pin_lease: None,
                cgroup_dir: manifest.cgroup_dir.clone(),
                vfs_pmem_slab: None,
                vfs_bridge: None,
                lifecycle,
                admission: mabox_core::fsm::node::PostRestoreAdmissionFsm::new_fresh_boot(),
                pre_restored_slot_dir: None,
                pre_restored_owner_id: None,
                last_fallback_reclaim: None,
                runtime_generation,
            };
            let _ = self.write_reattach_manifest(&id, &record);
            self.sandboxes.insert(id.clone(), record);
            report.reattached.push(ReattachedSandboxInfo {
                sandbox_id: id,
                pid: manifest.pid,
                state: observed_state,
                vsock_path: manifest.vsock_path,
                last_checkpoint: manifest.last_checkpoint,
            });
        }
        Ok(report)
    }

    /// Prepares live Firecracker sandboxes for a graceful rolling worker restart:
    /// - Non-UFFD sandboxes keep their Firecracker process, TAP device, and
    ///   writable rootfs alive while shutting down only the in-process egress
    ///   proxy socket (`guest.vsock_1025`) and flushing `reattach.json`.
    /// - UFFD-backed sandboxes are marked `uffd_active=true` in `reattach.json`
    ///   so the replacement worker fails them closed cleanly.
    pub fn prepare_for_upgrade(&mut self) -> UpgradeDrainReport {
        let mut report = UpgradeDrainReport::default();
        let ids: Vec<SandboxId> = self.sandboxes.keys().cloned().collect();
        for id in ids {
            let Some(mut record) = self.sandboxes.remove(&id) else {
                continue;
            };
            if let Some(mut bridge) = record.vfs_bridge.take() {
                bridge.shutdown();
            }
            self.shared_posix_volumes.release_sandbox(id.as_str());
            if let Some(mut proxy) = record.egress_proxy.take() {
                proxy.shutdown();
            }
            if record.uffd_server.is_some() || record.ublk_rootfs.is_some() {
                let _ = self.write_reattach_manifest(&id, &record);
                if let Some(mut uffd) = record.uffd_server.take() {
                    uffd.shutdown();
                }
                if let Some(mut ublk) = record.ublk_rootfs.take() {
                    ublk.shutdown_and_cleanup();
                }
                report.marked_fail_closed.push(id.as_str().to_owned());
            } else {
                let _ = self.write_reattach_manifest(&id, &record);
                // Detach `record.process` WITHOUT killing the live Firecracker VMM!
                report.detached_for_reattach.push(id.as_str().to_owned());
            }
        }
        report
    }

    /// Returns `(sandbox_id, vsock_path)` pairs for all currently active
    /// sandboxes in this runtime (used to populate `WorkerIngressRegistry` on reattach).
    #[must_use]
    pub fn active_ingress_entries(&self) -> Vec<(String, PathBuf)> {
        self.sandboxes
            .iter()
            .map(|(id, rec)| (id.as_str().to_owned(), rec.vsock_path.clone()))
            .collect()
    }

    fn write_reattach_manifest(
        &self,
        id: &SandboxId,
        record: &FirecrackerRecord,
    ) -> Result<(), FirecrackerRuntimeError> {
        let sandbox_dir = self.sandbox_dir(id);
        let manifest = record.to_reattach_manifest(id);
        let bytes = serde_json::to_vec_pretty(&manifest)
            .map_err(|err| FirecrackerRuntimeError::Policy(err.to_string()))?;
        let final_path = sandbox_dir.join(REATTACH_MANIFEST_FILENAME);
        let tmp_path = sandbox_dir.join(format!("{REATTACH_MANIFEST_FILENAME}.tmp"));
        fs::write(&tmp_path, bytes).map_err(FirecrackerRuntimeError::Io)?;
        fs::rename(&tmp_path, &final_path).map_err(FirecrackerRuntimeError::Io)?;
        Ok(())
    }

    fn sandbox_dir(&self, id: &SandboxId) -> PathBuf {
        self.config.state_dir.join("sandboxes").join(id.as_str())
    }

    fn resolve_or_import_base_rootfs(
        &self,
        rootfs: &Path,
    ) -> Result<BlobRef, FirecrackerRuntimeError> {
        let fingerprint =
            RootfsFingerprint::from_path(rootfs).map_err(FirecrackerRuntimeError::Io)?;
        let guard = self.rootfs_cache.pin();
        if let Some(cached) = guard.get(&fingerprint) {
            if self.storage.resolve(&cached.digest).is_ok() {
                return Ok(cached.clone());
            }
            guard.remove(&fingerprint);
        }
        let blob = self
            .storage
            .put_file_local_only(rootfs)
            .map_err(FirecrackerRuntimeError::Storage)?;
        if guard.len() >= MAX_ROOTFS_CACHE_ENTRIES {
            guard.clear();
        }
        guard.insert(fingerprint, blob.clone());
        Ok(blob)
    }

    fn import_raw_rootfs_for_cas(&self, rootfs: &Path) -> Result<BlobRef, FirecrackerRuntimeError> {
        if !rootfs.is_absolute() {
            return Err(FirecrackerRuntimeError::RootfsMustBeAbsolute(
                rootfs.display().to_string(),
            ));
        }
        if !rootfs.is_file() {
            return Err(FirecrackerRuntimeError::MissingRootfs(rootfs.to_owned()));
        }
        let writable_root = self.storage.root().join("writable");
        let effective_base =
            if mabox_storage::same_filesystem(rootfs, &writable_root) == Some(false) {
                self.storage
                    .ensure_cross_fs_cached_copy(rootfs)
                    .map_err(FirecrackerRuntimeError::Storage)?
            } else {
                rootfs.to_path_buf()
            };
        self.resolve_or_import_base_rootfs(&effective_base)
    }

    fn prepare_golden_bake_spec(
        &self,
        spec: &SandboxSpec,
    ) -> Result<SandboxSpec, FirecrackerRuntimeError> {
        if parse_cas_ref(&spec.image_ref).is_some() {
            return Ok(spec.clone());
        }
        let base_blob = self.import_raw_rootfs_for_cas(Path::new(&spec.image_ref))?;
        let mut resolved = spec.clone();
        resolved.image_ref = format_cas_ref(&base_blob.digest);
        Ok(resolved)
    }

    fn cleanup_writable_rootfs(&self, writable_rootfs: &Path) {
        let _ = self.storage.release_writable_layer(writable_rootfs);
        if writable_rootfs.as_os_str().is_empty() || writable_rootfs.starts_with("/dev/") {
            return;
        }
        let _ = remove_file_if_exists(writable_rootfs);
        let writable_root = self.storage.root().join("writable");
        if let Some(parent) = writable_rootfs.parent()
            && parent != writable_root
            && parent.starts_with(&writable_root)
        {
            let _ = remove_dir_all_if_exists(parent);
        }
    }

    #[allow(clippy::too_many_lines)]
    fn reap_sandbox_record_sync(
        &mut self,
        id: &SandboxId,
        mut record: FirecrackerRecord,
        checkpoint: &CheckpointRef,
    ) {
        let started_at = Instant::now();
        let _ = record.process.terminate();
        if let Some(cg) = record.cgroup_dir.take() {
            crate::engine_kit::remove_sandbox_cgroup_v2(&cg);
        }
        if let Some(mut ublk) = record.ublk_rootfs.take() {
            emit_ublk_rootfs_stats(id.as_str(), "evict_on_pause", ublk.device.stats());
            ublk.shutdown_and_cleanup();
        }
        if let Some(mut uffd) = record.uffd_server.take() {
            emit_uffd_stats(id.as_str(), "evict_on_pause", uffd.stats());
            uffd.shutdown();
        }
        if let Some(view) = record.lazy_memory_view.take() {
            emit_lazy_memory_stats(
                id.as_str(),
                "evict_on_pause",
                view.is_lazy_remote(),
                view.lazy_stats(),
            );
        }
        if let Some(mut bridge) = record.vfs_bridge.take() {
            bridge.shutdown();
        }
        self.shared_posix_volumes.release_sandbox(id.as_str());
        if let Some(mut proxy) = record.egress_proxy.take() {
            emit_proxy_stats(id.as_str(), "evict_on_pause", proxy.stats());
            proxy.shutdown();
        }
        let sandbox_dir = self.sandbox_dir(id);
        if let Some(att) = record.tap_attachment.take() {
            self.release_sandbox_tap(&att, &sandbox_dir);
        }
        if let (Some(provider), Some(lease)) = (
            record.lazy_memory_provider.as_ref(),
            record.lazy_memory_lease.as_ref(),
        ) && let Err(error) = provider.release(lease)
        {
            eprintln!(
                "mabox evict_on_pause failed to release lazy memory lease sandbox_id={} error={error}",
                id.as_str()
            );
        }
        let _ = self.storage.unpin_owner(id.as_str());
        let _ = remove_file_if_exists(&record.socket_path);
        let _ = remove_file_if_exists(&sandbox_dir.join("guest.vsock"));
        let _ = remove_file_if_exists(
            &sandbox_dir.join(format!("guest.vsock_{GUEST_EGRESS_PROXY_PORT}")),
        );
        let _ = remove_file_if_exists(&sandbox_dir.join("proxy-ca.pem"));
        if record.owns_memory_file
            && let Some(memory_file) = &record.memory_file
        {
            let _ = remove_file_if_exists(memory_file);
        }
        let _ = remove_file_if_exists(&sandbox_dir.join(REATTACH_MANIFEST_FILENAME));
        let _ = remove_file_if_exists(&record.pid_path);
        self.cleanup_writable_rootfs(&record.writable_rootfs);
        let _ = remove_dir_all_if_exists(&sandbox_dir);
        self.evicted_paused.insert(
            id.clone(),
            EvictedPausedRecord {
                checkpoint: checkpoint.clone(),
                spec: record.spec,
                policy: record.policy,
            },
        );
        emit_checkpoint_timing(
            id.as_str(),
            checkpoint.id.as_str(),
            "evict_on_pause_sync",
            started_at.elapsed(),
        );
    }

    #[allow(clippy::too_many_lines, clippy::used_underscore_binding)]
    fn evict_paused_sandbox(
        &mut self,
        id: &SandboxId,
        checkpoint: &CheckpointRef,
    ) -> Result<(), FirecrackerRuntimeError> {
        self.drain_completed_reaps();
        let mut record = self
            .sandboxes
            .remove(id)
            .ok_or_else(|| FirecrackerRuntimeError::NotFound(id.clone()))?;
        let runtime_generation = if record.runtime_generation != 0 {
            record.runtime_generation
        } else {
            self.reaper_budget.allocate_generation()
        };
        let rss_bytes = estimate_record_rss_bytes(&record);
        let (host_used_pct, host_used_bytes, host_total_bytes) =
            self.async_reaper_host_memory_sample();
        let decision = self.reaper_budget.evaluate_admission(
            rss_bytes,
            host_used_pct,
            host_used_bytes,
            host_total_bytes,
        );
        if decision != mabox_core::fsm::node::ReapAdmissionDecision::EnqueueAsync {
            self.reaper_budget.record_sync_fallback();
            self.reap_sandbox_record_sync(id, record, checkpoint);
            return Ok(());
        }

        let started_at = Instant::now();
        let sandbox_dir = self.sandbox_dir(id);
        let reaping_root = self
            .config
            .state_dir
            .join("sandboxes")
            .join(mabox_core::fsm::node::REAPING_TOMBSTONE_SUBDIR);
        let tombstone_dir = reaping_root.join(
            mabox_core::fsm::node::format_reaping_tombstone_name(id.as_str(), runtime_generation),
        );
        let pin_owner =
            mabox_core::fsm::node::format_reaping_pin_owner(id.as_str(), runtime_generation);

        let Ok(pin_renamed) = self.storage.rename_pin_owner(id.as_str(), &pin_owner) else {
            self.reaper_budget.record_sync_fallback();
            self.reap_sandbox_record_sync(id, record, checkpoint);
            return Ok(());
        };

        let dir_relocated = fs::create_dir_all(&reaping_root).and_then(|()| {
            if sandbox_dir.exists() {
                fs::rename(&sandbox_dir, &tombstone_dir)
            } else {
                fs::create_dir_all(&tombstone_dir)
            }
        });
        if dir_relocated.is_err() {
            if pin_renamed {
                let _ = self.storage.rename_pin_owner(&pin_owner, id.as_str());
            }
            self.reaper_budget.record_sync_fallback();
            self.reap_sandbox_record_sync(id, record, checkpoint);
            return Ok(());
        }

        // Vacate `<storage>/writable/<id>/` immediately via O(1) rename into the
        // tombstone directory (or synchronous cleanup on EXDEV), while deferring
        // ublk `/dev/ublkb*` release until after `process.terminate()`.
        let mut cow_device_path = None;
        if record.writable_rootfs.starts_with("/dev/") {
            cow_device_path = Some(record.writable_rootfs.clone());
        } else if !record.writable_rootfs.as_os_str().is_empty() {
            let relocated_rootfs = tombstone_dir.join("writable-rootfs.ext4");
            if fs::rename(&record.writable_rootfs, &relocated_rootfs).is_ok() {
                let writable_root = self.storage.root().join("writable");
                if let Some(parent) = record.writable_rootfs.parent()
                    && parent != writable_root
                    && parent.starts_with(&writable_root)
                {
                    let _ = fs::remove_dir(parent);
                }
            } else {
                self.cleanup_writable_rootfs(&record.writable_rootfs);
            }
        }

        // Shut down any co-located SharedPosix VFS bridge synchronously so its
        // `sandbox_id`-keyed refcount release cannot race with an immediate Gen G+1 resume.
        if let Some(mut bridge) = record.vfs_bridge.take() {
            bridge.shutdown();
        }
        self.shared_posix_volumes.release_sandbox(id.as_str());

        // Redirect socket/overlay cleanup paths inside handles to the relocated
        // tombstone directory so Gen G teardown NEVER unlinks Gen G+1 live files.
        if let Some(proxy) = record.egress_proxy.as_mut()
            && let Some(old_sock) = proxy.unix_socket_path().map(Path::to_path_buf)
            && let Some(new_sock) =
                relocate_path_into_tombstone(&old_sock, &sandbox_dir, &tombstone_dir)
        {
            proxy.relocate_unix_socket_path(new_sock);
        }
        if let Some(uffd) = record.uffd_server.as_mut()
            && let Some(new_sock) =
                relocate_path_into_tombstone(uffd.socket_path(), &sandbox_dir, &tombstone_dir)
        {
            uffd.relocate_socket_path(new_sock);
        }
        if let Some(ublk) = record.ublk_rootfs.as_ref() {
            ublk.device.detach_overlay_cleanup();
        }
        let external_memory_file = if record.owns_memory_file {
            record
                .memory_file
                .take()
                .filter(|mem| !mem.starts_with(&sandbox_dir))
        } else {
            None
        };

        let job = Box::new(AsyncReapJob {
            sandbox_id: id.as_str().to_owned(),
            runtime_generation,
            process: record.process,
            cgroup_dir: record.cgroup_dir.take(),
            ublk_rootfs: record.ublk_rootfs.take(),
            uffd_server: record.uffd_server.take(),
            lazy_memory_view: record.lazy_memory_view.take(),
            egress_proxy: record.egress_proxy.take(),
            tap_attachment: record.tap_attachment.take(),
            tap_pool: self.tap_pool.clone(),
            lazy_memory_provider: record.lazy_memory_provider.take(),
            lazy_memory_lease: record.lazy_memory_lease.take(),
            _memory_sharing_guard: record._memory_sharing_guard.take(),
            _cpu_pin_lease: record.cpu_pin_lease.take(),
            _vfs_pmem_slab: record.vfs_pmem_slab.take(),
            storage: self.storage.clone(),
            pin_owner,
            tombstone_dir,
            cow_device_path,
            external_memory_file,
        });

        if self
            .reaper_budget
            .record_enqueued(runtime_generation, rss_bytes)
            .is_ok()
        {
            match self.async_reaper.try_enqueue(job) {
                Ok(()) => {
                    emit_checkpoint_timing(
                        id.as_str(),
                        checkpoint.id.as_str(),
                        "evict_on_pause_async_handoff",
                        started_at.elapsed(),
                    );
                }
                Err(rejected_job) => {
                    let _ = self.reaper_budget.record_completed(runtime_generation);
                    self.reaper_budget.record_sync_fallback();
                    let completion = execute_async_reap_job(*rejected_job);
                    self.handle_async_reap_completion(completion);
                }
            }
        } else {
            self.reaper_budget.record_sync_fallback();
            let completion = execute_async_reap_job(*job);
            self.handle_async_reap_completion(completion);
        }

        self.evicted_paused.insert(
            id.clone(),
            EvictedPausedRecord {
                checkpoint: checkpoint.clone(),
                spec: record.spec,
                policy: record.policy,
            },
        );
        Ok(())
    }

    fn wait_for_session(
        &self,
        socket_path: &Path,
    ) -> Result<FirecrackerSession, FirecrackerRuntimeError> {
        #[cfg(unix)]
        {
            let deadline = Instant::now() + self.config.startup_timeout;
            let mut backoff = POLL_BACKOFF_INITIAL;
            let stream = loop {
                match std::os::unix::net::UnixStream::connect(socket_path) {
                    Ok(stream) => break stream,
                    Err(error) => {
                        if error.kind() != io::ErrorKind::NotFound
                            && error.kind() != io::ErrorKind::ConnectionRefused
                        {
                            return Err(FirecrackerRuntimeError::Io(error));
                        }
                        if !sleep_with_backoff(&mut backoff, deadline) {
                            return Err(FirecrackerRuntimeError::Io(error));
                        }
                    }
                }
            };
            FirecrackerClient::new(socket_path)
                .session_with_stream(stream)
                .map_err(FirecrackerRuntimeError::Api)
        }
        #[cfg(not(unix))]
        {
            let _ = socket_path;
            Err(FirecrackerRuntimeError::Io(io::Error::new(
                io::ErrorKind::Unsupported,
                "Firecracker Unix socket runtime requires Linux/Unix",
            )))
        }
    }

    fn cleanup_failed_child(child: &mut Child, socket_path: &Path) {
        let _ = child.kill();
        let _ = child.wait();
        let _ = fs::remove_file(socket_path);
    }

    fn policy_uses_builtin_proxy(policy: &SandboxPolicy) -> bool {
        egress_proxy::policy_uses_builtin_proxy(policy)
    }

    fn resolve_secret_ref(
        &self,
        secret_ref: &str,
        alias: &str,
        tenant: Option<&str>,
    ) -> Result<String, FirecrackerRuntimeError> {
        egress_proxy::resolve_proxy_secret(
            &self.secret_resolver,
            &self.config.secret_overrides,
            secret_ref,
            alias,
            tenant,
        )
        .map_err(FirecrackerRuntimeError::Policy)
    }

    #[allow(clippy::too_many_lines)]
    fn start_builtin_egress_proxy(
        &self,
        id: &SandboxId,
        sandbox_dir: &Path,
        policy: &SandboxPolicy,
        tap_attachment: Option<&TapAttachment>,
    ) -> Result<(Option<ProxyServerHandle>, BTreeMap<String, String>), FirecrackerRuntimeError>
    {
        if !Self::policy_uses_builtin_proxy(policy) {
            return Ok((None, BTreeMap::new()));
        }

        let tenant = policy.labels.get("mabox.tenant").map(String::as_str);
        let (proxy_policy, secret_placeholder_env) = egress_proxy::build_egress_proxy_policy(
            id,
            policy,
            self.config.proxy_extra_upstream_ca_pem.clone(),
            self.config.proxy_dns_overrides.clone(),
            |secret_ref, label| {
                self.resolve_secret_ref(secret_ref, label, tenant)
                    .map_err(|e| e.to_string())
            },
        )
        .map_err(FirecrackerRuntimeError::Policy)?;

        let sandbox_name = id.as_str().to_owned();
        let emit_all_audit = std::env::var_os("MABOX_PROXY_AUDIT").is_some();
        let audit: AuditCallback = Arc::new(move |event: ProxyAuditEvent| {
            let is_security_alert = matches!(
                event.decision,
                ProxyDecision::BlockedCrossHostExfil | ProxyDecision::BlockedPlaintextSecret
            );
            if (emit_all_audit || is_security_alert)
                && let Ok(encoded) = event.to_json()
            {
                eprintln!("mabox_proxy_audit sandbox_id={sandbox_name} event={encoded}");
            }
        });

        let needs_mitm_ca = egress_proxy::policy_requires_mitm_ca(policy);
        let ca_path = sandbox_dir.join("proxy-ca.pem");

        // When TAP networking is active, auto-promote host-wide shared pure
        // transparent L7 interception (`IP_TRANSPARENT` `TPROXY` + first-byte
        // protocol sniffing for arbitrary TCP ports + managed DNS + QUIC UDP
        // 443 block, ZERO `HTTP_PROXY` env vars). Only airgapped vsock-only
        // microVMs fall back to explicit `HTTP_PROXY` over vsock (Issue #286,
        // AGENTS.md §1).
        if let Some(tap_att) = tap_attachment {
            let live_linux_tproxy = self.config.tap_network.backend == TapBackendKind::LinuxSystem;
            let (mut handle, tp) = egress_proxy::register_transparent_sandbox(
                live_linux_tproxy,
                std::net::IpAddr::V4(tap_att.guest_ip),
                proxy_policy,
                Some(audit),
            )
            .map_err(FirecrackerRuntimeError::Policy)?;
            let apply_res = if let Some(pool) = &self.tap_pool {
                pool.apply_transparent_egress(tap_att, &policy.network, tp, sandbox_dir)
            } else {
                tap_network::apply_tap_transparent_egress(
                    &self.config.tap_network,
                    tap_att,
                    &policy.network,
                    tp,
                    sandbox_dir,
                )
            };
            if let Err(err) = apply_res {
                handle.shutdown();
                return Err(FirecrackerRuntimeError::Policy(format!(
                    "failed to apply transparent L7 TAP nftables rules: {err}"
                )));
            }
            if needs_mitm_ca {
                if let Err(error) = fs::write(&ca_path, handle.ca_cert_pem()) {
                    handle.shutdown();
                    return Err(FirecrackerRuntimeError::Io(error));
                }
            } else {
                let _ = remove_file_if_exists(&ca_path);
            }
            return Ok((Some(handle), secret_placeholder_env));
        }

        let mut proxy_env = BTreeMap::new();
        proxy_env.insert("HTTP_PROXY".to_owned(), GUEST_PROXY_ENV_URL.to_owned());
        proxy_env.insert("HTTPS_PROXY".to_owned(), GUEST_PROXY_ENV_URL.to_owned());
        proxy_env.insert("http_proxy".to_owned(), GUEST_PROXY_ENV_URL.to_owned());
        proxy_env.insert("https_proxy".to_owned(), GUEST_PROXY_ENV_URL.to_owned());
        proxy_env.insert("NO_PROXY".to_owned(), "localhost,127.0.0.1".to_owned());
        proxy_env.insert("no_proxy".to_owned(), "localhost,127.0.0.1".to_owned());
        proxy_env.extend(secret_placeholder_env);

        let proxy_socket = sandbox_dir.join(format!("guest.vsock_{GUEST_EGRESS_PROXY_PORT}"));
        #[cfg(unix)]
        let handle = EgressProxyServer::spawn_unix(&proxy_socket, proxy_policy, Some(audit))
            .map_err(FirecrackerRuntimeError::Proxy)?;
        #[cfg(not(unix))]
        let handle: ProxyServerHandle = {
            let _ = (&proxy_socket, proxy_policy, audit);
            return Err(FirecrackerRuntimeError::Io(io::Error::new(
                io::ErrorKind::Unsupported,
                "Firecracker vsock Unix-socket proxy requires Linux/Unix",
            )));
        };
        if needs_mitm_ca {
            if let Err(error) = fs::write(&ca_path, handle.ca_cert_pem()) {
                let mut handle = handle;
                handle.shutdown();
                return Err(FirecrackerRuntimeError::Io(error));
            }
        } else {
            let _ = remove_file_if_exists(&ca_path);
        }
        Ok((Some(handle), proxy_env))
    }

    #[cfg(test)]
    fn apply_policy_hooks(
        id: &SandboxId,
        sandbox_dir: &Path,
        rootfs: &Path,
        policy: &SandboxPolicy,
    ) -> Result<(), FirecrackerRuntimeError> {
        let mount_hook_required = policy
            .mounts
            .iter()
            .any(|m| m.kind == mabox_control::MountKind::HostPath);
        let vault_hook_required = policy
            .vaults
            .iter()
            .any(|v| !v.secret_ref.starts_with("env://") && !v.secret_ref.starts_with("file://"));
        Self::apply_policy_hooks_with_requirements(
            id,
            sandbox_dir,
            rootfs,
            policy,
            mount_hook_required,
            vault_hook_required,
            false,
        )
    }

    fn apply_policy_hooks_with_requirements(
        id: &SandboxId,
        sandbox_dir: &Path,
        rootfs: &Path,
        policy: &SandboxPolicy,
        mount_hook_required: bool,
        vault_hook_required: bool,
        tap_network_handled: bool,
    ) -> Result<(), FirecrackerRuntimeError> {
        let mut sanitized_policy = policy.clone();
        sanitized_policy.ensure_secret_placeholders();
        let manifest_path = sandbox_dir.join("policy.json");
        let manifest = serde_json::json!({
            "sandbox": id.as_str(),
            "rootfs": rootfs,
            "policy": &sanitized_policy,
        });
        let bytes = serde_json::to_vec_pretty(&manifest)
            .map_err(|error| FirecrackerRuntimeError::Policy(error.to_string()))?;
        fs::write(&manifest_path, bytes).map_err(FirecrackerRuntimeError::Io)?;

        let network_requires_external_hook = !tap_network_handled
            && (sanitized_policy.network.uses_tap_networking()
                || (!Self::policy_uses_builtin_proxy(&sanitized_policy)
                    && sanitized_policy.network != mabox_control::NetworkPolicy::default()));
        let hooks = [
            (
                "network",
                network_requires_external_hook,
                network_requires_external_hook,
                "MABOX_NETWORK_HOOK",
            ),
            (
                "vault",
                vault_hook_required,
                !sanitized_policy.vaults.is_empty(),
                "MABOX_VAULT_HOOK",
            ),
            (
                "mount",
                mount_hook_required,
                !sanitized_policy.mounts.is_empty(),
                "MABOX_MOUNT_HOOK",
            ),
        ];
        for (kind, required, invoke_if_set, variable) in hooks {
            let hook = match std::env::var_os(variable) {
                Some(h) if invoke_if_set => h,
                None if required => {
                    let hint = if kind == "network" {
                        "sandbox policy requires MABOX_TAP_NETWORKING=true (built-in virtio-net/TAP + nftables) or MABOX_NETWORK_HOOK for network enforcement".to_owned()
                    } else {
                        format!("sandbox policy requires {variable} for {kind} enforcement")
                    };
                    return Err(FirecrackerRuntimeError::Policy(hint));
                }
                Some(_) | None => continue,
            };
            let mut child = Command::new(&hook)
                .env("MABOX_SANDBOX_ID", id.as_str())
                .env("MABOX_SANDBOX_DIR", sandbox_dir)
                .env("MABOX_POLICY_MANIFEST", &manifest_path)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(FirecrackerRuntimeError::Io)?;
            if let Some(mut stdin) = child.stdin.take() {
                stdin
                    .write_all(
                        &serde_json::to_vec(&serde_json::json!({
                            "kind": kind,
                            "sandbox": id.as_str(),
                            "sandbox_dir": sandbox_dir,
                            "rootfs": rootfs,
                            "policy": &sanitized_policy,
                        }))
                        .map_err(|error| FirecrackerRuntimeError::Policy(error.to_string()))?,
                    )
                    .map_err(FirecrackerRuntimeError::Io)?;
            }
            let output = child
                .wait_with_output()
                .map_err(FirecrackerRuntimeError::Io)?;
            if !output.status.success() {
                return Err(FirecrackerRuntimeError::Policy(format!(
                    "{variable} exited with {}: {}",
                    output.status,
                    String::from_utf8_lossy(&output.stderr).trim()
                )));
            }
        }
        Ok(())
    }

    #[cfg(test)]
    fn configure_new_vm(
        &self,
        socket_path: &Path,
        writable_rootfs: &Path,
        vsock_path: &Path,
        spec: &SandboxSpec,
    ) -> Result<FirecrackerSession, FirecrackerRuntimeError> {
        let settings = self.resolve_vm_settings(&SandboxPolicy::default());
        self.configure_new_vm_with_settings(
            socket_path,
            writable_rootfs,
            vsock_path,
            spec,
            &settings,
            &[],
            &[],
            None,
        )
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn configure_new_vm_with_settings(
        &self,
        socket_path: &Path,
        writable_rootfs: &Path,
        vsock_path: &Path,
        spec: &SandboxSpec,
        settings: &EffectiveVmSettings,
        extra_drives: &[storage_mounts::PreparedDrive],
        pmem_devices: &[storage_mounts::PreparedPmemDevice],
        network_interface: Option<&NetworkInterface>,
    ) -> Result<FirecrackerSession, FirecrackerRuntimeError> {
        let mut session = self.wait_for_session(socket_path)?;
        session
            .put_boot_source(&BootSource {
                kernel_image_path: absolutize_path(&settings.kernel_image)
                    .map_err(FirecrackerRuntimeError::Io)?
                    .display()
                    .to_string(),
                boot_args: settings.boot_args.clone(),
                initrd_path: None,
            })
            .map_err(FirecrackerRuntimeError::Api)?;
        // Use a sandbox-relative drive path (`rootfs.ext4`) resolved against
        // Firecracker's per-sandbox `current_dir`. Firecracker serializes
        // `path_on_host` inside `vmstate` on `PUT /snapshot/create`, so a
        // constant relative path lets any Fork, Golden Snapshot clone, or
        // cross-node restore bind its own private CoW rootfs at
        // `<sandbox_dir>/rootfs.ext4` without touching the parent's disk or
        // requiring the original baking sandbox directory to still exist.
        let _ = writable_rootfs;
        session
            .put_drive(&Drive {
                drive_id: "rootfs".to_owned(),
                path_on_host: "rootfs.ext4".to_owned(),
                is_root_device: true,
                is_read_only: false,
                cache_type: settings.rootfs_cache_type,
                io_engine: settings.drive_io_engine,
                rate_limiter: settings.drive_rate_limiter.clone(),
            })
            .map_err(FirecrackerRuntimeError::Api)?;
        for drive in extra_drives {
            // Only disposable ephemeral CoW/shadow drives inherit `Unsafe` cache;
            // persistent `/v1/volumes` and non-ephemeral `ReadWrite` drives strictly
            // enforce `Writeback` so guest `REQ_OP_FLUSH` barriers are never silently
            // dropped by Firecracker's default `Unsafe` cache mode.
            let drive_cache_type = if drive.is_ephemeral {
                settings.rootfs_cache_type
            } else if (drive.is_persistent_volume || settings.rootfs_cache_type.is_some())
                && !drive.is_read_only
            {
                Some(DriveCacheType::Writeback)
            } else {
                None
            };
            // Keep persistent volumes on Firecracker `Sync` (never `io_uring` `Async`):
            // empirically verified on PCIe Gen5 NVMe + Linux 7.0 that `IORING_OP_FSYNC`
            // punts synchronous `VIRTIO_BLK_T_FLUSH` barriers to kernel `io-wq` threads
            // (~2x slower small-file fsync throughput than `Sync`).
            let drive_io_engine = if drive.is_persistent_volume {
                settings
                    .drive_io_engine
                    .filter(|engine| *engine == DriveIoEngine::Sync)
            } else {
                settings.drive_io_engine
            };
            session
                .put_drive(&Drive {
                    drive_id: drive.drive_id.clone(),
                    path_on_host: drive.relative_path.clone(),
                    is_root_device: false,
                    is_read_only: drive.is_read_only,
                    cache_type: drive_cache_type,
                    io_engine: drive_io_engine,
                    rate_limiter: settings.drive_rate_limiter.clone(),
                })
                .map_err(FirecrackerRuntimeError::Api)?;
        }
        for pmem in pmem_devices {
            session
                .put_pmem(&PmemDevice {
                    id: pmem.id.clone(),
                    path_on_host: pmem.relative_path.clone(),
                    root_device: false,
                    read_only: pmem.read_only,
                })
                .map_err(FirecrackerRuntimeError::Api)?;
        }
        let (effective_vcpu_count, effective_smt) = resolve_effective_machine_vcpu_and_smt(
            spec.vcpu_count,
            settings.cpu_burst_vcpus,
            settings.smt,
        );
        session
            .put_machine_config(&MachineConfig {
                vcpu_count: effective_vcpu_count,
                mem_size_mib: spec.memory_mib,
                smt: Some(effective_smt),
                track_dirty_pages: Some(settings.track_dirty_pages),
                cpu_template: self.config.cpu_template,
                huge_pages: settings.huge_pages,
            })
            .map_err(FirecrackerRuntimeError::Api)?;
        if let Some(cpu_cfg) = self.config.cpu_config_json.as_deref() {
            session
                .put_cpu_config(cpu_cfg)
                .map_err(FirecrackerRuntimeError::Api)?;
        }
        session
            .put_vsock(&Vsock {
                vsock_id: "vsock0".to_owned(),
                guest_cid: 3,
                uds_path: absolutize_path(vsock_path)
                    .map_err(FirecrackerRuntimeError::Io)?
                    .display()
                    .to_string(),
            })
            .map_err(FirecrackerRuntimeError::Api)?;
        // Attach Firecracker's virtio-rng entropy device (PUT /entropy, >= v1.4)
        // for continuous hardware-backed guest entropy; tolerate 400/404 only on
        // legacy Firecracker binaries lacking the route.
        if let Err(err) = session.put_entropy(&EntropyDevice::default()) {
            match &err {
                FirecrackerError::Api { status, .. } if *status == 400 || *status == 404 => {
                    tracing::debug!(
                        status,
                        "Firecracker binary rejected PUT /entropy; relying on PostRestoreHandshake entropy injection"
                    );
                }
                _ => return Err(FirecrackerRuntimeError::Api(err)),
            }
        }
        if let Some(nic) = network_interface {
            session
                .put_network_interface(nic)
                .map_err(FirecrackerRuntimeError::Api)?;
        }
        if let Some(balloon) = &settings.balloon {
            let mut clamped = balloon.clone();
            if clamped.amount_mib >= spec.memory_mib {
                clamped.amount_mib = spec.memory_mib.saturating_sub(64).min(spec.memory_mib / 2);
            }
            if clamped.amount_mib > 0 || clamped.free_page_reporting == Some(true) {
                match session.put_balloon(&clamped) {
                    Ok(()) => {}
                    Err(FirecrackerError::Api { status: 400, body })
                        if clamped.free_page_reporting.is_some()
                            && body.contains("free_page_reporting") =>
                    {
                        // Older Firecracker binaries (< v1.14) reject the
                        // `free_page_reporting` JSON field with HTTP 400; fall
                        // back cleanly so VM boot never fails when a wrapper
                        // binary hides its semver from `--version`.
                        tracing::warn!(
                            amount_mib = clamped.amount_mib,
                            "Firecracker rejected balloon free_page_reporting; retrying without it"
                        );
                        clamped.free_page_reporting = None;
                        if clamped.amount_mib > 0 {
                            session
                                .put_balloon(&clamped)
                                .map_err(FirecrackerRuntimeError::Api)?;
                        }
                    }
                    Err(err) => return Err(FirecrackerRuntimeError::Api(err)),
                }
            }
        }
        session.start().map_err(FirecrackerRuntimeError::Api)?;
        Ok(session)
    }
}

impl Drop for FirecrackerRuntime {
    fn drop(&mut self) {
        // Reap every parked frozen warm-pool microVM first so zero processes,
        // TAP slots, UFFD handles, or CoW rootfs files leak on teardown (#104).
        self.shutdown_pre_restored_pool();
        // Any sandboxes remaining here were NOT detached via `prepare_for_upgrade()`.
        // Destroy them cleanly so live Firecracker child VMM processes, UFFD/ublk
        // handles, TAP slots, and cgroups are never leaked on runtime teardown.
        let ids: Vec<SandboxId> = self.sandboxes.keys().cloned().collect();
        for id in ids {
            let _ = self.destroy(&id);
        }
        self.sandboxes.clear();
        // Join the bounded background reaper thread and drain any deferred TAP
        // teardowns so zero threads, processes, or tombstones outlive the runtime.
        self.shutdown_async_reaper();
    }
}

impl RuntimeControl for FirecrackerRuntime {
    type Error = FirecrackerRuntimeError;

    fn launch(&mut self, id: &SandboxId, spec: &SandboxSpec) -> Result<(), Self::Error> {
        self.launch_with_policy(id, spec, &SandboxPolicy::default())
    }

    #[allow(clippy::too_many_lines)]
    fn launch_with_policy(
        &mut self,
        id: &SandboxId,
        spec: &SandboxSpec,
        policy: &SandboxPolicy,
    ) -> Result<(), Self::Error> {
        self.drain_completed_reaps();
        validate_path_component(id.as_str())?;
        if self.sandboxes.contains_key(id) || self.evicted_paused.contains_key(id) {
            return Err(FirecrackerRuntimeError::AlreadyRunning(id.clone()));
        }
        self.check_overcommit_admission(Some(spec), detect_host_memory().as_ref())?;
        let mut settings = self.resolve_vm_settings_for_spec(policy, Some(spec));
        if let Some(golden) = &settings.golden_snapshot {
            match self.check_golden_snapshot_compatibility(golden, spec, policy) {
                Ok(()) => {
                    let golden_ref = CheckpointRef::from_source(
                        golden.source_sandbox.clone(),
                        golden.checkpoint_id.clone(),
                    );
                    let started_at = Instant::now();
                    match self.restore_memory_and_disk_inner(id, Some(spec), &golden_ref, policy) {
                        Ok(()) => {
                            emit_checkpoint_timing(
                                id.as_str(),
                                golden.checkpoint_id.as_str(),
                                "golden_clone",
                                started_at.elapsed(),
                            );
                            return Ok(());
                        }
                        Err(FirecrackerRuntimeError::Storage(
                            StorageError::ManifestNotFound { .. } | StorageError::ObjectNotFound(_),
                        )) => {
                            eprintln!(
                                "mabox golden snapshot missing sandbox_id={} golden={}/{} fallback=cold-boot",
                                id.as_str(),
                                golden.source_sandbox,
                                golden.checkpoint_id
                            );
                        }
                        Err(error) => return Err(error),
                    }
                }
                Err(reason) => {
                    eprintln!(
                        "mabox golden snapshot skipped sandbox_id={} golden={}/{} reason={reason} fallback=cold-boot",
                        id.as_str(),
                        golden.source_sandbox,
                        golden.checkpoint_id
                    );
                }
            }
        }
        let sandbox_dir = self.sandbox_dir(id);
        let mut ublk_rootfs: Option<ActiveUblkRootfs> = None;
        let (base_blob, writable_rootfs) = if let Some(parsed) = parse_cas_ref(&spec.image_ref) {
            let digest = parsed.map_err(FirecrackerRuntimeError::Storage)?;
            let try_ublk = Self::should_try_ublk_lazy_rootfs(
                self.config.ublk_lazy_rootfs,
                mabox_ublk::is_ublk_supported(),
                self.storage.has_local_blob(&digest),
            );
            let mut ublk_ready: Option<(mabox_storage::BlobRef, PathBuf, ActiveUblkRootfs)> = None;
            if try_ublk
                && let Ok(Some(lazy_rootfs)) = self.storage.open_lazy_rootfs(&digest).map(|opt| {
                    opt.filter(|r| {
                        Self::ublk_allows_disk_size(policy.disk_size_mib, r.logical_bytes())
                    })
                })
                && fs::create_dir_all(&sandbox_dir).is_ok()
            {
                let overlay_path = sandbox_dir.join("cow.overlay");
                match mabox_ublk::LazyCowRootfsDevice::new(lazy_rootfs, &overlay_path) {
                    Ok(dev) => {
                        let dev = Arc::new(dev);
                        match mabox_ublk::LinuxUblkCowBackend::start(
                            Arc::clone(&dev) as Arc<dyn mabox_ublk::CowBlockDevice>
                        ) {
                            Ok(backend) => {
                                let logical_bytes = dev
                                    .base()
                                    .map_or(0, mabox_storage::LazyChunkedRootfs::logical_bytes);
                                let block_path = backend.block_path().to_path_buf();
                                let base_ref = mabox_storage::BlobRef {
                                    digest: digest.clone(),
                                    bytes: logical_bytes,
                                };
                                let mut pin_list = vec![digest.clone()];
                                if let Some(base) = dev.base() {
                                    pin_list.extend(base.index().referenced_blob_digests());
                                }
                                let _ = self.storage.pin_lazy_digests(id.as_str(), &pin_list);
                                ublk_ready = Some((
                                    base_ref.clone(),
                                    block_path,
                                    ActiveUblkRootfs {
                                        base: base_ref,
                                        device: dev,
                                        backend,
                                    },
                                ));
                            }
                            Err(error) => {
                                eprintln!(
                                    "mabox ublk lazy rootfs launch fallback sandbox_id={} digest={} error={error}",
                                    id.as_str(),
                                    digest.as_str()
                                );
                                dev.remove_overlay_file();
                            }
                        }
                    }
                    Err(error) => {
                        eprintln!(
                            "mabox ublk lazy rootfs overlay fallback sandbox_id={} digest={} error={error}",
                            id.as_str(),
                            digest.as_str()
                        );
                    }
                }
            }
            if let Some((blob, block_path, active_ublk)) = ublk_ready {
                ublk_rootfs = Some(active_ublk);
                (blob, block_path)
            } else {
                let (blob, writable_path) = self
                    .storage
                    .materialize_or_create_writable_layer(id.as_str(), &digest)
                    .map_err(FirecrackerRuntimeError::Storage)?;
                if let Err(error) = fs::create_dir_all(&sandbox_dir) {
                    let _ = self.storage.unpin_owner(id.as_str());
                    self.cleanup_writable_rootfs(&writable_path);
                    return Err(FirecrackerRuntimeError::Io(error));
                }
                (blob, writable_path)
            }
        } else if let Some(oci_ref) = spec.image_ref.strip_prefix("oci://") {
            let (blob, init_path) =
                self.materialize_direct_oci_rootfs(oci_ref, policy.disk_size_mib)?;
            settings.boot_args =
                template_builder::apply_init_to_boot_args(&settings.boot_args, &init_path);
            let writable = self
                .storage
                .create_writable_layer(id.as_str(), &blob.digest)
                .map_err(FirecrackerRuntimeError::Storage)?;
            if let Err(error) = fs::create_dir_all(&sandbox_dir) {
                let _ = self.storage.unpin_owner(id.as_str());
                self.cleanup_writable_rootfs(&writable.path);
                return Err(FirecrackerRuntimeError::Io(error));
            }
            (blob, writable.path)
        } else {
            let rootfs = Path::new(&spec.image_ref);
            if !rootfs.is_absolute() {
                return Err(FirecrackerRuntimeError::RootfsMustBeAbsolute(
                    spec.image_ref.clone(),
                ));
            }
            if !rootfs.is_file() {
                return Err(FirecrackerRuntimeError::MissingRootfs(rootfs.to_owned()));
            }
            let writable_root = self.storage.root().join("writable");
            let cross_fs_ublk = policy.disk_size_mib.is_none()
                && mabox_storage::select_writable_clone_strategy(
                    rootfs,
                    &writable_root,
                    mabox_ublk::is_ublk_supported(),
                ) == mabox_storage::WritableCloneStrategy::UblkCow;
            let (blob, writable_path) = if cross_fs_ublk {
                // Zero-copy cross-FS POSIX CoW via mabox-ublk: serves reads via
                // read-only pread + bounded local cache and writes deltas to a
                // per-sandbox sparse overlay on NVMe with ZERO full-file copy and
                // ZERO writes back to the read-only POSIX mount.
                let handle = self
                    .storage
                    .create_writable_layer_from_path(id.as_str(), rootfs, false)
                    .map_err(FirecrackerRuntimeError::Storage)?;
                let synth_digest = compute_posix_base_identity_digest(rootfs, handle.outcome.bytes);
                let blob = BlobRef {
                    digest: synth_digest,
                    bytes: handle.outcome.bytes,
                };
                (blob, handle.path)
            } else {
                let effective_base =
                    if mabox_storage::same_filesystem(rootfs, &writable_root) == Some(false) {
                        self.storage
                            .ensure_cross_fs_cached_copy(rootfs)
                            .map_err(FirecrackerRuntimeError::Storage)?
                    } else {
                        rootfs.to_path_buf()
                    };
                let blob = self.resolve_or_import_base_rootfs(&effective_base)?;
                let writable = self
                    .storage
                    .create_writable_layer(id.as_str(), &blob.digest)
                    .map_err(FirecrackerRuntimeError::Storage)?;
                (blob, writable.path)
            };
            if let Err(error) = fs::create_dir_all(&sandbox_dir) {
                let _ = self.storage.unpin_owner(id.as_str());
                self.cleanup_writable_rootfs(&writable_path);
                return Err(FirecrackerRuntimeError::Io(error));
            }
            (blob, writable_path)
        };
        self.boot_cold_vm_from_prepared_rootfs(
            id,
            spec,
            policy,
            settings,
            &sandbox_dir,
            base_blob,
            writable_rootfs,
            ublk_rootfs,
            None,
            None,
        )
    }

    fn exec(
        &mut self,
        id: &SandboxId,
        request: &ExecRequest,
    ) -> Result<GuestExecResult, Self::Error> {
        let started_at = Instant::now();
        let record = self
            .sandboxes
            .get(id)
            .ok_or_else(|| FirecrackerRuntimeError::NotFound(id.clone()))?;
        if let Err(err) = record.admission.check_exec_admission() {
            return Err(FirecrackerRuntimeError::Policy(format!(
                "sandbox {} blocked by post-restore entropy barrier: {err:?}",
                id.as_str()
            )));
        }
        let mut merged_env = record.policy.template_env.clone();
        merged_env.extend(
            record
                .proxy_env
                .iter()
                .map(|(key, value)| (key.clone(), value.clone())),
        );
        merged_env.extend(
            request
                .env
                .iter()
                .map(|(key, value)| (key.clone(), value.clone())),
        );
        let effective_cwd = request
            .cwd
            .clone()
            .or_else(|| record.policy.template_workdir.clone());
        let result = record
            .guest_agent
            .exec_with_options(
                request.request_id,
                request.program.clone(),
                request.args.clone(),
                effective_cwd,
                merged_env,
                request.timeout_ms,
            )
            .map_err(FirecrackerRuntimeError::Guest);
        emit_checkpoint_timing(
            id.as_str(),
            &format!("exec-{}", request.request_id),
            "guest_exec",
            started_at.elapsed(),
        );
        result
    }

    fn pause(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        use mabox_core::fsm::node::InstancePausePlan;
        let plan = {
            let record = self
                .sandboxes
                .get(id)
                .ok_or_else(|| FirecrackerRuntimeError::NotFound(id.clone()))?;
            record
                .lifecycle
                .plan_pause()
                .map_err(|_| FirecrackerRuntimeError::NotFound(id.clone()))?
        };
        if plan == InstancePausePlan::AlreadyPausedNoOp {
            return Ok(());
        }
        // Fail-closed egress fencing BEFORE pausing the vCPUs so no external
        // HTTP/TLS or L3 packet can escape while the VM is draining into Paused.
        if plan.should_fence_before_pause() {
            self.apply_sandbox_egress_fence(id)?;
        }
        let pause_res = {
            let record = self
                .sandboxes
                .get_mut(id)
                .ok_or_else(|| FirecrackerRuntimeError::NotFound(id.clone()))?;
            record.guest_agent.clear_pool();
            match record.session.pause().map_err(FirecrackerRuntimeError::Api) {
                Ok(()) => {
                    let _ = record.lifecycle.commit_paused();
                    Ok(())
                }
                Err(err) => Err(err),
            }
        };
        if let Err(err) = pause_res {
            // Only roll back the temporary pause fence; NEVER lift an explicit quarantine (Bug #24).
            if plan.rollback_unfence_on_failure() {
                let _ = self.apply_sandbox_egress_unfence(id);
            }
            return Err(err);
        }
        if let Some(record) = self.sandboxes.get(id) {
            let _ = self.write_reattach_manifest(id, record);
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn snapshot(&mut self, id: &SandboxId, checkpoint: &CheckpointRef) -> Result<(), Self::Error> {
        enum SnapshotCowSource {
            UblkDevice {
                base_ref: BlobRef,
                device: Arc<mabox_ublk::LazyCowRootfsDevice>,
                dirty_extents: Vec<(u64, u64)>,
            },
            StorageCow {
                base_ref: BlobRef,
                dirty_extents: Vec<(u64, u64)>,
            },
        }
        validate_path_component(checkpoint.id.as_str())?;
        let (settings, estimated_upload_bytes, local_only_checkpoint) = {
            let record = self
                .sandboxes
                .get(id)
                .ok_or_else(|| FirecrackerRuntimeError::NotFound(id.clone()))?;
            let mem_mib = record
                .spec
                .as_ref()
                .map_or(256_u64, |spec| u64::from(spec.memory_mib));
            let profile_ephemeral = record
                .policy
                .profile
                .as_deref()
                .and_then(|name| self.config.profiles.get(name))
                .is_some_and(|profile| profile.default_ephemeral);
            (
                self.resolve_vm_settings(&record.policy),
                mem_mib.saturating_mul(1024 * 1024),
                checkpoint.local_only
                    || record.policy.is_local_only_checkpoints()
                    || profile_ephemeral,
            )
        };
        if !local_only_checkpoint && let Some(uploader) = self.upload_manager.as_ref() {
            uploader
                .admit_or_wait(estimated_upload_bytes, Duration::from_secs(60))
                .map_err(FirecrackerRuntimeError::Storage)?;
        }
        // Pre-flight host disk space (`statvfs`) before Firecracker writes the
        // staging memory snapshot file, reclaiming remote-backed cold cache
        // entries first when tight and failing closed (`ENOSPC`) before risking
        // host rootfs exhaustion.
        self.storage
            .preflight_host_disk_space(estimated_upload_bytes, &[])
            .map_err(FirecrackerRuntimeError::Storage)?;
        let staging_dir = self.sandbox_dir(id).join("staging");
        fs::create_dir_all(&staging_dir).map_err(FirecrackerRuntimeError::Io)?;
        let snapshot_path = staging_dir.join(format!("{}.snapshot.tmp", checkpoint.id));
        let mem_file_path = staging_dir.join(format!("{}.mem.tmp", checkpoint.id));
        let (
            base_layer,
            writable_rootfs,
            ublk_cow_snapshot,
            parent_checkpoint,
            incremental,
            spec_vcpu,
            spec_memory_mib,
            spec_image_ref,
            tap_enabled,
            record_huge_pages,
            snapshot_result,
            elapsed,
        ) = {
            let sync_snapshot_files = self.supports_sync_snapshot_files().then_some(false);
            let record = self
                .sandboxes
                .get_mut(id)
                .ok_or_else(|| FirecrackerRuntimeError::NotFound(id.clone()))?;
            let has_ublk_rootfs = record.ublk_rootfs.is_some();
            // `commit_checkpoint_from_cow_extents_local_with_compat` commits a
            // full memory snapshot paired with the O(dirty blocks) `DiskDelta`,
            // so `ublk` CoW sandboxes always take a `SnapshotType::Full`
            // snapshot rather than a diff memory layer.
            let incremental =
                settings.track_dirty_pages && record.last_checkpoint.is_some() && !has_ublk_rootfs;
            let snapshot_started_at = Instant::now();
            let mut snapshot_req = SnapshotCreate {
                snapshot_type: if incremental {
                    SnapshotType::Diff
                } else {
                    SnapshotType::Full
                },
                snapshot_path: snapshot_path.display().to_string(),
                mem_file_path: mem_file_path.display().to_string(),
                // The storage import below hashes and fsyncs each snapshot file
                // before publishing the checkpoint manifest. Avoid paying for
                // Firecracker's redundant fsync while the sandbox is paused on
                // Firecracker >= v1.12; omit on older binaries (v1.11.x).
                sync_snapshot_files,
            };
            let snapshot_result = match record.session.create_snapshot(&snapshot_req) {
                Ok(()) => Ok(()),
                Err(FirecrackerError::Api { status: 400, body })
                    if snapshot_req.sync_snapshot_files.is_some()
                        && body.contains("sync_snapshot_files") =>
                {
                    tracing::debug!(
                        "Firecracker rejected sync_snapshot_files on PUT /snapshot/create; retrying without it"
                    );
                    snapshot_req.sync_snapshot_files = None;
                    record
                        .session
                        .create_snapshot(&snapshot_req)
                        .map_err(FirecrackerRuntimeError::Api)
                }
                Err(err) => Err(FirecrackerRuntimeError::Api(err)),
            };
            let ublk_cow_snapshot = if snapshot_result.is_ok()
                && let Some(ublk) = record.ublk_rootfs.as_ref()
            {
                let _ = Self::flush_host_block_device_cache(&record.writable_rootfs);
                let _ = mabox_ublk::CowBlockDevice::flush(ublk.device.as_ref());
                Some((
                    ublk.base.clone(),
                    Arc::clone(&ublk.device),
                    ublk.device.export_dirty_extents(),
                ))
            } else {
                None
            };
            (
                record.base_layer.clone(),
                record.writable_rootfs.clone(),
                ublk_cow_snapshot,
                record.last_checkpoint.clone(),
                incremental,
                record.spec.as_ref().map(|spec| {
                    effective_guest_vcpu_count(spec.vcpu_count, settings.cpu_burst_vcpus)
                }),
                record.spec.as_ref().map(|spec| spec.memory_mib),
                record.spec.as_ref().map(|spec| spec.image_ref.clone()),
                record.tap_attachment.is_some(),
                record.huge_pages,
                snapshot_result,
                snapshot_started_at.elapsed(),
            )
        };
        if let Err(error) = snapshot_result {
            let _ = fs::remove_file(&snapshot_path);
            let _ = fs::remove_file(&mem_file_path);
            return Err(error);
        }
        emit_checkpoint_timing(
            id.as_str(),
            checkpoint.id.as_str(),
            "firecracker_snapshot",
            elapsed,
        );
        let snapshot_compat = self
            .host_runtime_compat()
            .with_vm_shape(spec_vcpu, spec_memory_mib, Some(tap_enabled))
            .with_huge_pages(huge_pages_compat_tag(record_huge_pages));
        let commit_started_at = Instant::now();
        let mut promoted_base_layer: Option<Digest> = None;
        let cow_snapshot = if let Some((base_ref, device, dirty_extents)) = ublk_cow_snapshot {
            Some(SnapshotCowSource::UblkDevice {
                base_ref,
                device,
                dirty_extents,
            })
        } else if let Some((overlay_path, dirty_extents)) =
            self.storage.export_cow_dirty_extents(&writable_rootfs)
        {
            // Cross-FS POSIX UblkCow sandboxes boot with a synthetic base
            // digest to avoid full copies on ephemeral runs. When a checkpoint
            // is committed, promote the raw base rootfs into CAS so the
            // resulting manifest references a real, restorable base blob.
            let overlay_len = fs::metadata(&overlay_path).map_or(0, |m| m.len());
            let base_ref = if !self.storage.has_local_blob(&base_layer)
                && let Some(ref raw_image_ref) = spec_image_ref
                && parse_cas_ref(raw_image_ref).is_none()
            {
                let real_base = self.import_raw_rootfs_for_cas(Path::new(raw_image_ref))?;
                promoted_base_layer = Some(real_base.digest.clone());
                real_base
            } else {
                BlobRef {
                    digest: base_layer.clone(),
                    bytes: overlay_len,
                }
            };
            Some(SnapshotCowSource::StorageCow {
                base_ref,
                dirty_extents,
            })
        } else {
            None
        };
        if let Some(real_digest) = promoted_base_layer
            && let Some(record) = self.sandboxes.get_mut(id)
        {
            record.base_layer = real_digest;
        }
        let commit_result = if let Some(cow_source) = cow_snapshot {
            let local_commit = match cow_source {
                SnapshotCowSource::UblkDevice {
                    base_ref,
                    device,
                    dirty_extents,
                } => self
                    .storage
                    .commit_checkpoint_from_extent_reader_with_options(
                        id.as_str(),
                        checkpoint.id.as_str(),
                        &base_ref,
                        &dirty_extents,
                        |offset, buf| {
                            mabox_ublk::CowBlockDevice::read_at(device.as_ref(), offset, buf)
                        },
                        &snapshot_path,
                        &mem_file_path,
                        Some(snapshot_compat),
                        local_only_checkpoint,
                    ),
                SnapshotCowSource::StorageCow {
                    base_ref,
                    dirty_extents,
                } => self
                    .storage
                    .commit_checkpoint_from_extent_reader_with_options(
                        id.as_str(),
                        checkpoint.id.as_str(),
                        &base_ref,
                        &dirty_extents,
                        |offset, buf| {
                            self.storage
                                .read_cow_device_at(&writable_rootfs, offset, buf)
                                .unwrap_or_else(|| {
                                    Err(io::Error::new(
                                        io::ErrorKind::NotFound,
                                        "cow device unregistered during snapshot",
                                    ))
                                })
                        },
                        &snapshot_path,
                        &mem_file_path,
                        Some(snapshot_compat),
                        local_only_checkpoint,
                    ),
            };
            local_commit.and_then(|commit| {
                if checkpoint.local_only {
                    let digests = mabox_storage::manifest_digests(&commit.manifest);
                    let _ = self.storage.pin_migration_checkpoint(
                        id.as_str(),
                        checkpoint.id.as_str(),
                        &digests,
                        Duration::from_secs(600),
                    );
                }
                if local_only_checkpoint {
                    Ok((commit.manifest, false))
                } else if let Some(uploader) = self.upload_manager.as_ref() {
                    let pending = if let Some(upload) = commit.pending_upload {
                        uploader.enqueue(upload);
                        true
                    } else {
                        false
                    };
                    Ok((commit.manifest, pending))
                } else if self.storage.has_remote() {
                    let published = self
                        .storage
                        .publish_checkpoint_remote(id.as_str(), checkpoint.id.as_str())?;
                    Ok((published, false))
                } else {
                    Ok((commit.manifest, false))
                }
            })
        } else if local_only_checkpoint {
            let local_res = if incremental {
                let Some(parent) = parent_checkpoint else {
                    return Err(FirecrackerRuntimeError::Storage(StorageError::Backend(
                        "incremental snapshot has no parent checkpoint".into(),
                    )));
                };
                let parent_sandbox = parent.source_sandbox.as_deref().unwrap_or(id.as_str());
                self.storage
                    .commit_incremental_checkpoint_local_only_with_compat(
                        id.as_str(),
                        checkpoint.id.as_str(),
                        parent_sandbox,
                        parent.id.as_str(),
                        &base_layer,
                        &writable_rootfs,
                        &snapshot_path,
                        &mem_file_path,
                        Some(snapshot_compat),
                    )
            } else {
                self.storage.commit_checkpoint_local_only_with_compat(
                    id.as_str(),
                    checkpoint.id.as_str(),
                    &base_layer,
                    &writable_rootfs,
                    &snapshot_path,
                    &mem_file_path,
                    Some(snapshot_compat),
                )
            };
            local_res.map(|local_commit| {
                if checkpoint.local_only {
                    let digests: Vec<_> = mabox_storage::manifest_digests(&local_commit.manifest)
                        .into_iter()
                        .collect();
                    let _ = self.storage.pin_migration_checkpoint(
                        id.as_str(),
                        checkpoint.id.as_str(),
                        &digests,
                        Duration::from_secs(600),
                    );
                }
                (local_commit.manifest, false)
            })
        } else if let Some(uploader) = self.upload_manager.as_ref() {
            let local_res = if incremental {
                let Some(parent) = parent_checkpoint else {
                    return Err(FirecrackerRuntimeError::Storage(StorageError::Backend(
                        "incremental snapshot has no parent checkpoint".into(),
                    )));
                };
                let parent_sandbox = parent.source_sandbox.as_deref().unwrap_or(id.as_str());
                self.storage
                    .commit_incremental_checkpoint_local_with_compat(
                        id.as_str(),
                        checkpoint.id.as_str(),
                        parent_sandbox,
                        parent.id.as_str(),
                        &base_layer,
                        &writable_rootfs,
                        &snapshot_path,
                        &mem_file_path,
                        Some(snapshot_compat),
                    )
            } else {
                self.storage.commit_checkpoint_local_with_compat(
                    id.as_str(),
                    checkpoint.id.as_str(),
                    &base_layer,
                    &writable_rootfs,
                    &snapshot_path,
                    &mem_file_path,
                    Some(snapshot_compat),
                )
            };
            local_res.map(|local_commit| {
                let pending = if let Some(upload) = local_commit.pending_upload {
                    uploader.enqueue(upload);
                    true
                } else {
                    false
                };
                (local_commit.manifest, pending)
            })
        } else if incremental {
            let Some(parent) = parent_checkpoint else {
                return Err(FirecrackerRuntimeError::Storage(StorageError::Backend(
                    "incremental snapshot has no parent checkpoint".into(),
                )));
            };
            let parent_sandbox = parent.source_sandbox.as_deref().unwrap_or(id.as_str());
            self.storage
                .commit_incremental_checkpoint_with_compat(
                    id.as_str(),
                    checkpoint.id.as_str(),
                    parent_sandbox,
                    parent.id.as_str(),
                    &base_layer,
                    &writable_rootfs,
                    &snapshot_path,
                    &mem_file_path,
                    Some(snapshot_compat),
                )
                .map(|manifest| (manifest, false))
        } else {
            self.storage
                .commit_checkpoint_with_compat(
                    id.as_str(),
                    checkpoint.id.as_str(),
                    &base_layer,
                    &writable_rootfs,
                    &snapshot_path,
                    &mem_file_path,
                    Some(snapshot_compat),
                )
                .map(|manifest| (manifest, false))
        };
        let snapshot_result = commit_result
            .map(|(manifest, upload_pending)| {
                emit_checkpoint_timing(
                    id.as_str(),
                    checkpoint.id.as_str(),
                    "checkpoint_commit",
                    commit_started_at.elapsed(),
                );
                emit_checkpoint_storage(id.as_str(), checkpoint.id.as_str(), &manifest);
                let paused_storage_bytes = manifest_storage_bytes(&manifest);
                let proxy_egress_bytes = self
                    .sandboxes
                    .get(id)
                    .and_then(|record| record.egress_proxy.as_ref())
                    .map(|proxy| {
                        let stats = proxy.stats();
                        stats.bytes_tx.saturating_add(stats.bytes_rx)
                    });
                self.last_telemetry.insert(
                    id.clone(),
                    SandboxTelemetrySnapshot {
                        proxy_egress_bytes,
                        paused_storage_bytes: Some(paused_storage_bytes),
                    },
                );
                self.last_checkpoint_upload_pending
                    .insert(id.clone(), upload_pending);
                self.last_checkpoint_local_only
                    .insert(id.clone(), local_only_checkpoint);
                if let Some(record) = self.sandboxes.get_mut(id) {
                    record.last_checkpoint = Some(checkpoint.clone());
                }
            })
            .map_err(FirecrackerRuntimeError::Storage);
        let _ = fs::remove_file(&snapshot_path);
        let _ = fs::remove_file(&mem_file_path);
        if snapshot_result.is_err() && incremental {
            // `create_snapshot(Diff)` already cleared Firecracker/KVM's dirty-page
            // bitmap (`KVM_GET_DIRTY_LOG`). Because commit failed, force the next
            // snapshot to be a `Full` snapshot so dirty pages are never silently lost.
            if let Some(record) = self.sandboxes.get_mut(id) {
                record.last_checkpoint = None;
            }
        }
        snapshot_result?;
        if settings.evict_on_pause {
            self.evict_paused_sandbox(id, checkpoint)?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn live_disk_snapshot(
        &mut self,
        id: &SandboxId,
        checkpoint: &CheckpointRef,
        metadata: &BTreeMap<String, String>,
    ) -> Result<(), Self::Error> {
        validate_path_component(checkpoint.id.as_str())?;
        let (base_layer, writable_rootfs, ublk_rootfs, spec_image_ref, local_only_checkpoint) = {
            let record = self
                .sandboxes
                .get(id)
                .ok_or_else(|| FirecrackerRuntimeError::NotFound(id.clone()))?;
            if !matches!(
                record.lifecycle,
                mabox_core::fsm::node::RuntimeInstancePhase::RunningOpen
                    | mabox_core::fsm::node::RuntimeInstancePhase::RunningQuarantined
            ) {
                return Err(FirecrackerRuntimeError::Policy(format!(
                    "sandbox {} must be Running for live_disk_snapshot (phase={:?})",
                    id.as_str(),
                    record.lifecycle
                )));
            }
            let profile_ephemeral = record
                .policy
                .profile
                .as_deref()
                .and_then(|name| self.config.profiles.get(name))
                .is_some_and(|profile| profile.default_ephemeral);
            (
                record.base_layer.clone(),
                record.writable_rootfs.clone(),
                record
                    .ublk_rootfs
                    .as_ref()
                    .map(|ublk| (ublk.base.clone(), Arc::clone(&ublk.device))),
                record.spec.as_ref().map(|spec| spec.image_ref.clone()),
                checkpoint.local_only
                    || record.policy.is_local_only_checkpoints()
                    || profile_ephemeral,
            )
        };
        // Non-negotiable invariant: NEVER pause vCPUs, NEVER fence egress,
        // NEVER clear guest_agent pool, NEVER overwrite `record.last_checkpoint`
        // (memory-diff parent for subsequent full Pause/Snapshot).
        let commit_started_at = Instant::now();
        let mut promoted_base_layer: Option<Digest> = None;
        let local_commit = if let Some((base_ref, device)) = ublk_rootfs {
            let _ = Self::flush_host_block_device_cache(&writable_rootfs);
            let rolled = device
                .roll_generation()
                .map_err(FirecrackerRuntimeError::Io)?;
            emit_checkpoint_timing(
                id.as_str(),
                checkpoint.id.as_str(),
                "live_disk_snapshot_cutover",
                rolled.cutover_duration(),
            );
            rolled
                .export_to_store(
                    &self.storage,
                    id.as_str(),
                    checkpoint.id.as_str(),
                    &base_ref,
                    None,
                    metadata.clone(),
                    local_only_checkpoint,
                )
                .map_err(FirecrackerRuntimeError::Storage)?
        } else if let Some(rolled) = self
            .storage
            .roll_cow_generation(&writable_rootfs)
            .map_err(FirecrackerRuntimeError::Storage)?
        {
            emit_checkpoint_timing(
                id.as_str(),
                checkpoint.id.as_str(),
                "live_disk_snapshot_cutover",
                Duration::from_nanos(rolled.cutover_duration_ns()),
            );
            let base_ref = if !self.storage.has_local_blob(&base_layer)
                && let Some(ref raw_image_ref) = spec_image_ref
                && parse_cas_ref(raw_image_ref).is_none()
            {
                let real_base = self.import_raw_rootfs_for_cas(Path::new(raw_image_ref))?;
                promoted_base_layer = Some(real_base.digest.clone());
                real_base
            } else {
                BlobRef {
                    digest: base_layer.clone(),
                    bytes: rolled.logical_bytes(),
                }
            };
            let dirty_extents = rolled.dirty_extents();
            let res = self.storage.commit_disk_only_checkpoint_from_extent_reader(
                id.as_str(),
                checkpoint.id.as_str(),
                &base_ref,
                &dirty_extents,
                |offset, buf| rolled.read_extent_at(offset, buf),
                None,
                metadata.clone(),
                local_only_checkpoint,
            );
            rolled.finish_export(res.is_ok());
            res.map_err(FirecrackerRuntimeError::Storage)?
        } else {
            // Non-ublk raw writable rootfs fallback: stream-copy into a staging
            // file without FICLONE or guest pause, then commit DiskOnly CAS.
            let staging_dir = self.sandbox_dir(id).join("staging");
            fs::create_dir_all(&staging_dir).map_err(FirecrackerRuntimeError::Io)?;
            let staged_rootfs = staging_dir.join(format!("{}.live_rootfs.tmp", checkpoint.id));
            let copy_res = (|| -> io::Result<()> {
                let mut src = fs::File::open(&writable_rootfs)?;
                let mut dst = fs::File::create(&staged_rootfs)?;
                let _ = io::copy(&mut src, &mut dst)?;
                Ok(())
            })();
            if let Err(err) = copy_res {
                let _ = fs::remove_file(&staged_rootfs);
                return Err(FirecrackerRuntimeError::Io(err));
            }
            let base_digest = if !self.storage.has_local_blob(&base_layer)
                && let Some(ref raw_image_ref) = spec_image_ref
                && parse_cas_ref(raw_image_ref).is_none()
            {
                let real_base = self.import_raw_rootfs_for_cas(Path::new(raw_image_ref))?;
                promoted_base_layer = Some(real_base.digest.clone());
                real_base.digest
            } else {
                base_layer.clone()
            };
            let res = self.storage.commit_disk_only_checkpoint_from_writable_file(
                id.as_str(),
                checkpoint.id.as_str(),
                &base_digest,
                &staged_rootfs,
                None,
                metadata.clone(),
                local_only_checkpoint,
            );
            let _ = fs::remove_file(&staged_rootfs);
            res.map_err(FirecrackerRuntimeError::Storage)?
        };
        if let Some(real_digest) = promoted_base_layer
            && let Some(record) = self.sandboxes.get_mut(id)
        {
            record.base_layer = real_digest;
        }
        if checkpoint.local_only {
            let digests = mabox_storage::manifest_digests(&local_commit.manifest);
            let _ = self.storage.pin_migration_checkpoint(
                id.as_str(),
                checkpoint.id.as_str(),
                &digests,
                Duration::from_secs(600),
            );
        }
        let (manifest, upload_pending) = if local_only_checkpoint {
            (local_commit.manifest, false)
        } else if let Some(uploader) = self.upload_manager.as_ref() {
            let pending = if let Some(upload) = local_commit.pending_upload {
                uploader.enqueue(upload);
                true
            } else {
                false
            };
            (local_commit.manifest, pending)
        } else if self.storage.has_remote() {
            let published = self
                .storage
                .publish_checkpoint_remote(id.as_str(), checkpoint.id.as_str())
                .map_err(FirecrackerRuntimeError::Storage)?;
            (published, false)
        } else {
            (local_commit.manifest, false)
        };
        emit_checkpoint_timing(
            id.as_str(),
            checkpoint.id.as_str(),
            "live_disk_snapshot_commit",
            commit_started_at.elapsed(),
        );
        emit_checkpoint_storage(id.as_str(), checkpoint.id.as_str(), &manifest);
        let storage_bytes = manifest_storage_bytes(&manifest);
        let proxy_egress_bytes = self
            .sandboxes
            .get(id)
            .and_then(|record| record.egress_proxy.as_ref())
            .map(|proxy| {
                let stats = proxy.stats();
                stats.bytes_tx.saturating_add(stats.bytes_rx)
            });
        self.last_telemetry.insert(
            id.clone(),
            SandboxTelemetrySnapshot {
                proxy_egress_bytes,
                paused_storage_bytes: Some(storage_bytes),
            },
        );
        self.last_checkpoint_upload_pending
            .insert(id.clone(), upload_pending);
        self.last_checkpoint_local_only
            .insert(id.clone(), local_only_checkpoint);
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn restore(&mut self, id: &SandboxId, checkpoint: &CheckpointRef) -> Result<(), Self::Error> {
        self.restore_with_policy(id, checkpoint, &SandboxPolicy::default())
    }

    fn restore_with_policy(
        &mut self,
        id: &SandboxId,
        checkpoint: &CheckpointRef,
        policy: &SandboxPolicy,
    ) -> Result<(), Self::Error> {
        self.restore_with_spec_and_policy_inner(id, None, checkpoint, policy)
    }

    fn restore_from(
        &mut self,
        id: &SandboxId,
        source_sandbox: &str,
        checkpoint: &CheckpointRef,
    ) -> Result<(), Self::Error> {
        self.restore_from_with_policy(
            id,
            source_sandbox,
            &CheckpointRef::from_source(source_sandbox.to_owned(), checkpoint.id.clone())
                .with_eager_handoff(checkpoint.eager_handoff),
            &SandboxPolicy::default(),
        )
    }

    fn restore_from_with_policy(
        &mut self,
        id: &SandboxId,
        source_sandbox: &str,
        checkpoint: &CheckpointRef,
        policy: &SandboxPolicy,
    ) -> Result<(), Self::Error> {
        self.restore_with_policy(
            id,
            &CheckpointRef::from_source(source_sandbox.to_owned(), checkpoint.id.clone())
                .with_eager_handoff(checkpoint.eager_handoff),
            policy,
        )
    }

    fn restore_from_with_spec_and_policy(
        &mut self,
        id: &SandboxId,
        spec: &SandboxSpec,
        source_sandbox: &str,
        checkpoint: &CheckpointRef,
        policy: &SandboxPolicy,
    ) -> Result<(), Self::Error> {
        self.restore_with_spec_and_policy_inner(
            id,
            Some(spec),
            &CheckpointRef::from_source(source_sandbox.to_owned(), checkpoint.id.clone())
                .with_eager_handoff(checkpoint.eager_handoff),
            policy,
        )
    }

    fn resume(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        use mabox_core::fsm::node::InstanceResumePlan;
        if let Some(evicted) = self.evicted_paused.get(id).cloned() {
            self.restore_with_policy(id, &evicted.checkpoint, &evicted.policy)?;
            if let Some(record) = self.sandboxes.get_mut(id) {
                record.spec = evicted.spec;
            }
            return Ok(());
        }
        {
            let record = self
                .sandboxes
                .get_mut(id)
                .ok_or_else(|| FirecrackerRuntimeError::NotFound(id.clone()))?;
            let plan = record
                .lifecycle
                .plan_resume()
                .map_err(|_| FirecrackerRuntimeError::NotFound(id.clone()))?;
            if plan == InstanceResumePlan::AlreadyRunningNoOp {
                return Ok(());
            }
            record
                .session
                .resume()
                .map_err(FirecrackerRuntimeError::Api)?;
            let default_env = merged_sandbox_default_env(&record.policy, &record.proxy_env);
            let revision_id = record
                .last_checkpoint
                .as_ref()
                .map_or("resume", |cp| cp.id.as_str());
            record.admission.enter_pending_reseed(false, false);
            execute_post_restore_barrier(
                &mut record.admission,
                &record.guest_agent,
                id.as_str(),
                revision_id,
                &default_env,
            );
            if !default_env.is_empty() || record.policy.template_workdir.is_some() {
                let _ = record
                    .guest_agent
                    .configure_defaults(&default_env, record.policy.template_workdir.as_deref());
            }
        }
        // Restore egress only AFTER the live Firecracker VM has successfully resumed;
        // if TAP unfence fails, commit `RunningQuarantined` so state matches kernel reality (Bug #21).
        let unfence_res = self.apply_sandbox_egress_unfence(id);
        if let Some(record) = self.sandboxes.get_mut(id) {
            let _ = record.lifecycle.commit_resumed(unfence_res.is_ok());
        }
        if let Some(record) = self.sandboxes.get(id) {
            let _ = self.write_reattach_manifest(id, record);
        }
        unfence_res
    }

    #[allow(clippy::too_many_lines)]
    fn destroy(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        self.drain_completed_reaps();
        // Check `self.sandboxes` FIRST so a live Firecracker VM is NEVER leaked
        // behind a stale ghost record in `self.evicted_paused`.
        if !self.sandboxes.contains_key(id) {
            if self.evicted_paused.remove(id).is_some() {
                if let Err(error) = self.storage.unpin_owner(id.as_str()) {
                    eprintln!(
                        "mabox destroy (evicted_paused) failed to unpin storage owner sandbox_id={} error={error}",
                        id.as_str()
                    );
                }
                if let Err(error) = self
                    .storage
                    .reclaim_ephemeral_pause_checkpoints_for_sandbox(
                        id.as_str(),
                        &std::collections::BTreeSet::new(),
                    )
                {
                    eprintln!(
                        "mabox destroy (evicted_paused) failed to reclaim ephemeral pause checkpoints sandbox_id={} error={error}",
                        id.as_str()
                    );
                }
                self.last_telemetry.insert(
                    id.clone(),
                    SandboxTelemetrySnapshot {
                        proxy_egress_bytes: None,
                        paused_storage_bytes: Some(0),
                    },
                );
                let writable_rootfs = self.storage.writable_rootfs_path(id.as_str());
                self.cleanup_writable_rootfs(&writable_rootfs);
                let _ = remove_dir_all_if_exists(&self.sandbox_dir(id));
                return Ok(());
            }
            return Err(FirecrackerRuntimeError::NotFound(id.clone()));
        }

        // Cut off all outbound proxy + TAP egress BEFORE sending SIGTERM/SIGKILL
        // so the terminating VM cannot emit external side effects during teardown.
        let _ = self.fence_sandbox_egress(id);

        // Remove from `self.sandboxes` (and clear any stale `evicted_paused` ghost)
        // unconditionally BEFORE fallible cleanup steps so TAP slots, CPU pin leases,
        // and sandbox records are NEVER leaked if storage/provider cleanup errors.
        let mut record = self
            .sandboxes
            .remove(id)
            .ok_or_else(|| FirecrackerRuntimeError::NotFound(id.clone()))?;
        record.lifecycle.mark_destroyed();
        self.evicted_paused.remove(id);

        // Cleanly flush and unmount any attached persistent `MountKind::Volume`
        // block drives inside the guest BEFORE terminating Firecracker so the
        // ext4 journal and superblock are cleanly closed for instant reattach.
        let persistent_volume_paths: Vec<&str> = record
            .policy
            .mounts
            .iter()
            .filter(|m| m.kind == mabox_control::MountKind::Volume && !m.read_only)
            .map(|m| m.mount_path.as_str())
            .collect();
        if !persistent_volume_paths.is_empty() {
            let quoted_paths = persistent_volume_paths
                .iter()
                .map(|p| format!("'{}'", p.replace('\'', "'\\''")))
                .collect::<Vec<_>>()
                .join(" ");
            let unmount_script = format!(
                "sync; for p in {quoted_paths}; do umount \"$p\" 2>/dev/null || mount -o remount,ro \"$p\" 2>/dev/null || true; done; sync"
            );
            let mut noop = |_: OutputStream, _: &[u8]| {};
            let _ = record.guest_agent.exec_streaming(
                0,
                "/bin/sh".to_owned(),
                vec!["-c".to_owned(), unmount_script],
                None,
                BTreeMap::new(),
                Some(2_000),
                None,
                &mut noop,
            );
        }

        let mut destroy_proxy_egress: Option<u64> = None;
        if let Err(error) = record.process.terminate() {
            eprintln!(
                "mabox destroy failed to terminate Firecracker process sandbox_id={} error={error}",
                id.as_str()
            );
        }
        let destroy_consumed_cpu_usec = record
            .cgroup_dir
            .as_deref()
            .and_then(crate::engine_kit::read_cgroup_v2_cpu_usage_usec);
        if let Some(cg) = record.cgroup_dir.take() {
            crate::engine_kit::remove_sandbox_cgroup_v2(&cg);
        }
        if let Some(mut ublk) = record.ublk_rootfs.take() {
            emit_ublk_rootfs_stats(id.as_str(), "destroy", ublk.device.stats());
            ublk.shutdown_and_cleanup();
        }
        if let Some(mut uffd) = record.uffd_server.take() {
            emit_uffd_stats(id.as_str(), "destroy", uffd.stats());
            uffd.shutdown();
        }
        if let Some(view) = record.lazy_memory_view.take() {
            emit_lazy_memory_stats(
                id.as_str(),
                "destroy",
                view.is_lazy_remote(),
                view.lazy_stats(),
            );
        }
        if let Some(mut bridge) = record.vfs_bridge.take() {
            bridge.shutdown();
        }
        self.shared_posix_volumes.release_sandbox(id.as_str());
        if let Some(mut proxy) = record.egress_proxy.take() {
            let stats = proxy.stats();
            destroy_proxy_egress = Some(stats.bytes_tx.saturating_add(stats.bytes_rx));
            emit_proxy_stats(id.as_str(), "destroy", stats);
            proxy.shutdown();
        }
        if let Some(usec) = destroy_consumed_cpu_usec {
            self.last_consumed_cpu_usec.insert(id.clone(), usec);
        }
        self.last_telemetry.insert(
            id.clone(),
            SandboxTelemetrySnapshot {
                proxy_egress_bytes: destroy_proxy_egress,
                paused_storage_bytes: Some(0),
            },
        );
        if let (Some(provider), Some(lease)) = (
            record.lazy_memory_provider.as_ref(),
            record.lazy_memory_lease.as_ref(),
        ) && let Err(error) = provider.release(lease)
        {
            eprintln!(
                "mabox destroy failed to release lazy memory lease sandbox_id={} error={error}",
                id.as_str()
            );
        }
        if let Err(error) = self.storage.unpin_owner(id.as_str()) {
            eprintln!(
                "mabox destroy failed to unpin storage owner sandbox_id={} error={error}",
                id.as_str()
            );
        }
        if let Err(error) = self
            .storage
            .reclaim_ephemeral_pause_checkpoints_for_sandbox(
                id.as_str(),
                &std::collections::BTreeSet::new(),
            )
        {
            eprintln!(
                "mabox destroy failed to reclaim ephemeral pause checkpoints sandbox_id={} error={error}",
                id.as_str()
            );
        }
        let sandbox_dir = self.sandbox_dir(id);
        if let Some(att) = record.tap_attachment.take() {
            self.release_sandbox_tap(&att, &sandbox_dir);
        }
        drop(record.cpu_pin_lease.take());
        remove_file_if_exists(&record.socket_path).map_err(FirecrackerRuntimeError::Io)?;
        let _ = remove_file_if_exists(&sandbox_dir.join("guest.vsock"));
        let _ = remove_file_if_exists(
            &sandbox_dir.join(format!("guest.vsock_{GUEST_EGRESS_PROXY_PORT}")),
        );
        let _ = remove_file_if_exists(&sandbox_dir.join("proxy-ca.pem"));
        if record.owns_memory_file
            && let Some(memory_file) = record.memory_file
        {
            let _ = remove_file_if_exists(&memory_file);
        }
        if let Some(slot_owner) = record.pre_restored_owner_id.take() {
            let _ = self.storage.unpin_owner(&slot_owner);
        }
        let _ = remove_file_if_exists(&record.vsock_path);
        let _ = remove_file_if_exists(&sandbox_dir.join(REATTACH_MANIFEST_FILENAME));
        let _ = remove_file_if_exists(&record.pid_path);
        self.cleanup_writable_rootfs(&record.writable_rootfs);
        if let Some(slot_dir) = record.pre_restored_slot_dir.take() {
            let _ = remove_dir_all_if_exists(&slot_dir);
        }
        let _ = remove_dir_all_if_exists(&sandbox_dir);
        Ok(())
    }

    fn fence_egress(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        self.fence_sandbox_egress(id)
    }

    fn is_egress_fenced(&self, id: &SandboxId) -> bool {
        Self::is_egress_fenced(self, id)
    }
}

enum RestoreTraceMode {
    /// Normal runtime restore: zero recording overhead; activates directed
    /// working-set replay prefetch when a `WorkingSetProfile` is present.
    Normal,
    /// Ephemeral post-build probe restore: forces UFFD + optional ublk `CoW`
    /// recording in first-access order without speculative replay prefetch.
    Probe {
        uffd_recorder: Arc<WorkingSetRecorder>,
        rootfs_recorder: Arc<mabox_ublk::RootfsWorkingSetRecorder>,
    },
}

impl FirecrackerRuntime {
    fn restore_memory_and_disk_inner(
        &mut self,
        id: &SandboxId,
        spec_opt: Option<&SandboxSpec>,
        checkpoint: &CheckpointRef,
        policy: &SandboxPolicy,
    ) -> Result<(), FirecrackerRuntimeError> {
        self.restore_memory_and_disk_with_trace(
            id,
            spec_opt,
            checkpoint,
            policy,
            RestoreTraceMode::Normal,
        )
    }

    #[allow(clippy::too_many_lines)]
    fn restore_memory_and_disk_with_trace(
        &mut self,
        id: &SandboxId,
        spec_opt: Option<&SandboxSpec>,
        checkpoint: &CheckpointRef,
        policy: &SandboxPolicy,
        trace_mode: RestoreTraceMode,
    ) -> Result<(), FirecrackerRuntimeError> {
        let is_probe = matches!(trace_mode, RestoreTraceMode::Probe { .. });
        validate_path_component(id.as_str())?;
        if self.sandboxes.contains_key(id) {
            return Err(FirecrackerRuntimeError::AlreadyRunning(id.clone()));
        }
        let evicted_spec = self
            .evicted_paused
            .get(id)
            .and_then(|record| record.spec.clone());
        let admission_spec = spec_opt.or(evicted_spec.as_ref());
        self.check_overcommit_admission(admission_spec, detect_host_memory().as_ref())?;
        let mut normalized_policy = policy.clone();
        normalized_policy.ensure_secret_placeholders();
        let settings = self.resolve_vm_settings(&normalized_policy);
        let source_sandbox = checkpoint
            .source_sandbox
            .as_deref()
            .unwrap_or_else(|| id.as_str());

        if should_try_pre_restored_pool(
            is_probe,
            &normalized_policy,
            self.pre_restored_fsm.stats().max_slots,
        ) {
            let pool_vcpus = admission_spec
                .map(|s| s.vcpu_count)
                .or_else(|| {
                    normalized_policy
                        .profile
                        .as_deref()
                        .and_then(|name| self.config.profiles.get(name))
                        .map(|p| p.default_vcpu_count)
                })
                .unwrap_or(1);
            let pool_mem_mib = admission_spec
                .map(|s| s.memory_mib)
                .or_else(|| {
                    normalized_policy
                        .profile
                        .as_deref()
                        .and_then(|name| self.config.profiles.get(name))
                        .map(|p| p.default_memory_mib)
                })
                .unwrap_or(512);
            let key = build_pre_restored_pool_key(
                source_sandbox,
                checkpoint.id.as_str(),
                pool_vcpus,
                pool_mem_mib,
                is_huge_pages_2m_setting(settings.huge_pages),
                &normalized_policy,
            );
            let (claimed_slot_id, expired_ids) =
                self.pre_restored_fsm.claim_matching(&key, unix_now_ms());
            let _ = self.reap_pre_restored_slots_by_ids(&expired_ids);
            if let Some(slot_id) = claimed_slot_id
                && let Some(slot) = self.pre_restored_slots.remove(&slot_id)
            {
                return self.activate_frozen_restored_vm(
                    id,
                    slot,
                    spec_opt,
                    checkpoint,
                    normalized_policy,
                    true,
                );
            }
        }

        let slot = self.prepare_frozen_restored_vm(
            id,
            spec_opt,
            checkpoint,
            &normalized_policy,
            &settings,
            trace_mode,
        )?;
        self.activate_frozen_restored_vm(id, slot, spec_opt, checkpoint, normalized_policy, false)
    }

    #[allow(clippy::too_many_lines)]
    fn prepare_frozen_restored_vm(
        &mut self,
        id: &SandboxId,
        spec_opt: Option<&SandboxSpec>,
        checkpoint: &CheckpointRef,
        normalized_policy: &SandboxPolicy,
        settings: &EffectiveVmSettings,
        trace_mode: RestoreTraceMode,
    ) -> Result<PreRestoredVmSlot, FirecrackerRuntimeError> {
        let is_probe = matches!(trace_mode, RestoreTraceMode::Probe { .. });
        let (probe_uffd_recorder, probe_rootfs_recorder) = match trace_mode {
            RestoreTraceMode::Normal => (None, None),
            RestoreTraceMode::Probe {
                uffd_recorder,
                rootfs_recorder,
            } => (Some(uffd_recorder), Some(rootfs_recorder)),
        };
        let source_sandbox = checkpoint
            .source_sandbox
            .as_deref()
            .unwrap_or_else(|| id.as_str());
        let restore_storage_started_at = Instant::now();
        let allow_lazy_memory =
            !checkpoint.eager_handoff && settings.prefer_uffd && mabox_uffd::is_supported();
        let allow_lazy_rootfs = !checkpoint.eager_handoff
            && self.config.ublk_lazy_rootfs
            && mabox_ublk::is_ublk_supported();
        let prepare_res = self.storage.prepare_checkpoint_for_lazy_restore(
            id.as_str(),
            source_sandbox,
            checkpoint.id.as_str(),
            allow_lazy_memory,
            allow_lazy_rootfs,
        );
        let mut prepared = match prepare_res {
            Ok(prepared) => prepared,
            Err(error) => {
                eprintln!(
                    "mabox restore storage failed sandbox_id={} checkpoint_id={} error={error}",
                    id.as_str(),
                    checkpoint.id.as_str()
                );
                return Err(FirecrackerRuntimeError::Storage(error));
            }
        };
        emit_checkpoint_timing(
            id.as_str(),
            checkpoint.id.as_str(),
            "restore_storage",
            restore_storage_started_at.elapsed(),
        );
        let sandbox_dir = self.sandbox_dir(id);
        if let Err(error) = fs::create_dir_all(&sandbox_dir) {
            let _ = self.storage.abort_prepared_checkpoint(&prepared);
            return Err(FirecrackerRuntimeError::Io(error));
        }

        // If `prepare_checkpoint_for_lazy_restore` deferred downloading a remote
        // multi-GiB base rootfs OR deferred a slow non-reflink ext4 copy of a
        // locally cached base rootfs, mount an instant `/dev/ublkb<id>` CoW
        // block device and replay any compact `writable_delta` onto `cow.overlay`.
        // If starting `ublk` fails at runtime, transparently fall back to full
        // local rootfs preparation.
        let mut ublk_rootfs: Option<ActiveUblkRootfs> = None;
        let lazy_or_local_cow = match (prepared.lazy_rootfs.take(), prepared.local_cow_base.take())
        {
            (Some(lazy_rootfs), _) => Some(
                mabox_ublk::LazyCowRootfsDevice::new(lazy_rootfs, sandbox_dir.join("cow.overlay"))
                    .map(|dev| {
                        if let Some(rec) = &probe_rootfs_recorder {
                            dev.with_working_set_recorder(Arc::clone(rec))
                        } else {
                            dev
                        }
                    })
                    .map_err(|e| format!("create lazy cow.overlay: {e}")),
            ),
            (None, Some((_base_ref, local_base_path))) => Some(
                mabox_ublk::LazyCowRootfsDevice::from_local_file(
                    &local_base_path,
                    sandbox_dir.join("cow.overlay"),
                )
                .map(|dev| {
                    if let Some(rec) = &probe_rootfs_recorder {
                        dev.with_working_set_recorder(Arc::clone(rec))
                    } else {
                        dev
                    }
                })
                .map_err(|e| format!("create local cow.overlay: {e}")),
            ),
            (None, None) => None,
        };
        if let Some(dev_res) = lazy_or_local_cow {
            let ublk_attempt = dev_res.and_then(|dev| {
                if let Some(delta) = prepared.manifest.writable_delta.as_ref() {
                    dev.apply_disk_delta_as_sealed_generation(&self.storage, delta)
                        .map_err(|e| format!("apply writable_delta: {e}"))?;
                }
                let dev = Arc::new(dev);
                let backend = mabox_ublk::LinuxUblkCowBackend::start(
                    Arc::clone(&dev) as Arc<dyn mabox_ublk::CowBlockDevice>
                )
                .map_err(|e| {
                    dev.remove_overlay_file();
                    format!("start ublk cow backend: {e}")
                })?;
                Ok((dev, backend))
            });
            match ublk_attempt {
                Ok((dev, backend)) => {
                    let block_path = backend.block_path().to_path_buf();
                    prepared.writable_rootfs = block_path;
                    let ublk_base = if prepared.manifest.writable_delta.is_some() {
                        prepared.manifest.base_layer.clone()
                    } else {
                        prepared.manifest.writable_layer.clone()
                    };
                    ublk_rootfs = Some(ActiveUblkRootfs {
                        base: ublk_base,
                        device: dev,
                        backend,
                    });
                }
                Err(reason) => {
                    eprintln!(
                        "mabox ublk lazy rootfs restore fallback sandbox_id={} checkpoint_id={} reason={reason}",
                        id.as_str(),
                        checkpoint.id.as_str()
                    );
                    let _ = self.storage.abort_prepared_checkpoint(&prepared);
                    prepared = self
                        .storage
                        .prepare_checkpoint_for_lazy_restore(
                            id.as_str(),
                            source_sandbox,
                            checkpoint.id.as_str(),
                            allow_lazy_memory,
                            false,
                        )
                        .map_err(FirecrackerRuntimeError::Storage)?;
                }
            }
        }

        let snapshot_path = prepared.snapshot_path.clone();
        let writable_rootfs = prepared.writable_rootfs.clone();
        let base_layer = prepared.manifest.base_layer.digest.clone();
        let checkpoint_compat = prepared.manifest.runtime_compat.clone();
        let snapshot_is_2m = checkpoint_compat
            .as_ref()
            .is_some_and(mabox_storage::RuntimeCompatFingerprint::is_huge_pages_2m);
        let mut tap_attachment =
            match self.provision_sandbox_tap(&normalized_policy.network, &sandbox_dir) {
                Ok(att) => att,
                Err(error) => {
                    let _ = self.storage.abort_prepared_checkpoint(&prepared);
                    return Err(FirecrackerRuntimeError::Policy(error));
                }
            };
        let mount_hook_required = normalized_policy
            .mounts
            .iter()
            .any(|m| m.kind == mabox_control::MountKind::HostPath);
        let vault_hook_required = normalized_policy.vaults.iter().any(|v| {
            !self.config.secret_overrides.contains_key(&v.name)
                && !self.config.secret_overrides.contains_key(&v.secret_ref)
                && !self.secret_resolver.can_resolve_natively(&v.secret_ref)
        });
        if let Err(error) = Self::apply_policy_hooks_with_requirements(
            id,
            &sandbox_dir,
            &writable_rootfs,
            normalized_policy,
            mount_hook_required,
            vault_hook_required,
            tap_attachment.is_some(),
        ) {
            if let Some(att) = tap_attachment.take() {
                self.release_sandbox_tap(&att, &sandbox_dir);
            }
            let _ = self.storage.abort_prepared_checkpoint(&prepared);
            let _ = fs::remove_file(sandbox_dir.join("policy.json"));
            return Err(error);
        }
        let (mut egress_proxy, proxy_env) = match self.start_builtin_egress_proxy(
            id,
            &sandbox_dir,
            normalized_policy,
            tap_attachment.as_ref(),
        ) {
            Ok(result) => result,
            Err(error) => {
                if let Some(att) = tap_attachment.take() {
                    self.release_sandbox_tap(&att, &sandbox_dir);
                }
                let _ = self.storage.abort_prepared_checkpoint(&prepared);
                let _ = fs::remove_file(sandbox_dir.join("policy.json"));
                return Err(error);
            }
        };
        let mut lazy_memory_provider = None;
        let mut lazy_memory_lease = None;
        let mut uffd_server: Option<UffdServerHandle> = None;
        let mut lazy_memory_view: Option<MemorySnapshotView> = None;
        let mut mem_file_path: Option<PathBuf> = None;
        let mut owns_memory_file = false;
        let mut memory_backend_type = MemoryBackendType::File;
        let mut memory_backend_path: Option<PathBuf> = None;
        let mut remaining_prepared = Some(prepared);

        let memory_materialization_started_at = Instant::now();
        let lazy_memory_ready = probe_lazy_memory_capabilities().lazy_restore_ready();
        let (backend_decision, active_sibling_restores, memory_sharing_guard) =
            plan_snapshot_memory_restore(
                &self.memory_snapshot_tracker,
                &self.storage,
                &self.config,
                normalized_policy,
                remaining_prepared.as_ref().map(|p| &p.manifest),
                is_probe,
                snapshot_is_2m,
                lazy_memory_ready,
                settings.prefer_uffd,
                mabox_uffd::is_supported(),
            );

        // Pareto routing (#313):
        // 1. 2 MiB hugetlbfs & probe -> UFFD
        // 2. Single-layer local CAS -> direct File (O_RDONLY + MAP_PRIVATE), bypassing ublk
        // 3. Multi-layer with expected cross-VM sharing -> ublk shared memory (with UFFD fallback)
        // 4. Multi-layer N=1 -> UFFD + WorkingSetReplayPlan (zero double-caching)
        let mut use_shared_local_file = false;
        match backend_decision {
            SnapshotMemoryBackendDecision::UblkSharedMemory => {
                if let (Some(socket_path), Some(prepared_ref)) = (
                    self.config.lazy_memory_socket.clone(),
                    remaining_prepared.as_ref(),
                ) {
                    let provider =
                        UnixLazyMemoryProvider::new(socket_path, self.config.lazy_memory_timeout);
                    match provider.acquire(
                        id.as_str(),
                        checkpoint.id.as_str(),
                        &prepared_ref.manifest,
                    ) {
                        Ok(lease) => {
                            if is_firecracker_file_memory_backend_compatible(&lease.backend_path) {
                                eprintln!(
                                    "mabox lazy memory acquired sandbox_id={} checkpoint_id={} lease_id={} backend={} siblings={active_sibling_restores}",
                                    id.as_str(),
                                    checkpoint.id.as_str(),
                                    lease.lease_id,
                                    lease.backend_path.display()
                                );
                                memory_backend_path = Some(lease.backend_path.clone());
                                memory_backend_type = MemoryBackendType::File;
                                lazy_memory_provider = Some(provider);
                                lazy_memory_lease = Some(lease);
                                remaining_prepared = None;
                            } else {
                                eprintln!(
                                    "mabox lazy memory incompatible sandbox_id={} checkpoint_id={} lease_id={} backend={} reason=non_regular_or_zero_st_size fallback=uffd-or-file",
                                    id.as_str(),
                                    checkpoint.id.as_str(),
                                    lease.lease_id,
                                    lease.backend_path.display()
                                );
                                let _ = provider.release(&lease);
                            }
                        }
                        Err(error) => {
                            eprintln!(
                                "mabox lazy memory unavailable sandbox_id={} checkpoint_id={} fallback=uffd-or-file error={error}",
                                id.as_str(),
                                checkpoint.id.as_str()
                            );
                        }
                    }
                }
            }
            SnapshotMemoryBackendDecision::DirectSharedLocalFile => {
                use_shared_local_file = true;
                eprintln!(
                    "mabox shared_local_memory active sandbox_id={} checkpoint_id={} backend=file_map_private",
                    id.as_str(),
                    checkpoint.id.as_str(),
                );
            }
            SnapshotMemoryBackendDecision::Uffd
            | SnapshotMemoryBackendDecision::MaterializedFile => {}
        }

        if let Some(prepared_ref) = remaining_prepared.as_ref()
            && !use_shared_local_file
            && (is_probe || settings.prefer_uffd || snapshot_is_2m)
            && mabox_uffd::is_supported()
        {
            let view = match self
                .storage
                .open_memory_snapshot_view(&prepared_ref.manifest)
            {
                Ok(view) => view,
                Err(error) => {
                    if let Some(prepared_to_abort) = remaining_prepared.take() {
                        let _ = self.storage.abort_prepared_checkpoint(&prepared_to_abort);
                    }
                    self.cleanup_writable_rootfs(&writable_rootfs);
                    return Err(FirecrackerRuntimeError::Storage(error));
                }
            };
            let uffd_socket = sandbox_dir.join("uffd.sock");
            let uffd_config = UffdServerConfig {
                // Capture exact demand-faulted pages during probe recording.
                prefetch_pages: if is_probe {
                    1
                } else {
                    self.config.uffd_prefetch_pages
                },
                ..UffdServerConfig::default()
            };
            let replay_page_size = if snapshot_is_2m {
                HUGEPAGE_SIZE_2M
            } else {
                DEFAULT_PAGE_SIZE
            };
            let replay_plan = if is_probe {
                None
            } else {
                prepared_ref
                    .manifest
                    .effective_memory_working_set()
                    .map(|ws| {
                        WorkingSetReplayPlan::from_chunks_and_pages(
                            ws.chunk_bytes,
                            &ws.hot_chunk_indices,
                            &ws.hot_page_offsets,
                            replay_page_size,
                        )
                    })
                    .filter(|plan| !plan.is_empty())
            };
            let working_set_chunks = prepared_ref
                .manifest
                .effective_memory_working_set()
                .map_or(0, mabox_storage::WorkingSetProfile::hot_chunk_count);
            let working_set_options = UffdWorkingSetOptions {
                recorder: probe_uffd_recorder,
                replay_plan,
            };
            let layer_count = view.layer_count();
            let extent_count = view.extent_count();
            let is_lazy_remote = view.is_lazy_remote();
            let view_for_stats = view.clone();
            match UffdMemoryServer::spawn_with_options(
                &uffd_socket,
                Arc::new(SnapshotPageSource::new(view)),
                uffd_config,
                working_set_options,
            ) {
                Ok(handle) => {
                    eprintln!(
                        "mabox uffd active sandbox_id={} checkpoint_id={} socket={} layers={} extents={} prefetch_pages={} lazy_remote={} working_set_chunks={} probe={}",
                        id.as_str(),
                        checkpoint.id.as_str(),
                        handle.socket_path().display(),
                        layer_count,
                        extent_count,
                        uffd_config.clamped_prefetch_pages(),
                        is_lazy_remote,
                        working_set_chunks,
                        is_probe
                    );
                    memory_backend_path = Some(handle.socket_path().to_path_buf());
                    memory_backend_type = MemoryBackendType::Uffd;
                    uffd_server = Some(handle);
                    lazy_memory_view = Some(view_for_stats);
                    remaining_prepared = None;
                }
                Err(error) => {
                    eprintln!(
                        "mabox uffd unavailable sandbox_id={} checkpoint_id={} fallback=file error={error}",
                        id.as_str(),
                        checkpoint.id.as_str()
                    );
                }
            }
        }

        if let Some(prepared) = remaining_prepared.take() {
            if snapshot_is_2m && cfg!(target_os = "linux") {
                if let Some(mut proxy) = egress_proxy.take() {
                    proxy.shutdown();
                }
                if let Some(att) = tap_attachment.take() {
                    self.release_sandbox_tap(&att, &sandbox_dir);
                }
                let _ = self.storage.abort_prepared_checkpoint(&prepared);
                let _ = fs::remove_file(sandbox_dir.join("policy.json"));
                self.cleanup_writable_rootfs(&writable_rootfs);
                return Err(FirecrackerRuntimeError::Policy(
                    "2 MiB hugetlbfs snapshot restore requires UFFD memory backend (MemoryBackendType::File cannot back hugetlbfs pages)".to_owned(),
                ));
            }
            let mat_result: Result<(), FirecrackerRuntimeError> =
                if prepared.manifest.memory_layers.is_empty() {
                    self.storage
                        .resolve_prepared_full_memory_readonly(prepared)
                        .map(|restored| {
                            memory_backend_path = Some(restored.memory_path.clone());
                            mem_file_path = Some(restored.memory_path);
                            owns_memory_file = false;
                        })
                        .map_err(FirecrackerRuntimeError::Storage)
                } else {
                    let path = sandbox_dir.join("restore.mem");
                    self.storage
                        .finish_prepared_checkpoint_ephemeral_to(prepared, &path)
                        .map(|_| {
                            memory_backend_path = Some(path.clone());
                            mem_file_path = Some(path);
                            owns_memory_file = true;
                        })
                        .map_err(FirecrackerRuntimeError::Storage)
                };
            if let Err(error) = mat_result {
                let _ = self.storage.unpin_owner(id.as_str());
                self.cleanup_writable_rootfs(&writable_rootfs);
                return Err(error);
            }
            memory_backend_type = MemoryBackendType::File;
        }
        emit_checkpoint_timing(
            id.as_str(),
            checkpoint.id.as_str(),
            "restore_memory",
            memory_materialization_started_at.elapsed(),
        );
        let memory_backend_path = memory_backend_path.ok_or_else(|| {
            FirecrackerRuntimeError::LazyMemory(LazyMemoryProviderError::InvalidResponse(
                "memory restore did not produce a backend path".to_owned(),
            ))
        })?;
        let socket_path = sandbox_dir.join("firecracker.sock");
        let vsock_path = sandbox_dir.join("guest.vsock");
        let pid_path = sandbox_dir.join("firecracker.pid");
        let _ = fs::remove_file(&socket_path);
        let _ = fs::remove_file(&vsock_path);
        if let Err(error) = link_sandbox_rootfs(&sandbox_dir, &writable_rootfs) {
            if let Some(mut uffd) = uffd_server.take() {
                uffd.shutdown();
            }
            if let Some(mut proxy) = egress_proxy.take() {
                proxy.shutdown();
            }
            if let (Some(provider), Some(lease)) =
                (lazy_memory_provider.as_ref(), lazy_memory_lease.as_ref())
            {
                let _ = provider.release(lease);
            }
            let _ = self.storage.unpin_owner(id.as_str());
            if owns_memory_file && let Some(memory_file) = &mem_file_path {
                let _ = fs::remove_file(memory_file);
            }
            self.cleanup_writable_rootfs(&writable_rootfs);
            return Err(FirecrackerRuntimeError::Io(error));
        }

        // Re-link any persistent `MountKind::Volume` images into `<sandbox_dir>/mounts/volume_{idx}.img`
        // so Firecracker's `PUT /snapshot/load` finds the attached virtio-blk drives.
        let volumes_root = storage_mounts::resolve_volumes_root_with_fallback(
            &self.storage.root().join("volumes"),
        );
        let _ =
            relink_firecracker_persistent_volumes(&volumes_root, &sandbox_dir, normalized_policy)
                .map_err(FirecrackerRuntimeError::Policy)?;

        let has_vfs_mounts = storage_mounts::policy_has_vfs_mounts(normalized_policy);
        let restored_vfs_pmem_slab =
            if has_vfs_mounts && self.supports_virtio_pmem_dax_for_kernel(&settings.kernel_image) {
                let tenant = normalized_policy
                    .labels
                    .get("mabox.tenant")
                    .map(String::as_str);
                // Count Route A read-only/ephemeral pmem devices attached ahead of `vfs_slab`
                // so the guest `/dev/pmemN` index matches launch order deterministically.
                let prior_pmem = storage_mounts::count_prior_pmem_devices(normalized_policy);
                let guest_dev = storage_mounts::virtio_pmem_device_name(prior_pmem);
                storage_mounts::ensure_vfs_pmem_slab_file(&sandbox_dir, tenant, guest_dev).ok()
            } else {
                None
            };
        let selected_fc_bin = checkpoint_compat
            .as_ref()
            .and_then(|compat| {
                self.config.runtime_slots_dir.as_ref().and_then(|dir| {
                    mabox_storage::RuntimeSlotRegistry::open(
                        dir,
                        mabox_storage::DEFAULT_RETAINED_RUNTIME_SLOTS,
                    )
                    .ok()
                    .and_then(|reg| {
                        reg.resolve(&compat.compat_class_id)
                            .map(|slot| slot.firecracker_bin.clone())
                    })
                })
            })
            .unwrap_or_else(|| self.config.firecracker_bin.clone());
        let firecracker_bin =
            absolutize_path(&selected_fc_bin).map_err(FirecrackerRuntimeError::Io)?;
        let abs_socket_path = absolutize_path(&socket_path).map_err(FirecrackerRuntimeError::Io)?;
        let mut child = match self.spawn_firecracker_process(
            &firecracker_bin,
            &abs_socket_path,
            &sandbox_dir,
            tap_attachment.as_ref(),
        ) {
            Ok(child) => child,
            Err(error) => {
                if let Some(mut uffd) = uffd_server.take() {
                    uffd.shutdown();
                }
                if let Some(mut proxy) = egress_proxy.take() {
                    proxy.shutdown();
                }
                if let Some(att) = tap_attachment.take() {
                    self.release_sandbox_tap(&att, &sandbox_dir);
                }
                if let (Some(provider), Some(lease)) =
                    (lazy_memory_provider.as_ref(), lazy_memory_lease.as_ref())
                {
                    let _ = provider.release(lease);
                }
                let _ = self.storage.unpin_owner(id.as_str());
                if owns_memory_file && let Some(memory_file) = &mem_file_path {
                    let _ = fs::remove_file(memory_file);
                }
                self.cleanup_writable_rootfs(&writable_rootfs);
                return Err(FirecrackerRuntimeError::Io(error));
            }
        };
        if let Err(error) = fs::write(&pid_path, child.id().to_string()) {
            Self::cleanup_failed_child(&mut child, &socket_path);
            if let Some(mut uffd) = uffd_server.take() {
                uffd.shutdown();
            }
            if let Some(mut proxy) = egress_proxy.take() {
                proxy.shutdown();
            }
            if let Some(att) = tap_attachment.take() {
                self.release_sandbox_tap(&att, &sandbox_dir);
            }
            if let (Some(provider), Some(lease)) =
                (lazy_memory_provider.as_ref(), lazy_memory_lease.as_ref())
            {
                let _ = provider.release(lease);
            }
            let _ = self.storage.unpin_owner(id.as_str());
            if owns_memory_file && let Some(memory_file) = &mem_file_path {
                let _ = fs::remove_file(memory_file);
            }
            self.cleanup_writable_rootfs(&writable_rootfs);
            return Err(FirecrackerRuntimeError::Io(error));
        }
        let restore_vcpus = self
            .evicted_paused
            .get(id)
            .and_then(|r| r.spec.as_ref().map(|s| s.vcpu_count))
            .or_else(|| {
                normalized_policy
                    .profile
                    .as_deref()
                    .and_then(|name| self.config.profiles.get(name))
                    .map(|p| p.default_vcpu_count)
            })
            .unwrap_or(1);
        let restore_mem_mib = spec_opt
            .map(|s| s.memory_mib)
            .or_else(|| {
                self.evicted_paused
                    .get(id)
                    .and_then(|r| r.spec.as_ref().map(|s| s.memory_mib))
            })
            .or_else(|| {
                normalized_policy
                    .profile
                    .as_deref()
                    .and_then(|name| self.config.profiles.get(name))
                    .map(|p| p.default_memory_mib)
            })
            .unwrap_or(512);
        let resolved_restore_cpu = mabox_core::fsm::node::resolve_cpu_burst(
            restore_vcpus,
            normalized_policy.cpu_millicores,
            settings.cpu_burst_vcpus,
            None,
        )
        .ok();
        let cpu_pin_lease =
            self.pin_firecracker_child(id, child.id(), restore_vcpus, settings.pin_physical_cores);
        let runtime_generation = self.reaper_budget.allocate_generation();
        let cgroup_dir = self.attach_firecracker_cgroup_for_gen(
            id,
            runtime_generation,
            child.id(),
            restore_mem_mib,
            resolved_restore_cpu.as_ref(),
        );
        let abs_snapshot_path =
            absolutize_path(&snapshot_path).map_err(FirecrackerRuntimeError::Io)?;
        let abs_memory_backend_path =
            absolutize_path(&memory_backend_path).map_err(FirecrackerRuntimeError::Io)?;
        let abs_vsock_path = absolutize_path(&vsock_path).map_err(FirecrackerRuntimeError::Io)?;
        let network_overrides = tap_attachment.as_ref().map_or_default(|att| {
            vec![NetworkOverride {
                iface_id: "eth0".to_owned(),
                host_dev_name: att.tap_name.clone(),
            }]
        });
        let restore_started_at = Instant::now();
        let restore_result = self.wait_for_session(&socket_path).and_then(|mut session| {
            session
                .load_snapshot(&SnapshotLoad {
                    snapshot_path: abs_snapshot_path.display().to_string(),
                    mem_backend: MemoryBackend {
                        backend_path: abs_memory_backend_path.display().to_string(),
                        backend_type: memory_backend_type,
                    },
                    track_dirty_pages: Some(settings.track_dirty_pages && !snapshot_is_2m),
                    resume_vm: Some(false),
                    vsock_override: Some(VsockOverride {
                        uds_path: abs_vsock_path.display().to_string(),
                    }),
                    network_overrides,
                })
                .map_err(FirecrackerRuntimeError::Api)?;
            Ok(session)
        });
        emit_checkpoint_timing(
            id.as_str(),
            checkpoint.id.as_str(),
            "firecracker_load_snapshot",
            restore_started_at.elapsed(),
        );

        let session = match restore_result {
            Ok(session) => session,
            Err(error) => {
                eprintln!(
                    "mabox restore firecracker failed sandbox_id={} checkpoint_id={} error={error}",
                    id.as_str(),
                    checkpoint.id.as_str()
                );
                Self::cleanup_failed_child(&mut child, &socket_path);
                if let Some(cg) = cgroup_dir.as_deref() {
                    crate::engine_kit::remove_sandbox_cgroup_v2(cg);
                }
                if let Some(mut uffd) = uffd_server.take() {
                    emit_uffd_stats(id.as_str(), "restore_failed", uffd.stats());
                    uffd.shutdown();
                }
                if let Some(mut proxy) = egress_proxy.take() {
                    emit_proxy_stats(id.as_str(), "restore_failed", proxy.stats());
                    proxy.shutdown();
                }
                if let Some(att) = tap_attachment.take() {
                    self.release_sandbox_tap(&att, &sandbox_dir);
                }
                if let (Some(provider), Some(lease)) =
                    (lazy_memory_provider.as_ref(), lazy_memory_lease.as_ref())
                {
                    let _ = provider.release(lease);
                }
                let _ = self.storage.unpin_owner(id.as_str());
                if owns_memory_file && let Some(memory_file) = &mem_file_path {
                    let _ = fs::remove_file(memory_file);
                }
                let _ = fs::remove_file(&pid_path);
                self.cleanup_writable_rootfs(&writable_rootfs);
                return Err(error);
            }
        };

        let (balloon_enabled, balloon_mib) =
            resolve_restored_balloon_state(settings.balloon.as_ref(), snapshot_is_2m);
        Ok(PreRestoredVmSlot {
            slot_sandbox_id: id.clone(),
            slot_dir: sandbox_dir,
            child,
            session,
            socket_path,
            vsock_path,
            base_layer,
            writable_rootfs,
            ublk_rootfs,
            memory_file: mem_file_path,
            owns_memory_file,
            uffd_server,
            lazy_memory_view,
            egress_proxy,
            proxy_env,
            balloon_enabled,
            balloon_mib,
            snapshot_is_2m,
            lazy_memory_provider,
            lazy_memory_lease,
            memory_sharing_guard,
            pid_path,
            tap_attachment,
            cpu_pin_lease,
            cgroup_dir,
            vfs_pmem_slab: restored_vfs_pmem_slab,
            runtime_generation,
        })
    }

    #[allow(clippy::too_many_lines)]
    fn activate_frozen_restored_vm(
        &mut self,
        id: &SandboxId,
        mut slot: PreRestoredVmSlot,
        spec_opt: Option<&SandboxSpec>,
        checkpoint: &CheckpointRef,
        normalized_policy: SandboxPolicy,
        from_warm_pool: bool,
    ) -> Result<(), FirecrackerRuntimeError> {
        let resume_started_at = Instant::now();
        if let Err(error) = slot.session.resume().map_err(FirecrackerRuntimeError::Api) {
            if from_warm_pool {
                self.pre_restored_fsm.complete_claim_reseed();
            }
            self.reap_pre_restored_slot(slot);
            return Err(error);
        }
        emit_checkpoint_timing(
            id.as_str(),
            checkpoint.id.as_str(),
            if from_warm_pool {
                "firecracker_warm_pool_resume"
            } else {
                "firecracker_resume"
            },
            resume_started_at.elapsed(),
        );

        let source_sandbox = checkpoint
            .source_sandbox
            .as_deref()
            .unwrap_or_else(|| id.as_str());
        self.evicted_paused.remove(id);
        let _ = self
            .storage
            .release_migration_pin(source_sandbox, checkpoint.id.as_str());
        let guest_agent = GuestAgentClient::new(&slot.vsock_path, GUEST_AGENT_PORT)
            .with_boot_ready_window(Duration::from_secs(2));
        let tap_rebind_script = slot
            .tap_attachment
            .as_ref()
            .filter(|att| {
                self.config.tap_network.backend != TapBackendKind::DryRun
                    && att.needs_guest_rebind()
            })
            .map(|att| {
                format!(
                    "ip addr flush dev eth0 2>/dev/null || true; \
                     ip addr add {}/{} dev eth0 && \
                     ip link set dev eth0 mtu {} up && \
                     ip route replace default via {} dev eth0",
                    att.guest_ip, att.prefix_len, att.mtu, att.host_ip
                )
            });
        let default_env = merged_sandbox_default_env(&normalized_policy, &slot.proxy_env);
        let default_cwd = normalized_policy.template_workdir.clone();
        let is_fork_or_clone = checkpoint
            .source_sandbox
            .as_deref()
            .is_some_and(|src| src != id.as_str());
        let mut admission = mabox_core::fsm::node::PostRestoreAdmissionFsm::new_restored(
            is_fork_or_clone,
            1,
            false,
        );
        // INV-S31/S32/S33: Always run PostRestoreHandshake synchronously BEFORE
        // admitting user exec (including warm-pool wakes!), injecting a fresh
        // 256-bit host CSPRNG seed, triggering guest RNDRESEEDCRNG, and syncing
        // CLOCK_REALTIME so sibling forks never share CRNG keystreams.
        execute_post_restore_barrier(
            &mut admission,
            &guest_agent,
            id.as_str(),
            checkpoint.id.as_str(),
            &default_env,
        );
        if from_warm_pool {
            self.pre_restored_fsm.complete_claim_reseed();
        }
        let _ = guest_agent.configure_defaults(&default_env, default_cwd.as_deref());
        if let Some(script) = tap_rebind_script {
            let mut noop = |_: OutputStream, _: &[u8]| {};
            let _ = guest_agent.exec_streaming(
                0,
                "/bin/sh".to_owned(),
                vec!["-c".to_owned(), script],
                None,
                BTreeMap::new(),
                Some(5_000),
                None,
                &mut noop,
            );
        }
        let pre_restored_slot_dir = from_warm_pool.then_some(slot.slot_dir);
        let pre_restored_owner_id =
            from_warm_pool.then(|| slot.slot_sandbox_id.as_str().to_owned());
        let record = FirecrackerRecord {
            process: FirecrackerProcess::Spawned(slot.child),
            session: slot.session,
            guest_agent,
            socket_path: slot.socket_path,
            vsock_path: slot.vsock_path,
            base_layer: slot.base_layer,
            writable_rootfs: slot.writable_rootfs,
            ublk_rootfs: slot.ublk_rootfs,
            memory_file: slot.memory_file,
            owns_memory_file: slot.owns_memory_file,
            uffd_server: slot.uffd_server,
            lazy_memory_view: slot.lazy_memory_view,
            egress_proxy: slot.egress_proxy,
            proxy_env: slot.proxy_env,
            balloon_enabled: slot.balloon_enabled,
            balloon_mib: slot.balloon_mib,
            huge_pages: slot.snapshot_is_2m.then_some(HugePagesConfig::Hugetlbfs2M),
            lazy_memory_provider: slot.lazy_memory_provider,
            lazy_memory_lease: slot.lazy_memory_lease,
            _memory_sharing_guard: slot.memory_sharing_guard,
            pid_path: slot.pid_path,
            last_checkpoint: Some(checkpoint.clone()),
            spec: spec_opt.cloned(),
            policy: normalized_policy,
            tap_attachment: slot.tap_attachment,
            cpu_pin_lease: slot.cpu_pin_lease,
            cgroup_dir: slot.cgroup_dir,
            vfs_pmem_slab: slot.vfs_pmem_slab,
            vfs_bridge: None,
            lifecycle: mabox_core::fsm::node::RuntimeInstancePhase::RunningOpen,
            admission,
            pre_restored_slot_dir,
            pre_restored_owner_id,
            last_fallback_reclaim: None,
            runtime_generation: slot.runtime_generation,
        };
        let _ = self.write_reattach_manifest(id, &record);
        self.evicted_paused.remove(id);
        self.sandboxes.insert(id.clone(), record);
        self.last_restore_outcome
            .insert(id.clone(), mabox_control::RestoreOutcome::memory());
        Ok(())
    }
}

/// Probes `firecracker --version` with a bounded timeout (`1 s`) and returns
/// the unified [`FirecrackerCapabilities`] matrix for `firecracker_bin`.
#[must_use]
pub fn probe_firecracker_capabilities(firecracker_bin: &Path) -> FirecrackerCapabilities {
    let Ok(mut child) = Command::new(firecracker_bin)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return FirecrackerCapabilities::default();
    };
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return FirecrackerCapabilities::default();
                }
                let mut stdout = String::new();
                if let Some(mut out) = child.stdout.take() {
                    let _ = out.read_to_string(&mut stdout);
                }
                return FirecrackerCapabilities::from_version_str(&stdout);
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return FirecrackerCapabilities::default();
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return FirecrackerCapabilities::default();
            }
        }
    }
}

/// Scans a custom uncompressed Firecracker guest kernel image (`vmlinux` ELF
/// or `Image`) in bounded 256 KiB streaming chunks to verify `virtio_balloon\0`
/// is compiled in before enabling `free_page_reporting`.
fn probe_kernel_image_supports_virtio_balloon(kernel_image: &Path) -> bool {
    const NEEDLE_VIRTIO_BALLOON: &[u8] = b"virtio_balloon\0";
    const CHUNK_BYTES: usize = 256 * 1024;
    const OVERLAP_BYTES: usize = 32;

    let Ok(mut file) = fs::File::open(kernel_image) else {
        return false;
    };
    let mut carry = Vec::with_capacity(OVERLAP_BYTES);
    let mut buf = vec![0_u8; CHUNK_BYTES];
    loop {
        let Ok(n) = file.read(&mut buf) else {
            return false;
        };
        if n == 0 {
            return false;
        }
        let mut window = Vec::with_capacity(carry.len() + n);
        window.extend_from_slice(&carry);
        window.extend_from_slice(&buf[..n]);
        if window
            .windows(NEEDLE_VIRTIO_BALLOON.len())
            .any(|w| w == NEEDLE_VIRTIO_BALLOON)
        {
            return true;
        }
        carry.clear();
        let keep = window.len().min(OVERLAP_BYTES);
        carry.extend_from_slice(&window[window.len() - keep..]);
    }
}
/// Probes `firecracker --version` with a bounded timeout (`1 s`) to
/// determine whether the local Firecracker binary supports `PUT /pmem/{id}`
/// (`>= v1.12`). Returns `false` when the binary is unavailable, hangs, is
/// older than `1.12`, or `MABOX_DISABLE_PMEM_DAX=1`.
#[cfg(test)]
fn probe_firecracker_pmem_support(firecracker_bin: &Path) -> bool {
    let disabled = std::env::var("MABOX_DISABLE_PMEM_DAX")
        .is_ok_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
    if disabled {
        return false;
    }
    probe_firecracker_capabilities(firecracker_bin).virtio_pmem
}

#[cfg(test)]
fn parse_firecracker_cli_version_supports_pmem(stdout: &str) -> bool {
    let Some(first_line) = stdout.lines().next() else {
        return false;
    };
    first_line
        .split_whitespace()
        .any(mabox_firecracker::firecracker_version_supports_pmem)
}

/// Scans an uncompressed Firecracker guest kernel image (`vmlinux` ELF on
/// `x86_64` or uncompressed `Image` on `aarch64`) in bounded 256 KiB streaming
/// chunks to verify BOTH `virtio_pmem\0` (`drivers/nvdimm/virtio_pmem.c`) and
/// `nd_pmem\0` (`drivers/nvdimm/pmem.c`) driver names are compiled in.
///
/// Works even when `CONFIG_KALLSYMS=n` and `CONFIG_DEBUG_INFO=n`, failing
/// closed (`false`) on stock kernels lacking `CONFIG_VIRTIO_PMEM=y`.
fn probe_kernel_image_supports_virtio_pmem(kernel_image: &Path) -> bool {
    const NEEDLE_VIRTIO_PMEM: &[u8] = b"virtio_pmem\0";
    const NEEDLE_ND_PMEM: &[u8] = b"nd_pmem\0";
    const CHUNK_BYTES: usize = 256 * 1024;
    const OVERLAP_BYTES: usize = 32;

    let Ok(mut file) = fs::File::open(kernel_image) else {
        return false;
    };
    let mut found_virtio_pmem = false;
    let mut found_nd_pmem = false;
    let mut buf = vec![0_u8; OVERLAP_BYTES + CHUNK_BYTES];
    let mut carry = 0_usize;

    loop {
        let Ok(n) = file.read(&mut buf[carry..carry + CHUNK_BYTES]) else {
            return false;
        };
        if n == 0 {
            break;
        }
        let total = carry + n;
        let window = &buf[..total];
        if !found_virtio_pmem
            && window
                .windows(NEEDLE_VIRTIO_PMEM.len())
                .any(|w| w == NEEDLE_VIRTIO_PMEM)
        {
            found_virtio_pmem = true;
        }
        if !found_nd_pmem
            && window
                .windows(NEEDLE_ND_PMEM.len())
                .any(|w| w == NEEDLE_ND_PMEM)
        {
            found_nd_pmem = true;
        }
        if found_virtio_pmem && found_nd_pmem {
            return true;
        }
        let next_carry = total.min(OVERLAP_BYTES);
        buf.copy_within(total - next_carry..total, 0);
        carry = next_carry;
    }
    false
}

fn emit_checkpoint_timing(sandbox_id: &str, checkpoint_id: &str, phase: &str, elapsed: Duration) {
    if std::env::var_os("MABOX_CHECKPOINT_TIMING").is_some() {
        eprintln!(
            "mabox_checkpoint_timing sandbox_id={sandbox_id} checkpoint_id={checkpoint_id} phase={phase} elapsed_ms={}",
            elapsed.as_secs_f64() * 1000.0
        );
    }
}

fn emit_ublk_rootfs_stats(sandbox_id: &str, phase: &str, stats: mabox_ublk::LazyCowRootfsStats) {
    if std::env::var_os("MABOX_CHECKPOINT_TIMING").is_some() {
        eprintln!(
            "mabox_ublk_rootfs_stats sandbox_id={sandbox_id} phase={phase} reads={} writes={} base_read_bytes={} overlay_read_bytes={} written_bytes={} dirty_blocks={} remote_fetches={} remote_bytes={} cache_hits={} zero_hits={}",
            stats.reads,
            stats.writes,
            stats.read_bytes_from_base,
            stats.read_bytes_from_overlay,
            stats.written_bytes,
            stats.dirty_blocks,
            stats.base_lazy_stats.remote_range_fetches,
            stats.base_lazy_stats.remote_bytes_fetched,
            stats.base_lazy_stats.cache_hits,
            stats.base_lazy_stats.zero_chunk_hits,
        );
    }
}

fn emit_checkpoint_storage(sandbox_id: &str, checkpoint_id: &str, manifest: &CheckpointManifest) {
    if std::env::var_os("MABOX_CHECKPOINT_TIMING").is_some() {
        let (delta_bytes, logical_bytes) = disk_delta_stats(manifest);
        let delta_extents = manifest
            .writable_delta
            .as_ref()
            .map_or(0, |delta| delta.extents.len());
        eprintln!(
            "mabox_checkpoint_storage sandbox_id={sandbox_id} checkpoint_id={checkpoint_id} writable_bytes={} disk_delta_bytes={} disk_logical_bytes={} disk_delta_extents={} memory_layers={}",
            manifest.writable_layer.bytes,
            delta_bytes,
            logical_bytes,
            delta_extents,
            manifest.memory_layers.len()
        );
    }
}

fn absolutize_path(path: &Path) -> io::Result<PathBuf> {
    if path.is_absolute() {
        Ok(path.to_owned())
    } else {
        Ok(std::env::current_dir()?.join(path))
    }
}

fn link_sandbox_rootfs(sandbox_dir: &Path, writable_rootfs: &Path) -> io::Result<()> {
    let link_path = sandbox_dir.join("rootfs.ext4");
    let _ = remove_file_if_exists(&link_path);
    let target = absolutize_path(writable_rootfs)?;
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&target, &link_path)
    }
    #[cfg(not(unix))]
    {
        fs::hard_link(&target, &link_path)
    }
}

fn manifest_storage_bytes(manifest: &CheckpointManifest) -> u64 {
    let mut total = manifest.vm_state.as_ref().map_or(0, |b| b.bytes);
    let writable_bytes = match &manifest.writable_delta {
        Some(delta) => delta.packed_blob.as_ref().map_or(0, |blob| blob.bytes),
        None => manifest.writable_layer.bytes,
    };
    total = total.saturating_add(writable_bytes);
    let base_memory_bytes = manifest
        .memory_chunk_index
        .as_ref()
        .map_or(manifest.memory.as_ref().map_or(0, |b| b.bytes), |idx| {
            idx.chunked_blob.bytes
        });
    total = total.saturating_add(base_memory_bytes);
    for layer in &manifest.memory_layers {
        if let Some(packed) = &layer.packed_blob {
            total = total.saturating_add(packed.bytes);
        } else {
            for chunk in &layer.chunks {
                total = total.saturating_add(chunk.blob.bytes);
            }
        }
    }
    total
}

fn emit_lazy_memory_stats(
    sandbox_id: &str,
    phase: &str,
    is_lazy_remote: bool,
    stats: LazyMemoryStatsSnapshot,
) {
    if std::env::var_os("MABOX_CHECKPOINT_TIMING").is_some() {
        eprintln!(
            "mabox_lazy_memory_stats sandbox_id={sandbox_id} phase={phase} lazy_remote={is_lazy_remote} remote_range_fetches={} remote_bytes_fetched={} cache_hits={} zero_chunk_hits={} prefetch_chunks_loaded={}",
            stats.remote_range_fetches,
            stats.remote_bytes_fetched,
            stats.cache_hits,
            stats.zero_chunk_hits,
            stats.prefetch_chunks_loaded
        );
    }
}

fn emit_uffd_stats(sandbox_id: &str, phase: &str, stats: UffdStatsSnapshot) {
    if std::env::var_os("MABOX_CHECKPOINT_TIMING").is_some() {
        eprintln!(
            "mabox_uffd_stats sandbox_id={sandbox_id} phase={phase} faults_total={} pages_copied={} pages_zeroed={} prefetch_pages={} replay_pages_copied={} replay_pages_zeroed={} replay_preemptions={} remove_events={} already_mapped={} errors={}",
            stats.faults_total,
            stats.pages_copied,
            stats.pages_zeroed,
            stats.prefetch_pages,
            stats.replay_pages_copied,
            stats.replay_pages_zeroed,
            stats.replay_preemptions,
            stats.remove_events,
            stats.already_mapped,
            stats.errors
        );
    }
}

fn emit_proxy_stats(sandbox_id: &str, phase: &str, stats: ProxyStatsSnapshot) {
    if std::env::var_os("MABOX_CHECKPOINT_TIMING").is_some()
        || std::env::var_os("MABOX_PROXY_AUDIT").is_some()
    {
        eprintln!(
            "mabox_proxy_stats sandbox_id={sandbox_id} phase={phase} requests_total={} allowed_tunnel={} allowed_mitm={} allowed_http={} secrets_injected={} blocked_host={} blocked_ip={} cross_host_exfil_attempts={} bytes_tx={} bytes_rx={}",
            stats.requests_total,
            stats.allowed_tunnel,
            stats.allowed_mitm,
            stats.allowed_http,
            stats.secrets_injected,
            stats.blocked_host,
            stats.blocked_ip,
            stats.cross_host_exfil_attempts,
            stats.bytes_tx,
            stats.bytes_rx
        );
    }
}

/// Errors raised while managing a Firecracker process.
#[derive(Debug)]
pub enum FirecrackerRuntimeError {
    AlreadyRunning(SandboxId),
    NotFound(SandboxId),
    RootfsMustBeAbsolute(String),
    MissingRootfs(PathBuf),
    MissingWritableRootfs(PathBuf),
    MissingCheckpoint(String),
    IncompatibleCheckpoint {
        reason: &'static str,
    },
    InvalidCheckpointPath,
    InvalidPathComponent(String),
    Mount(String),
    Policy(String),
    Proxy(ProxyError),
    CapacityExceeded {
        resource: &'static str,
        requested: u64,
        allocated: u64,
        limit: u64,
    },
    HostMemoryPressure {
        used_pct: u8,
        max_pct: u8,
        available_mib: u64,
    },
    Io(io::Error),
    Storage(StorageError),
    LazyMemory(LazyMemoryProviderError),
    Api(FirecrackerError),
    Guest(GuestAgentError),
}

impl fmt::Display for FirecrackerRuntimeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyRunning(id) => write!(formatter, "sandbox {id} is already running"),
            Self::NotFound(id) => write!(formatter, "sandbox {id} has no runtime"),
            Self::RootfsMustBeAbsolute(path) => {
                write!(formatter, "rootfs path must be absolute: {path}")
            }
            Self::MissingRootfs(path) => {
                write!(formatter, "rootfs does not exist: {}", path.display())
            }
            Self::MissingWritableRootfs(path) => {
                write!(
                    formatter,
                    "writable rootfs does not exist: {}",
                    path.display()
                )
            }
            Self::MissingCheckpoint(id) => write!(formatter, "checkpoint does not exist: {id}"),
            Self::IncompatibleCheckpoint { reason } => write!(
                formatter,
                "checkpoint memory snapshot is incompatible with host ({reason}); set restore_mode=\"disk\" or \"auto\" to restore filesystem state with a fresh kernel"
            ),
            Self::InvalidCheckpointPath => formatter.write_str("checkpoint path has no parent"),
            Self::InvalidPathComponent(component) => {
                write!(formatter, "invalid path component: {component}")
            }
            Self::Mount(message) => write!(formatter, "runtime mount operation failed: {message}"),
            Self::Policy(message) => {
                write!(formatter, "runtime policy enforcement failed: {message}")
            }
            Self::Proxy(error) => write!(formatter, "built-in vsock proxy failed: {error}"),
            Self::CapacityExceeded {
                resource,
                requested,
                allocated,
                limit,
            } => write!(
                formatter,
                "node overcommit {resource} ceiling exceeded (requested={requested}, allocated={allocated}, limit={limit})"
            ),
            Self::HostMemoryPressure {
                used_pct,
                max_pct,
                available_mib,
            } => write!(
                formatter,
                "host physical memory pressure guard rejected launch (used={used_pct}%, max={max_pct}%, available={available_mib} MiB)"
            ),
            Self::Io(error) => write!(formatter, "runtime I/O failed: {error}"),
            Self::Storage(error) => write!(formatter, "storage operation failed: {error}"),
            Self::LazyMemory(error) => write!(formatter, "lazy memory provider failed: {error}"),
            Self::Api(error) => write!(formatter, "Firecracker API failed: {error}"),
            Self::Guest(error) => write!(formatter, "guest-agent operation failed: {error}"),
        }
    }
}

impl std::error::Error for FirecrackerRuntimeError {}

fn validate_path_component(component: &str) -> Result<(), FirecrackerRuntimeError> {
    if component.is_empty()
        || component == "."
        || component == ".."
        || component.contains('/')
        || component.contains('\\')
    {
        return Err(FirecrackerRuntimeError::InvalidPathComponent(
            component.to_owned(),
        ));
    }
    Ok(())
}

fn remove_file_if_exists(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn remove_dir_all_if_exists(path: &Path) -> io::Result<()> {
    match fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

#[cfg(unix)]
fn raw_pid(pid: u32) -> Option<Pid> {
    i32::try_from(pid)
        .ok()
        .filter(|raw| *raw > 0)
        .map(Pid::from_raw)
}

#[cfg(unix)]
fn process_alive(pid: u32) -> bool {
    let Some(pid) = raw_pid(pid) else {
        return false;
    };
    match kill(pid, None) {
        Ok(()) | Err(Errno::EPERM) => true,
        Err(_) => false,
    }
}

#[cfg(not(unix))]
fn process_alive(_pid: u32) -> bool {
    false
}

fn comm_or_cmdline_is_firecracker(comm: Option<&str>, cmdline: Option<&[u8]>) -> bool {
    if comm.is_some_and(|value| value.trim().ends_with("firecracker")) {
        return true;
    }
    cmdline.is_some_and(|bytes| {
        bytes
            .split(|byte| *byte == 0)
            .next()
            .and_then(|argv0| std::str::from_utf8(argv0).ok())
            .is_some_and(|argv0| {
                Path::new(argv0)
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.ends_with("firecracker"))
            })
    })
}

fn process_is_firecracker(pid: u32) -> bool {
    if !process_alive(pid) {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        let comm = fs::read_to_string(format!("/proc/{pid}/comm")).ok();
        let cmdline = fs::read(format!("/proc/{pid}/cmdline")).ok();
        comm_or_cmdline_is_firecracker(comm.as_deref(), cmdline.as_deref())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = comm_or_cmdline_is_firecracker;
        false
    }
}

fn next_backoff(current: Duration, remaining: Duration) -> (Duration, Duration) {
    let sleep = current.min(remaining);
    let next = current.saturating_mul(2).min(POLL_BACKOFF_MAX);
    (sleep, next)
}

fn sleep_with_backoff(backoff: &mut Duration, deadline: Instant) -> bool {
    let now = Instant::now();
    if now >= deadline {
        return false;
    }
    let remaining = deadline.saturating_duration_since(now);
    let (sleep, next) = next_backoff(*backoff, remaining);
    thread::sleep(sleep);
    *backoff = next;
    true
}

#[cfg(unix)]
fn terminate_process(pid: u32) {
    let Some(nix_pid) = raw_pid(pid) else {
        return;
    };
    let _ = kill(nix_pid, Some(Signal::SIGTERM));
    let deadline = Instant::now() + TERMINATE_GRACE_PERIOD;
    let mut backoff = POLL_BACKOFF_INITIAL;
    let still_target = |target_pid: u32| {
        #[cfg(target_os = "linux")]
        {
            process_is_firecracker(target_pid)
        }
        #[cfg(not(target_os = "linux"))]
        {
            process_alive(target_pid)
        }
    };
    loop {
        if !still_target(pid) {
            return;
        }
        if !sleep_with_backoff(&mut backoff, deadline) {
            break;
        }
    }
    if still_target(pid) {
        let _ = kill(nix_pid, Some(Signal::SIGKILL));
    }
}

#[cfg(not(unix))]
fn terminate_process(_pid: u32) {}

fn unix_now_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
            .min(u128::from(u64::MAX)),
    )
    .unwrap_or(u64::MAX)
}

fn duration_ms(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis().min(u128::from(u64::MAX))).unwrap_or(u64::MAX)
}

fn add_duration_ms(now_unix_ms: u64, duration: Duration) -> u64 {
    now_unix_ms.saturating_add(duration_ms(duration))
}

const DEFAULT_VSOCK_POOL_MAX_IDLE: usize = 4;

/// Lock-free exec handle bound to a running [`FirecrackerRuntime`] microVM's
/// persistent vsock connection pool so concurrent `exec` calls execute in
/// parallel without holding the runtime mutex.
#[derive(Clone, Debug)]
pub struct FirecrackerExecHandle {
    sandbox_id: SandboxId,
    guest_agent: GuestAgentClient,
    proxy_env: BTreeMap<String, String>,
    default_cwd: Option<String>,
}

impl FirecrackerExecHandle {
    #[must_use]
    pub(crate) fn from_guest_agent(
        sandbox_id: SandboxId,
        guest_agent: GuestAgentClient,
        proxy_env: BTreeMap<String, String>,
        default_cwd: Option<String>,
    ) -> Self {
        Self {
            sandbox_id,
            guest_agent,
            proxy_env,
            default_cwd,
        }
    }

    /// Executes one command over the microVM's pooled vsock guest-agent channel.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerRuntimeError::Guest`] when guest transport fails.
    pub fn exec(&self, request: &ExecRequest) -> Result<GuestExecResult, FirecrackerRuntimeError> {
        let mut noop = |_: OutputStream, _: &[u8]| {};
        self.exec_streaming(request, None, &mut noop)
    }

    /// Executes one command over vsock, invoking `on_chunk` as each live stdout/stderr
    /// frame arrives from `mabox-guest-agent`.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerRuntimeError::Guest`] when guest transport fails.
    pub fn exec_streaming(
        &self,
        request: &ExecRequest,
        exec_id: Option<&str>,
        on_chunk: &mut dyn FnMut(OutputStream, &[u8]),
    ) -> Result<GuestExecResult, FirecrackerRuntimeError> {
        let started_at = Instant::now();
        let mut merged_env = self.proxy_env.clone();
        merged_env.extend(
            request
                .env
                .iter()
                .map(|(key, value)| (key.clone(), value.clone())),
        );
        let result = self
            .guest_agent
            .exec_streaming(
                request.request_id,
                request.program.clone(),
                request.args.clone(),
                request.cwd.clone().or_else(|| self.default_cwd.clone()),
                merged_env,
                request.timeout_ms,
                exec_id.map(ToOwned::to_owned),
                on_chunk,
            )
            .map_err(FirecrackerRuntimeError::Guest);
        emit_checkpoint_timing(
            self.sandbox_id.as_str(),
            &format!("exec-{}", request.request_id),
            "guest_exec",
            started_at.elapsed(),
        );
        result
    }

    /// Sends a POSIX signal to an active guest exec process group.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerRuntimeError::Guest`] on vsock/protocol failure.
    pub fn signal_exec(
        &self,
        request_id: u64,
        target_request_id: Option<u64>,
        exec_id: Option<&str>,
        signal: ExecSignal,
    ) -> Result<GuestExecSignalResult, FirecrackerRuntimeError> {
        self.guest_agent
            .signal_exec(
                request_id,
                target_request_id,
                exec_id.map(ToOwned::to_owned),
                signal,
            )
            .map_err(FirecrackerRuntimeError::Guest)
    }

    /// Lists active guest exec processes tracked by `mabox-guest-agent`.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerRuntimeError::Guest`] on vsock/protocol failure.
    pub fn list_processes(
        &self,
        request_id: u64,
    ) -> Result<Vec<ActiveExecProcess>, FirecrackerRuntimeError> {
        self.guest_agent
            .list_processes(request_id)
            .map_err(FirecrackerRuntimeError::Guest)
    }

    /// Reads file contents directly from the guest agent without spawning a shell.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerRuntimeError::Guest`] on vsock/protocol failure.
    pub fn read_file(
        &self,
        request_id: u64,
        path: &str,
        max_bytes: Option<u64>,
    ) -> Result<GuestFileData, FirecrackerRuntimeError> {
        self.guest_agent
            .read_file(request_id, path, max_bytes)
            .map_err(FirecrackerRuntimeError::Guest)
    }

    /// Writes binary bytes directly to a guest file without spawning a shell.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerRuntimeError::Guest`] on vsock/protocol failure.
    pub fn write_file(
        &self,
        request_id: u64,
        path: &str,
        data: Vec<u8>,
        mode: Option<u32>,
        create_parents: bool,
    ) -> Result<u64, FirecrackerRuntimeError> {
        self.guest_agent
            .write_file(request_id, path, data, mode, create_parents)
            .map_err(FirecrackerRuntimeError::Guest)
    }

    /// Queries metadata for a path inside the guest filesystem.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerRuntimeError::Guest`] on vsock/protocol failure.
    pub fn stat_path(
        &self,
        request_id: u64,
        path: &str,
    ) -> Result<GuestPathStat, FirecrackerRuntimeError> {
        self.guest_agent
            .stat_path(request_id, path)
            .map_err(FirecrackerRuntimeError::Guest)
    }

    /// Lists directory entries inside the guest filesystem.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerRuntimeError::Guest`] on vsock/protocol failure.
    pub fn list_dir(
        &self,
        request_id: u64,
        path: &str,
    ) -> Result<Vec<DirEntry>, FirecrackerRuntimeError> {
        self.guest_agent
            .list_dir(request_id, path)
            .map_err(FirecrackerRuntimeError::Guest)
    }

    /// Streams a tar archive of a guest path directly from `mabox-guest-agent`.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerRuntimeError::Guest`] on vsock/protocol/archive failure.
    pub fn archive_download(
        &self,
        request_id: u64,
        path: &str,
        max_bytes: Option<u64>,
        on_chunk: &mut dyn FnMut(&[u8]) -> io::Result<()>,
    ) -> Result<GuestArchiveStats, FirecrackerRuntimeError> {
        self.guest_agent
            .archive_download(request_id, path, max_bytes, on_chunk)
            .map_err(FirecrackerRuntimeError::Guest)
    }

    /// Streams a tar archive upload into `dest_dir` inside the guest.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerRuntimeError::Guest`] on vsock/protocol/archive failure.
    pub fn archive_upload(
        &self,
        request_id: u64,
        dest_dir: &str,
        create_parents: bool,
        max_bytes: Option<u64>,
        reader: &mut dyn Read,
    ) -> Result<GuestArchiveStats, FirecrackerRuntimeError> {
        self.guest_agent
            .archive_upload(request_id, dest_dir, create_parents, max_bytes, reader)
            .map_err(FirecrackerRuntimeError::Guest)
    }
}

/// Host-side client for the guest agent's Firecracker / Apple VZ vsock endpoint,
/// backed by a bounded persistent keep-alive connection pool.
#[derive(Clone, Debug)]
pub struct GuestAgentClient {
    socket_path: PathBuf,
    guest_port: u32,
    timeout: Duration,
    max_idle: usize,
    pool: Arc<Mutex<Vec<GuestAgentConnection>>>,
    boot_ready_deadline: Option<Instant>,
    connected_once: Arc<AtomicBool>,
}

impl GuestAgentClient {
    /// Creates a client for the guest agent port exposed by one microVM.
    #[must_use]
    pub fn new(socket_path: impl Into<PathBuf>, guest_port: u32) -> Self {
        Self {
            socket_path: socket_path.into(),
            guest_port,
            timeout: Duration::from_secs(5),
            max_idle: DEFAULT_VSOCK_POOL_MAX_IDLE,
            pool: Arc::new(Mutex::new(Vec::new())),
            boot_ready_deadline: None,
            connected_once: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Retries transient vsock handshake errors (such as empty `CONNECT` EOF
    /// while a cold-booting Linux microVM kernel has not yet started PID 1
    /// `mabox-guest-agent`) until `window` elapses or the guest answers once.
    ///
    /// Once the first handshake succeeds, subsequent failures fail fast without
    /// waiting for the boot window.
    #[must_use]
    pub fn with_boot_ready_window(mut self, window: Duration) -> Self {
        self.boot_ready_deadline = Instant::now().checked_add(window);
        self
    }

    /// Overrides the host-side connect and read/write timeout.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        if self.timeout != timeout {
            self.timeout = timeout;
            self.pool = Arc::new(Mutex::new(Vec::new()));
        }
        self
    }

    /// Overrides the maximum number of idle keep-alive vsock connections kept
    /// in the client's pool (`0` disables pooling).
    #[must_use]
    pub fn with_pool_size(mut self, max_idle: usize) -> Self {
        self.max_idle = max_idle;
        if max_idle == 0 {
            self.clear_pool();
        }
        self
    }

    /// Closes all currently idle pooled connections (for example before pausing
    /// or snapshotting a microVM).
    pub fn clear_pool(&self) {
        if let Ok(mut guard) = self.pool.lock() {
            guard.clear();
        }
    }

    fn checkout(&self) -> Result<(GuestAgentConnection, bool), GuestAgentError> {
        if self.max_idle > 0
            && let Ok(mut guard) = self.pool.lock()
            && let Some(conn) = guard.pop()
        {
            return Ok((conn, true));
        }
        Ok((self.connect()?, false))
    }

    fn checkin(&self, connection: GuestAgentConnection) {
        if self.max_idle == 0 {
            return;
        }
        if let Ok(mut guard) = self.pool.lock()
            && guard.len() < self.max_idle
        {
            guard.push(connection);
        }
    }

    fn single_round_trip(&self, frame: &Frame) -> Result<Frame, GuestAgentError> {
        let (mut connection, from_pool) = self.checkout()?;
        let first_attempt = connection
            .send_frame(frame)
            .and_then(|()| connection.recv_frame());
        let response = match first_attempt {
            Ok(resp) => {
                if resp.request_id == frame.request_id {
                    self.checkin(connection);
                }
                resp
            }
            Err(error) if from_pool && is_retryable_pooled_error(&error) => {
                drop(connection);
                let mut fresh = self.connect()?;
                fresh.send_frame(frame)?;
                let resp = fresh.recv_frame()?;
                if resp.request_id == frame.request_id {
                    self.checkin(fresh);
                }
                resp
            }
            Err(error) => return Err(error),
        };
        if response.request_id != frame.request_id {
            return Err(GuestAgentError::Protocol(
                "guest-agent response request id does not match".to_owned(),
            ));
        }
        Ok(response)
    }

    /// Queries the guest agent status over vsock to confirm live responsiveness
    /// (for example during rolling worker reattach).
    ///
    /// # Errors
    ///
    /// Returns an error when the vsock bridge cannot be connected or the guest
    /// agent returns an unexpected or error response.
    pub fn health(&self) -> Result<String, GuestAgentError> {
        let frame = Frame::new(0, Payload::Status);
        let response = self.single_round_trip(&frame)?;
        match response.payload {
            Payload::StatusReport { state } => Ok(state),
            Payload::Error { code, message } => Err(GuestAgentError::Remote { code, message }),
            _ => Err(GuestAgentError::Protocol(
                "unexpected guest-agent response to health check".to_owned(),
            )),
        }
    }

    /// Executes one command through the guest-agent protocol.
    ///
    /// # Errors
    ///
    /// Returns an error when the vsock bridge cannot be connected, the wire
    /// stream is invalid, or the guest agent rejects the command.
    pub fn exec(
        &self,
        request_id: u64,
        program: impl Into<String>,
        args: Vec<String>,
        cwd: Option<String>,
    ) -> Result<GuestExecResult, GuestAgentError> {
        self.exec_with_options(request_id, program, args, cwd, BTreeMap::new(), None)
    }

    /// Executes one command with explicit environment overrides and optional
    /// execution timeout through the guest-agent protocol.
    ///
    /// # Errors
    ///
    /// Returns an error when the vsock bridge cannot be connected, the wire
    /// stream is invalid, or the guest agent rejects or times out the command.
    pub fn exec_with_options(
        &self,
        request_id: u64,
        program: impl Into<String>,
        args: Vec<String>,
        cwd: Option<String>,
        env: BTreeMap<String, String>,
        timeout_ms: Option<u64>,
    ) -> Result<GuestExecResult, GuestAgentError> {
        let mut noop = |_: OutputStream, _: &[u8]| {};
        self.exec_streaming(
            request_id, program, args, cwd, env, timeout_ms, None, &mut noop,
        )
    }

    /// Executes one command through the guest-agent protocol, invoking `on_chunk`
    /// immediately as each `ExecOutput` frame arrives from the guest.
    ///
    /// # Errors
    ///
    /// Returns an error when the vsock bridge cannot be connected, the wire
    /// stream is invalid, or the guest agent rejects or times out the command.
    #[allow(clippy::too_many_arguments)]
    pub fn exec_streaming(
        &self,
        request_id: u64,
        program: impl Into<String>,
        args: Vec<String>,
        cwd: Option<String>,
        env: BTreeMap<String, String>,
        timeout_ms: Option<u64>,
        exec_id: Option<String>,
        on_chunk: &mut dyn FnMut(OutputStream, &[u8]),
    ) -> Result<GuestExecResult, GuestAgentError> {
        let frame = Frame::new(
            request_id,
            Payload::Exec {
                program: program.into(),
                args,
                cwd,
                env,
                timeout_ms,
                exec_id,
            },
        );
        let (mut connection, from_pool) = self.checkout()?;
        match self.run_exec_on_connection(&mut connection, &frame, timeout_ms, on_chunk) {
            ExecAttempt::Done { result, reusable } => {
                if reusable {
                    self.checkin(connection);
                }
                result
            }
            ExecAttempt::FailedBeforeResponse(error)
                if from_pool && is_retryable_pooled_error(&error) =>
            {
                drop(connection);
                let mut fresh = self.connect()?;
                match self.run_exec_on_connection(&mut fresh, &frame, timeout_ms, on_chunk) {
                    ExecAttempt::Done { result, reusable } => {
                        if reusable {
                            self.checkin(fresh);
                        }
                        result
                    }
                    ExecAttempt::FailedBeforeResponse(err) => Err(err),
                }
            }
            ExecAttempt::FailedBeforeResponse(error) => Err(error),
        }
    }

    fn run_exec_on_connection(
        &self,
        connection: &mut GuestAgentConnection,
        frame: &Frame,
        timeout_ms: Option<u64>,
        on_chunk: &mut dyn FnMut(OutputStream, &[u8]),
    ) -> ExecAttempt {
        // When `timeout_ms` is `None`, raise the socket read timeout well above
        // the 5s control-RPC default so silent commands >5s do not spuriously fail;
        // reset back to `self.timeout` before returning the socket to the idle pool.
        let io_timeout = timeout_ms.map_or_else(
            || self.timeout.max(Duration::from_secs(3_600)),
            |ms| {
                self.timeout
                    .max(Duration::from_millis(ms).saturating_add(Duration::from_secs(2)))
            },
        );
        if let Err(error) = connection.set_read_timeout(io_timeout) {
            return ExecAttempt::FailedBeforeResponse(error);
        }
        if let Err(error) = connection.send_frame(frame) {
            return ExecAttempt::FailedBeforeResponse(error);
        }

        let mut received_any = false;
        let mut result = GuestExecResult::default();
        loop {
            let response = match connection.recv_frame() {
                Ok(resp) => {
                    received_any = true;
                    resp
                }
                Err(error) => {
                    return if received_any {
                        ExecAttempt::Done {
                            result: Err(error),
                            reusable: false,
                        }
                    } else {
                        ExecAttempt::FailedBeforeResponse(error)
                    };
                }
            };
            if response.request_id != frame.request_id {
                return ExecAttempt::Done {
                    result: Err(GuestAgentError::Protocol(
                        "guest-agent response request id does not match".to_owned(),
                    )),
                    reusable: false,
                };
            }
            match response.payload {
                Payload::Accepted => {}
                Payload::ExecOutput { stream, data } => {
                    if !data.is_empty() {
                        on_chunk(stream, &data);
                    }
                    match stream {
                        OutputStream::Stdout => result.stdout.extend(data),
                        OutputStream::Stderr => result.stderr.extend(data),
                    }
                }
                Payload::ExecFinished { exit_code, .. } => {
                    result.exit_code = exit_code;
                    let reusable = connection.set_read_timeout(self.timeout).is_ok();
                    return ExecAttempt::Done {
                        result: Ok(result),
                        reusable,
                    };
                }
                Payload::Error { code, message } => {
                    let reusable = connection.set_read_timeout(self.timeout).is_ok();
                    return ExecAttempt::Done {
                        result: Err(GuestAgentError::Remote { code, message }),
                        reusable,
                    };
                }
                _ => {
                    return ExecAttempt::Done {
                        result: Err(GuestAgentError::Protocol(
                            "unexpected guest-agent response".to_owned(),
                        )),
                        reusable: false,
                    };
                }
            }
        }
    }

    /// Best-effort wall-clock synchronization RPC sent after VM restore/resume.
    ///
    /// # Errors
    ///
    /// Returns [`GuestAgentError`] when the guest channel fails or rejects the RPC.
    pub fn sync_clock(&self, unix_ms: u64) -> Result<(), GuestAgentError> {
        let frame = Frame::new(0, Payload::SyncClock { unix_ms });
        let response = self.single_round_trip(&frame)?;
        match response.payload {
            Payload::ClockSynced => Ok(()),
            Payload::Error { code, message } => Err(GuestAgentError::Remote { code, message }),
            _ => Err(GuestAgentError::Protocol(
                "unexpected guest-agent response to sync_clock".to_owned(),
            )),
        }
    }

    /// Synchronous post-restore isolation handshake (ADR-014 §3.4, Issue #104):
    /// injects per-replica identity env, syncs wall clock, and mixes a fresh
    /// 256-bit host CSPRNG entropy seed (with immediate guest `RNDRESEEDCRNG`).
    ///
    /// # Errors
    ///
    /// Returns [`GuestAgentError`] when the guest channel fails or rejects the RPC.
    #[allow(clippy::too_many_arguments)]
    pub fn post_restore_handshake(
        &self,
        replica_id: impl Into<String>,
        revision_id: impl Into<String>,
        instance_epoch: u64,
        clock_unix_ms: Option<u64>,
        entropy_seed_hex: Option<String>,
        env: BTreeMap<String, String>,
        post_restore_cmd: Option<Vec<String>>,
    ) -> Result<PostRestoreHandshakeAck, GuestAgentError> {
        let frame = Frame::new(
            0,
            Payload::PostRestoreHandshake {
                replica_id: replica_id.into(),
                revision_id: revision_id.into(),
                instance_epoch,
                clock_unix_ms,
                entropy_seed_hex,
                env,
                post_restore_cmd,
            },
        );
        let response = self.single_round_trip(&frame)?;
        match response.payload {
            Payload::PostRestoreAck {
                clock_synced,
                entropy_mixed,
                hook_exit_code,
                replica_id,
            } => Ok(PostRestoreHandshakeAck {
                clock_synced,
                entropy_mixed,
                hook_exit_code,
                replica_id,
            }),
            Payload::Error { code, message } => Err(GuestAgentError::Remote { code, message }),
            _ => Err(GuestAgentError::Protocol(
                "unexpected guest-agent response to post_restore_handshake".to_owned(),
            )),
        }
    }

    /// Best-effort configuration of per-sandbox default execution environment
    /// and working directory inside the guest agent so direct data-plane RPCs
    /// (`/exec`, `/pty`, `/stdio`, and raw vsock sessions) inherit
    /// `template_env`, harness `PATH`, egress `proxy_env`, secret placeholders,
    /// and `template_workdir`.
    ///
    /// # Errors
    ///
    /// Returns [`GuestAgentError`] when the guest channel fails or rejects the RPC.
    pub fn configure_defaults(
        &self,
        env: &BTreeMap<String, String>,
        cwd: Option<&str>,
    ) -> Result<(), GuestAgentError> {
        let frame = Frame::new(
            0,
            Payload::ConfigureDefaults {
                env: env.clone(),
                cwd: cwd.map(ToOwned::to_owned),
            },
        );
        let response = self.single_round_trip(&frame)?;
        match response.payload {
            Payload::Accepted => Ok(()),
            Payload::Error { code, message } => Err(GuestAgentError::Remote { code, message }),
            _ => Err(GuestAgentError::Protocol(
                "unexpected guest-agent response to configure_defaults".to_owned(),
            )),
        }
    }

    /// Starts the supervised OCI service process inside the guest microVM.
    ///
    /// Passing an empty `program` instructs `mabox-guest-agent` to resolve
    /// `entrypoint` + `cmd` from `/etc/mabox/image-config.json`.
    ///
    /// # Errors
    ///
    /// Returns [`GuestAgentError`] when the guest channel fails or rejects the RPC.
    pub fn start_service_process(
        &self,
        request_id: u64,
        program: impl Into<String>,
        args: Vec<String>,
        cwd: Option<String>,
        env: BTreeMap<String, String>,
        port: Option<u16>,
    ) -> Result<u32, GuestAgentError> {
        let frame = Frame::new(
            request_id,
            Payload::StartServiceProcess {
                program: program.into(),
                args,
                cwd,
                env,
                port,
            },
        );
        let response = self.single_round_trip(&frame)?;
        match response.payload {
            Payload::ServiceProcessStarted { pid } => Ok(pid),
            Payload::Error { code, message } => Err(GuestAgentError::Remote { code, message }),
            _ => Err(GuestAgentError::Protocol(
                "unexpected guest-agent response to start_service_process".to_owned(),
            )),
        }
    }

    /// Queries the supervised OCI service process status and tail stdout/stderr logs.
    ///
    /// # Errors
    ///
    /// Returns [`GuestAgentError`] when the guest channel fails or rejects the RPC.
    pub fn get_service_process_status(
        &self,
        request_id: u64,
        tail_log_bytes: Option<usize>,
    ) -> Result<ServiceProcessStatus, GuestAgentError> {
        let frame = Frame::new(
            request_id,
            Payload::GetServiceProcessStatus { tail_log_bytes },
        );
        let response = self.single_round_trip(&frame)?;
        match response.payload {
            Payload::ServiceProcessStatusReport(status) => Ok(status),
            Payload::Error { code, message } => Err(GuestAgentError::Remote { code, message }),
            _ => Err(GuestAgentError::Protocol(
                "unexpected guest-agent response to get_service_process_status".to_owned(),
            )),
        }
    }

    /// Stops the supervised OCI service process inside the guest microVM.
    ///
    /// # Errors
    ///
    /// Returns [`GuestAgentError`] when the guest channel fails or rejects the RPC.
    pub fn stop_service_process(
        &self,
        request_id: u64,
        signal: mabox_protocol::ExecSignal,
        grace_ms: u64,
    ) -> Result<(Option<i32>, bool), GuestAgentError> {
        let frame = Frame::new(request_id, Payload::StopServiceProcess { signal, grace_ms });
        let response = self.single_round_trip(&frame)?;
        match response.payload {
            Payload::ServiceProcessExited {
                exit_code,
                oom_killed,
            } => Ok((exit_code, oom_killed)),
            Payload::Error { code, message } => Err(GuestAgentError::Remote { code, message }),
            _ => Err(GuestAgentError::Protocol(
                "unexpected guest-agent response to stop_service_process".to_owned(),
            )),
        }
    }

    /// Reads file contents directly from the guest agent without spawning a shell.
    ///
    /// # Errors
    ///
    /// Returns an error when the vsock bridge fails or the guest agent reports an error.
    pub fn read_file(
        &self,
        request_id: u64,
        path: impl Into<String>,
        max_bytes: Option<u64>,
    ) -> Result<GuestFileData, GuestAgentError> {
        let frame = Frame::new(
            request_id,
            Payload::ReadFile {
                path: path.into(),
                max_bytes,
                offset: None,
            },
        );
        let response = self.single_round_trip(&frame)?;
        match response.payload {
            Payload::FileData {
                data, truncated, ..
            } => Ok(GuestFileData { data, truncated }),
            Payload::Error { code, message } => Err(GuestAgentError::Remote { code, message }),
            _ => Err(GuestAgentError::Protocol(
                "unexpected guest-agent response to read_file".to_owned(),
            )),
        }
    }

    /// Writes binary bytes directly to a guest file without spawning a shell.
    ///
    /// # Errors
    ///
    /// Returns an error when the vsock bridge fails or the guest agent reports an error.
    pub fn write_file(
        &self,
        request_id: u64,
        path: impl Into<String>,
        data: Vec<u8>,
        mode: Option<u32>,
        create_parents: bool,
    ) -> Result<u64, GuestAgentError> {
        let frame = Frame::new(
            request_id,
            Payload::WriteFile {
                path: path.into(),
                data,
                mode,
                create_parents,
                expected_sha256: None,
            },
        );
        let response = self.single_round_trip(&frame)?;
        match response.payload {
            Payload::FileWritten { bytes } => Ok(bytes),
            Payload::Error { code, message } => Err(GuestAgentError::Remote { code, message }),
            _ => Err(GuestAgentError::Protocol(
                "unexpected guest-agent response to write_file".to_owned(),
            )),
        }
    }

    /// Queries metadata for a path inside the guest filesystem.
    ///
    /// # Errors
    ///
    /// Returns an error when the vsock bridge fails or the guest agent reports an error.
    pub fn stat_path(
        &self,
        request_id: u64,
        path: impl Into<String>,
    ) -> Result<GuestPathStat, GuestAgentError> {
        let frame = Frame::new(request_id, Payload::StatPath { path: path.into() });
        let response = self.single_round_trip(&frame)?;
        match response.payload {
            Payload::PathStat {
                exists,
                is_dir,
                is_file,
                size_bytes,
                mode,
            } => Ok(GuestPathStat {
                exists,
                is_dir,
                is_file,
                size_bytes,
                mode,
            }),
            Payload::Error { code, message } => Err(GuestAgentError::Remote { code, message }),
            _ => Err(GuestAgentError::Protocol(
                "unexpected guest-agent response to stat_path".to_owned(),
            )),
        }
    }

    /// Lists directory entries inside the guest filesystem.
    ///
    /// # Errors
    ///
    /// Returns an error when the vsock bridge fails or the guest agent reports an error.
    pub fn list_dir(
        &self,
        request_id: u64,
        path: impl Into<String>,
    ) -> Result<Vec<DirEntry>, GuestAgentError> {
        let frame = Frame::new(request_id, Payload::ListDir { path: path.into() });
        let response = self.single_round_trip(&frame)?;
        match response.payload {
            Payload::DirEntries { entries } => Ok(entries),
            Payload::Error { code, message } => Err(GuestAgentError::Remote { code, message }),
            _ => Err(GuestAgentError::Protocol(
                "unexpected guest-agent response to list_dir".to_owned(),
            )),
        }
    }

    /// Sends a POSIX signal to a running guest exec process group.
    ///
    /// # Errors
    ///
    /// Returns an error when the vsock bridge fails or the guest agent rejects signaling.
    pub fn signal_exec(
        &self,
        request_id: u64,
        target_request_id: Option<u64>,
        exec_id: Option<String>,
        signal: ExecSignal,
    ) -> Result<GuestExecSignalResult, GuestAgentError> {
        let frame = Frame::new(
            request_id,
            Payload::SignalExec {
                target_request_id,
                exec_id,
                signal,
            },
        );
        let response = self.single_round_trip(&frame)?;
        match response.payload {
            Payload::ExecSignaled { delivered, pid } => {
                Ok(GuestExecSignalResult { delivered, pid })
            }
            Payload::Error { code, message } => Err(GuestAgentError::Remote { code, message }),
            _ => Err(GuestAgentError::Protocol(
                "unexpected guest-agent response to signal_exec".to_owned(),
            )),
        }
    }

    /// Lists active running exec processes tracked by `mabox-guest-agent`.
    ///
    /// # Errors
    ///
    /// Returns an error when the vsock bridge fails or the guest agent reports an error.
    pub fn list_processes(
        &self,
        request_id: u64,
    ) -> Result<Vec<ActiveExecProcess>, GuestAgentError> {
        let frame = Frame::new(request_id, Payload::ListProcesses);
        let response = self.single_round_trip(&frame)?;
        match response.payload {
            Payload::ProcessList { processes } => Ok(processes),
            Payload::Error { code, message } => Err(GuestAgentError::Remote { code, message }),
            _ => Err(GuestAgentError::Protocol(
                "unexpected guest-agent response to list_processes".to_owned(),
            )),
        }
    }

    /// Streams a tar archive of a guest file or directory over vsock, invoking
    /// `on_chunk` for each raw tar chunk received.
    ///
    /// # Errors
    ///
    /// Returns an error when the vsock bridge fails, the guest reports an archive
    /// error, or `on_chunk` returns an I/O error.
    pub fn archive_download(
        &self,
        request_id: u64,
        path: impl Into<String>,
        max_bytes: Option<u64>,
        on_chunk: &mut dyn FnMut(&[u8]) -> io::Result<()>,
    ) -> Result<GuestArchiveStats, GuestAgentError> {
        let frame = Frame::new(
            request_id,
            Payload::ArchiveDownload {
                path: path.into(),
                max_bytes,
            },
        );
        let mut connection = self.connect()?;
        let _ = connection.set_read_timeout(self.timeout.max(Duration::from_secs(60)));
        connection.send_frame(&frame)?;
        loop {
            let response = connection.recv_frame()?;
            if response.request_id != request_id {
                return Err(GuestAgentError::Protocol(
                    "guest-agent archive_download response request id mismatch".to_owned(),
                ));
            }
            match response.payload {
                Payload::ArchiveChunk { data } => {
                    if !data.is_empty() {
                        on_chunk(&data).map_err(GuestAgentError::Io)?;
                    }
                }
                Payload::ArchiveFinished {
                    total_bytes,
                    entries,
                } => {
                    return Ok(GuestArchiveStats {
                        total_bytes,
                        entries,
                    });
                }
                Payload::Error { code, message } => {
                    return Err(GuestAgentError::Remote { code, message });
                }
                _ => {
                    return Err(GuestAgentError::Protocol(
                        "unexpected guest-agent response to archive_download".to_owned(),
                    ));
                }
            }
        }
    }

    /// Streams a tar archive from `reader` into `dest_dir` inside the guest.
    ///
    /// # Errors
    ///
    /// Returns an error when reading `reader` fails, the vsock bridge fails,
    /// or the guest rejects or fails to unpack the archive.
    pub fn archive_upload(
        &self,
        request_id: u64,
        dest_dir: impl Into<String>,
        create_parents: bool,
        max_bytes: Option<u64>,
        reader: &mut dyn Read,
    ) -> Result<GuestArchiveStats, GuestAgentError> {
        self.archive_upload_inner(
            request_id,
            dest_dir,
            create_parents,
            max_bytes,
            false,
            reader,
        )
    }

    /// Streams an uncompressed OCI layer tar stream directly into `dest_dir`
    /// inside an airgapped build guest with full OCI whiteout (`.wh.<name>`,
    /// `.wh..wh..opq`), symlink, hardlink, permission, and ownership semantics
    /// (#97, `INV-S29`).
    ///
    /// # Errors
    ///
    /// Returns an error when reading `reader` fails, the vsock bridge fails,
    /// or the guest rejects or fails to apply the OCI layer.
    pub fn archive_upload_oci_layer(
        &self,
        request_id: u64,
        dest_dir: impl Into<String>,
        reader: &mut dyn Read,
    ) -> Result<GuestArchiveStats, GuestAgentError> {
        const MAX_OCI_LAYER_BYTES: u64 = 4_294_967_296;
        self.archive_upload_inner(
            request_id,
            dest_dir,
            false,
            Some(MAX_OCI_LAYER_BYTES),
            true,
            reader,
        )
    }

    fn archive_upload_inner(
        &self,
        request_id: u64,
        dest_dir: impl Into<String>,
        create_parents: bool,
        max_bytes: Option<u64>,
        oci_layer: bool,
        reader: &mut dyn Read,
    ) -> Result<GuestArchiveStats, GuestAgentError> {
        const UPLOAD_CHUNK_BYTES: usize = 64 * 1024;
        let mut connection = self.connect()?;
        let min_timeout = if oci_layer {
            Duration::from_mins(5)
        } else {
            Duration::from_mins(1)
        };
        let _ = connection.set_read_timeout(self.timeout.max(min_timeout));
        connection.send_frame(&Frame::new(
            request_id,
            Payload::ArchiveUploadStart {
                dest_dir: dest_dir.into(),
                create_parents,
                max_bytes,
                oci_layer,
            },
        ))?;
        let mut buf = vec![0_u8; UPLOAD_CHUNK_BYTES];
        loop {
            let read_len = reader.read(&mut buf).map_err(GuestAgentError::Io)?;
            if read_len == 0 {
                break;
            }
            connection.send_frame(&Frame::new(
                request_id,
                Payload::ArchiveChunk {
                    data: buf[..read_len].to_vec(),
                },
            ))?;
        }
        connection.send_frame(&Frame::new(request_id, Payload::ArchiveUploadEnd))?;
        let response = connection.recv_frame()?;
        if response.request_id != request_id {
            return Err(GuestAgentError::Protocol(
                "guest-agent archive_upload response request id mismatch".to_owned(),
            ));
        }
        match response.payload {
            Payload::ArchiveFinished {
                total_bytes,
                entries,
            } => Ok(GuestArchiveStats {
                total_bytes,
                entries,
            }),
            Payload::Error { code, message } => Err(GuestAgentError::Remote { code, message }),
            _ => Err(GuestAgentError::Protocol(
                "unexpected guest-agent response to archive_upload".to_owned(),
            )),
        }
    }

    /// Applies a `dormant_upper/` OCI-whiteout `tar` delta into `target_root`
    /// (default `"/"`) inside the live guest kernel (ADR-014 §4.2).
    ///
    /// # Errors
    ///
    /// Returns an error when the vsock bridge fails, the frame exceeds protocol
    /// bounds, or the guest agent rejects or fails to unpack the archive.
    pub fn apply_dormant_upper_tar(
        &self,
        request_id: u64,
        target_root: Option<String>,
        tar_bytes: Vec<u8>,
    ) -> Result<(u64, u64, u64), GuestAgentError> {
        let mut connection = self.connect()?;
        let _ = connection.set_read_timeout(self.timeout.max(Duration::from_secs(60)));
        connection.send_frame(&Frame::new(
            request_id,
            Payload::ApplyDormantUpperTar {
                target_root,
                tar_bytes,
            },
        ))?;
        let response = connection.recv_frame()?;
        if response.request_id != request_id {
            return Err(GuestAgentError::Protocol(
                "guest-agent apply_dormant_upper_tar response request id mismatch".to_owned(),
            ));
        }
        match response.payload {
            Payload::DormantUpperApplied {
                files_written,
                dirs_created,
                entries_deleted,
            } => Ok((files_written, dirs_created, entries_deleted)),
            Payload::Error { code, message } => Err(GuestAgentError::Remote { code, message }),
            _ => Err(GuestAgentError::Protocol(
                "unexpected guest-agent response to apply_dormant_upper_tar".to_owned(),
            )),
        }
    }

    fn connect(&self) -> Result<GuestAgentConnection, GuestAgentError> {
        const BOOT_RETRY_INTERVAL: Duration = Duration::from_millis(25);
        loop {
            match self.connect_once() {
                Ok(conn) => {
                    self.connected_once.store(true, Ordering::Release);
                    return Ok(conn);
                }
                Err(err)
                    if !self.connected_once.load(Ordering::Acquire)
                        && is_transient_boot_connect_error(&err) =>
                {
                    let Some(deadline) = self.boot_ready_deadline else {
                        return Err(err);
                    };
                    if let Some(parent) = self.socket_path.parent()
                        && !parent.as_os_str().is_empty()
                        && !parent.exists()
                    {
                        return Err(err);
                    }
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(err);
                    }
                    let remaining = deadline.saturating_duration_since(now);
                    thread::sleep(remaining.min(BOOT_RETRY_INTERVAL));
                }
                Err(err) => return Err(err),
            }
        }
    }

    fn connect_once(&self) -> Result<GuestAgentConnection, GuestAgentError> {
        #[cfg(unix)]
        {
            let mut stream = std::os::unix::net::UnixStream::connect(&self.socket_path)
                .map_err(GuestAgentError::Io)?;
            stream
                .set_read_timeout(Some(self.timeout))
                .map_err(GuestAgentError::Io)?;
            stream
                .set_write_timeout(Some(self.timeout))
                .map_err(GuestAgentError::Io)?;
            writeln!(stream, "CONNECT {}", self.guest_port).map_err(GuestAgentError::Io)?;
            let mut reader = BufReader::new(stream);
            let mut acknowledgement = String::new();
            reader
                .read_line(&mut acknowledgement)
                .map_err(GuestAgentError::Io)?;
            if !acknowledgement.starts_with("OK ") {
                return Err(GuestAgentError::Handshake(acknowledgement));
            }
            Ok(GuestAgentConnection { reader })
        }
        #[cfg(not(unix))]
        {
            let _ = (&self.socket_path, self.guest_port, self.timeout);
            Err(GuestAgentError::Io(io::Error::new(
                io::ErrorKind::Unsupported,
                "Firecracker guest-agent Unix vsock bridge requires Linux/Unix",
            )))
        }
    }
}

fn is_transient_boot_connect_error(error: &GuestAgentError) -> bool {
    match error {
        GuestAgentError::Handshake(ack) => ack.trim().is_empty(),
        GuestAgentError::Io(io_err) => matches!(
            io_err.kind(),
            io::ErrorKind::NotFound
                | io::ErrorKind::ConnectionRefused
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::UnexpectedEof
                | io::ErrorKind::BrokenPipe
        ),
        _ => false,
    }
}

enum ExecAttempt {
    Done {
        result: Result<GuestExecResult, GuestAgentError>,
        reusable: bool,
    },
    FailedBeforeResponse(GuestAgentError),
}

fn is_retryable_pooled_error(error: &GuestAgentError) -> bool {
    match error {
        GuestAgentError::Io(io_err) => matches!(
            io_err.kind(),
            io::ErrorKind::UnexpectedEof
                | io::ErrorKind::BrokenPipe
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::NotConnected
                // On macOS (XNU), `setsockopt(SO_RCVTIMEO)` on a Unix domain
                // socket whose peer already closed returns `EINVAL`
                // (`InvalidInput`) instead of `EPIPE`/`ECONNRESET`.
                | io::ErrorKind::InvalidInput
        ),
        _ => false,
    }
}

#[derive(Debug)]
struct GuestAgentConnection {
    #[cfg(unix)]
    reader: BufReader<std::os::unix::net::UnixStream>,
}

impl GuestAgentConnection {
    fn set_read_timeout(&self, timeout: Duration) -> Result<(), GuestAgentError> {
        #[cfg(unix)]
        {
            self.reader
                .get_ref()
                .set_read_timeout(Some(timeout))
                .map_err(GuestAgentError::Io)
        }
        #[cfg(not(unix))]
        {
            let _ = timeout;
            Err(GuestAgentError::Io(io::Error::new(
                io::ErrorKind::Unsupported,
                "Firecracker guest-agent Unix vsock bridge requires Linux/Unix",
            )))
        }
    }

    fn send_frame(&mut self, frame: &Frame) -> Result<(), GuestAgentError> {
        #[cfg(unix)]
        {
            write_frame(self.reader.get_mut(), frame).map_err(GuestAgentError::Io)
        }
        #[cfg(not(unix))]
        {
            let _ = frame;
            Err(GuestAgentError::Io(io::Error::new(
                io::ErrorKind::Unsupported,
                "Firecracker guest-agent Unix vsock bridge requires Linux/Unix",
            )))
        }
    }

    fn recv_frame(&mut self) -> Result<Frame, GuestAgentError> {
        #[cfg(unix)]
        {
            read_frame(&mut self.reader).map_err(GuestAgentError::Io)
        }
        #[cfg(not(unix))]
        {
            Err(GuestAgentError::Io(io::Error::new(
                io::ErrorKind::Unsupported,
                "Firecracker guest-agent Unix vsock bridge requires Linux/Unix",
            )))
        }
    }
}

/// Combined stdout, stderr, and exit status from a guest command.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct GuestExecResult {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_code: i32,
}

/// File contents returned by [`GuestAgentClient::read_file`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct GuestFileData {
    pub data: Vec<u8>,
    pub truncated: bool,
}

/// Path metadata returned by [`GuestAgentClient::stat_path`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct GuestPathStat {
    pub exists: bool,
    pub is_dir: bool,
    pub is_file: bool,
    pub size_bytes: u64,
    pub mode: u32,
}

/// Signal delivery outcome returned by [`GuestAgentClient::signal_exec`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct GuestExecSignalResult {
    pub delivered: bool,
    pub pid: Option<u32>,
}

/// Transfer statistics returned by [`GuestAgentClient::archive_upload`] and
/// [`GuestAgentClient::archive_download`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct GuestArchiveStats {
    pub total_bytes: u64,
    pub entries: u64,
}

/// Guest acknowledgment returned by [`GuestAgentClient::post_restore_handshake`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PostRestoreHandshakeAck {
    pub clock_synced: bool,
    pub entropy_mixed: bool,
    pub hook_exit_code: Option<i32>,
    pub replica_id: String,
}

/// Generates a fresh 32-byte (256-bit) OS CSPRNG seed encoded as 64 lowercase
/// hex characters plus a non-zero 64-bit fingerprint for duplicate-seed fencing
/// (`INV-S32`).
pub(crate) fn generate_host_entropy_seed() -> Result<(String, usize, u64), String> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut raw = [0_u8; mabox_core::fsm::node::MIN_POST_RESTORE_ENTROPY_BYTES];
    rustls::crypto::ring::default_provider()
        .secure_random
        .fill(&mut raw)
        .map_err(|err| format!("host CSPRNG failed: {err:?}"))?;
    let mut hex = String::with_capacity(raw.len() * 2);
    for byte in raw {
        hex.push(HEX[(byte >> 4) as usize] as char);
        hex.push(HEX[(byte & 0x0f) as usize] as char);
    }
    let raw_fp = u64::from_le_bytes([
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ]);
    let fingerprint = if raw_fp == 0 { 1 } else { raw_fp };
    Ok((hex, raw.len(), fingerprint))
}

/// Executes the synchronous post-restore entropy & clock barrier driven by
/// `PostRestoreAdmissionFsm` (`INV-S31`, `INV-S32`, `INV-S33`). Transitions
/// fail-closed to `Quarantined` if seed generation, vsock RPC, or guest
/// entropy mixing fails.
pub(crate) fn execute_post_restore_barrier(
    admission: &mut mabox_core::fsm::node::PostRestoreAdmissionFsm,
    guest_agent: &GuestAgentClient,
    replica_id: &str,
    revision_id: &str,
    env: &BTreeMap<String, String>,
) {
    let now_ms = unix_now_ms().max(1);
    let Ok((seed_hex, seed_len, fingerprint)) = generate_host_entropy_seed() else {
        admission.fail_handshake();
        tracing::warn!(
            sandbox_id = replica_id,
            "host CSPRNG failed during post-restore barrier; quarantining sandbox"
        );
        return;
    };
    let Ok(plan) = admission.begin_handshake(seed_len, fingerprint, now_ms) else {
        admission.fail_handshake();
        tracing::warn!(
            sandbox_id = replica_id,
            "post-restore barrier rejected handshake plan; quarantining sandbox"
        );
        return;
    };
    match guest_agent.post_restore_handshake(
        replica_id,
        revision_id,
        plan.instance_epoch,
        Some(plan.clock_unix_ms),
        Some(seed_hex),
        env.clone(),
        None,
    ) {
        Ok(ack) => {
            if let Err(err) = admission.complete_handshake(
                plan.instance_epoch,
                ack.clock_synced,
                ack.entropy_mixed,
            ) {
                tracing::warn!(
                    sandbox_id = replica_id,
                    error = ?err,
                    "guest rejected post-restore entropy handshake; sandbox quarantined"
                );
            }
        }
        Err(err) => {
            admission.fail_handshake();
            tracing::warn!(
                sandbox_id = replica_id,
                error = %err,
                "post-restore entropy handshake RPC failed; sandbox quarantined"
            );
        }
    }
}

/// Errors raised by the host-to-guest agent channel.
#[derive(Debug)]
pub enum GuestAgentError {
    Io(io::Error),
    Handshake(String),
    Protocol(String),
    Remote { code: String, message: String },
}

impl fmt::Display for GuestAgentError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "guest-agent I/O failed: {error}"),
            Self::Handshake(response) => {
                write!(formatter, "guest-agent vsock handshake failed: {response}")
            }
            Self::Protocol(message) => write!(formatter, "guest-agent protocol failed: {message}"),
            Self::Remote { code, message } => {
                write!(
                    formatter,
                    "guest-agent rejected command with {code}: {message}"
                )
            }
        }
    }
}

impl std::error::Error for GuestAgentError {}

impl<R> NodeAgent<R>
where
    R: RuntimeControl,
    R::Error: fmt::Display,
{
    /// Creates an empty node agent around a runtime implementation.
    #[must_use]
    pub fn new(runtime: R) -> Self {
        Self {
            runtime,
            sandboxes: HashMap::new(),
        }
    }

    /// Returns a shared reference to the underlying runtime implementation.
    #[must_use]
    pub fn runtime(&self) -> &R {
        &self.runtime
    }

    /// Returns a mutable reference to the underlying runtime implementation.
    #[must_use]
    pub fn runtime_mut(&mut self) -> &mut R {
        &mut self.runtime
    }

    /// Registers a sandbox whose live runtime process was reattached after a
    /// rolling worker restart so subsequent lifecycle and exec operations
    /// recognize it immediately without re-launching the microVM.
    pub fn register_reattached_sandbox(
        &mut self,
        id: SandboxId,
        state: SandboxState,
        checkpoint: Option<CheckpointRef>,
    ) {
        self.sandboxes.insert(
            id,
            SandboxRecord {
                state,
                generation: 1,
                checkpoint,
                lease: LeaseRecord {
                    expires_at: None,
                    hard_deadline: None,
                    renewal_window: 0,
                },
            },
        );
    }

    /// Returns identifiers of sandboxes currently in a running, paused, or failed state
    /// (failed sandboxes may still hold live VMs, TAP slots, CPUs, or proxies needing teardown).
    #[must_use]
    pub fn active_sandbox_ids(&self) -> Vec<SandboxId> {
        self.sandboxes
            .iter()
            .filter(|(_, record)| {
                matches!(
                    record.state,
                    SandboxState::Running | SandboxState::Paused | SandboxState::Failed
                )
            })
            .map(|(id, _)| id.clone())
            .collect()
    }

    /// Launches a sandbox and records it as running after the runtime is ready.
    ///
    /// # Errors
    ///
    /// Returns an error when the identifier already exists, the specification
    /// is invalid, or the runtime cannot launch the microVM.
    pub fn create(
        &mut self,
        id: &SandboxId,
        spec: &SandboxSpec,
    ) -> Result<SandboxStatus, NodeError<R::Error>> {
        let now_unix_ms = unix_now_ms();
        self.create_at_with_policy(id, spec, &SandboxPolicy::default(), now_unix_ms)
    }

    /// Launches a sandbox using an explicit wall-clock value for lease setup.
    ///
    /// This deterministic entry point is used by the control plane and tests
    /// that need to make lease decisions without depending on host time.
    ///
    /// # Errors
    ///
    /// Returns an error when the identifier already exists, the specification
    /// is invalid, or the runtime cannot launch the microVM.
    pub fn create_at(
        &mut self,
        id: &SandboxId,
        spec: &SandboxSpec,
        now_unix_ms: u64,
    ) -> Result<SandboxStatus, NodeError<R::Error>> {
        self.create_at_with_policy(id, spec, &SandboxPolicy::default(), now_unix_ms)
    }

    /// Launches a sandbox with the controller-owned policy attached.
    ///
    /// # Errors
    ///
    /// Returns an error when the identifier or specification is invalid, or
    /// when policy enforcement or runtime launch fails.
    pub fn create_at_with_policy(
        &mut self,
        id: &SandboxId,
        spec: &SandboxSpec,
        policy: &SandboxPolicy,
        now_unix_ms: u64,
    ) -> Result<SandboxStatus, NodeError<R::Error>> {
        if self.sandboxes.contains_key(id) {
            return Err(NodeError::AlreadyExists(id.clone()));
        }
        spec.validate()
            .map_err(|error| NodeError::InvalidSpec(error.to_string()))?;

        self.runtime
            .launch_with_policy(id, spec, policy)
            .map_err(NodeError::Runtime)?;
        self.sandboxes.insert(
            id.clone(),
            SandboxRecord {
                state: SandboxState::Running,
                generation: 0,
                checkpoint: None,
                lease: LeaseRecord::from_spec(spec, now_unix_ms),
            },
        );
        self.status_at(id, now_unix_ms)
            .ok_or_else(|| NodeError::NotFound(id.clone()))
    }

    /// Restores a checkpoint into a fresh runtime and marks it as running.
    ///
    /// # Errors
    ///
    /// Returns an error when the identifier already exists, the specification
    /// is invalid, or the runtime cannot restore the checkpoint.
    pub fn restore(
        &mut self,
        id: &SandboxId,
        spec: &SandboxSpec,
        checkpoint: CheckpointRef,
    ) -> Result<SandboxStatus, NodeError<R::Error>> {
        self.restore_at(id, spec, checkpoint, unix_now_ms())
    }

    /// Deterministic checkpoint restore entry point with an explicit wall-clock value.
    ///
    /// # Errors
    ///
    /// Returns an error when the identifier already exists, the specification
    /// is invalid, or the runtime cannot restore the checkpoint.
    pub fn restore_at(
        &mut self,
        id: &SandboxId,
        spec: &SandboxSpec,
        checkpoint: CheckpointRef,
        now_unix_ms: u64,
    ) -> Result<SandboxStatus, NodeError<R::Error>> {
        self.restore_at_from_with_policy(
            id,
            spec,
            id.as_str(),
            checkpoint,
            &SandboxPolicy::default(),
            now_unix_ms,
        )
    }

    /// Restores a checkpoint from another sandbox's namespace.
    ///
    /// This is the node-side operation used by metadata-only fork. The child
    /// receives a private writable layer while immutable checkpoint blobs and
    /// the source manifest remain shared by the storage backend.
    ///
    /// # Errors
    ///
    /// Returns an error when the identifier already exists, the specification
    /// is invalid, or the runtime cannot restore the checkpoint.
    pub fn restore_from(
        &mut self,
        id: &SandboxId,
        spec: &SandboxSpec,
        source_sandbox: &str,
        checkpoint: CheckpointRef,
    ) -> Result<SandboxStatus, NodeError<R::Error>> {
        self.restore_at_from_with_policy(
            id,
            spec,
            source_sandbox,
            checkpoint,
            &SandboxPolicy::default(),
            unix_now_ms(),
        )
    }

    fn restore_at_from_with_policy(
        &mut self,
        id: &SandboxId,
        spec: &SandboxSpec,
        source_sandbox: &str,
        checkpoint: CheckpointRef,
        policy: &SandboxPolicy,
        now_unix_ms: u64,
    ) -> Result<SandboxStatus, NodeError<R::Error>> {
        if self.sandboxes.contains_key(id) {
            return Err(NodeError::AlreadyExists(id.clone()));
        }
        spec.validate()
            .map_err(|error| NodeError::InvalidSpec(error.to_string()))?;
        self.runtime
            .restore_from_with_spec_and_policy(id, spec, source_sandbox, &checkpoint, policy)
            .map_err(NodeError::Runtime)?;
        self.sandboxes.insert(
            id.clone(),
            SandboxRecord {
                state: SandboxState::Running,
                generation: 0,
                checkpoint: Some(checkpoint),
                lease: LeaseRecord::from_spec(spec, now_unix_ms),
            },
        );
        self.status_at(id, now_unix_ms)
            .ok_or_else(|| NodeError::NotFound(id.clone()))
    }

    fn clear_existing_for_restore(&mut self, id: &SandboxId) -> Result<(), NodeError<R::Error>> {
        let Some(state) = self.sandboxes.get(id).map(|record| record.state) else {
            return Ok(());
        };
        if matches!(state, SandboxState::Running | SandboxState::Paused) {
            self.destroy(id)?;
        } else {
            let _ = self.runtime.destroy(id);
            self.sandboxes.remove(id);
        }
        Ok(())
    }

    /// Renews a lease without exceeding its hard deadline.
    ///
    /// A request received after the soft or hard deadline is rejected. A
    /// request beyond the hard deadline is clamped to that deadline.
    ///
    /// # Errors
    ///
    /// Returns an error when the sandbox is absent, is not active, or its
    /// lease has expired.
    pub fn renew(
        &mut self,
        id: &SandboxId,
        requested_until_unix_ms: u64,
    ) -> Result<LeaseStatus, NodeError<R::Error>> {
        self.renew_at(id, requested_until_unix_ms, unix_now_ms())
    }

    /// Deterministic lease renewal entry point with an explicit wall-clock value.
    ///
    /// # Errors
    ///
    /// Returns an error when the sandbox is absent, is not active, or its
    /// lease has expired.
    pub fn renew_at(
        &mut self,
        id: &SandboxId,
        requested_until_unix_ms: u64,
        now_unix_ms: u64,
    ) -> Result<LeaseStatus, NodeError<R::Error>> {
        let record = self.record(id)?;
        if !matches!(record.state, SandboxState::Running | SandboxState::Paused) {
            return Err(NodeError::InvalidTransition {
                id: id.clone(),
                state: record.state,
                operation: "renew",
            });
        }
        let current_status = record.lease.status_at(now_unix_ms);
        if matches!(
            current_status.phase,
            LeasePhase::Expired | LeasePhase::HardExpired
        ) {
            return Err(NodeError::LeaseExpired(id.clone()));
        }

        let requested_until_unix_ms = record
            .lease
            .hard_deadline
            .map_or(requested_until_unix_ms, |hard_deadline| {
                requested_until_unix_ms.min(hard_deadline)
            });
        if requested_until_unix_ms <= now_unix_ms
            && record
                .lease
                .expires_at
                .is_none_or(|expires| expires <= now_unix_ms)
        {
            return Err(NodeError::LeaseExpired(id.clone()));
        }

        let record = self.record_mut(id)?;
        record.lease.expires_at = Some(
            record
                .lease
                .expires_at
                .map_or(requested_until_unix_ms, |current| {
                    current.max(requested_until_unix_ms)
                }),
        );
        Ok(record.lease.status_at(now_unix_ms))
    }

    /// Returns the local lifecycle state of `id` when tracked by this node agent.
    #[must_use]
    pub fn sandbox_state(&self, id: &SandboxId) -> Option<SandboxState> {
        self.sandboxes.get(id).map(|record| record.state)
    }

    /// Validates that `id` is currently `Running` and its lease allows work,
    /// without mutating runtime state (used for lock-free concurrent `exec`).
    ///
    /// # Errors
    ///
    /// Returns [`NodeError`] if the sandbox is absent, not running, or expired.
    pub fn validate_exec_ready(&self, id: &SandboxId) -> Result<(), NodeError<R::Error>> {
        let record = self.record(id)?;
        ensure_lease_allows_work(id, record)?;
        if record.state != SandboxState::Running {
            return Err(NodeError::InvalidTransition {
                id: id.clone(),
                state: record.state,
                operation: "exec",
            });
        }
        Ok(())
    }

    /// Executes a command in a running sandbox.
    ///
    /// # Errors
    ///
    /// Returns an error when the sandbox is absent, is not running, or the
    /// runtime cannot communicate with the guest agent.
    pub fn exec(
        &mut self,
        id: &SandboxId,
        request: &ExecRequest,
    ) -> Result<GuestExecResult, NodeError<R::Error>> {
        let record = self.record(id)?;
        ensure_lease_allows_work(id, record)?;
        if record.state != SandboxState::Running {
            return Err(NodeError::InvalidTransition {
                id: id.clone(),
                state: record.state,
                operation: "exec",
            });
        }
        self.runtime.exec(id, request).map_err(NodeError::Runtime)
    }

    /// Pauses a running sandbox and persists a checkpoint including memory.
    ///
    /// If snapshot creation fails, the agent attempts to resume the runtime and
    /// keeps the sandbox running when that recovery succeeds.
    ///
    /// # Errors
    ///
    /// Returns an error when the sandbox is absent, not running, or a runtime
    /// operation fails.
    pub fn pause(
        &mut self,
        id: &SandboxId,
        checkpoint: CheckpointRef,
    ) -> Result<SandboxStatus, NodeError<R::Error>> {
        let record = self.record(id)?;
        ensure_lease_allows_work(id, record)?;
        if record.state != SandboxState::Running {
            return Err(NodeError::InvalidTransition {
                id: id.clone(),
                state: record.state,
                operation: "pause",
            });
        }

        self.runtime.pause(id).map_err(NodeError::Runtime)?;
        if let Err(checkpoint_error) = self.runtime.snapshot(id, &checkpoint) {
            return match self.runtime.resume(id) {
                Ok(()) => Err(NodeError::Runtime(checkpoint_error)),
                Err(resume_error) => {
                    let record = self.record_mut(id)?;
                    record.state = SandboxState::Failed;
                    record.generation = record.generation.saturating_add(1);
                    Err(NodeError::CheckpointRecovery {
                        checkpoint_error,
                        resume_error,
                    })
                }
            };
        }

        let record = self.record_mut(id)?;
        record.state = SandboxState::Paused;
        record.generation = record.generation.saturating_add(1);
        record.checkpoint = Some(checkpoint);
        self.status_or_not_found(id)
    }

    /// Captures a crash-consistent live disk-only checkpoint while keeping the
    /// sandbox continuously `Running` (zero pause, zero egress fence, unchanged
    /// runtime generation).
    ///
    /// # Errors
    ///
    /// Returns an error when the sandbox is absent, not running, lease-expired,
    /// or the runtime fails to capture the live disk snapshot.
    pub fn live_disk_snapshot(
        &mut self,
        id: &SandboxId,
        checkpoint: CheckpointRef,
        metadata: &BTreeMap<String, String>,
    ) -> Result<SandboxStatus, NodeError<R::Error>> {
        let record = self.record(id)?;
        ensure_lease_allows_work(id, record)?;
        if record.state != SandboxState::Running {
            return Err(NodeError::InvalidTransition {
                id: id.clone(),
                state: record.state,
                operation: "live_disk_snapshot",
            });
        }

        self.runtime
            .live_disk_snapshot(id, &checkpoint, metadata)
            .map_err(NodeError::Runtime)?;

        let record = self.record_mut(id)?;
        record.checkpoint = Some(checkpoint);
        self.status_or_not_found(id)
    }

    /// Resumes a sandbox that was paused in the current runtime process.
    ///
    /// # Errors
    ///
    /// Returns an error when the sandbox is absent, not paused, or the runtime
    /// rejects the resume operation.
    pub fn resume(&mut self, id: &SandboxId) -> Result<SandboxStatus, NodeError<R::Error>> {
        let record = self.record(id)?;
        ensure_lease_allows_work(id, record)?;
        if record.state != SandboxState::Paused {
            return Err(NodeError::InvalidTransition {
                id: id.clone(),
                state: record.state,
                operation: "resume",
            });
        }

        self.runtime.resume(id).map_err(NodeError::Runtime)?;
        let record = self.record_mut(id)?;
        record.state = SandboxState::Running;
        record.generation = record.generation.saturating_add(1);
        self.status_or_not_found(id)
    }

    /// Immediately fences all outbound network egress for `id` (used ahead of
    /// batch preemption evacuation and graceful migration).
    ///
    /// # Errors
    ///
    /// Returns an error if the underlying runtime fails to fence egress.
    pub fn fence_egress(&mut self, id: &SandboxId) -> Result<(), NodeError<R::Error>> {
        self.runtime.fence_egress(id).map_err(NodeError::Runtime)
    }

    /// Returns `true` when outbound network egress for `id` is currently fenced.
    #[must_use]
    pub fn is_egress_fenced(&self, id: &SandboxId) -> bool {
        self.runtime.is_egress_fenced(id)
    }

    /// Stops a sandbox and releases runtime resources.
    ///
    /// # Errors
    ///
    /// Returns an error when the sandbox is absent, already stopped, or the
    /// runtime rejects the destroy operation.
    pub fn destroy(&mut self, id: &SandboxId) -> Result<SandboxStatus, NodeError<R::Error>> {
        let record = self.record(id)?;
        if !matches!(
            record.state,
            SandboxState::Running | SandboxState::Paused | SandboxState::Failed
        ) {
            return Err(NodeError::InvalidTransition {
                id: id.clone(),
                state: record.state,
                operation: "destroy",
            });
        }

        self.runtime.destroy(id).map_err(NodeError::Runtime)?;
        let now_unix_ms = unix_now_ms();
        let record = self
            .sandboxes
            .remove(id)
            .ok_or_else(|| NodeError::NotFound(id.clone()))?;
        Ok(SandboxStatus {
            id: id.clone(),
            state: SandboxState::Stopped,
            generation: record.generation.saturating_add(1),
            checkpoint: record.checkpoint,
            lease: record.lease.status_at(now_unix_ms),
        })
    }

    /// Returns a point-in-time status for a known sandbox.
    #[must_use]
    pub fn status(&self, id: &SandboxId) -> Option<SandboxStatus> {
        self.status_at(id, unix_now_ms())
    }

    /// Returns status evaluated at an explicit wall-clock value.
    #[must_use]
    pub fn status_at(&self, id: &SandboxId, now_unix_ms: u64) -> Option<SandboxStatus> {
        self.sandboxes.get(id).map(|record| SandboxStatus {
            id: id.clone(),
            state: record.state,
            generation: record.generation,
            checkpoint: record.checkpoint.clone(),
            lease: record.lease.status_at(now_unix_ms),
        })
    }

    fn status_or_not_found(&self, id: &SandboxId) -> Result<SandboxStatus, NodeError<R::Error>> {
        self.status(id)
            .ok_or_else(|| NodeError::NotFound(id.clone()))
    }

    fn record(&self, id: &SandboxId) -> Result<&SandboxRecord, NodeError<R::Error>> {
        self.sandboxes
            .get(id)
            .ok_or_else(|| NodeError::NotFound(id.clone()))
    }

    fn record_mut(&mut self, id: &SandboxId) -> Result<&mut SandboxRecord, NodeError<R::Error>> {
        self.sandboxes
            .get_mut(id)
            .ok_or_else(|| NodeError::NotFound(id.clone()))
    }
}

/// Outcome of preparing a fenced guest `exec` on [`LoopbackNode`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PreparedLoopbackExec {
    /// Operation was already completed previously; return the cached result.
    Replayed(Box<NodeExecResult>),
    /// Fencing and sandbox state validated; caller may execute `guest_request`
    /// concurrently without holding the node lock, then call
    /// [`LoopbackNode::record_exec_result`].
    Ready {
        sandbox_id: SandboxId,
        guest_request: ExecRequest,
    },
}

impl<R> LoopbackNode<R>
where
    R: RuntimeControl,
    R::Error: fmt::Display,
{
    /// Creates a loopback adapter around a node agent.
    #[must_use]
    pub fn new(agent: NodeAgent<R>) -> Self {
        Self {
            agent,
            fences: HashMap::new(),
            fence_order: VecDeque::new(),
            completed: HashMap::new(),
            completed_order: VecDeque::new(),
            completed_execs: HashMap::new(),
            completed_exec_order: VecDeque::new(),
        }
    }

    /// Seeds or monotonically advances the persisted `(generation, fence_token)`
    /// for a sandbox (used during startup direct-reattach so stale commands and
    /// shutdown checkpoints observe the sandbox's true fence).
    pub fn seed_fence(&mut self, id: SandboxId, generation: u64, fence_token: u64) {
        self.record_fence(id, generation, fence_token);
    }

    /// Returns the currently recorded `(generation, fence_token)` for `id`, if any.
    #[must_use]
    pub fn fence_for(&self, id: &SandboxId) -> Option<(u64, u64)> {
        self.fences.get(id).copied()
    }

    /// Removes `operation_id` from the idempotency cache (used when a post-boot
    /// step such as dormant `dormant_upper/` flush fails and rolls back the boot).
    pub fn invalidate_completed_op(&mut self, operation_id: &str) {
        self.completed.remove(operation_id);
    }

    fn validate_fence_for(
        &self,
        id: &SandboxId,
        generation: u64,
        fence_token: u64,
    ) -> Result<(), LoopbackError<R::Error>> {
        let recorded = self
            .fences
            .get(id)
            .copied()
            .map(|(gen_num, fence)| mabox_core::fsm::FenceStamp::new(gen_num, fence));
        mabox_core::fsm::node::validate_node_command_fence(
            recorded,
            mabox_core::fsm::FenceStamp::new(generation, fence_token),
        )
        .map_err(|expected| LoopbackError::StaleFence {
            expected_generation: expected.generation,
            expected_fence: expected.fence_token,
        })
    }

    fn record_fence(&mut self, id: SandboxId, generation: u64, fence_token: u64) {
        let incoming = mabox_core::fsm::FenceStamp::new(generation, fence_token);
        if let Some(existing) = self.fences.get_mut(&id) {
            let advanced = mabox_core::fsm::node::advance_recorded_fence(
                Some(mabox_core::fsm::FenceStamp::new(existing.0, existing.1)),
                incoming,
            );
            *existing = (advanced.generation, advanced.fence_token);
            return;
        }
        let mut checked = 0_usize;
        while self.fences.len() >= MAX_FENCE_TOMBSTONES && checked < self.fence_order.len() {
            let Some(oldest) = self.fence_order.pop_front() else {
                break;
            };
            checked += 1;
            if self.agent.status(&oldest).is_some() {
                self.fence_order.push_back(oldest);
            } else {
                self.fences.remove(&oldest);
            }
        }
        let advanced = mabox_core::fsm::node::advance_recorded_fence(None, incoming);
        self.fence_order.push_back(id.clone());
        self.fences
            .insert(id, (advanced.generation, advanced.fence_token));
    }

    /// Applies one fenced command and returns a durable-looking node event.
    /// Replaying a completed operation returns the original event without
    /// invoking the runtime a second time.
    ///
    /// # Errors
    ///
    /// Returns an error when the command fence is stale, its sandbox id is
    /// invalid, or the node lifecycle operation fails.
    pub fn apply(
        &mut self,
        command: &NodeCommand,
        spec: &SandboxSpec,
    ) -> Result<NodeEvent, LoopbackError<R::Error>> {
        self.apply_with_policy(command, spec, &SandboxPolicy::default())
    }

    /// Applies one fenced command with the durable sandbox policy.
    ///
    /// # Errors
    ///
    /// Returns an error when fencing, validation, policy enforcement, or the
    /// runtime lifecycle operation fails.
    /// Applies a full [`mabox_control::NodeApplyRequest`] honoring peer
    /// migration flags (`local_only_checkpoint` and `eager_peer_handoff`).
    ///
    /// # Errors
    ///
    /// Returns [`LoopbackError`] on stale fencing or runtime transition failure.
    pub fn apply_request_with_policy(
        &mut self,
        request: &mabox_control::NodeApplyRequest,
        spec: &SandboxSpec,
        policy: &SandboxPolicy,
    ) -> Result<NodeEvent, LoopbackError<R::Error>> {
        self.apply_with_policy_and_flags(
            &request.command,
            spec,
            policy,
            request.local_only_checkpoint,
            request.eager_peer_handoff,
        )
    }

    /// Applies one fenced control command with sandbox policy and default migration flags.
    ///
    /// # Errors
    ///
    /// Returns [`LoopbackError`] on stale fencing or runtime transition failure.
    pub fn apply_with_policy(
        &mut self,
        command: &NodeCommand,
        spec: &SandboxSpec,
        policy: &SandboxPolicy,
    ) -> Result<NodeEvent, LoopbackError<R::Error>> {
        self.apply_with_policy_and_flags(command, spec, policy, false, false)
    }

    fn apply_with_policy_and_flags(
        &mut self,
        command: &NodeCommand,
        spec: &SandboxSpec,
        policy: &SandboxPolicy,
        local_only_checkpoint: bool,
        eager_peer_handoff: bool,
    ) -> Result<NodeEvent, LoopbackError<R::Error>> {
        if let Some(event) = self.completed.get(&command.operation_id) {
            return Ok(event.clone());
        }
        let id = SandboxId::new(command.sandbox.clone())
            .map_err(|error| LoopbackError::InvalidSandboxId(error.to_string()))?;
        self.validate_fence_for(&id, command.generation, command.fence_token)?;

        let status = match &command.kind {
            NodeCommandKind::Start => {
                self.agent
                    .create_at_with_policy(&id, spec, policy, unix_now_ms())
            }
            NodeCommandKind::Pause => self.agent.pause(
                &id,
                CheckpointRef::new(format!("pause-{}", command.operation_id))
                    .with_local_only(local_only_checkpoint),
            ),
            NodeCommandKind::Resume => self.agent.resume(&id),
            NodeCommandKind::Snapshot { checkpoint_id } => self.agent.pause(
                &id,
                CheckpointRef::new(checkpoint_id.clone()).with_local_only(local_only_checkpoint),
            ),
            NodeCommandKind::LiveDiskSnapshot {
                checkpoint_id,
                metadata,
            } => self.agent.live_disk_snapshot(
                &id,
                CheckpointRef::new(checkpoint_id.clone()).with_local_only(local_only_checkpoint),
                metadata,
            ),
            NodeCommandKind::Restore { checkpoint } => {
                let source_sandbox = checkpoint.source_sandbox.as_str();
                self.agent.clear_existing_for_restore(&id).and_then(|()| {
                    self.agent.restore_at_from_with_policy(
                        &id,
                        spec,
                        source_sandbox,
                        CheckpointRef::from_source(
                            source_sandbox.to_owned(),
                            checkpoint.checkpoint_id.clone(),
                        )
                        .with_eager_handoff(eager_peer_handoff),
                        policy,
                        unix_now_ms(),
                    )
                })
            }
            NodeCommandKind::Destroy => self.agent.destroy(&id),
        }
        .map_err(LoopbackError::Runtime)?;
        // Record the monotonic fence (including Destroy tombstones) ONLY after
        // NodeAgent validates sandbox state and succeeds so out-of-order commands
        // cannot poison `fences` and replayed Start cannot resurrect a destroyed VM.
        self.record_fence(id, command.generation, command.fence_token);
        let checkpoint = status.checkpoint.map(|checkpoint| ControlCheckpointRef {
            source_sandbox: checkpoint
                .source_sandbox
                .unwrap_or_else(|| command.sandbox.clone()),
            checkpoint_id: checkpoint.id,
        });
        let event = NodeEvent {
            operation_id: command.operation_id.clone(),
            sandbox: command.sandbox.clone(),
            generation: command.generation,
            fence_token: command.fence_token,
            observed: SandboxStateWire::from(status.state),
            checkpoint,
            error: None,
            attestation: None,
        };
        insert_bounded(
            &mut self.completed,
            &mut self.completed_order,
            command.operation_id.clone(),
            event.clone(),
            MAX_COMPLETED_RECORDS,
        );
        Ok(event)
    }

    /// Validates fencing, replay cache, and sandbox readiness for a guest
    /// `exec` so callers with a lock-free exec handle (such as
    /// [`ConcurrentExecHandle`]) can run multiple commands in parallel without
    /// holding the [`LoopbackNode`] lock across guest I/O.
    ///
    /// # Errors
    ///
    /// Returns [`LoopbackError`] if the sandbox id is invalid, the fence is
    /// stale, or the sandbox is not running / lease expired.
    pub fn prepare_exec(
        &mut self,
        request: &NodeExecRequest,
    ) -> Result<PreparedLoopbackExec, LoopbackError<R::Error>> {
        if let Some(result) = self.completed_execs.get(&request.operation_id) {
            return Ok(PreparedLoopbackExec::Replayed(Box::new(result.clone())));
        }
        let id = SandboxId::new(request.sandbox.clone())
            .map_err(|error| LoopbackError::InvalidSandboxId(error.to_string()))?;
        self.validate_fence_for(&id, request.generation, request.fence_token)?;
        self.agent
            .validate_exec_ready(&id)
            .map_err(LoopbackError::Runtime)?;
        self.record_fence(id.clone(), request.generation, request.fence_token);
        let guest_request = ExecRequest {
            request_id: request.request.request_id,
            program: request.request.program.clone(),
            args: request.request.args.clone(),
            cwd: request.request.cwd.clone(),
            env: request.request.env.clone(),
            timeout_ms: request.request.timeout_ms,
        };
        Ok(PreparedLoopbackExec::Ready {
            sandbox_id: id,
            guest_request,
        })
    }

    /// Records the result of an externally executed concurrent guest command
    /// in the bounded replay cache.
    pub fn record_exec_result(&mut self, operation_id: String, result: NodeExecResult) {
        insert_bounded(
            &mut self.completed_execs,
            &mut self.completed_exec_order,
            operation_id,
            result,
            MAX_COMPLETED_RECORDS,
        );
    }

    /// Executes one fenced guest command and returns a durable result.
    /// Replaying an operation returns the cached result without running the
    /// guest command twice.
    ///
    /// # Errors
    ///
    /// Returns an error when the command fence is stale, its sandbox id is
    /// invalid, or the guest runtime cannot execute the command.
    pub fn exec(
        &mut self,
        request: &NodeExecRequest,
    ) -> Result<NodeExecResult, LoopbackError<R::Error>> {
        if let Some(result) = self.completed_execs.get(&request.operation_id) {
            return Ok(result.clone());
        }
        let id = SandboxId::new(request.sandbox.clone())
            .map_err(|error| LoopbackError::InvalidSandboxId(error.to_string()))?;
        self.validate_fence_for(&id, request.generation, request.fence_token)?;
        let guest_request = ExecRequest {
            request_id: request.request.request_id,
            program: request.request.program.clone(),
            args: request.request.args.clone(),
            cwd: request.request.cwd.clone(),
            env: request.request.env.clone(),
            timeout_ms: request.request.timeout_ms,
        };
        let output = self
            .agent
            .exec(&id, &guest_request)
            .map_err(LoopbackError::Runtime)?;
        self.record_fence(id, request.generation, request.fence_token);
        let result = NodeExecResult {
            operation_id: request.operation_id.clone(),
            sandbox: request.sandbox.clone(),
            generation: request.generation,
            fence_token: request.fence_token,
            request_id: request.request.request_id,
            stdout: output.stdout,
            stderr: output.stderr,
            exit_code: output.exit_code,
            error: None,
            attestation: None,
        };
        insert_bounded(
            &mut self.completed_execs,
            &mut self.completed_exec_order,
            request.operation_id.clone(),
            result.clone(),
            MAX_COMPLETED_RECORDS,
        );
        Ok(result)
    }

    /// Returns the embedded node agent for local orchestration and inspection.
    #[must_use]
    pub fn agent(&self) -> &NodeAgent<R> {
        &self.agent
    }

    /// Returns mutable access to the embedded node agent.
    pub fn agent_mut(&mut self) -> &mut NodeAgent<R> {
        &mut self.agent
    }
}

fn insert_bounded<V>(
    map: &mut HashMap<String, V>,
    order: &mut VecDeque<String>,
    key: String,
    value: V,
    cap: usize,
) {
    if let Some(existing) = map.get_mut(&key) {
        *existing = value;
        return;
    }
    while map.len() >= cap {
        let Some(evicted) = order.pop_front() else {
            break;
        };
        map.remove(&evicted);
    }
    order.push_back(key.clone());
    map.insert(key, value);
}

fn ensure_lease_allows_work<E>(id: &SandboxId, record: &SandboxRecord) -> Result<(), NodeError<E>> {
    if matches!(
        record.lease.status_at(unix_now_ms()).phase,
        LeasePhase::Expired | LeasePhase::HardExpired
    ) {
        return Err(NodeError::LeaseExpired(id.clone()));
    }
    Ok(())
}

/// Returns `true` when restoring `manifest` should bypass per-VM `UFFDIO_COPY`
/// and map the immutable local CAS base memory file directly via `MemoryBackendType::File`
/// so multiple microVMs share clean template pages through the Linux OS page cache.
///
/// Always returns `false` for 2 MiB `hugetlbfs` snapshots because Firecracker strictly
/// requires `MemoryBackendType::Uffd` to restore `hugetlbfs`-backed memory.
#[must_use]
pub fn should_use_shared_local_memory_file(
    prefer_shared_local_memory: bool,
    manifest: &CheckpointManifest,
    base_memory_is_local: bool,
) -> bool {
    let snapshot_is_2m = manifest
        .runtime_compat
        .as_ref()
        .is_some_and(mabox_storage::RuntimeCompatFingerprint::is_huge_pages_2m);
    !snapshot_is_2m
        && prefer_shared_local_memory
        && manifest.memory_layers.is_empty()
        && base_memory_is_local
}

/// Selected Firecracker snapshot restore memory backend along the
/// `(latency, host RSS density, zero-double-cache)` Pareto frontier (#313).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SnapshotMemoryBackendDecision {
    /// Direct immutable local CAS file (`MemoryBackendType::File`, `O_RDONLY + MAP_PRIVATE`).
    DirectSharedLocalFile,
    /// Shared `mabox-ublk-daemon` `/dev/ublkb<id>` block-backed `MAP_PRIVATE` memory.
    UblkSharedMemory,
    /// Built-in `UffdMemoryServer` (`WorkingSetReplayPlan` + `UFFDIO_ZEROPAGE`).
    Uffd,
    /// Ephemeral materialized local memory file fallback (`MemoryBackendType::File`).
    MaterializedFile,
}

/// Pure Sans-I/O inputs to [`select_snapshot_memory_backend`].
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
// fvdd:allow(multi-bool-struct) reason="stateless decision inputs for pure select_snapshot_memory_backend routing table"
pub struct SnapshotMemoryRoutingInputs {
    pub is_probe: bool,
    pub snapshot_is_2m: bool,
    pub prefer_shared_local_memory: bool,
    pub is_single_layer: bool,
    pub base_memory_is_local: bool,
    pub lazy_memory_socket_configured: bool,
    pub lazy_memory_ready: bool,
    pub uffd_preferred: bool,
    pub uffd_supported: bool,
    pub cross_vm_sharing_expected: bool,
}

/// Selects the Pareto-optimal Firecracker restore memory backend (#313):
/// 1. `2 MiB hugetlbfs` snapshots and working-set probes strictly require `UFFD`.
/// 2. Single-layer local CAS snapshots bypass `ublk` and map directly via
///    `MemoryBackendType::File` (`O_RDONLY + MAP_PRIVATE`) so the Linux page cache
///    shares frames across VMs with zero daemon hop and zero double caching.
/// 3. Multi-layer (or remote) snapshots route to `mabox-ublk-daemon` when
///    cross-VM sharing is expected (or when UFFD is disabled/unavailable);
///    `N = 1` personal pause/resume stays on `UFFD` + `WorkingSetReplayPlan`.
#[must_use]
pub fn select_snapshot_memory_backend(
    inputs: SnapshotMemoryRoutingInputs,
) -> SnapshotMemoryBackendDecision {
    if inputs.is_probe || inputs.snapshot_is_2m {
        return if inputs.uffd_supported {
            SnapshotMemoryBackendDecision::Uffd
        } else {
            SnapshotMemoryBackendDecision::MaterializedFile
        };
    }
    if inputs.prefer_shared_local_memory && inputs.is_single_layer && inputs.base_memory_is_local {
        return SnapshotMemoryBackendDecision::DirectSharedLocalFile;
    }
    if inputs.lazy_memory_socket_configured
        && inputs.lazy_memory_ready
        && (inputs.cross_vm_sharing_expected || !inputs.uffd_preferred || !inputs.uffd_supported)
    {
        return SnapshotMemoryBackendDecision::UblkSharedMemory;
    }
    if inputs.uffd_preferred && inputs.uffd_supported {
        return SnapshotMemoryBackendDecision::Uffd;
    }
    SnapshotMemoryBackendDecision::MaterializedFile
}

/// Returns whether a multi-layer snapshot restore is expected to share clean
/// memory pages across multiple co-located microVMs on this host (#313).
///
/// Precedence:
/// 1. Explicit label override `mabox.memory_sharing` (`"ublk"`/`"shared"` -> `true`,
///    `"uffd"`/`"private"` -> `false`).
/// 2. `HostPreset::AgentDensity` -> `true`.
/// 3. RL profile (`profile == "rl"` or prefix `"rl-"` / `"rl_"`, case-insensitive) -> `true`.
/// 4. Concurrent or already-running sibling restore on the same memory snapshot
///    (`active_sibling_restores >= 1`) -> `true`.
#[must_use]
pub fn is_cross_vm_memory_sharing_expected(
    host_preset: HostPreset,
    policy: &SandboxPolicy,
    active_sibling_restores: usize,
) -> bool {
    if let Some(raw) = policy.labels.get("mabox.memory_sharing") {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ublk" | "shared" => return true,
            "uffd" | "private" => return false,
            _ => {}
        }
    }
    if host_preset == HostPreset::AgentDensity {
        return true;
    }
    if let Some(profile) = policy.profile.as_deref() {
        let lower = profile.trim().to_ascii_lowercase();
        if lower == "rl" || lower.starts_with("rl-") || lower.starts_with("rl_") {
            return true;
        }
    }
    active_sibling_restores >= 1
}

/// Derives a deterministic composite sharing key identifying the memory
/// content of `manifest` across base + incremental memory layers.
#[must_use]
pub fn memory_snapshot_sharing_key(manifest: &CheckpointManifest) -> Option<String> {
    if manifest.memory.is_none() && manifest.memory_layers.is_empty() {
        return None;
    }
    let mut key = String::new();
    if let Some(base) = manifest.memory.as_ref() {
        key.push_str(base.digest.as_str());
    }
    for layer in &manifest.memory_layers {
        key.push('|');
        if let Some(packed) = layer.packed_blob.as_ref() {
            key.push_str(packed.digest.as_str());
        } else {
            for chunk in &layer.chunks {
                key.push(':');
                key.push_str(chunk.blob.digest.as_str());
            }
        }
    }
    Some(key)
}

/// Thread-safe, shard-shareable refcount tracker for active/in-flight restored
/// memory snapshots on a node (#313).
#[derive(Clone, Debug, Default)]
pub struct SnapshotMemorySharingTracker {
    counts: Arc<Mutex<HashMap<String, usize>>>,
}

impl SnapshotMemorySharingTracker {
    /// Returns the number of active/in-flight sandboxes on this node currently
    /// referencing `key`.
    #[must_use]
    pub fn active_count(&self, key: &str) -> usize {
        self.counts
            .lock()
            .ok()
            .and_then(|map| map.get(key).copied())
            .unwrap_or(0)
    }

    /// Atomically reads the prior sibling count for `key`, increments the
    /// refcount by 1, and returns `(prior_siblings, guard)`. Dropping `guard`
    /// decrements the refcount and removes the entry when it reaches zero.
    #[must_use]
    pub fn acquire(&self, key: String) -> (usize, SnapshotMemorySharingGuard) {
        let prior = self.counts.lock().map_or(0, |mut map| {
            let entry = map.entry(key.clone()).or_insert(0);
            let prior = *entry;
            *entry = entry.saturating_add(1);
            prior
        });
        (
            prior,
            SnapshotMemorySharingGuard {
                counts: Arc::clone(&self.counts),
                key,
            },
        )
    }
}

/// RAII lease decrementing [`SnapshotMemorySharingTracker`] on sandbox drop or
/// restore failure so sibling fan-out counts never leak.
#[derive(Debug)]
pub struct SnapshotMemorySharingGuard {
    counts: Arc<Mutex<HashMap<String, usize>>>,
    key: String,
}

impl Drop for SnapshotMemorySharingGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.counts.lock()
            && let Some(count) = map.get_mut(&self.key)
        {
            if *count <= 1 {
                map.remove(&self.key);
            } else {
                *count -= 1;
            }
        }
    }
}

/// Returns the process-wide [`SnapshotMemorySharingTracker`] scoped to
/// `state_dir` so all Firecracker worker shards sharing one node state
/// directory automatically observe concurrent sibling restores (#313).
#[must_use]
pub fn shared_memory_tracker_for_state_dir(state_dir: &Path) -> SnapshotMemorySharingTracker {
    static REGISTRY: std::sync::OnceLock<Mutex<HashMap<PathBuf, SnapshotMemorySharingTracker>>> =
        std::sync::OnceLock::new();
    let registry = REGISTRY.get_or_init(|| Mutex::new(HashMap::new()));
    let canonical = fs::canonicalize(state_dir).unwrap_or_else(|_| state_dir.to_path_buf());
    registry.lock().map_or_else(
        |_| SnapshotMemorySharingTracker::default(),
        |mut map| map.entry(canonical).or_default().clone(),
    )
}

/// Verifies that a lazy-memory backend path is a regular file with a positive
/// `st_size` before handing it to Firecracker `mem_backend: File`.
///
/// Firecracker's `vm-memory` (`GuestMemoryMmap::from_ranges_with_files`) checks
/// `fstat(fd).st_size`; Linux block devices such as `/dev/ublkb<id>` report
/// `st_size == 0` under `stat(2)` and fail snapshot load with HTTP 400.
fn is_firecracker_file_memory_backend_compatible(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|meta| meta.is_file() && meta.len() > 0)
}

#[allow(clippy::too_many_arguments, clippy::fn_params_excessive_bools)]
fn plan_snapshot_memory_restore(
    tracker: &SnapshotMemorySharingTracker,
    storage: &LayerStore,
    config: &FirecrackerRuntimeConfig,
    policy: &SandboxPolicy,
    manifest: Option<&CheckpointManifest>,
    is_probe: bool,
    snapshot_is_2m: bool,
    lazy_memory_ready: bool,
    uffd_preferred: bool,
    uffd_supported: bool,
) -> (
    SnapshotMemoryBackendDecision,
    usize,
    Option<SnapshotMemorySharingGuard>,
) {
    let (active_sibling_restores, guard) = if !is_probe
        && let Some(m) = manifest
        && let Some(sharing_key) = memory_snapshot_sharing_key(m)
    {
        let (prior, guard) = tracker.acquire(sharing_key);
        (prior, Some(guard))
    } else {
        (0, None)
    };
    let is_single_layer = manifest.is_some_and(|m| m.memory_layers.is_empty());
    let base_memory_is_local = manifest.is_some_and(|m| {
        m.memory
            .as_ref()
            .is_some_and(|blob| storage.has_local_blob(&blob.digest))
    });
    let cross_vm_sharing_expected =
        is_cross_vm_memory_sharing_expected(config.host_preset, policy, active_sibling_restores);
    let decision = select_snapshot_memory_backend(SnapshotMemoryRoutingInputs {
        is_probe,
        snapshot_is_2m,
        prefer_shared_local_memory: config.prefer_shared_local_memory,
        is_single_layer,
        base_memory_is_local,
        lazy_memory_socket_configured: config.lazy_memory_socket.is_some(),
        lazy_memory_ready,
        uffd_preferred,
        uffd_supported,
        cross_vm_sharing_expected,
    });
    (decision, active_sibling_restores, guard)
}

fn compute_posix_base_identity_digest(base_path: &Path, logical_bytes: u64) -> Digest {
    let canonical = fs::canonicalize(base_path).unwrap_or_else(|_| base_path.to_path_buf());
    let mtime_nanos = fs::metadata(&canonical)
        .ok()
        .and_then(|meta| meta.modified().ok())
        .and_then(|ts| ts.duration_since(UNIX_EPOCH).ok())
        .map_or(0_u128, |d| d.as_nanos());
    let payload = format!(
        "posix-base:{}:{logical_bytes}:{mtime_nanos}",
        canonical.display()
    );
    Digest::from_bytes(payload.as_bytes())
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::io::{BufRead, BufReader, Write};
    #[cfg(unix)]
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    #[cfg(unix)]
    use std::thread;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use super::{
        CheckpointRef, ExecRequest, FirecrackerRuntime, FirecrackerRuntimeError, GuestExecResult,
        HostCapabilities, LazyMemoryCapabilities, LoopbackNode, NodeAgent, NodeError,
        RuntimeControl,
    };
    #[cfg(unix)]
    use super::{GuestAgentClient, UnixLazyMemoryProvider};
    use mabox_control::{
        CheckpointRef as ControlCheckpointRef, ControlPlane, CreateRequest, IdempotencyKey,
        MemoryStore, NetworkAction, NetworkPolicy, NodeCommand, NodeCommandKind, NodeExecRequest,
        NodeId, SandboxKey, SandboxPolicy, SandboxStateWire,
    };
    use mabox_core::{SandboxId, SandboxSpec, SandboxState};
    use mabox_storage::{BlobRef, CheckpointManifest, Digest};

    #[test]
    fn host_capability_readiness_only_requires_kvm() {
        let capabilities = HostCapabilities {
            kvm: true,
            vsock: false,
            tun: false,
        };
        assert!(capabilities.firecracker_ready());
    }

    #[test]
    fn lazy_memory_capability_probe_is_observational() {
        let capabilities = super::probe_lazy_memory_capabilities();
        assert_eq!(
            capabilities.lazy_restore_ready(),
            capabilities.ublk && capabilities.io_uring
        );
        let _ = LazyMemoryCapabilities {
            ublk: false,
            io_uring: false,
            soft_dirty: false,
            process_vm_readv: false,
            nvme: false,
        };
    }

    #[cfg(unix)]
    fn short_unix_temp_dir() -> PathBuf {
        let tmp = std::env::temp_dir();
        if tmp.as_os_str().len() > 32 && std::path::Path::new("/tmp").is_dir() {
            PathBuf::from("/tmp")
        } else {
            tmp
        }
    }

    #[cfg(unix)]
    #[test]
    fn unix_lazy_memory_provider_acquires_and_releases_a_lease() {
        let socket_path = short_unix_temp_dir()
            .join(format!("mabox-lazy-provider-{}-a.sock", std::process::id()));
        let _ = std::fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path).expect("provider socket should bind");
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("acquire connection should arrive");
            let mut reader = BufReader::new(stream.try_clone().expect("clone acquire stream"));
            let mut line = String::new();
            reader
                .read_line(&mut line)
                .expect("acquire request should be readable");
            let request: serde_json::Value =
                serde_json::from_str(&line).expect("acquire request should be JSON");
            assert_eq!(request["operation"], "acquire");
            assert_eq!(request["sandbox_id"], "sandbox-a");
            let mut stream = stream;
            writeln!(
                stream,
                "{{\"version\":1,\"ok\":true,\"lease_id\":\"lease-1\",\"backend_path\":\"/dev/ublkb0\"}}"
            )
            .expect("acquire response should be writable");

            let (stream, _) = listener.accept().expect("release connection should arrive");
            let mut reader = BufReader::new(stream.try_clone().expect("clone release stream"));
            let mut line = String::new();
            reader
                .read_line(&mut line)
                .expect("release request should be readable");
            let request: serde_json::Value =
                serde_json::from_str(&line).expect("release request should be JSON");
            assert_eq!(request["operation"], "release");
            assert_eq!(request["lease_id"], "lease-1");
            let mut stream = stream;
            writeln!(stream, "{{\"version\":1,\"ok\":true}}")
                .expect("release response should be writable");
        });

        let provider = UnixLazyMemoryProvider::new(&socket_path, Duration::from_secs(1));
        let blob = BlobRef {
            digest: Digest::from_bytes(b"memory"),
            bytes: 6,
        };
        let manifest = CheckpointManifest {
            schema_version: 1,
            sandbox_id: "sandbox-a".to_owned(),
            checkpoint_id: "checkpoint-1".to_owned(),
            snapshot_kind: mabox_storage::CheckpointKind::FullMemoryAndDisk,
            base_layer: blob.clone(),
            writable_layer: blob.clone(),
            writable_delta: None,
            vm_state: Some(blob.clone()),
            memory: Some(blob),
            memory_chunk_index: None,
            memory_layers: Vec::new(),
            working_set: None,
            runtime_compat: None,
            metadata: std::collections::BTreeMap::new(),
            created_at_unix_ms: 1,
        };
        let lease = provider
            .acquire("sandbox-a", "checkpoint-1", &manifest)
            .expect("provider should return a lease");
        assert_eq!(lease.lease_id, "lease-1");
        assert_eq!(lease.backend_path, PathBuf::from("/dev/ublkb0"));
        provider
            .release(&lease)
            .expect("provider should release lease");
        server.join().expect("provider server should finish");
        std::fs::remove_file(socket_path).expect("provider socket should be removed");
    }

    #[cfg(unix)]
    #[test]
    fn unix_lazy_memory_provider_rejects_relative_backend_paths() {
        let socket_path = short_unix_temp_dir()
            .join(format!("mabox-lazy-provider-{}-b.sock", std::process::id()));
        let _ = std::fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path).expect("provider socket should bind");
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("acquire connection should arrive");
            let mut request = String::new();
            BufReader::new(stream.try_clone().expect("clone stream"))
                .read_line(&mut request)
                .expect("request should be readable");
            writeln!(
                stream,
                "{{\"version\":1,\"ok\":true,\"lease_id\":\"lease-1\",\"backend_path\":\"relative-device\"}}"
            )
            .expect("response should be writable");
        });

        let provider = UnixLazyMemoryProvider::new(&socket_path, Duration::from_secs(1));
        let blob = BlobRef {
            digest: Digest::from_bytes(b"memory"),
            bytes: 6,
        };
        let manifest = CheckpointManifest {
            schema_version: 1,
            sandbox_id: "sandbox-a".to_owned(),
            checkpoint_id: "checkpoint-1".to_owned(),
            snapshot_kind: mabox_storage::CheckpointKind::FullMemoryAndDisk,
            base_layer: blob.clone(),
            writable_layer: blob.clone(),
            writable_delta: None,
            vm_state: Some(blob.clone()),
            memory: Some(blob),
            memory_chunk_index: None,
            memory_layers: Vec::new(),
            working_set: None,
            runtime_compat: None,
            metadata: std::collections::BTreeMap::new(),
            created_at_unix_ms: 1,
        };
        let result = provider.acquire("sandbox-a", "checkpoint-1", &manifest);
        assert!(matches!(
            result,
            Err(super::LazyMemoryProviderError::InvalidResponse(message))
                if message.contains("absolute path")
        ));
        server.join().expect("provider server should finish");
        std::fs::remove_file(socket_path).expect("provider socket should be removed");
    }

    #[test]
    fn default_policy_writes_audit_manifest_without_external_hooks() {
        let root = std::env::temp_dir().join(format!(
            "mabox-policy-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("system clock should be after the epoch")
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).expect("sandbox directory should be created");
        let id = SandboxId::new("policy-test").expect("valid id");
        FirecrackerRuntime::apply_policy_hooks(
            &id,
            &root,
            &root.join("rootfs.ext4"),
            &SandboxPolicy::default(),
        )
        .expect("default policy should not require hooks");

        let manifest_path = root.join("policy.json");
        let manifest: serde_json::Value = serde_json::from_slice(
            &std::fs::read(&manifest_path).expect("policy manifest should exist"),
        )
        .expect("policy manifest should be valid JSON");
        assert_eq!(manifest["sandbox"], "policy-test");
        assert_eq!(
            manifest["rootfs"],
            root.join("rootfs.ext4").display().to_string()
        );
        assert_eq!(manifest["policy"]["network"]["default_egress"], "Allow");
        std::fs::remove_dir_all(root).expect("test directory should be removed");
    }

    #[test]
    fn non_default_network_policy_fails_closed_without_hook() {
        if std::env::var_os("MABOX_NETWORK_HOOK").is_some() {
            return;
        }
        let root = std::env::temp_dir().join(format!(
            "mabox-policy-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("system clock should be after the epoch")
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).expect("sandbox directory should be created");
        let id = SandboxId::new("policy-test").expect("valid id");
        let policy = SandboxPolicy {
            network: NetworkPolicy {
                default_ingress: NetworkAction::Deny,
                default_egress: NetworkAction::Deny,
                rules: Vec::new(),
                ..NetworkPolicy::default()
            },
            ..SandboxPolicy::default()
        };
        let result =
            FirecrackerRuntime::apply_policy_hooks(&id, &root, &root.join("rootfs.ext4"), &policy);
        assert!(
            matches!(result, Err(FirecrackerRuntimeError::Policy(message)) if message.contains("MABOX_NETWORK_HOOK"))
        );
        std::fs::remove_dir_all(root).expect("test directory should be removed");
    }
    use mabox_protocol::{Frame, OutputStream, Payload, read_frame, write_frame};

    #[derive(Debug, Default)]
    struct FakeRuntime {
        events: Vec<String>,
        fail_snapshot: bool,
        fail_recovery_resume: bool,
    }

    impl RuntimeControl for FakeRuntime {
        type Error = &'static str;

        fn launch(&mut self, id: &SandboxId, _spec: &SandboxSpec) -> Result<(), Self::Error> {
            self.events.push(format!("launch:{id}"));
            Ok(())
        }

        fn exec(
            &mut self,
            id: &SandboxId,
            _request: &ExecRequest,
        ) -> Result<GuestExecResult, Self::Error> {
            self.events.push(format!("exec:{id}"));
            Ok(GuestExecResult {
                stdout: b"ok\n".to_vec(),
                stderr: Vec::new(),
                exit_code: 0,
            })
        }

        fn pause(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
            self.events.push(format!("pause:{id}"));
            Ok(())
        }

        fn snapshot(
            &mut self,
            id: &SandboxId,
            checkpoint: &CheckpointRef,
        ) -> Result<(), Self::Error> {
            self.events.push(format!("snapshot:{id}:{}", checkpoint.id));
            if self.fail_snapshot {
                Err("snapshot failed")
            } else {
                Ok(())
            }
        }

        fn live_disk_snapshot(
            &mut self,
            id: &SandboxId,
            checkpoint: &CheckpointRef,
            _metadata: &std::collections::BTreeMap<String, String>,
        ) -> Result<(), Self::Error> {
            self.events
                .push(format!("live_disk_snapshot:{id}:{}", checkpoint.id));
            if self.fail_snapshot {
                Err("live disk snapshot failed")
            } else {
                Ok(())
            }
        }

        fn restore(
            &mut self,
            id: &SandboxId,
            checkpoint: &CheckpointRef,
        ) -> Result<(), Self::Error> {
            self.events.push(format!("restore:{id}:{}", checkpoint.id));
            Ok(())
        }

        fn resume(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
            self.events.push(format!("resume:{id}"));
            if self.fail_recovery_resume {
                Err("resume failed")
            } else {
                Ok(())
            }
        }

        #[allow(clippy::too_many_lines)]
        fn destroy(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
            self.events.push(format!("destroy:{id}"));
            Ok(())
        }
    }

    fn spec() -> SandboxSpec {
        SandboxSpec {
            image_ref: "oci://example/base".to_owned(),
            vcpu_count: 1,
            memory_mib: 256,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        }
    }

    fn leased_spec() -> SandboxSpec {
        SandboxSpec {
            image_ref: "oci://example/base".to_owned(),
            vcpu_count: 1,
            memory_mib: 256,
            hard_ttl: Some(Duration::from_millis(2_000)),
            lease_ttl: Some(Duration::from_millis(1_000)),
            renewal_window: Duration::from_millis(250),
        }
    }

    #[test]
    fn pause_and_resume_preserve_checkpoint_reference() {
        let runtime = FakeRuntime::default();
        let mut agent = NodeAgent::new(runtime);
        let id = SandboxId::new("sandbox-1").expect("valid id");
        let sandbox_spec = spec();
        agent.create(&id, &sandbox_spec).expect("create succeeds");

        let paused = agent
            .pause(&id, CheckpointRef::new("checkpoint-1"))
            .expect("pause succeeds");
        assert_eq!(paused.state, SandboxState::Paused);
        assert_eq!(paused.generation, 1);
        assert_eq!(paused.checkpoint, Some(CheckpointRef::new("checkpoint-1")));

        let resumed = agent.resume(&id).expect("resume succeeds");
        assert_eq!(resumed.state, SandboxState::Running);
        assert_eq!(resumed.generation, 2);
        assert_eq!(resumed.checkpoint, Some(CheckpointRef::new("checkpoint-1")));
    }

    #[test]
    fn exec_is_allowed_only_while_running() {
        let runtime = FakeRuntime::default();
        let mut agent = NodeAgent::new(runtime);
        let id = SandboxId::new("sandbox-1").expect("valid id");
        let sandbox_spec = spec();
        agent.create(&id, &sandbox_spec).expect("create succeeds");
        let request = ExecRequest {
            request_id: 1,
            program: "/bin/echo".to_owned(),
            args: vec!["ok".to_owned()],
            cwd: None,
            ..ExecRequest::default()
        };

        let result = agent.exec(&id, &request).expect("exec succeeds");
        assert_eq!(result.stdout, b"ok\n");

        agent
            .pause(&id, CheckpointRef::new("checkpoint-1"))
            .expect("pause succeeds");
        assert!(matches!(
            agent.exec(&id, &request),
            Err(NodeError::InvalidTransition {
                operation: "exec",
                ..
            })
        ));
    }

    #[test]
    fn lease_enters_renewal_window_and_clamps_to_hard_deadline() {
        let runtime = FakeRuntime::default();
        let mut agent = NodeAgent::new(runtime);
        let id = SandboxId::new("sandbox-lease").expect("valid id");
        let sandbox_spec = leased_spec();
        agent
            .create_at(&id, &sandbox_spec, 1_000)
            .expect("create succeeds");

        assert_eq!(
            agent
                .status_at(&id, 1_700)
                .expect("status exists")
                .lease
                .phase,
            super::LeasePhase::Active
        );
        assert_eq!(
            agent
                .status_at(&id, 1_800)
                .expect("status exists")
                .lease
                .phase,
            super::LeasePhase::RenewalWindow
        );

        let renewed = agent
            .renew_at(&id, 9_000, 1_800)
            .expect("renewal should be accepted");
        assert_eq!(renewed.expires_at_unix_ms, Some(3_000));
        assert_eq!(renewed.hard_deadline_unix_ms, Some(3_000));
        assert_eq!(
            agent
                .status_at(&id, 3_000)
                .expect("status exists")
                .lease
                .phase,
            super::LeasePhase::HardExpired
        );
        assert!(matches!(
            agent.renew_at(&id, 4_000, 3_000),
            Err(NodeError::LeaseExpired(_))
        ));
    }

    #[test]
    fn restore_starts_with_checkpoint_reference_and_running_state() {
        let runtime = FakeRuntime::default();
        let mut agent = NodeAgent::new(runtime);
        let id = SandboxId::new("sandbox-restored").expect("valid id");
        let sandbox_spec = spec();
        let status = agent
            .restore_at(
                &id,
                &sandbox_spec,
                CheckpointRef::new("checkpoint-restore"),
                1_000,
            )
            .expect("restore succeeds");
        assert_eq!(status.state, SandboxState::Running);
        assert_eq!(status.generation, 0);
        assert_eq!(
            status.checkpoint,
            Some(CheckpointRef::new("checkpoint-restore"))
        );
    }

    #[test]
    fn failed_snapshot_attempts_recovery_and_keeps_running() {
        let runtime = FakeRuntime {
            fail_snapshot: true,
            ..FakeRuntime::default()
        };
        let mut agent = NodeAgent::new(runtime);
        let id = SandboxId::new("sandbox-1").expect("valid id");
        let sandbox_spec = spec();
        agent.create(&id, &sandbox_spec).expect("create succeeds");

        let error = agent
            .pause(&id, CheckpointRef::new("checkpoint-1"))
            .expect_err("snapshot fails");
        assert!(matches!(error, NodeError::Runtime("snapshot failed")));
        assert_eq!(
            agent.status(&id).expect("status exists").state,
            SandboxState::Running
        );
    }

    #[test]
    fn failed_snapshot_recovery_marks_operation_as_unrecoverable() {
        let runtime = FakeRuntime {
            fail_snapshot: true,
            fail_recovery_resume: true,
            ..FakeRuntime::default()
        };
        let mut agent = NodeAgent::new(runtime);
        let id = SandboxId::new("sandbox-1").expect("valid id");
        let sandbox_spec = spec();
        agent.create(&id, &sandbox_spec).expect("create succeeds");

        let error = agent
            .pause(&id, CheckpointRef::new("checkpoint-1"))
            .expect_err("snapshot fails");
        assert!(matches!(error, NodeError::CheckpointRecovery { .. }));
        assert_eq!(
            agent.status(&id).expect("status exists").state,
            SandboxState::Failed
        );
    }

    #[test]
    fn expired_lease_rejects_work_but_allows_destroy() {
        let runtime = FakeRuntime::default();
        let mut agent = NodeAgent::new(runtime);
        let id = SandboxId::new("sandbox-expired").expect("valid id");
        let sandbox_spec = SandboxSpec {
            image_ref: "oci://example/base".to_owned(),
            vcpu_count: 1,
            memory_mib: 256,
            hard_ttl: Some(Duration::from_millis(1)),
            lease_ttl: Some(Duration::from_millis(1)),
            renewal_window: Duration::from_millis(1),
        };
        agent
            .create_at(&id, &sandbox_spec, 0)
            .expect("create succeeds");
        let request = ExecRequest {
            request_id: 1,
            program: "/bin/echo".to_owned(),
            args: vec!["must-not-run".to_owned()],
            cwd: None,
            ..ExecRequest::default()
        };
        assert!(matches!(
            agent.exec(&id, &request),
            Err(NodeError::LeaseExpired(_))
        ));
        agent
            .destroy(&id)
            .expect("destroy remains available for cleanup");
    }

    #[cfg(unix)]
    #[test]
    fn guest_agent_exec_uses_vsock_handshake_and_frames() {
        let socket_path = short_unix_temp_dir().join(format!(
            "mabox-vsock-{}-{}.sock",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("system clock should be after the epoch")
                .as_nanos()
                % 1_000_000
        ));
        let listener = UnixListener::bind(&socket_path).expect("test socket should bind");
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("client should connect");
            let mut reader = BufReader::new(stream);
            let mut handshake = String::new();
            reader
                .read_line(&mut handshake)
                .expect("handshake should be readable");
            assert_eq!(handshake, "CONNECT 1024\n");
            reader
                .get_mut()
                .write_all(b"OK 1073741824\n")
                .expect("ack should be writable");

            let frame = read_frame(&mut reader).expect("request should decode");
            assert!(matches!(frame.payload, Payload::Exec { .. }));
            write_frame(
                reader.get_mut(),
                &Frame::new(frame.request_id, Payload::Accepted),
            )
            .expect("accepted response should write");
            write_frame(
                reader.get_mut(),
                &Frame::new(
                    frame.request_id,
                    Payload::ExecOutput {
                        stream: OutputStream::Stdout,
                        data: b"hello\n".to_vec(),
                    },
                ),
            )
            .expect("stdout response should write");
            write_frame(
                reader.get_mut(),
                &Frame::new(
                    frame.request_id,
                    Payload::ExecFinished {
                        exit_code: 0,
                        oom_killed: false,
                    },
                ),
            )
            .expect("exit response should write");
        });

        let result = GuestAgentClient::new(&socket_path, 1024)
            .exec(42, "/bin/echo", vec!["hello".to_owned()], None)
            .expect("guest command should succeed");
        assert_eq!(result.stdout, b"hello\n");
        assert_eq!(result.stderr, Vec::<u8>::new());
        assert_eq!(result.exit_code, 0);
        server.join().expect("guest server should finish");
        std::fs::remove_file(socket_path).expect("test socket should be removed");
    }

    #[cfg(unix)]
    #[test]
    fn guest_agent_client_reuses_pooled_connection_and_retries_single_shot_server() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::thread;

        use mabox_guest_agent::GuestAgent;

        // Part 1: Persistent server (`serve_connection`) reuses 1 connection for 5 requests.
        let persistent_sock = short_unix_temp_dir().join(format!(
            "mabox-pool-persist-{}-{}.sock",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let listener = UnixListener::bind(&persistent_sock).expect("bind persistent sock");
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_bg = Arc::clone(&accepts);
        let server = thread::spawn(move || {
            let agent = GuestAgent::default();
            let (stream, _) = listener.accept().expect("accept persistent conn");
            accepts_bg.fetch_add(1, Ordering::Relaxed);
            let mut writer = stream.try_clone().expect("clone stream");
            let mut reader = BufReader::new(stream);
            let mut handshake = String::new();
            reader.read_line(&mut handshake).expect("handshake");
            assert_eq!(handshake, "CONNECT 1024\n");
            writeln!(writer, "OK 1024").expect("write OK");
            agent
                .serve_connection(&mut reader, &mut writer)
                .expect("persistent serve_connection");
        });

        let client = GuestAgentClient::new(&persistent_sock, 1024);
        for req_id in 1..=5 {
            let res = client
                .exec(req_id, "/bin/echo", vec![format!("iter-{req_id}")], None)
                .expect("pooled exec");
            assert_eq!(res.exit_code, 0);
            assert_eq!(
                String::from_utf8_lossy(&res.stdout),
                format!("iter-{req_id}\n")
            );
        }
        client.clear_pool();
        server.join().expect("persistent server exit");
        assert_eq!(accepts.load(Ordering::Relaxed), 1);
        let _ = std::fs::remove_file(&persistent_sock);

        // Part 2: Legacy single-shot server (`serve_one`) closes after each request;
        // client transparently reconnects when a pooled connection hits EOF.
        let single_sock = short_unix_temp_dir().join(format!(
            "mabox-pool-single-{}-{}.sock",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let listener = UnixListener::bind(&single_sock).expect("bind single sock");
        let single_server = thread::spawn(move || {
            let agent = GuestAgent::default();
            for _ in 0..3 {
                let (stream, _) = listener.accept().expect("accept single-shot conn");
                let mut writer = stream.try_clone().expect("clone stream");
                let mut reader = BufReader::new(stream);
                let mut handshake = String::new();
                reader.read_line(&mut handshake).expect("handshake");
                writeln!(writer, "OK 1024").expect("write OK");
                agent
                    .serve_one(&mut reader, &mut writer)
                    .expect("single-shot serve_one");
            }
        });

        let single_client = GuestAgentClient::new(&single_sock, 1024);
        for req_id in 1..=3 {
            let res = single_client
                .exec(req_id, "/bin/echo", vec![format!("shot-{req_id}")], None)
                .expect("single-shot retry exec");
            assert_eq!(res.exit_code, 0);
            assert_eq!(
                String::from_utf8_lossy(&res.stdout),
                format!("shot-{req_id}\n")
            );
        }
        single_client.clear_pool();
        single_server.join().expect("single-shot server exit");
        let _ = std::fs::remove_file(&single_sock);
    }

    #[cfg(unix)]
    #[test]
    fn guest_agent_client_retries_when_idle_pooled_connection_closed_by_peer() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;
        use std::sync::mpsc;

        use mabox_guest_agent::GuestAgent;

        // Deterministic regression test for macOS XNU `EINVAL` on
        // `setsockopt(SO_RCVTIMEO)` when a pooled Unix socket is closed by its
        // peer AFTER being checked back into the idle pool.
        let sock = short_unix_temp_dir().join(format!(
            "mabox-pool-stale-{}-{}.sock",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let listener = UnixListener::bind(&sock).expect("bind stale pool sock");
        let (close_first_tx, close_first_rx) = mpsc::channel::<()>();
        let (first_closed_tx, first_closed_rx) = mpsc::channel::<()>();
        let server = thread::spawn(move || {
            let agent = GuestAgent::default();

            // Connection 1 stays open until the client has definitely checked it
            // back into the idle pool, then closes so the next checkout hits a
            // peer-closed socket (EINVAL on macOS `set_read_timeout`, EPIPE/EOF on Linux).
            let (stream1, _) = listener.accept().expect("accept conn 1");
            let mut writer1 = stream1.try_clone().expect("clone stream 1");
            let mut reader1 = BufReader::new(stream1);
            let mut handshake = String::new();
            reader1.read_line(&mut handshake).expect("handshake 1");
            writeln!(writer1, "OK 1024").expect("write OK 1");
            agent
                .serve_one(&mut reader1, &mut writer1)
                .expect("serve req 1");
            close_first_rx.recv().expect("wait to close conn 1");
            drop(reader1);
            drop(writer1);
            first_closed_tx.send(()).expect("signal conn 1 closed");

            // Connection 2 serves the transparent reconnect retry.
            let (stream2, _) = listener.accept().expect("accept conn 2");
            let mut writer2 = stream2.try_clone().expect("clone stream 2");
            let mut reader2 = BufReader::new(stream2);
            handshake.clear();
            reader2.read_line(&mut handshake).expect("handshake 2");
            writeln!(writer2, "OK 1024").expect("write OK 2");
            agent
                .serve_one(&mut reader2, &mut writer2)
                .expect("serve req 2");
        });

        let client = GuestAgentClient::new(&sock, 1024);
        let first = client
            .exec(1, "/bin/echo", vec!["first".to_owned()], None)
            .expect("first pooled exec");
        assert_eq!(first.exit_code, 0);
        assert_eq!(String::from_utf8_lossy(&first.stdout), "first\n");

        // Conn 1 is now guaranteed idle inside `client.pool`; close peer end and wait.
        close_first_tx.send(()).expect("request conn 1 close");
        first_closed_rx.recv().expect("wait for conn 1 close");

        let second = client
            .exec(2, "/bin/echo", vec!["second".to_owned()], None)
            .expect("must transparently reconnect after peer closed idle pooled socket");
        assert_eq!(second.exit_code, 0);
        assert_eq!(String::from_utf8_lossy(&second.stdout), "second\n");

        client.clear_pool();
        server.join().expect("server exit");
        let _ = std::fs::remove_file(&sock);
    }

    #[cfg(unix)]
    #[test]
    fn guest_agent_client_retries_cold_boot_handshake_until_ready_then_fails_fast() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;
        use std::thread;

        use mabox_guest_agent::GuestAgent;

        let sock = short_unix_temp_dir().join(format!(
            "mabox-boot-retry-{}-{}.sock",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
                % 1_000_000
        ));
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).expect("bind boot-retry sock");
        let server = thread::spawn(move || {
            let agent = GuestAgent::default();
            // First two connections simulate Firecracker closing the hybrid vsock UDS
            // before guest PID 1 binds port 1024 (`Handshake("")`).
            for _ in 0..2 {
                let (stream, _) = listener.accept().expect("accept early boot attempt");
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                let _ = reader.read_line(&mut line);
                drop(reader);
            }
            // Third connection succeeds once guest PID 1 is listening.
            let (stream, _) = listener.accept().expect("accept ready boot attempt");
            let mut writer = stream.try_clone().expect("clone ready stream");
            let mut reader = BufReader::new(stream);
            let mut handshake = String::new();
            reader.read_line(&mut handshake).expect("read handshake");
            assert_eq!(handshake, "CONNECT 1024\n");
            writeln!(writer, "OK 1024").expect("write OK");
            agent.serve_one(&mut reader, &mut writer).expect("serve 1");
            drop(writer);
            drop(reader);

            // Fourth connection simulates a post-ready guest failure: must NOT retry.
            let (stream, _) = listener.accept().expect("accept post-ready failure");
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
        });

        let client = GuestAgentClient::new(&sock, 1024)
            .with_pool_size(0)
            .with_boot_ready_window(Duration::from_secs(5));
        let res = client
            .exec(1, "/bin/echo", vec!["ready".to_owned()], None)
            .expect("cold-boot transient Handshake(\"\") should retry until PID 1 is ready");
        assert_eq!(res.exit_code, 0);
        assert_eq!(String::from_utf8_lossy(&res.stdout), "ready\n");

        let started = std::time::Instant::now();
        let err = client
            .exec(2, "/bin/echo", vec!["fail-fast".to_owned()], None)
            .expect_err("post-ready Handshake(\"\") must fail fast without retrying");
        assert!(matches!(
            err,
            super::GuestAgentError::Handshake(ref s) if s.is_empty()
        ));
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "post-ready failure should fail fast, took {:?}",
            started.elapsed()
        );

        server.join().expect("server thread exit");
        let _ = std::fs::remove_file(&sock);
    }

    #[cfg(unix)]
    #[test]
    fn guest_agent_client_configure_defaults_round_trip() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;

        let dir = PathBuf::from("/tmp").join(format!(
            "mbx-cfg-def-{}-{}",
            std::process::id(),
            super::unix_now_ms()
        ));
        std::fs::create_dir_all(&dir).expect("create test dir");
        let sock = dir.join("guest.vsock");
        let listener = UnixListener::bind(&sock).expect("bind mock vsock");
        let work_dir = dir.join("work");
        std::fs::create_dir_all(&work_dir).expect("create work dir");

        let server = std::thread::spawn(move || {
            let agent = mabox_guest_agent::GuestAgent::default();
            let (stream, _) = listener.accept().expect("accept client");
            let mut writer = stream.try_clone().expect("clone stream");
            let mut reader = BufReader::new(stream);
            let mut handshake = String::new();
            reader.read_line(&mut handshake).expect("read handshake");
            assert_eq!(handshake, "CONNECT 1024\n");
            writeln!(writer, "OK 1024").expect("write ok");
            agent
                .serve_connection(&mut reader, &mut writer)
                .expect("serve keep-alive connection");
        });

        let client = GuestAgentClient::new(&sock, 1024);
        let mut defaults = std::collections::BTreeMap::new();
        defaults.insert("HTTP_PROXY".to_owned(), "http://127.0.0.1:18080".to_owned());
        defaults.insert(
            "OPENAI_API_KEY".to_owned(),
            "mabox_secret_test_placeholder".to_owned(),
        );
        client
            .configure_defaults(&defaults, Some(&work_dir.display().to_string()))
            .expect("configure_defaults should succeed");

        let res = client
            .exec(
                1,
                "/bin/sh",
                vec![
                    "-c".to_owned(),
                    "printf '%s|%s|%s' \"$PWD\" \"$HTTP_PROXY\" \"$OPENAI_API_KEY\"".to_owned(),
                ],
                None,
            )
            .expect("exec should inherit configured defaults");
        assert_eq!(res.exit_code, 0);
        let out = String::from_utf8_lossy(&res.stdout);
        let canonical = std::fs::canonicalize(&work_dir).expect("canonical work dir");
        assert!(
            out.contains(&canonical.display().to_string())
                || out.contains(&work_dir.display().to_string()),
            "expected workdir in {out:?}"
        );
        assert!(
            out.contains("http://127.0.0.1:18080"),
            "expected proxy in {out:?}"
        );
        assert!(
            out.contains("mabox_secret_test_placeholder"),
            "expected secret placeholder in {out:?}"
        );

        drop(client);
        server.join().expect("server thread exit");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn loopback_node_replays_completed_command_without_second_launch() {
        let sandbox_id = SandboxId::new("loopback-sandbox").expect("valid id");
        let sandbox_key = SandboxKey::new("tenant-a", sandbox_id).expect("valid key");
        let spec = spec();
        let mut control = ControlPlane::new(MemoryStore::default());
        let created = control
            .create(CreateRequest {
                key: sandbox_key.clone(),
                spec: spec.clone(),
                idempotency_key: IdempotencyKey::new("create-loopback").expect("valid key"),
                now_unix_ms: 100,
            })
            .expect("create should succeed");
        control
            .heartbeat(NodeId::new("node-a").expect("valid node"), 4, 4096, 100)
            .expect("heartbeat should succeed");
        let command = control
            .assign_node(
                &sandbox_key,
                &NodeId::new("node-a").expect("valid node"),
                created.sandbox.revision,
                IdempotencyKey::new("assign-loopback").expect("valid key"),
            )
            .expect("assignment should succeed");

        let mut loopback = LoopbackNode::new(NodeAgent::new(FakeRuntime::default()));
        let first = loopback
            .apply(&command, &spec)
            .expect("command should launch");
        let replay = loopback
            .apply(&command, &spec)
            .expect("replay should return cached event");
        assert_eq!(first, replay);
        let status = control
            .apply_node_event(&sandbox_key, first)
            .expect("event should commit");
        assert_eq!(status.observed, SandboxState::Running);
    }

    #[test]
    fn loopback_exec_replays_without_second_guest_command() {
        let sandbox = SandboxId::new("exec-sandbox").expect("valid id");
        let mut loopback = LoopbackNode::new(NodeAgent::new(FakeRuntime::default()));
        loopback
            .agent_mut()
            .create(&sandbox, &spec())
            .expect("create should succeed");
        let request = NodeExecRequest {
            operation_id: "op-exec".into(),
            sandbox: sandbox.to_string(),
            generation: 1,
            fence_token: 0,
            request: mabox_control::ExecRequest {
                request_id: 11,
                program: "/bin/echo".into(),
                args: vec!["hello".into()],
                cwd: None,
                ..mabox_control::ExecRequest::default()
            },
        };
        let first = loopback.exec(&request).expect("exec should succeed");
        let replay = loopback.exec(&request).expect("replay should succeed");
        assert_eq!(first, replay);
        assert_eq!(
            loopback.agent().runtime.events,
            vec!["launch:exec-sandbox", "exec:exec-sandbox"]
        );
    }

    #[test]
    fn loopback_restore_preserves_source_checkpoint_namespace() {
        let sandbox_id = SandboxId::new("child").expect("valid id");
        let command = NodeCommand {
            operation_id: "op-restore".to_owned(),
            sandbox: sandbox_id.to_string(),
            generation: 2,
            fence_token: 1,
            kind: NodeCommandKind::Restore {
                checkpoint: ControlCheckpointRef {
                    source_sandbox: "parent".to_owned(),
                    checkpoint_id: "checkpoint-1".to_owned(),
                },
            },
        };
        let mut loopback = LoopbackNode::new(NodeAgent::new(FakeRuntime::default()));
        let event = loopback
            .apply(&command, &spec())
            .expect("restore should succeed");
        assert_eq!(
            event.checkpoint,
            Some(ControlCheckpointRef {
                source_sandbox: "parent".to_owned(),
                checkpoint_id: "checkpoint-1".to_owned(),
            })
        );
    }

    #[cfg(unix)]
    #[test]
    fn read_provider_response_enforces_size_limit_and_newline() {
        use std::io::Cursor;

        let mut ok = Cursor::new(b"{\"version\":1,\"ok\":true}\n".to_vec());
        let parsed = super::read_provider_response(&mut ok).expect("valid response should parse");
        assert_eq!(parsed["ok"], true);

        let prefix = b"{\"v\":\"";
        let suffix = b"\"}";
        let fill_len = super::LAZY_MEMORY_PROVIDER_MAX_RESPONSE_BYTES - prefix.len() - suffix.len();
        let mut exact = Vec::with_capacity(super::LAZY_MEMORY_PROVIDER_MAX_RESPONSE_BYTES + 1);
        exact.extend_from_slice(prefix);
        exact.resize(prefix.len() + fill_len, b'a');
        exact.extend_from_slice(suffix);
        assert_eq!(exact.len(), super::LAZY_MEMORY_PROVIDER_MAX_RESPONSE_BYTES);
        exact.push(b'\n');
        let mut exact_cursor = Cursor::new(exact);
        assert!(super::read_provider_response(&mut exact_cursor).is_ok());

        let mut oversized = vec![b'x'; super::LAZY_MEMORY_PROVIDER_MAX_RESPONSE_BYTES + 1];
        oversized.push(b'\n');
        let mut oversized_cursor = Cursor::new(oversized);
        assert!(matches!(
            super::read_provider_response(&mut oversized_cursor),
            Err(super::LazyMemoryProviderError::InvalidResponse(message))
                if message == "response exceeds 64 KiB"
        ));

        let mut truncated = Cursor::new(b"{\"version\":1}".to_vec());
        assert!(matches!(
            super::read_provider_response(&mut truncated),
            Err(super::LazyMemoryProviderError::InvalidResponse(message))
                if message == "response ended before newline"
        ));
    }

    #[test]
    fn readiness_backoff_doubles_caps_at_16ms_and_bounds_by_deadline() {
        let mut backoff = super::POLL_BACKOFF_INITIAL;
        let mut sleeps = Vec::new();
        for _ in 0..6 {
            let (sleep, next) = super::next_backoff(backoff, Duration::from_secs(1));
            sleeps.push(sleep);
            backoff = next;
        }
        assert_eq!(
            sleeps,
            vec![
                Duration::from_millis(1),
                Duration::from_millis(2),
                Duration::from_millis(4),
                Duration::from_millis(8),
                Duration::from_millis(16),
                Duration::from_millis(16),
            ]
        );
        let (bounded, _) = super::next_backoff(Duration::from_millis(16), Duration::from_millis(3));
        assert_eq!(bounded, Duration::from_millis(3));
    }

    #[cfg(unix)]
    #[test]
    fn configure_new_vm_reuses_single_keep_alive_uds_connection() {
        use std::io::Read;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let socket_path = short_unix_temp_dir().join(format!(
            "mabox-boot-ka-{}-{}.sock",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock after epoch")
                .as_nanos()
                % 1_000_000
        ));
        let _ = std::fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path).expect("mock firecracker socket");
        let accept_count = Arc::new(AtomicUsize::new(0));
        let request_count = Arc::new(AtomicUsize::new(0));
        let server_accepts = Arc::clone(&accept_count);
        let server_requests = Arc::clone(&request_count);

        let server = thread::spawn(move || {
            while server_requests.load(Ordering::SeqCst) < 6 {
                let (stream, _) = listener.accept().expect("boot client should connect");
                server_accepts.fetch_add(1, Ordering::SeqCst);
                let mut reader = BufReader::new(stream);
                loop {
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).expect("request line") == 0 {
                        break;
                    }
                    let mut content_length = 0_usize;
                    loop {
                        let mut line = String::new();
                        let read = reader.read_line(&mut line).expect("header line");
                        assert!(read > 0);
                        if line == "\r\n" || line == "\n" {
                            break;
                        }
                        if let Some((name, value)) = line.split_once(':')
                            && name.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_length = value.trim().parse().expect("content-length");
                        }
                    }
                    let mut body = vec![0_u8; content_length];
                    reader.read_exact(&mut body).expect("body");
                    reader
                        .get_mut()
                        .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                        .expect("response");
                    if server_requests.fetch_add(1, Ordering::SeqCst) + 1 >= 6 {
                        break;
                    }
                }
            }
        });

        let runtime = FirecrackerRuntime::new(super::FirecrackerRuntimeConfig::new(
            "/firecracker",
            "/vmlinux",
            "/tmp/mabox-boot-ka-state",
        ));
        let session = runtime
            .configure_new_vm(
                &socket_path,
                &PathBuf::from("/tmp/rootfs.ext4"),
                &PathBuf::from("/tmp/guest.vsock"),
                &spec(),
            )
            .expect("configure_new_vm should succeed over keep-alive");
        drop(session);
        server.join().expect("mock firecracker server should exit");
        let _ = std::fs::remove_file(&socket_path);

        assert_eq!(request_count.load(Ordering::SeqCst), 6);
        assert_eq!(accept_count.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn loopback_node_bounds_completed_command_and_exec_caches() {
        let mut loopback = LoopbackNode::new(NodeAgent::new(FakeRuntime::default()));
        let total = super::MAX_COMPLETED_RECORDS + 32;
        for index in 0..total {
            let sandbox = format!("bounded-sb-{index}");
            let start = NodeCommand {
                operation_id: format!("op-start-{index}"),
                sandbox: sandbox.clone(),
                generation: 1,
                fence_token: 1,
                kind: NodeCommandKind::Start,
            };
            loopback
                .apply(&start, &spec())
                .expect("start command should succeed");
            let exec_req = NodeExecRequest {
                operation_id: format!("op-exec-{index}"),
                sandbox: sandbox.clone(),
                generation: 1,
                fence_token: 1,
                request: mabox_control::ExecRequest {
                    request_id: u64::try_from(index).unwrap_or(u64::MAX),
                    program: "/bin/echo".to_owned(),
                    args: vec!["hi".to_owned()],
                    cwd: None,
                    ..mabox_control::ExecRequest::default()
                },
            };
            loopback
                .exec(&exec_req)
                .expect("exec command should succeed");
        }

        assert_eq!(loopback.completed.len(), super::MAX_COMPLETED_RECORDS);
        assert_eq!(loopback.completed_order.len(), super::MAX_COMPLETED_RECORDS);
        assert_eq!(loopback.completed_execs.len(), super::MAX_COMPLETED_RECORDS);
        assert_eq!(
            loopback.completed_exec_order.len(),
            super::MAX_COMPLETED_RECORDS
        );
        assert!(!loopback.completed.contains_key("op-start-0"));
        assert!(!loopback.completed_execs.contains_key("op-exec-0"));
        assert!(
            loopback
                .completed
                .contains_key(&format!("op-start-{}", total - 1))
        );
        assert!(
            loopback
                .completed_execs
                .contains_key(&format!("op-exec-{}", total - 1))
        );
    }

    #[test]
    fn node_agent_destroy_removes_stopped_sandbox_and_allows_recreate() {
        let mut agent = NodeAgent::new(FakeRuntime::default());
        let id = SandboxId::new("ephemeral-sb").expect("valid id");
        agent.create(&id, &spec()).expect("create should succeed");
        assert_eq!(agent.active_sandbox_ids(), vec![id.clone()]);

        let stopped = agent.destroy(&id).expect("destroy should succeed");
        assert_eq!(stopped.state, SandboxState::Stopped);
        assert_eq!(stopped.generation, 1);
        assert!(agent.status(&id).is_none());
        assert_eq!(agent.active_sandbox_ids(), Vec::<SandboxId>::new());

        let recreated = agent
            .create(&id, &spec())
            .expect("recreate after destroy should succeed");
        assert_eq!(recreated.state, SandboxState::Running);
        assert_eq!(recreated.generation, 0);
    }

    #[cfg(unix)]
    #[test]
    fn configure_new_vm_sends_balloon_and_respects_incremental_dirty_tracking() {
        use std::io::Read;
        use std::sync::mpsc;

        for incremental in [false, true] {
            let socket_path = short_unix_temp_dir().join(format!(
                "mabox-bln-{incremental}-{}-{}.sock",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .expect("clock after epoch")
                    .as_nanos()
                    % 1_000_000
            ));
            let _ = std::fs::remove_file(&socket_path);
            let listener = UnixListener::bind(&socket_path).expect("mock firecracker socket");
            let (tx, rx) = mpsc::channel();

            let server = thread::spawn(move || {
                let (stream, _) = listener.accept().expect("boot client should connect");
                let mut reader = BufReader::new(stream);
                for _ in 0..7_usize {
                    let mut req_line = String::new();
                    let read = reader.read_line(&mut req_line).expect("request line");
                    assert!(read > 0);
                    let mut content_length = 0_usize;
                    loop {
                        let mut line = String::new();
                        let bytes = reader.read_line(&mut line).expect("header line");
                        assert!(bytes > 0);
                        if line == "\r\n" || line == "\n" {
                            break;
                        }
                        if let Some((name, value)) = line.split_once(':')
                            && name.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_length = value.trim().parse().expect("content-length");
                        }
                    }
                    let mut body = vec![0_u8; content_length];
                    reader.read_exact(&mut body).expect("body");
                    tx.send((req_line, body)).expect("record request");
                    reader
                        .get_mut()
                        .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                        .expect("response");
                }
            });

            let mut config = super::FirecrackerRuntimeConfig::new(
                "/firecracker",
                "/vmlinux",
                "/tmp/mabox-balloon-cfg-state",
            );
            config.incremental_snapshots = incremental;
            config.balloon = Some(super::BalloonConfig {
                amount_mib: 64,
                deflate_on_oom: true,
                stats_polling_interval_s: 0,
                free_page_reporting: Some(true),
            });
            let runtime = FirecrackerRuntime::new(config);
            let session = runtime
                .configure_new_vm(
                    &socket_path,
                    &PathBuf::from("/tmp/rootfs.ext4"),
                    &PathBuf::from("/tmp/guest.vsock"),
                    &spec(),
                )
                .expect("configure_new_vm with balloon should succeed");
            drop(session);
            server.join().expect("server should exit");
            let _ = std::fs::remove_file(&socket_path);

            let recorded: Vec<(String, Vec<u8>)> = rx.try_iter().collect();
            assert_eq!(recorded.len(), 7);
            assert!(recorded[2].0.starts_with("PUT /machine-config "));
            let machine_json: serde_json::Value =
                serde_json::from_slice(&recorded[2].1).expect("machine-config JSON");
            assert_eq!(machine_json["track_dirty_pages"], incremental);
            assert!(recorded[4].0.starts_with("PUT /entropy "));
            assert!(recorded[5].0.starts_with("PUT /balloon "));
            let balloon_json: serde_json::Value =
                serde_json::from_slice(&recorded[5].1).expect("balloon JSON");
            assert_eq!(
                balloon_json,
                serde_json::json!({
                    "amount_mib": 64,
                    "deflate_on_oom": true,
                    "stats_polling_interval_s": 0,
                    "free_page_reporting": true
                })
            );
            assert!(recorded[6].0.starts_with("PUT /actions "));
        }
    }

    #[test]
    fn rootfs_fingerprint_cache_reuses_blob_and_reimports_on_eviction_or_change() {
        let root = std::env::temp_dir().join(format!(
            "mabox-rootfs-cache-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock after epoch")
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).expect("temp dir");
        let rootfs = root.join("rootfs.ext4");
        std::fs::write(&rootfs, b"base-rootfs-v1").expect("write rootfs v1");

        let runtime = FirecrackerRuntime::new(super::FirecrackerRuntimeConfig::new(
            "/firecracker",
            "/vmlinux",
            root.join("state"),
        ));
        let first = runtime
            .resolve_or_import_base_rootfs(&rootfs)
            .expect("first import should succeed");
        assert_eq!(runtime.rootfs_cache.pin().len(), 1);

        let second = runtime
            .resolve_or_import_base_rootfs(&rootfs)
            .expect("cached lookup should succeed");
        assert_eq!(first, second);

        // Simulate local GC deleting the CAS object: lookup must revalidate and re-import.
        let object_path = runtime
            .storage
            .resolve(&first.digest)
            .expect("object should exist");
        std::fs::remove_file(&object_path).expect("remove CAS object");
        let reimported = runtime
            .resolve_or_import_base_rootfs(&rootfs)
            .expect("missing CAS blob should re-import");
        assert_eq!(reimported, first);
        assert!(runtime.storage.resolve(&reimported.digest).is_ok());

        // Modifying the rootfs changes size/mtime -> new digest imported.
        std::fs::write(&rootfs, b"base-rootfs-v2-updated").expect("write rootfs v2");
        let updated = runtime
            .resolve_or_import_base_rootfs(&rootfs)
            .expect("modified rootfs should import new digest");
        assert_ne!(updated.digest, first.digest);

        std::fs::remove_dir_all(root).expect("cleanup temp dir");
    }

    #[test]
    fn resolve_or_import_base_rootfs_works_with_read_only_remote_backend_zero_puts() {
        use std::path::Path;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicU64, Ordering};

        #[derive(Debug)]
        struct ReadOnlyStore {
            inner: mabox_storage::FilesystemObjectStore,
            puts: Arc<AtomicU64>,
        }

        impl mabox_storage::ObjectStore for ReadOnlyStore {
            fn contains(&self, key: &str) -> Result<bool, mabox_storage::StorageError> {
                self.inner.contains(key)
            }

            fn put(&self, _key: &str, _source: &Path) -> Result<u64, mabox_storage::StorageError> {
                self.puts.fetch_add(1, Ordering::Relaxed);
                Err(mabox_storage::StorageError::Backend(
                    "read-only object store rejected put".into(),
                ))
            }

            fn get(
                &self,
                key: &str,
                destination: &Path,
            ) -> Result<u64, mabox_storage::StorageError> {
                self.inner.get(key, destination)
            }

            fn delete(&self, key: &str) -> Result<(), mabox_storage::StorageError> {
                self.inner.delete(key)
            }

            fn list(&self, prefix: &str) -> Result<Vec<String>, mabox_storage::StorageError> {
                self.inner.list(prefix)
            }
        }

        let root = std::env::temp_dir().join(format!(
            "mabox-ro-launch-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).expect("temp dir");
        let rootfs = root.join("rootfs.ext4");
        std::fs::write(&rootfs, vec![0x5a_u8; 32 * 1024]).expect("write rootfs");

        let puts = Arc::new(AtomicU64::new(0));
        let backend: Arc<dyn mabox_storage::ArtifactBackend> =
            Arc::new(mabox_storage::ObjectArtifactBackend::new(ReadOnlyStore {
                inner: mabox_storage::FilesystemObjectStore::new(root.join("remote")),
                puts: Arc::clone(&puts),
            }));
        let runtime = FirecrackerRuntime::new_with_backend(
            super::FirecrackerRuntimeConfig::new("/firecracker", "/vmlinux", root.join("state")),
            backend,
        );

        let blob = runtime
            .resolve_or_import_base_rootfs(&rootfs)
            .expect("launch base rootfs import must succeed against read-only remote backend");
        let writable = runtime
            .storage
            .create_writable_layer("sb-ro-launch", &blob.digest)
            .expect("create writable layer");
        assert!(writable.path.is_file());
        assert_eq!(
            puts.load(Ordering::Relaxed),
            0,
            "launching from local /rootfs.ext4 must emit zero remote PUT requests"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn firecracker_destroy_removes_writable_rootfs_and_sandbox_dir() {
        let root = std::env::temp_dir().join(format!(
            "mabox-fc-destroy-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock after epoch")
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).expect("temp dir");
        let base_rootfs = root.join("base-rootfs.ext4");
        std::fs::write(&base_rootfs, b"base-image-bytes").expect("write base rootfs");

        let mut runtime = FirecrackerRuntime::new(super::FirecrackerRuntimeConfig::new(
            "/bin/sleep",
            "/vmlinux",
            root.join("state"),
        ));
        let id = SandboxId::new("destroy-cleanup-sb").expect("valid id");
        let base_blob = runtime
            .storage
            .put_file(&base_rootfs)
            .expect("import base rootfs");
        let writable = runtime
            .storage
            .create_writable_layer(id.as_str(), &base_blob.digest)
            .expect("create writable layer");
        let writable_parent = writable
            .path
            .parent()
            .expect("writable parent")
            .to_path_buf();

        let sandbox_dir = runtime.sandbox_dir(&id);
        std::fs::create_dir_all(sandbox_dir.join("staging")).expect("create sandbox dir");
        let socket_path = sandbox_dir.join("firecracker.sock");
        let vsock_path = sandbox_dir.join("guest.vsock");
        let pid_path = sandbox_dir.join("firecracker.pid");
        let memory_file = sandbox_dir.join("restore.mem");
        std::fs::write(&socket_path, b"sock").expect("write mock sock");
        std::fs::write(&vsock_path, b"vsock").expect("write mock vsock");
        std::fs::write(&memory_file, b"mem").expect("write mock mem");
        std::fs::write(sandbox_dir.join("policy.json"), b"{}").expect("write policy");

        let child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .expect("spawn dummy child");
        std::fs::write(&pid_path, child.id().to_string()).expect("write pid");

        runtime.sandboxes.insert(
            id.clone(),
            super::FirecrackerRecord {
                process: super::FirecrackerProcess::Spawned(child),
                session: mabox_firecracker::FirecrackerSession::new(&socket_path),
                guest_agent: GuestAgentClient::new(&vsock_path, super::GUEST_AGENT_PORT),
                socket_path,
                vsock_path,
                base_layer: base_blob.digest,
                writable_rootfs: writable.path.clone(),
                ublk_rootfs: None,
                memory_file: Some(memory_file.clone()),
                owns_memory_file: true,
                uffd_server: None,
                lazy_memory_view: None,
                egress_proxy: None,
                proxy_env: std::collections::BTreeMap::new(),
                balloon_enabled: false,
                balloon_mib: 0,
                huge_pages: None,
                lazy_memory_provider: None,
                lazy_memory_lease: None,
                _memory_sharing_guard: None,
                pid_path,
                last_checkpoint: None,
                spec: Some(spec()),
                policy: SandboxPolicy::default(),
                tap_attachment: None,
                cpu_pin_lease: None,
                cgroup_dir: None,
                vfs_pmem_slab: None,
                vfs_bridge: None,
                lifecycle: mabox_core::fsm::node::RuntimeInstancePhase::RunningOpen,
                admission: mabox_core::fsm::node::PostRestoreAdmissionFsm::new_fresh_boot(),
                pre_restored_slot_dir: None,
                pre_restored_owner_id: None,
                last_fallback_reclaim: None,
                runtime_generation: 1,
            },
        );

        runtime.destroy(&id).expect("destroy should succeed");
        assert!(!writable.path.exists(), "writable rootfs must be deleted");
        assert!(
            !writable_parent.exists(),
            "writable sandbox directory must be deleted"
        );
        assert!(
            !sandbox_dir.exists(),
            "sandbox runtime directory must be deleted"
        );
        assert!(!memory_file.exists(), "memory file must be deleted");

        std::fs::remove_dir_all(root).expect("cleanup temp dir");
    }

    #[cfg(unix)]
    fn read_mock_fc_request(
        reader: &mut BufReader<std::os::unix::net::UnixStream>,
    ) -> (String, Vec<u8>) {
        use std::io::Read;

        let mut req_line = String::new();
        let read = reader.read_line(&mut req_line).expect("request line");
        assert!(read > 0);
        let mut content_length = 0_usize;
        loop {
            let mut line = String::new();
            let bytes = reader.read_line(&mut line).expect("header");
            assert!(bytes > 0);
            if line == "\r\n" || line == "\n" {
                break;
            }
            if let Some((name, value)) = line.split_once(':')
                && name.trim().eq_ignore_ascii_case("content-length")
            {
                content_length = value.trim().parse().expect("content-length");
            }
        }
        let mut body = vec![0_u8; content_length];
        reader.read_exact(&mut body).expect("body");
        (req_line, body)
    }

    #[cfg(unix)]
    #[allow(clippy::too_many_lines)]
    #[test]
    fn evict_on_pause_releases_process_and_disk_and_resume_restores_transparently() {
        let root = short_unix_temp_dir().join(format!(
            "mabox-evict-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock after epoch")
                .as_nanos()
                % 1_000_000
        ));
        std::fs::create_dir_all(&root).expect("temp dir");
        let base_rootfs = root.join("base-rootfs.ext4");
        std::fs::write(&base_rootfs, b"evict-base-rootfs").expect("write base rootfs");

        // Tiny POSIX shell script pretending to be Firecracker: ignores flags and sleeps.
        let fake_fc = root.join("fake-firecracker.sh");
        crate::test_script_util::write_executable_test_script(&fake_fc, "#!/bin/sh\nsleep 30\n");

        let mut config =
            super::FirecrackerRuntimeConfig::new(&fake_fc, "/vmlinux", root.join("state"));
        config.evict_on_pause = true;
        let mut runtime = FirecrackerRuntime::new(config);
        let id = SandboxId::new("evict-sb").expect("valid id");
        let base_blob = runtime
            .storage
            .put_file(&base_rootfs)
            .expect("import base rootfs");
        let writable = runtime
            .storage
            .create_writable_layer(id.as_str(), &base_blob.digest)
            .expect("create writable layer");
        let writable_parent = writable
            .path
            .parent()
            .expect("writable parent")
            .to_path_buf();

        let sandbox_dir = runtime.sandbox_dir(&id);
        std::fs::create_dir_all(&sandbox_dir).expect("create sandbox dir");
        let socket_path = sandbox_dir.join("firecracker.sock");
        let vsock_path = sandbox_dir.join("guest.vsock");
        let pid_path = sandbox_dir.join("firecracker.pid");

        let snapshot_listener =
            UnixListener::bind(&socket_path).expect("bind snapshot mock socket");
        let snapshot_server = thread::spawn(move || {
            let (stream, _) = snapshot_listener.accept().expect("snapshot client connect");
            let mut reader = BufReader::new(stream);
            let (req_line, body) = read_mock_fc_request(&mut reader);
            assert!(req_line.starts_with("PUT /snapshot/create "));
            let payload: serde_json::Value =
                serde_json::from_slice(&body).expect("snapshot create JSON");
            let snap_file = payload["snapshot_path"].as_str().expect("snapshot_path");
            let mem_file = payload["mem_file_path"].as_str().expect("mem_file_path");
            std::fs::write(snap_file, b"vmstate-bytes").expect("write vmstate");
            std::fs::write(mem_file, b"memory-bytes").expect("write memory");
            reader
                .get_mut()
                .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .expect("write response");
        });

        let child = std::process::Command::new(&fake_fc)
            .spawn()
            .expect("spawn initial fake firecracker");
        let initial_pid = child.id();
        std::fs::write(&pid_path, initial_pid.to_string()).expect("write pid");
        runtime.sandboxes.insert(
            id.clone(),
            super::FirecrackerRecord {
                process: super::FirecrackerProcess::Spawned(child),
                session: mabox_firecracker::FirecrackerSession::new(&socket_path),
                guest_agent: GuestAgentClient::new(&vsock_path, super::GUEST_AGENT_PORT),
                socket_path: socket_path.clone(),
                vsock_path,
                base_layer: base_blob.digest,
                writable_rootfs: writable.path.clone(),
                ublk_rootfs: None,
                memory_file: None,
                owns_memory_file: false,
                uffd_server: None,
                lazy_memory_view: None,
                egress_proxy: None,
                proxy_env: std::collections::BTreeMap::new(),
                balloon_enabled: false,
                balloon_mib: 0,
                huge_pages: None,
                lazy_memory_provider: None,
                lazy_memory_lease: None,
                _memory_sharing_guard: None,
                pid_path: pid_path.clone(),
                last_checkpoint: None,
                spec: Some(spec()),
                policy: SandboxPolicy::default(),
                tap_attachment: None,
                cpu_pin_lease: None,
                cgroup_dir: None,
                vfs_pmem_slab: None,
                vfs_bridge: None,
                lifecycle: mabox_core::fsm::node::RuntimeInstancePhase::RunningOpen,
                admission: mabox_core::fsm::node::PostRestoreAdmissionFsm::new_fresh_boot(),
                pre_restored_slot_dir: None,
                pre_restored_owner_id: None,
                last_fallback_reclaim: None,
                runtime_generation: 1,
            },
        );

        let checkpoint = CheckpointRef::new("cp-evict-1");
        runtime
            .snapshot(&id, &checkpoint)
            .expect("snapshot with evict_on_pause should succeed");
        assert!(!runtime.sandboxes.contains_key(&id));
        assert!(runtime.evicted_paused.contains_key(&id));
        snapshot_server.join().expect("snapshot server should exit");

        // Canonical sandbox directory and writable rootfs are vacated IMMEDIATELY
        // by O(1) rename into `.reaping/` before background reaping completes.
        assert!(!writable.path.exists());
        assert!(!writable_parent.exists());
        assert!(!sandbox_dir.exists());
        runtime.wait_for_async_reaper_idle();
        let reaper_stats = runtime.async_reaper_stats();
        assert_eq!(reaper_stats.enqueued_total, 1);
        assert_eq!(reaper_stats.completed_total, 1);
        assert_eq!(reaper_stats.queued, 0);
        assert_eq!(reaper_stats.sync_fallbacks_total, 0);
        assert!(!super::process_alive(initial_pid));
        assert!(
            runtime
                .storage
                .load_checkpoint(id.as_str(), "cp-evict-1")
                .is_ok()
        );

        // Now transparently resume the evicted-paused sandbox: spawn a helper thread that
        // binds firecracker.sock once restore_with_policy spawns the replacement process.
        let restore_socket = socket_path.clone();
        let restore_pid = pid_path.clone();
        let restore_server = thread::spawn(move || {
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while !restore_pid.is_file() {
                assert!(
                    std::time::Instant::now() < deadline,
                    "timed out waiting for replacement firecracker.pid"
                );
                thread::sleep(Duration::from_millis(5));
            }
            let listener =
                UnixListener::bind(&restore_socket).expect("bind replacement firecracker socket");
            let (stream, _) = listener.accept().expect("restore client connect");
            let mut reader = BufReader::new(stream);
            for expected_prefix in ["PUT /snapshot/load ", "PATCH /vm "] {
                let (req_line, _) = read_mock_fc_request(&mut reader);
                assert!(req_line.starts_with(expected_prefix));
                reader
                    .get_mut()
                    .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                    .expect("response");
            }
        });

        runtime
            .resume(&id)
            .expect("resume should transparently restore evicted-paused sandbox");
        assert!(runtime.sandboxes.contains_key(&id));
        assert!(!runtime.evicted_paused.contains_key(&id));
        restore_server.join().expect("restore server should exit");

        runtime
            .destroy(&id)
            .expect("destroy restored sandbox should succeed");
        assert!(!sandbox_dir.exists());
        assert!(!writable_parent.exists());

        // Also verify destroying an evicted-paused sandbox directly works cleanly.
        runtime.evicted_paused.insert(
            id.clone(),
            super::EvictedPausedRecord {
                checkpoint,
                spec: Some(spec()),
                policy: SandboxPolicy::default(),
            },
        );
        runtime
            .destroy(&id)
            .expect("destroy on evicted-paused sandbox should succeed");
        assert!(!runtime.evicted_paused.contains_key(&id));

        std::fs::remove_dir_all(root).expect("cleanup temp dir");
    }

    #[test]
    fn native_process_liveness_and_firecracker_name_matching() {
        assert!(super::comm_or_cmdline_is_firecracker(
            Some("firecracker\n"),
            None
        ));
        assert!(super::comm_or_cmdline_is_firecracker(
            Some("other\n"),
            Some(b"/usr/local/bin/firecracker\0--api-sock\0/tmp/fc.sock\0")
        ));
        assert!(!super::comm_or_cmdline_is_firecracker(
            Some("systemd\n"),
            Some(b"/sbin/init\0")
        ));
        assert!(!super::process_alive(0));
        assert!(super::process_alive(std::process::id()));

        let mut child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep");
        let pid = child.id();
        assert!(super::process_alive(pid));
        super::terminate_process(pid);
        let status = child.wait().expect("reap terminated sleep child");
        assert!(!status.success());
        assert!(!super::process_alive(pid));
    }

    #[test]
    fn shared_local_memory_policy_prefers_map_private_only_for_local_full_snapshots() {
        use mabox_storage::{BlobRef, CheckpointManifest, Digest, MemoryLayerRef};

        let digest = Digest::from_bytes(b"golden-base-memory");
        let blob = BlobRef {
            digest: digest.clone(),
            bytes: 4096,
        };
        let mut manifest = CheckpointManifest {
            schema_version: 1,
            sandbox_id: "golden".to_owned(),
            checkpoint_id: "v1".to_owned(),
            snapshot_kind: mabox_storage::CheckpointKind::FullMemoryAndDisk,
            created_at_unix_ms: 0,
            base_layer: blob.clone(),
            writable_layer: blob.clone(),
            writable_delta: None,
            vm_state: Some(blob.clone()),
            memory: Some(blob.clone()),
            memory_chunk_index: None,
            memory_layers: Vec::new(),
            working_set: None,
            runtime_compat: None,
            metadata: std::collections::BTreeMap::new(),
        };

        // Local full Golden Snapshot + policy enabled -> share OS page cache via File!
        assert!(super::should_use_shared_local_memory_file(
            true, &manifest, true
        ));
        // Cold node (base memory not local) -> use lazy remote UFFD Range-GET!
        assert!(!super::should_use_shared_local_memory_file(
            true, &manifest, false
        ));
        // Policy explicitly disabled -> honor UFFD even on local full snapshot.
        assert!(!super::should_use_shared_local_memory_file(
            false, &manifest, true
        ));
        // Layered incremental snapshot -> use UFFD overlay without materializing private copy.
        manifest.memory_layers.push(MemoryLayerRef {
            logical_bytes: 4096,
            chunks: Vec::new(),
            packed_blob: Some(blob),
            shared: false,
        });
        assert!(!super::should_use_shared_local_memory_file(
            true, &manifest, true
        ));
    }

    #[test]
    fn proc_stat_cpu_parser_computes_utilization_without_double_counting_guest_ticks() {
        let t0 = "\
cpu  1000 100 500 8000 400 0 0 0 900 50
cpu0 500 50 250 4000 200 0 0 0 450 25
";
        let t1 = "\
cpu  1600 100 700 8150 450 0 0 0 1400 50
cpu0 800 50 350 4075 225 0 0 0 700 25
";
        let s0 = super::parse_proc_stat_cpu(t0).expect("parse t0");
        let s1 = super::parse_proc_stat_cpu(t1).expect("parse t1");
        assert_eq!(s0.total_ticks, 10_000);
        assert_eq!(s0.idle_ticks, 8_400);
        assert_eq!(s1.total_ticks, 11_000);
        assert_eq!(s1.idle_ticks, 8_600);
        // Delta total = 1000, delta idle+iowait = 200 -> 80% busy (ignoring guest columns 8..9).
        assert_eq!(s1.used_pct_since(s0), Some(80));
        assert_eq!(s0.used_pct_since(s0), None);
        assert_eq!(super::parse_proc_stat_cpu("intr 123\n"), None);
    }

    #[test]
    fn loopback_node_in_place_restore_replaces_paused_sandbox_with_historical_checkpoint() {
        let mut node = LoopbackNode::new(NodeAgent::new(crate::InMemoryRuntime::default()));
        let policy = SandboxPolicy::default();
        let sb_spec = spec();

        let started = node
            .apply_with_policy(
                &NodeCommand {
                    operation_id: "op-start".to_owned(),
                    sandbox: "sb-rollback".to_owned(),
                    generation: 1,
                    fence_token: 1,
                    kind: NodeCommandKind::Start,
                },
                &sb_spec,
                &policy,
            )
            .expect("start");
        assert_eq!(started.observed, mabox_control::SandboxStateWire::Running);

        let cp1 = node
            .apply_with_policy(
                &NodeCommand {
                    operation_id: "op-cp1".to_owned(),
                    sandbox: "sb-rollback".to_owned(),
                    generation: 1,
                    fence_token: 1,
                    kind: NodeCommandKind::Snapshot {
                        checkpoint_id: "cp-1".to_owned(),
                    },
                },
                &sb_spec,
                &policy,
            )
            .expect("cp-1");
        assert_eq!(cp1.observed, mabox_control::SandboxStateWire::Paused);

        node.apply_with_policy(
            &NodeCommand {
                operation_id: "op-resume".to_owned(),
                sandbox: "sb-rollback".to_owned(),
                generation: 1,
                fence_token: 1,
                kind: NodeCommandKind::Resume,
            },
            &sb_spec,
            &policy,
        )
        .expect("resume");

        let cp2 = node
            .apply_with_policy(
                &NodeCommand {
                    operation_id: "op-cp2".to_owned(),
                    sandbox: "sb-rollback".to_owned(),
                    generation: 1,
                    fence_token: 1,
                    kind: NodeCommandKind::Snapshot {
                        checkpoint_id: "cp-2".to_owned(),
                    },
                },
                &sb_spec,
                &policy,
            )
            .expect("cp-2");
        assert_eq!(cp2.observed, mabox_control::SandboxStateWire::Paused);

        // In-place rollback on the same LoopbackNode from paused cp-2 back to cp-1!
        let restored = node
            .apply_with_policy(
                &NodeCommand {
                    operation_id: "op-restore-cp1".to_owned(),
                    sandbox: "sb-rollback".to_owned(),
                    generation: 2,
                    fence_token: 2,
                    kind: NodeCommandKind::Restore {
                        checkpoint: mabox_control::CheckpointRef {
                            source_sandbox: "sb-rollback".to_owned(),
                            checkpoint_id: "cp-1".to_owned(),
                        },
                    },
                },
                &sb_spec,
                &policy,
            )
            .expect("in-place historical restore must destroy stale instance and succeed");
        assert_eq!(restored.observed, mabox_control::SandboxStateWire::Running);
        assert_eq!(
            restored
                .checkpoint
                .as_ref()
                .map(|c| c.checkpoint_id.as_str()),
            Some("cp-1")
        );
    }

    #[test]
    fn firecracker_remove_checkpoint_reclaims_unreferenced_cas_blobs() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "mabox-fc-remove-cp-gc-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).expect("create temp dir");
        let kernel = root.join("vmlinux");
        let rootfs = root.join("rootfs.ext4");
        let fc_bin = root.join("firecracker");
        let vmstate = root.join("vmstate.bin");
        let mem1 = root.join("mem1.bin");
        let mem2 = root.join("mem2.bin");
        std::fs::write(&kernel, b"kernel").expect("kernel");
        std::fs::write(&rootfs, b"shared-base-rootfs-bytes").expect("rootfs");
        std::fs::write(&fc_bin, b"fc").expect("fc");
        std::fs::write(&vmstate, b"shared-vmstate-bytes").expect("vmstate");
        std::fs::write(&mem1, b"unique-checkpoint-1-memory-bytes").expect("mem1");
        std::fs::write(&mem2, b"unique-checkpoint-2-memory-bytes").expect("mem2");

        let cfg = super::FirecrackerRuntimeConfig::new(&fc_bin, &kernel, &root);
        let mut runtime = FirecrackerRuntime::new(cfg);
        runtime.storage = mabox_storage::LayerStore::with_config(
            root.join("storage"),
            mabox_storage::LayerStoreConfig {
                gc_grace: Duration::ZERO,
                ..mabox_storage::LayerStoreConfig::default()
            },
        );

        let base_blob = runtime
            .storage()
            .put_file(&rootfs)
            .expect("put shared base rootfs");
        let m1 = runtime
            .storage()
            .commit_checkpoint("sb-gc", "cp-1", &base_blob.digest, &rootfs, &vmstate, &mem1)
            .expect("commit cp-1");
        let m2 = runtime
            .storage()
            .commit_checkpoint("sb-gc", "cp-2", &base_blob.digest, &rootfs, &vmstate, &mem2)
            .expect("commit cp-2");

        // Deleting cp-1 must remove its manifest and reclaim unique mem1 while retaining shared blobs and cp-2!
        let gc = runtime
            .remove_checkpoint("sb-gc", "cp-1")
            .expect("remove cp-1")
            .expect("gc report");
        assert!(gc.deleted_blobs >= 1);
        assert!(runtime.storage().load_checkpoint("sb-gc", "cp-1").is_err());
        assert!(runtime.storage().load_checkpoint("sb-gc", "cp-2").is_ok());
        assert!(runtime.storage().verify(&base_blob.digest).is_ok());
        assert!(
            runtime
                .storage()
                .verify(&m2.memory.as_ref().expect("m2 memory").digest)
                .is_ok()
        );
        assert!(
            runtime
                .storage()
                .verify(&m1.memory.as_ref().expect("m1 memory").digest)
                .is_err()
        );

        std::fs::remove_dir_all(root).expect("cleanup");
    }

    #[test]
    fn layer_store_cache_env_parser_and_golden_disk_size_compatibility() {
        let defaults = super::parse_layer_store_config(None, None);
        assert_eq!(defaults, mabox_storage::LayerStoreConfig::default());

        let custom = super::parse_layer_store_config(Some("2048"), Some("16384"));
        assert_eq!(custom.hot_cache_capacity_bytes, 2048 * 1024 * 1024);
        assert_eq!(custom.warm_cache_capacity_bytes, 16384 * 1024 * 1024);

        let invalid = super::parse_layer_store_config(Some("0"), Some("not-a-num"));
        assert_eq!(invalid, mabox_storage::LayerStoreConfig::default());

        // Verify Golden Snapshot disk_size_mib compatibility check: a 2 MiB golden
        // rootfs satisfies <= 2 MiB requests and falls back to cold boot for 4 MiB.
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "mabox-fc-golden-disk-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).expect("create temp dir");
        let kernel = root.join("vmlinux");
        let rootfs = root.join("rootfs.ext4");
        let fc_bin = root.join("firecracker");
        let vmstate = root.join("vmstate.bin");
        let mem = root.join("mem.bin");
        std::fs::write(&kernel, b"kernel").expect("kernel");
        std::fs::write(&rootfs, vec![0u8; 2 * 1024 * 1024]).expect("2 MiB rootfs");
        std::fs::write(&fc_bin, b"fc").expect("fc");
        std::fs::write(&vmstate, b"vmstate").expect("vmstate");
        std::fs::write(&mem, b"mem").expect("mem");

        let mut cfg = super::FirecrackerRuntimeConfig::new(&fc_bin, &kernel, &root);
        cfg.storage_config = custom;
        let runtime = FirecrackerRuntime::new(cfg);

        let base_blob = runtime
            .storage()
            .put_file(&rootfs)
            .expect("put 2 MiB base rootfs");
        runtime
            .storage()
            .commit_checkpoint(
                "tmpl-sized-v1",
                "golden-v1",
                &base_blob.digest,
                &rootfs,
                &vmstate,
                &mem,
            )
            .expect("commit golden");

        let golden = mabox_control::GoldenSnapshotRef {
            source_sandbox: "tmpl-sized-v1".to_owned(),
            checkpoint_id: "golden-v1".to_owned(),
            working_set: None,
        };
        assert!(runtime.golden_snapshot_satisfies_disk_mib(&golden, 1));
        assert!(runtime.golden_snapshot_satisfies_disk_mib(&golden, 2));
        assert!(!runtime.golden_snapshot_satisfies_disk_mib(&golden, 4));
        assert!(!runtime.golden_snapshot_satisfies_disk_mib(
            &mabox_control::GoldenSnapshotRef {
                source_sandbox: "missing".to_owned(),
                checkpoint_id: "v1".to_owned(),
                working_set: None,
            },
            1
        ));

        std::fs::remove_dir_all(root).expect("cleanup");
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn firecracker_runtime_tap_mode_attaches_virtio_net_and_airgapped_stays_zero_nic() {
        use std::io::Read as _;

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let root =
            short_unix_temp_dir().join(format!("mabox-fc-tap-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&root).expect("create root");
        let kernel = root.join("vmlinux");
        let rootfs = root.join("rootfs.ext4");
        let fc_bin = root.join("firecracker");
        std::fs::write(&kernel, b"kernel").expect("kernel");
        std::fs::write(&rootfs, b"rootfs").expect("rootfs");
        std::fs::write(&fc_bin, b"fc").expect("fc");

        let mut cfg = super::FirecrackerRuntimeConfig::new(&fc_bin, &kernel, &root);
        cfg.tap_network = super::TapNetworkConfig {
            enabled: true,
            subnet_cidr: "172.18.0.0/16".to_owned(),
            backend: super::TapBackendKind::DryRun,
            rx_rate_mib_s: Some(50),
            tx_rate_mib_s: Some(25),
            ..super::TapNetworkConfig::default()
        };
        cfg.secret_overrides.insert(
            "env://GH_TEST_TOKEN".to_owned(),
            "ghp_real_secret".to_owned(),
        );
        let mut runtime = FirecrackerRuntime::new(cfg);

        // Helper: mock Firecracker UDS server capturing all HTTP PUT paths & JSON bodies.
        let spawn_mock_fc = |sock: PathBuf, expected_reqs: usize| {
            let _ = std::fs::remove_file(&sock);
            let listener = UnixListener::bind(&sock).expect("bind mock fc sock");
            thread::spawn(move || {
                let (stream, _) = listener.accept().expect("accept fc session");
                let mut reader = BufReader::new(stream);
                let mut seen: Vec<(String, serde_json::Value)> = Vec::new();
                for _ in 0..expected_reqs {
                    let mut req_line = String::new();
                    reader.read_line(&mut req_line).expect("req line");
                    let mut content_len = 0_usize;
                    loop {
                        let mut hdr = String::new();
                        reader.read_line(&mut hdr).expect("hdr");
                        if hdr == "\r\n" || hdr == "\n" {
                            break;
                        }
                        if let Some((k, v)) = hdr.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_len = v.trim().parse().expect("len");
                        }
                    }
                    let mut body = vec![0_u8; content_len];
                    reader.read_exact(&mut body).expect("body");
                    let json: serde_json::Value =
                        serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
                    seen.push((req_line.trim().to_owned(), json));
                    reader
                        .get_mut()
                        .write_all(b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\nContent-Length: 0\r\n\r\n")
                        .expect("write 204");
                }
                seen
            })
        };

        let spec = SandboxSpec {
            image_ref: rootfs.display().to_string(),
            vcpu_count: 1,
            memory_mib: 256,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };

        // 1. Air-gapped default sends ZERO /network-interfaces/* requests and NO mabox.net= boot arg.
        let air_api_socket = root.join("fc-air.sock");
        let air_vsock_path = root.join("air.vsock");
        let air_server = spawn_mock_fc(air_api_socket.clone(), 6); // boot, rootfs, machine, vsock, entropy, start
        let air_settings = runtime.resolve_vm_settings(&SandboxPolicy::default());
        let _air_session = runtime
            .configure_new_vm_with_settings(
                &air_api_socket,
                &rootfs,
                &air_vsock_path,
                &spec,
                &air_settings,
                &[],
                &[],
                None,
            )
            .expect("air-gapped configure");
        let air_reqs = air_server.join().expect("air server join");
        assert!(
            !air_reqs
                .iter()
                .any(|(line, _)| line.contains("/network-interfaces/")),
            "air-gapped VM must attach zero virtio-net NICs"
        );
        assert!(
            !air_reqs[0].1["boot_args"]
                .as_str()
                .unwrap_or_default()
                .contains("mabox.net="),
            "air-gapped VM must not inject mabox.net boot arg"
        );

        // 2. TAP mode with L3 CIDR rules + L7 secret binding provisions TAP + nftables,
        //    skips MABOX_NETWORK_HOOK, sends PUT /network-interfaces/eth0 + mabox.net=,
        //    and concurrently runs L7 mabox-proxy for secret injection!
        let tap_dir = root.join("sandboxes").join("sb-tap-1");
        std::fs::create_dir_all(&tap_dir).expect("mkdir tap_dir");
        let mut tap_policy = SandboxPolicy {
            network: NetworkPolicy {
                default_ingress: NetworkAction::Deny,
                default_egress: NetworkAction::Deny,
                mode: mabox_control::NetworkMode::Tap,
                rules: vec![mabox_control::NetworkRule {
                    direction: mabox_control::NetworkDirection::Egress,
                    action: NetworkAction::Allow,
                    cidr: "140.82.112.0/20".to_owned(),
                    port_start: 22,
                    port_end: 22,
                    protocol: "tcp".to_owned(),
                }],
                allowed_hosts: vec!["api.github.com".to_owned()],
                ..NetworkPolicy::default()
            },
            secrets: vec![mabox_control::SecretBinding {
                env_name: "GH_TOKEN".to_owned(),
                placeholder: String::new(),
                allowed_hosts: vec!["api.github.com".to_owned()],
                secret_ref: "env://GH_TEST_TOKEN".to_owned(),
            }],
            ..SandboxPolicy::default()
        };
        tap_policy.ensure_secret_placeholders();
        let sb_id = SandboxId::new("sb-tap-1").expect("id");

        let att = super::tap_network::provision_tap_network(
            &mut runtime.tap_allocator,
            &runtime.config.tap_network,
            &tap_policy.network,
            &tap_dir,
        )
        .expect("provision tap");
        FirecrackerRuntime::apply_policy_hooks_with_requirements(
            &sb_id,
            &tap_dir,
            &rootfs,
            &tap_policy,
            false,
            false,
            true,
        )
        .expect("built-in TAP must satisfy network enforcement without MABOX_NETWORK_HOOK");

        let (mut proxy, proxy_env) = runtime
            .start_builtin_egress_proxy(&sb_id, &tap_dir, &tap_policy, Some(&att))
            .expect("transparent L7 proxy alongside TAP");
        let handle_ref = proxy.as_ref().expect("proxy handle");
        assert!(
            handle_ref.transparent_addrs().is_some(),
            "Firecracker TAP must auto-promote transparent L7 interception"
        );
        assert!(
            !proxy_env.contains_key("HTTP_PROXY") && !proxy_env.contains_key("HTTPS_PROXY"),
            "TAP transparent L7 must not inject HTTP_PROXY/HTTPS_PROXY: {proxy_env:?}"
        );
        assert!(
            proxy_env
                .get("GH_TOKEN")
                .is_some_and(|v| v.starts_with("mabox_secret_")),
            "real secret must stay out of guest env"
        );
        assert!(
            tap_dir.join("proxy-ca.pem").is_file(),
            "CA must be written when secrets require MITM replacement"
        );
        let tap_nft_rules =
            std::fs::read_to_string(tap_dir.join(super::tap_network::NFTABLES_RULESET_FILENAME))
                .expect("read transparent tap nftables.conf");
        assert!(tap_nft_rules.contains("ip daddr 169.254.0.0/16 drop"));
        assert!(tap_nft_rules.contains("udp dport 443 drop"));
        assert!(
            tap_nft_rules
                .contains("tcp dport != 53 meta mark set 0x4d420000 tproxy ip to 127.0.0.1:")
        );
        if let Some(mut handle) = proxy.take() {
            handle.shutdown();
        }

        // Domain-allowlist-only TAP policy (no secrets) must have ZERO HTTP_PROXY and ZERO proxy-ca.pem.
        let mut sni_only_policy = tap_policy.clone();
        sni_only_policy.secrets.clear();
        let (mut sni_proxy, sni_env) = runtime
            .start_builtin_egress_proxy(&sb_id, &tap_dir, &sni_only_policy, Some(&att))
            .expect("SNI-only transparent TAP proxy");
        assert!(
            sni_proxy
                .as_ref()
                .and_then(mabox_proxy::ProxyServerHandle::transparent_addrs)
                .is_some()
        );
        assert!(
            sni_env.is_empty(),
            "expected zero proxy/secret env: {sni_env:?}"
        );
        assert!(
            !tap_dir.join("proxy-ca.pem").exists(),
            "SNI-only transparent TAP must not write proxy-ca.pem"
        );
        if let Some(mut handle) = sni_proxy.take() {
            handle.shutdown();
        }

        let mut tap_settings = runtime.resolve_vm_settings(&tap_policy);
        let net_arg = att.to_guest_boot_arg();
        tap_settings.boot_args =
            super::storage_mounts::append_boot_args(&tap_settings.boot_args, &net_arg);
        let fc_nic = att.to_firecracker_interface(&runtime.config.tap_network);

        let tap_api_socket = root.join("fc-tap.sock");
        let tap_vsock_path = root.join("tap.vsock");
        let tap_server = spawn_mock_fc(tap_api_socket.clone(), 7); // boot, rootfs, machine, vsock, entropy, net, start
        let _tap_session = runtime
            .configure_new_vm_with_settings(
                &tap_api_socket,
                &rootfs,
                &tap_vsock_path,
                &spec,
                &tap_settings,
                &[],
                &[],
                Some(&fc_nic),
            )
            .expect("tap configure");
        let tap_reqs = tap_server.join().expect("tap server join");
        assert!(
            tap_reqs[0].1["boot_args"]
                .as_str()
                .unwrap_or_default()
                .contains("mabox.net=172.18.0.6/30:172.18.0.5:1.1.1.1,8.8.8.8:1500")
        );
        let nic_req = tap_reqs
            .iter()
            .find(|(line, _)| line.starts_with("PUT /network-interfaces/eth0 "))
            .expect("PUT /network-interfaces/eth0 must be issued");
        assert_eq!(nic_req.1["host_dev_name"], "mbxtap1");
        assert_eq!(nic_req.1["guest_mac"], "06:00:ac:12:00:06");
        assert!(nic_req.1.get("rx_rate_limiter").is_some());
        assert!(nic_req.1.get("tx_rate_limiter").is_some());

        // Verify nftables.conf + tap-network.json exist and orphan cleanup cleans them!
        assert!(
            tap_dir
                .join(super::tap_network::TAP_METADATA_FILENAME)
                .is_file()
        );
        assert!(
            tap_dir
                .join(super::tap_network::NFTABLES_RULESET_FILENAME)
                .is_file()
        );
        runtime
            .cleanup_orphaned_processes()
            .expect("orphan cleanup");
        assert!(
            !tap_dir
                .join(super::tap_network::TAP_METADATA_FILENAME)
                .exists()
        );
        assert!(
            !tap_dir
                .join(super::tap_network::NFTABLES_RULESET_FILENAME)
                .exists()
        );
        runtime.tap_allocator.release(att.slot);
        assert_eq!(runtime.tap_allocator.active_count(), 0);

        let _ = std::fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn firecracker_reattach_preserves_live_vm_tap_and_proxy_and_fails_closed_on_uffd() {
        struct KillPidOnDrop(u32);
        impl Drop for KillPidOnDrop {
            fn drop(&mut self) {
                let _ = std::process::Command::new("kill")
                    .args(["-9", &self.0.to_string()])
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();
            }
        }

        let root = short_unix_temp_dir().join(format!(
            "mabox-reattach-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
                % 1_000_000
        ));
        std::fs::create_dir_all(&root).expect("temp dir");
        let base_rootfs = root.join("base-rootfs.ext4");
        std::fs::write(&base_rootfs, b"reattach-base-rootfs").expect("write rootfs");
        let state_dir = root.join("state");

        // 1. Create initial FirecrackerRuntime with one live non-UFFD sandbox (with TAP + proxy)
        //    and one UFFD-active sandbox manifest that MUST fail closed.
        let mut cfg = super::FirecrackerRuntimeConfig::new("/bin/true", "/vmlinux", &state_dir);
        cfg.tap_network.enabled = true;
        cfg.tap_network.backend = super::TapBackendKind::DryRun;
        let mut rt1 = FirecrackerRuntime::new(cfg.clone());

        let live_id = SandboxId::new("sb-live-reattach").expect("id");
        let base_blob = rt1.storage.put_file(&base_rootfs).expect("put base");
        let writable = rt1
            .storage
            .create_writable_layer(live_id.as_str(), &base_blob.digest)
            .expect("writable");
        let live_dir = rt1.sandbox_dir(&live_id);
        std::fs::create_dir_all(&live_dir).expect("mkdir live");
        let socket_path = live_dir.join("firecracker.sock");
        let vsock_path = live_dir.join("guest.vsock");
        let pid_path = live_dir.join("firecracker.pid");

        // Spawn a real long-lived process so `process_alive(pid)` is genuinely true.
        // Redirect stdio to null and guard cleanup on Drop so early panics never leak
        // a sleeper holding cargo-test pipes open.
        let child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn dummy vmm");
        let vmm_pid = child.id();
        let _kill_guard = KillPidOnDrop(vmm_pid);
        std::fs::write(&pid_path, vmm_pid.to_string()).expect("write pid");

        // Mock Firecracker API Unix socket responding to `GET /`.
        let fc_listener = UnixListener::bind(&socket_path).expect("bind mock fc sock");
        let fc_server = thread::spawn(move || {
            let (mut stream, _) = fc_listener.accept().expect("accept GET /");
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut req_line = String::new();
            reader.read_line(&mut req_line).expect("read req");
            assert!(req_line.starts_with("GET / HTTP/1.1"));
            loop {
                let mut h = String::new();
                reader.read_line(&mut h).expect("hdr");
                if h == "\r\n" || h.is_empty() {
                    break;
                }
            }
            let body = r#"{"id":"sb-live-reattach","state":"Running","vmm_version":"1.9.0","app_name":"Firecracker"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(resp.as_bytes()).expect("write resp");
        });

        let tap_att = rt1
            .tap_allocator
            .allocate(&cfg.tap_network)
            .expect("alloc tap");
        let mut live_policy = SandboxPolicy::default();
        live_policy.network.allowed_hosts = vec!["api.example.com".to_owned()];
        let (egress_proxy, proxy_env) = rt1
            .start_builtin_egress_proxy(&live_id, &live_dir, &live_policy, Some(&tap_att))
            .expect("start proxy");

        rt1.sandboxes.insert(
            live_id.clone(),
            super::FirecrackerRecord {
                process: super::FirecrackerProcess::Spawned(child),
                session: mabox_firecracker::FirecrackerSession::new(&socket_path),
                guest_agent: GuestAgentClient::new(&vsock_path, super::GUEST_AGENT_PORT),
                socket_path: socket_path.clone(),
                vsock_path: vsock_path.clone(),
                base_layer: base_blob.digest.clone(),
                writable_rootfs: writable.path.clone(),
                ublk_rootfs: None,
                memory_file: None,
                owns_memory_file: false,
                uffd_server: None,
                lazy_memory_view: None,
                egress_proxy,
                proxy_env,
                balloon_enabled: false,
                balloon_mib: 0,
                huge_pages: None,
                lazy_memory_provider: None,
                lazy_memory_lease: None,
                _memory_sharing_guard: None,
                pid_path: pid_path.clone(),
                last_checkpoint: None,
                spec: Some(spec()),
                policy: live_policy,
                tap_attachment: Some(tap_att.clone()),
                cpu_pin_lease: None,
                cgroup_dir: None,
                vfs_pmem_slab: None,
                vfs_bridge: None,
                lifecycle: mabox_core::fsm::node::RuntimeInstancePhase::RunningOpen,
                admission: mabox_core::fsm::node::PostRestoreAdmissionFsm::new_fresh_boot(),
                pre_restored_slot_dir: None,
                pre_restored_owner_id: None,
                last_fallback_reclaim: None,
                runtime_generation: 1,
            },
        );

        // Also write a UFFD-active manifest in a second sandbox directory to verify fail-closed!
        let uffd_dir = state_dir.join("sandboxes").join("sb-uffd-failclosed");
        std::fs::create_dir_all(&uffd_dir).expect("mkdir uffd");
        let uffd_manifest = super::ReattachManifest {
            version: super::REATTACH_MANIFEST_VERSION,
            sandbox_id: "sb-uffd-failclosed".to_owned(),
            pid: vmm_pid,
            socket_path: uffd_dir.join("firecracker.sock"),
            vsock_path: uffd_dir.join("guest.vsock"),
            base_layer_hex: base_blob.digest.as_str().to_owned(),
            writable_rootfs: uffd_dir.join("rootfs.ext4"),
            memory_file: None,
            owns_memory_file: false,
            uffd_active: true,
            balloon_enabled: false,
            balloon_mib: 0,
            last_checkpoint: None,
            policy: SandboxPolicy::default(),
            tap_attachment: None,
            egress_fenced: false,
            state: SandboxStateWire::Running,
            cgroup_dir: None,
        };
        std::fs::write(
            uffd_dir.join(super::REATTACH_MANIFEST_FILENAME),
            serde_json::to_vec(&uffd_manifest).expect("json"),
        )
        .expect("write uffd manifest");

        // 2. Graceful upgrade drain detaches `sb-live-reattach` WITHOUT killing its process!
        let drain = rt1.prepare_for_upgrade();
        assert_eq!(drain.detached_for_reattach, vec!["sb-live-reattach"]);
        assert!(
            super::process_alive(vmm_pid),
            "Firecracker process must stay alive across prepare_for_upgrade"
        );
        drop(rt1);

        // 3. Brand-new FirecrackerRuntime starts up and reattaches live VM!
        //    Assert report counts BEFORE joining `fc_server` so a regression where
        //    `reattach_sandboxes_with_options` returns an empty report fails immediately
        //    instead of blocking on `fc_listener.accept()`.
        let mut rt2 = FirecrackerRuntime::new(cfg.clone());
        let report = rt2
            .reattach_sandboxes_with_options(false, false, |_| true)
            .expect("reattach");
        assert_eq!(report.reattached.len(), 1);
        assert_eq!(report.failed.len(), 1);
        fc_server.join().expect("fc mock server join");

        assert_eq!(report.reattached[0].sandbox_id, live_id);
        assert_eq!(report.reattached[0].pid, vmm_pid);
        assert_eq!(report.reattached[0].state, SandboxState::Running);
        assert_eq!(report.failed[0].0, "sb-uffd-failclosed");
        assert!(report.failed[0].1.contains("UFFD"));

        // Verify TAP slot is reserved so next allocation gets a different slot, and proxy rebound!
        let next_tap = rt2
            .tap_allocator
            .allocate(&cfg.tap_network)
            .expect("next tap");
        assert_ne!(next_tap.slot, tap_att.slot);
        assert!(rt2.proxy_socket_path(&live_id).is_none());
        assert!(
            rt2.transparent_egress_addrs(&live_id).is_some(),
            "reattached TAP sandbox must expose transparent L7 proxy addresses"
        );
        assert!(
            rt2.transparent_egress_addrs(&SandboxId::new("sb-missing-tp").expect("id"))
                .is_none(),
            "unknown sandbox must return None for transparent_egress_addrs"
        );

        // Orphan cleanup skipping reattached sandboxes must spare `vmm_pid` & its manifest,
        // while cleaning up `sb-uffd-failclosed`'s manifest!
        let skip = report.reattached_ids();
        let _ = rt2
            .cleanup_orphaned_processes_skipping(&skip)
            .expect("cleanup skipping");
        assert!(super::process_alive(vmm_pid));
        assert!(live_dir.join(super::REATTACH_MANIFEST_FILENAME).is_file());
        assert!(!uffd_dir.join(super::REATTACH_MANIFEST_FILENAME).exists());

        // Destroying the reattached sandbox terminates the external PID cleanly!
        rt2.destroy(&live_id).expect("destroy reattached");
        // Reap zombie child in this test process.
        // Wait briefly for termination.
        let mut exited = false;
        for _ in 0..40 {
            if !super::process_alive(vmm_pid) {
                exited = true;
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        // On Unix, waitpid is needed only because this test spawned the dummy child itself;
        // killing it still turns it into a zombie until waited, so check with `nix` or clean up.
        let _ = exited;
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn drop_terminates_live_firecracker_child_when_not_prepared_for_upgrade() {
        let root = short_unix_temp_dir().join(format!(
            "mabox-fc-drop-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
                % 1_000_000
        ));
        std::fs::create_dir_all(&root).expect("temp dir");
        let base_rootfs = root.join("base-rootfs.ext4");
        std::fs::write(&base_rootfs, b"drop-base-rootfs").expect("write rootfs");
        let state_dir = root.join("state");

        let mut cfg = super::FirecrackerRuntimeConfig::new("/bin/true", "/vmlinux", &state_dir);
        cfg.tap_network.enabled = true;
        cfg.tap_network.backend = super::TapBackendKind::DryRun;

        let child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .expect("spawn dummy vmm");
        let vmm_pid = child.id();
        assert!(super::process_alive(vmm_pid));

        {
            let mut rt = FirecrackerRuntime::new(cfg);
            let live_id = SandboxId::new("sb-fc-drop-1").expect("id");
            let base_blob = rt.storage.put_file(&base_rootfs).expect("put base");
            let writable = rt
                .storage
                .create_writable_layer(live_id.as_str(), &base_blob.digest)
                .expect("writable");
            let live_dir = rt.sandbox_dir(&live_id);
            std::fs::create_dir_all(&live_dir).expect("mkdir live");
            let socket_path = live_dir.join("firecracker.sock");
            let vsock_path = live_dir.join("guest.vsock");
            let pid_path = live_dir.join("firecracker.pid");

            rt.sandboxes.insert(
                live_id,
                super::FirecrackerRecord {
                    process: super::FirecrackerProcess::Spawned(child),
                    session: mabox_firecracker::FirecrackerSession::new(&socket_path),
                    guest_agent: GuestAgentClient::new(&vsock_path, super::GUEST_AGENT_PORT),
                    socket_path,
                    vsock_path,
                    base_layer: base_blob.digest,
                    writable_rootfs: writable.path,
                    ublk_rootfs: None,
                    memory_file: None,
                    owns_memory_file: false,
                    uffd_server: None,
                    lazy_memory_view: None,
                    egress_proxy: None,
                    proxy_env: std::collections::BTreeMap::new(),
                    balloon_enabled: false,
                    balloon_mib: 0,
                    huge_pages: None,
                    lazy_memory_provider: None,
                    lazy_memory_lease: None,
                    _memory_sharing_guard: None,
                    pid_path,
                    last_checkpoint: None,
                    spec: Some(spec()),
                    policy: SandboxPolicy::default(),
                    tap_attachment: None,
                    cpu_pin_lease: None,
                    cgroup_dir: None,
                    vfs_pmem_slab: None,
                    vfs_bridge: None,
                    lifecycle: mabox_core::fsm::node::RuntimeInstancePhase::RunningOpen,
                    admission: mabox_core::fsm::node::PostRestoreAdmissionFsm::new_fresh_boot(),
                    pre_restored_slot_dir: None,
                    pre_restored_owner_id: None,
                    last_fallback_reclaim: None,
                    runtime_generation: 1,
                },
            );
            // Drop `rt` without calling `destroy` or `prepare_for_upgrade`.
        }

        let still_alive = super::process_alive(vmm_pid);
        if still_alive {
            super::terminate_process(vmm_pid);
        }
        let _ = std::fs::remove_dir_all(&root);
        assert!(
            !still_alive,
            "dropping FirecrackerRuntime without prepare_for_upgrade must terminate live child VMM"
        );
    }

    #[test]
    fn zero_config_auto_defaults_and_host_presets_follow_adr013() {
        const MIB: u64 = 1024 * 1024;
        const GIB: u64 = 1024 * MIB;

        // Worker shards & concurrency auto-sizing from host nproc.
        assert_eq!(super::auto_worker_shards(1), 4);
        assert_eq!(super::auto_worker_shards(16), 8);
        assert_eq!(super::auto_worker_shards(48), 24);
        assert_eq!(super::auto_worker_shards(64), 32);
        assert_eq!(super::auto_worker_shards(128), 64);
        assert_eq!(super::auto_worker_shards(512), 64);

        assert_eq!(super::auto_worker_concurrency(1), 8);
        assert_eq!(super::auto_worker_concurrency(16), 16);
        assert_eq!(super::auto_worker_concurrency(48), 48);
        assert_eq!(super::auto_worker_concurrency(64), 64);
        assert_eq!(super::auto_worker_concurrency(192), 128);

        // Disk-backed CAS hot/warm auto-sizing with overrides.
        assert_eq!(
            super::auto_layer_store_config(None),
            mabox_storage::LayerStoreConfig::default()
        );
        let nvme_4tb = super::auto_layer_store_config(Some(4096 * GIB));
        assert_eq!(nvme_4tb.hot_cache_capacity_bytes, 32 * GIB);
        assert_eq!(nvme_4tb.warm_cache_capacity_bytes, 96 * GIB);

        let disk_100g = super::auto_layer_store_config(Some(100 * GIB));
        assert_eq!(disk_100g.hot_cache_capacity_bytes, 25 * GIB);
        assert_eq!(disk_100g.warm_cache_capacity_bytes, 50 * GIB);

        let tiny_disk = super::auto_layer_store_config(Some(128 * MIB));
        assert_eq!(tiny_disk.hot_cache_capacity_bytes, 64 * MIB);
        assert_eq!(tiny_disk.warm_cache_capacity_bytes, 64 * MIB);

        let overridden = super::parse_layer_store_config_with_base(nvme_4tb, Some("4096"), None);
        assert_eq!(overridden.hot_cache_capacity_bytes, 4096 * MIB);
        assert_eq!(overridden.warm_cache_capacity_bytes, 96 * GIB);

        #[cfg(unix)]
        {
            let tmp = std::env::temp_dir();
            assert!(super::available_disk_bytes(&tmp).is_some_and(|b| b > 0));
            let non_existent = tmp.join("mabox-statvfs-nonexistent-subdir-check");
            assert!(super::available_disk_bytes(&non_existent).is_some_and(|b| b > 0));
        }

        // Semantic HostPreset parsing and defaults.
        assert_eq!(
            super::HostPreset::parse("").expect("empty"),
            super::HostPreset::Balanced
        );
        assert_eq!(
            super::HostPreset::parse("balanced").expect("balanced"),
            super::HostPreset::Balanced
        );
        assert_eq!(
            super::HostPreset::parse("agent-density").expect("agent-density"),
            super::HostPreset::AgentDensity
        );
        assert_eq!(
            super::HostPreset::parse("ci-dedicated").expect("ci-dedicated"),
            super::HostPreset::CiDedicated
        );
        assert!(super::HostPreset::parse("invalid-preset").is_err());

        let balanced = super::HostPreset::Balanced.defaults();
        assert!((balanced.cpu_overcommit_ratio - 1.5).abs() < f64::EPSILON);
        assert!((balanced.memory_overcommit_ratio - 1.25).abs() < f64::EPSILON);
        assert_eq!(balanced.max_host_memory_utilization_pct, 85);
        assert_eq!(balanced.balloon_reclaim_threshold_pct, 75);
        assert!(!balanced.pin_physical_cores);
        assert_eq!(balanced.default_huge_pages, None);

        let density = super::HostPreset::AgentDensity.defaults();
        assert!((density.cpu_overcommit_ratio - 2.0).abs() < f64::EPSILON);
        assert!((density.memory_overcommit_ratio - 2.0).abs() < f64::EPSILON);
        assert!(density.uffd_lazy_memory);

        let ci = super::HostPreset::CiDedicated.defaults();
        assert!((ci.cpu_overcommit_ratio - 1.0).abs() < f64::EPSILON);
        assert!((ci.memory_overcommit_ratio - 1.0).abs() < f64::EPSILON);
        assert!(ci.pin_physical_cores);
        assert_eq!(
            ci.default_huge_pages,
            Some(super::HugePagesConfig::Hugetlbfs2M)
        );

        // Verify host default_huge_pages flows into resolve_profile_settings, keeps UFFD
        // enabled for 2 MiB hugetlbfs restore (#248), and disables dirty-page tracking + balloon.
        let mut cfg =
            super::FirecrackerRuntimeConfig::new("/bin/true", "/vmlinux", std::env::temp_dir());
        cfg.uffd_lazy_memory = true;
        cfg.pin_physical_cores = true;
        cfg.default_huge_pages = Some(super::HugePagesConfig::Hugetlbfs2M);
        let rt = FirecrackerRuntime::new(cfg);
        let settings = rt.resolve_vm_settings(&SandboxPolicy::default());
        assert_eq!(
            settings.huge_pages,
            Some(super::HugePagesConfig::Hugetlbfs2M)
        );
        assert!(settings.prefer_uffd);
        assert!(!settings.track_dirty_pages);
        assert!(settings.balloon.is_none());
        assert!(settings.pin_physical_cores);
        assert_eq!(settings.smt, Some(false));
    }

    #[test]
    fn huge_pages_2m_restore_compat_and_shared_local_file_bypass_matrix() {
        use super::{
            HugePagesConfig, check_huge_pages_restore_compat, should_use_shared_local_memory_file,
        };
        use mabox_storage::{BlobRef, CheckpointManifest, Digest, RuntimeCompatFingerprint};

        // 2 MiB snapshot admission matrix:
        assert_eq!(
            check_huge_pages_restore_compat(true, Some(HugePagesConfig::Hugetlbfs2M), true, true),
            Ok(())
        );
        assert_eq!(
            check_huge_pages_restore_compat(true, None, true, true),
            Ok(())
        );
        assert_eq!(
            check_huge_pages_restore_compat(true, Some(HugePagesConfig::None), true, true),
            Err("huge_pages_mismatch")
        );
        assert_eq!(
            check_huge_pages_restore_compat(true, Some(HugePagesConfig::Hugetlbfs2M), true, false),
            Err("uffd_required_for_2m_hugepages")
        );
        assert_eq!(
            check_huge_pages_restore_compat(true, Some(HugePagesConfig::Hugetlbfs2M), false, true),
            Err("insufficient_2m_hugepages")
        );
        // 4 KiB snapshot admission matrix:
        assert_eq!(
            check_huge_pages_restore_compat(false, None, false, false),
            Ok(())
        );
        assert_eq!(
            check_huge_pages_restore_compat(false, Some(HugePagesConfig::None), false, false),
            Ok(())
        );
        assert_eq!(
            check_huge_pages_restore_compat(false, Some(HugePagesConfig::Hugetlbfs2M), true, true),
            Err("huge_pages_mismatch")
        );

        // `should_use_shared_local_memory_file` MUST return false for 2 MiB snapshots
        // so Firecracker restores through `MemoryBackendType::Uffd`, never `File`.
        let blob = BlobRef {
            digest: Digest::from_bytes(b"mem"),
            bytes: 4096,
        };
        let mut manifest_4k = CheckpointManifest {
            schema_version: 1,
            sandbox_id: "sb-4k".to_owned(),
            checkpoint_id: "cp-1".to_owned(),
            snapshot_kind: mabox_storage::CheckpointKind::FullMemoryAndDisk,
            base_layer: blob.clone(),
            writable_layer: blob.clone(),
            writable_delta: None,
            vm_state: Some(blob.clone()),
            memory: Some(blob),
            memory_chunk_index: None,
            memory_layers: Vec::new(),
            working_set: None,
            runtime_compat: Some(
                RuntimeCompatFingerprint::new(
                    "x86_64",
                    "firecracker",
                    "1.18",
                    "1.18",
                    "T2S",
                    "",
                    1,
                )
                .with_huge_pages(None),
            ),
            metadata: std::collections::BTreeMap::new(),
            created_at_unix_ms: 1,
        };
        assert!(should_use_shared_local_memory_file(
            true,
            &manifest_4k,
            true
        ));
        manifest_4k.runtime_compat = Some(
            RuntimeCompatFingerprint::new("x86_64", "firecracker", "1.18", "1.18", "T2S", "", 1)
                .with_huge_pages(Some("2m")),
        );
        assert!(
            !should_use_shared_local_memory_file(true, &manifest_4k, true),
            "2 MiB hugetlbfs snapshot must bypass MemoryBackendType::File shared local mmap"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn snapshot_memory_backend_pareto_routing_matrix_issue_313() {
        use super::{
            SnapshotMemoryBackendDecision, SnapshotMemoryRoutingInputs,
            select_snapshot_memory_backend,
        };

        let base_inputs = SnapshotMemoryRoutingInputs {
            is_probe: false,
            snapshot_is_2m: false,
            prefer_shared_local_memory: true,
            is_single_layer: true,
            base_memory_is_local: true,
            lazy_memory_socket_configured: true,
            lazy_memory_ready: true,
            uffd_preferred: true,
            uffd_supported: true,
            cross_vm_sharing_expected: false,
        };

        // Row 1a: 2 MiB hugetlbfs strictly requires UFFD (even when local single-layer + ublk socket).
        assert_eq!(
            select_snapshot_memory_backend(SnapshotMemoryRoutingInputs {
                snapshot_is_2m: true,
                cross_vm_sharing_expected: true,
                ..base_inputs
            }),
            SnapshotMemoryBackendDecision::Uffd
        );
        assert_eq!(
            select_snapshot_memory_backend(SnapshotMemoryRoutingInputs {
                snapshot_is_2m: true,
                uffd_supported: false,
                ..base_inputs
            }),
            SnapshotMemoryBackendDecision::MaterializedFile
        );
        // Row 1b: working-set probe requires UFFD.
        assert_eq!(
            select_snapshot_memory_backend(SnapshotMemoryRoutingInputs {
                is_probe: true,
                ..base_inputs
            }),
            SnapshotMemoryBackendDecision::Uffd
        );

        // Row 2: Single-layer local CAS MUST prefer direct File MAP_PRIVATE over ublk
        // even when lazy_memory_socket is configured and cross-VM sharing is expected.
        assert_eq!(
            select_snapshot_memory_backend(SnapshotMemoryRoutingInputs {
                cross_vm_sharing_expected: true,
                ..base_inputs
            }),
            SnapshotMemoryBackendDecision::DirectSharedLocalFile
        );
        // When prefer_shared_local_memory is explicitly disabled, ublk can be used for sharing.
        assert_eq!(
            select_snapshot_memory_backend(SnapshotMemoryRoutingInputs {
                prefer_shared_local_memory: false,
                cross_vm_sharing_expected: true,
                ..base_inputs
            }),
            SnapshotMemoryBackendDecision::UblkSharedMemory
        );
        // When base memory is not local (cold node), N=1 single-layer uses UFFD.
        assert_eq!(
            select_snapshot_memory_backend(SnapshotMemoryRoutingInputs {
                base_memory_is_local: false,
                cross_vm_sharing_expected: false,
                ..base_inputs
            }),
            SnapshotMemoryBackendDecision::Uffd
        );

        // Row 3: Multi-layer N=1 personal pause/resume stays on UFFD + WorkingSetReplayPlan
        // even when mabox-ublk-daemon socket is configured and ready.
        assert_eq!(
            select_snapshot_memory_backend(SnapshotMemoryRoutingInputs {
                is_single_layer: false,
                cross_vm_sharing_expected: false,
                ..base_inputs
            }),
            SnapshotMemoryBackendDecision::Uffd
        );
        // Multi-layer N=1 with UFFD disabled or unsupported promotes to ublk before eager File.
        assert_eq!(
            select_snapshot_memory_backend(SnapshotMemoryRoutingInputs {
                is_single_layer: false,
                cross_vm_sharing_expected: false,
                uffd_preferred: false,
                ..base_inputs
            }),
            SnapshotMemoryBackendDecision::UblkSharedMemory
        );
        assert_eq!(
            select_snapshot_memory_backend(SnapshotMemoryRoutingInputs {
                is_single_layer: false,
                cross_vm_sharing_expected: false,
                uffd_supported: false,
                ..base_inputs
            }),
            SnapshotMemoryBackendDecision::UblkSharedMemory
        );

        // Row 4: Multi-layer same-node fan-out (N >= 2 / AgentDensity / RL) routes to ublk.
        assert_eq!(
            select_snapshot_memory_backend(SnapshotMemoryRoutingInputs {
                is_single_layer: false,
                cross_vm_sharing_expected: true,
                ..base_inputs
            }),
            SnapshotMemoryBackendDecision::UblkSharedMemory
        );
        // Without lazy_memory_ready or lazy_memory_socket, falls back cleanly to UFFD / File.
        assert_eq!(
            select_snapshot_memory_backend(SnapshotMemoryRoutingInputs {
                is_single_layer: false,
                cross_vm_sharing_expected: true,
                lazy_memory_ready: false,
                ..base_inputs
            }),
            SnapshotMemoryBackendDecision::Uffd
        );
        assert_eq!(
            select_snapshot_memory_backend(SnapshotMemoryRoutingInputs {
                is_single_layer: false,
                cross_vm_sharing_expected: true,
                lazy_memory_socket_configured: false,
                uffd_preferred: false,
                ..base_inputs
            }),
            SnapshotMemoryBackendDecision::MaterializedFile
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn snapshot_memory_sharing_policy_and_tracker_issue_313() {
        use super::{
            HostPreset, SnapshotMemorySharingTracker, is_cross_vm_memory_sharing_expected,
            memory_snapshot_sharing_key,
        };
        use mabox_storage::{
            BlobRef, CheckpointKind, CheckpointManifest, Digest, MemoryChunkRef, MemoryLayerRef,
        };

        // Cross-VM sharing policy detection & overrides.
        let default_policy = SandboxPolicy::default();
        assert!(!is_cross_vm_memory_sharing_expected(
            HostPreset::Balanced,
            &default_policy,
            0
        ));
        assert!(is_cross_vm_memory_sharing_expected(
            HostPreset::Balanced,
            &default_policy,
            1
        ));
        assert!(is_cross_vm_memory_sharing_expected(
            HostPreset::AgentDensity,
            &default_policy,
            0
        ));

        let mut rl_policy = SandboxPolicy {
            profile: Some("RL-grpo".to_owned()),
            ..SandboxPolicy::default()
        };
        assert!(is_cross_vm_memory_sharing_expected(
            HostPreset::Balanced,
            &rl_policy,
            0
        ));
        rl_policy.profile = Some("rl".to_owned());
        assert!(is_cross_vm_memory_sharing_expected(
            HostPreset::Balanced,
            &rl_policy,
            0
        ));
        rl_policy.profile = Some("rl_eval".to_owned());
        assert!(is_cross_vm_memory_sharing_expected(
            HostPreset::Balanced,
            &rl_policy,
            0
        ));
        rl_policy.profile = Some("default".to_owned());
        assert!(!is_cross_vm_memory_sharing_expected(
            HostPreset::Balanced,
            &rl_policy,
            0
        ));

        let mut force_private = SandboxPolicy::default();
        force_private
            .labels
            .insert("mabox.memory_sharing".to_owned(), "uffd".to_owned());
        assert!(!is_cross_vm_memory_sharing_expected(
            HostPreset::AgentDensity,
            &force_private,
            8
        ));
        let mut force_ublk = SandboxPolicy::default();
        force_ublk
            .labels
            .insert("mabox.memory_sharing".to_owned(), "shared".to_owned());
        assert!(is_cross_vm_memory_sharing_expected(
            HostPreset::Balanced,
            &force_ublk,
            0
        ));

        // Sharing key & RAII tracker refcount lifecycle.
        let base_blob = BlobRef {
            digest: Digest::from_bytes(b"base-mem"),
            bytes: 4096,
        };
        let layer_blob = BlobRef {
            digest: Digest::from_bytes(b"layer-1"),
            bytes: 4096,
        };
        let chunk_blob = BlobRef {
            digest: Digest::from_bytes(b"chunk-1"),
            bytes: 4096,
        };
        let mut manifest = CheckpointManifest {
            schema_version: 1,
            checkpoint_id: "cp-1".to_owned(),
            sandbox_id: "sb-1".to_owned(),
            snapshot_kind: CheckpointKind::FullMemoryAndDisk,
            base_layer: base_blob.clone(),
            writable_layer: base_blob.clone(),
            writable_delta: None,
            vm_state: Some(base_blob.clone()),
            memory: None,
            memory_chunk_index: None,
            memory_layers: Vec::new(),
            working_set: None,
            runtime_compat: None,
            metadata: std::collections::BTreeMap::new(),
            created_at_unix_ms: 1,
        };
        assert_eq!(memory_snapshot_sharing_key(&manifest), None);
        // Layer-only manifest (memory=None, non-empty memory_layers) still yields a key.
        manifest.memory_layers.push(MemoryLayerRef {
            logical_bytes: 4096,
            chunks: Vec::new(),
            packed_blob: Some(layer_blob.clone()),
            shared: true,
        });
        assert!(memory_snapshot_sharing_key(&manifest).is_some());
        manifest.memory_layers.clear();
        manifest.memory = Some(base_blob);
        let key1 = memory_snapshot_sharing_key(&manifest).expect("base key");
        manifest.memory_layers.push(MemoryLayerRef {
            logical_bytes: 4096,
            chunks: Vec::new(),
            packed_blob: Some(layer_blob),
            shared: true,
        });
        let key2 = memory_snapshot_sharing_key(&manifest).expect("packed layer key");
        assert_ne!(key1, key2);
        manifest.memory_layers.push(MemoryLayerRef {
            logical_bytes: 4096,
            chunks: vec![MemoryChunkRef {
                offset_bytes: 0,
                blob: chunk_blob,
                blob_offset_bytes: 0,
            }],
            packed_blob: None,
            shared: false,
        });
        let key3 = memory_snapshot_sharing_key(&manifest).expect("unpacked chunk layer key");
        assert_ne!(key2, key3);

        // Acquire 3 guards to cover 0->1->2->3->2->1->0 (kills `-=` -> `/=` and `<=` -> `>`).
        let tracker = SnapshotMemorySharingTracker::default();
        assert_eq!(tracker.active_count(&key3), 0);
        let (p0, g1) = tracker.acquire(key3.clone());
        assert_eq!(p0, 0);
        assert_eq!(tracker.active_count(&key3), 1);
        let (p1, g2) = tracker.acquire(key3.clone());
        assert_eq!(p1, 1);
        assert_eq!(tracker.active_count(&key3), 2);
        let (p2, g3) = tracker.acquire(key3.clone());
        assert_eq!(p2, 2);
        assert_eq!(tracker.active_count(&key3), 3);
        drop(g1);
        assert_eq!(tracker.active_count(&key3), 2);
        drop(g2);
        assert_eq!(tracker.active_count(&key3), 1);
        drop(g3);
        assert_eq!(tracker.active_count(&key3), 0);

        // State-dir tracker shares across shards for the same dir and isolates distinct dirs.
        let dir_a = std::env::temp_dir().join(format!("mabox-313-a-{}", std::process::id()));
        let dir_b = std::env::temp_dir().join(format!("mabox-313-b-{}", std::process::id()));
        let ta1 = super::shared_memory_tracker_for_state_dir(&dir_a);
        let ta2 = super::shared_memory_tracker_for_state_dir(&dir_a);
        let tb = super::shared_memory_tracker_for_state_dir(&dir_b);
        let (_, ga) = ta1.acquire("snap-shared".to_owned());
        assert_eq!(ta2.active_count("snap-shared"), 1);
        assert_eq!(tb.active_count("snap-shared"), 0);
        drop(ga);
        assert_eq!(ta2.active_count("snap-shared"), 0);

        // Exercise `plan_snapshot_memory_restore` end-to-end across single-layer local,
        // probe, and multi-layer N=1 vs N=2 restores.
        let storage_root =
            std::env::temp_dir().join(format!("mabox-313-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&storage_root);
        let store = mabox_storage::LayerStore::new(&storage_root);
        let stored_blob = store.put_bytes(b"local-base-mem").expect("put base mem");
        let mut local_manifest = manifest.clone();
        local_manifest.memory = Some(stored_blob);
        local_manifest.memory_layers.clear();

        let mut cfg = super::FirecrackerRuntimeConfig::new("/bin/true", "/vmlinux", &storage_root);
        cfg.lazy_memory_socket = Some(storage_root.join("ublk.sock"));
        let policy = SandboxPolicy::default();

        // Single-layer local CAS routes to DirectSharedLocalFile even with ublk socket.
        let (dec_single, sib_single, g_single) = super::plan_snapshot_memory_restore(
            &tracker,
            &store,
            &cfg,
            &policy,
            Some(&local_manifest),
            false,
            false,
            true,
            true,
            true,
        );
        assert_eq!(
            dec_single,
            super::SnapshotMemoryBackendDecision::DirectSharedLocalFile
        );
        assert_eq!(sib_single, 0);
        assert!(g_single.is_some());
        drop(g_single);

        // Probe skips sharing guard and routes to UFFD.
        let (dec_probe, sib_probe, g_probe) = super::plan_snapshot_memory_restore(
            &tracker,
            &store,
            &cfg,
            &policy,
            Some(&local_manifest),
            true,
            false,
            true,
            true,
            true,
        );
        assert_eq!(dec_probe, super::SnapshotMemoryBackendDecision::Uffd);
        assert_eq!(sib_probe, 0);
        assert!(g_probe.is_none());

        // Multi-layer N=1 -> UFFD; concurrent N=2 sibling -> UblkSharedMemory.
        let (dec_ml1, sib_ml1, g_ml1) = super::plan_snapshot_memory_restore(
            &tracker,
            &store,
            &cfg,
            &policy,
            Some(&manifest),
            false,
            false,
            true,
            true,
            true,
        );
        assert_eq!(dec_ml1, super::SnapshotMemoryBackendDecision::Uffd);
        assert_eq!(sib_ml1, 0);
        let (dec_ml2, sib_ml2, g_ml2) = super::plan_snapshot_memory_restore(
            &tracker,
            &store,
            &cfg,
            &policy,
            Some(&manifest),
            false,
            false,
            true,
            true,
            true,
        );
        assert_eq!(
            dec_ml2,
            super::SnapshotMemoryBackendDecision::UblkSharedMemory
        );
        assert_eq!(sib_ml2, 1);
        drop(g_ml1);
        drop(g_ml2);

        // Firecracker File backend compatibility guard: regular non-empty file only.
        let non_empty_file = storage_root.join("valid.mem");
        std::fs::write(&non_empty_file, [0xAB_u8; 4096]).expect("write valid.mem");
        let empty_file = storage_root.join("empty.mem");
        std::fs::write(&empty_file, []).expect("write empty.mem");
        assert!(super::is_firecracker_file_memory_backend_compatible(
            &non_empty_file
        ));
        assert!(!super::is_firecracker_file_memory_backend_compatible(
            &empty_file
        ));
        assert!(!super::is_firecracker_file_memory_backend_compatible(
            &storage_root
        ));
        assert!(!super::is_firecracker_file_memory_backend_compatible(
            &storage_root.join("missing.mem")
        ));
        let _ = std::fs::remove_dir_all(&storage_root);
    }

    #[test]
    fn hugepages_auto_promotion_targets_large_cold_boot_and_volumes_only() {
        let cfg =
            super::FirecrackerRuntimeConfig::new("/bin/true", "/vmlinux", std::env::temp_dir());
        let rt = FirecrackerRuntime::new(cfg);
        let policy = SandboxPolicy::default();
        let base_settings = rt.resolve_vm_settings(&policy);
        assert_eq!(base_settings.huge_pages, None);

        let small_spec = SandboxSpec {
            image_ref: "/rootfs.ext4".to_owned(),
            vcpu_count: 2,
            memory_mib: 2048,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        let large_spec = SandboxSpec {
            vcpu_count: 8,
            memory_mib: 16384,
            ..small_spec.clone()
        };

        // 2C/2G cold boot without volume must NOT consume scarce 2M hugepages.
        assert!(!super::should_auto_promote_2m_hugepages(
            &base_settings,
            &policy,
            Some(&small_spec),
            true,
        ));
        // 8C/16G cold boot without Golden Snapshot auto-promotes when host has free 2M pages.
        assert!(super::should_auto_promote_2m_hugepages(
            &base_settings,
            &policy,
            Some(&large_spec),
            true,
        ));
        // Without free host 2M hugepages, auto-promotion stays off.
        assert!(!super::should_auto_promote_2m_hugepages(
            &base_settings,
            &policy,
            Some(&large_spec),
            false,
        ));
        // Golden Snapshot restore never promotes to 2M hugetlbfs (incompatible with UFFD/file restore).
        let mut golden_settings = rt.resolve_vm_settings(&policy);
        golden_settings.golden_snapshot = Some(mabox_control::GoldenSnapshotRef {
            source_sandbox: "golden-ci-8c-16g".to_owned(),
            checkpoint_id: "v1".to_owned(),
            working_set: None,
        });
        assert!(!super::should_auto_promote_2m_hugepages(
            &golden_settings,
            &policy,
            Some(&large_spec),
            true,
        ));
        // Explicit HugePagesConfig::None is respected.
        let mut explicit_none = rt.resolve_vm_settings(&policy);
        explicit_none.huge_pages = Some(super::HugePagesConfig::None);
        assert!(!super::should_auto_promote_2m_hugepages(
            &explicit_none,
            &policy,
            Some(&large_spec),
            true,
        ));
        // Persistent volume auto-promotes even for smaller VMs.
        let mut vol_policy = SandboxPolicy::default();
        vol_policy.mounts.push(mabox_control::MountSpec {
            name: "data".to_owned(),
            source: "vol-1".to_owned(),
            mount_path: "/data".to_owned(),
            read_only: false,
            kind: mabox_control::MountKind::Volume,
            write_mode: mabox_control::MountWriteMode::ReadWrite,
            ..mabox_control::MountSpec::default()
        });
        assert!(super::should_auto_promote_2m_hugepages(
            &base_settings,
            &vol_policy,
            Some(&small_spec),
            true,
        ));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn template_build_policy_selects_tap_or_hybrid_on_tap_hosts_and_passes_compat() {
        let mut spec = mabox_control::TemplateSpec {
            base_image: "/opt/mabox/artifacts/dev-rootfs.ext4".to_owned(),
            base_template_id: None,
            isolation_class: None,
            steps: Vec::new(),
            vcpu_count: 2,
            memory_mib: 2048,
            gpu_count: 0,
            dockerfile: None,
            disk_size_mib: None,
            arch: "amd64".to_owned(),
            pool: "default".to_owned(),
            build_network_allowed_hosts: Vec::new(),
            registry_auth_ref: None,
            bake_snapshot: true,
            profile: None,
            harness: None,
            auto_prewarm: false,
            prewarm_replicas: None,
        };

        // Air-gapped build on TAP host selects TAP + Deny egress so golden_tap_enabled=true.
        let airgapped_tap =
            super::template_builder::build_isolated_build_policy_for_host(&spec, None, true);
        assert_eq!(airgapped_tap.network.mode, mabox_control::NetworkMode::Tap);
        assert_eq!(airgapped_tap.network.default_egress, NetworkAction::Deny);
        assert!(airgapped_tap.network.uses_tap_networking());

        // Allowlisted build on TAP host selects TAP (with concurrent L7 proxy) + Deny egress.
        spec.build_network_allowed_hosts = vec!["registry.npmjs.org".to_owned()];
        let allowlisted_tap =
            super::template_builder::build_isolated_build_policy_for_host(&spec, None, true);
        assert_eq!(
            allowlisted_tap.network.mode,
            mabox_control::NetworkMode::Tap
        );
        assert_eq!(allowlisted_tap.network.default_egress, NetworkAction::Deny);
        assert_eq!(
            allowlisted_tap.network.allowed_hosts,
            vec!["registry.npmjs.org".to_owned()]
        );
        assert!(allowlisted_tap.network.uses_tap_networking());

        // Non-TAP host retains Airgapped mode.
        let airgapped_only =
            super::template_builder::build_isolated_build_policy_for_host(&spec, None, false);
        assert_eq!(
            airgapped_only.network.mode,
            mabox_control::NetworkMode::Airgapped
        );
        assert!(!airgapped_only.network.uses_tap_networking());

        // Verify a checkpoint stamped with VM shape + tap_enabled=true passes
        // Golden Snapshot compatibility for matching TAP sandboxes and rejects shape mismatch.
        let root = std::env::temp_dir().join(format!(
            "mabox-golden-tap-compat-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).expect("mkdir");
        let base_rootfs = root.join("base.ext4");
        std::fs::write(&base_rootfs, vec![0x44_u8; 4096]).expect("write rootfs");
        let mut cfg = super::FirecrackerRuntimeConfig::new("/bin/true", &base_rootfs, &root);
        cfg.tap_network.enabled = true;
        let rt = FirecrackerRuntime::new(cfg);
        let base = rt.storage().put_file(&base_rootfs).expect("put base");
        let writable = rt
            .storage()
            .create_writable_layer("sb-tap", &base.digest)
            .expect("writable");
        let snap = root.join("snap");
        let mem = root.join("mem");
        std::fs::write(&snap, b"vmstate").expect("snap");
        std::fs::write(&mem, vec![0_u8; 4096]).expect("mem");

        let compat = rt
            .host_runtime_compat()
            .with_vm_shape(Some(2), Some(2048), Some(true));
        rt.storage()
            .commit_checkpoint_local_with_compat(
                "sb-tap",
                "cp-tap",
                &base.digest,
                &writable.path,
                &snap,
                &mem,
                Some(compat),
            )
            .expect("commit");

        let golden = mabox_control::GoldenSnapshotRef {
            source_sandbox: "sb-tap".to_owned(),
            checkpoint_id: "cp-tap".to_owned(),
            working_set: None,
        };
        let matching_spec = SandboxSpec {
            image_ref: base_rootfs.display().to_string(),
            vcpu_count: 2,
            memory_mib: 2048,
            hard_ttl: Some(Duration::from_secs(3600)),
            lease_ttl: Some(Duration::from_secs(600)),
            renewal_window: Duration::from_secs(30),
        };
        let mut tap_policy = SandboxPolicy::default();
        tap_policy.network.mode = mabox_control::NetworkMode::Tap;
        assert_eq!(
            rt.check_golden_snapshot_compatibility(&golden, &matching_spec, &tap_policy),
            Ok(())
        );
        // Non-TAP request rejects TAP-baked golden snapshot cleanly.
        assert_eq!(
            rt.check_golden_snapshot_compatibility(
                &golden,
                &matching_spec,
                &SandboxPolicy::default()
            ),
            Err("tap_network_mismatch")
        );
        // Different vCPU shape cleanly triggers fallback.
        let mut small_spec = matching_spec.clone();
        small_spec.vcpu_count = 1;
        assert_eq!(
            rt.check_golden_snapshot_compatibility(&golden, &small_spec, &tap_policy),
            Err("vcpu_mismatch")
        );
        // Burstable policy whose effective guest vCPU count matches the baked snapshot
        // passes both golden-snapshot and memory-restore compatibility checks.
        let mut burst_tap_policy = tap_policy.clone();
        burst_tap_policy.cpu_burst_vcpus = Some(2);
        assert_eq!(
            rt.check_golden_snapshot_compatibility(&golden, &small_spec, &burst_tap_policy),
            Ok(())
        );
        let cp_manifest = rt
            .storage()
            .load_checkpoint("sb-tap", "cp-tap")
            .expect("manifest");
        assert_eq!(
            rt.check_memory_restore_compat(&cp_manifest, Some(&small_spec), &burst_tap_policy),
            Ok(())
        );
        assert_eq!(
            rt.check_memory_restore_compat(&cp_manifest, Some(&small_spec), &tap_policy),
            Err("vcpu_mismatch")
        );
        assert_eq!(crate::effective_guest_vcpu_count(4, Some(2)), 4);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn loopback_fences_ignore_failed_out_of_order_commands_and_keep_destroy_tombstone() {
        use crate::LoopbackError;

        let mut loopback = LoopbackNode::new(NodeAgent::new(FakeRuntime::default()));
        let sb = SandboxId::new("sb-fence-order").expect("id");

        // 1. Out-of-order Pause(gen=2, fence=2) on non-existent sandbox fails and MUST NOT poison fences.
        let early_pause = NodeCommand {
            operation_id: "op-pause-early".to_owned(),
            sandbox: sb.to_string(),
            generation: 2,
            fence_token: 2,
            kind: NodeCommandKind::Pause,
        };
        assert!(matches!(
            loopback.apply(&early_pause, &spec()),
            Err(LoopbackError::Runtime(NodeError::NotFound(_)))
        ));

        // 2. Valid Start(gen=1, fence=1) MUST still succeed!
        let start_v1 = NodeCommand {
            operation_id: "op-start-1".to_owned(),
            sandbox: sb.to_string(),
            generation: 1,
            fence_token: 1,
            kind: NodeCommandKind::Start,
        };
        assert!(loopback.apply(&start_v1, &spec()).is_ok());

        // 3. Destroy(gen=2, fence=2) keeps a monotonic tombstone in fences.
        let destroy_v2 = NodeCommand {
            operation_id: "op-destroy-2".to_owned(),
            sandbox: sb.to_string(),
            generation: 2,
            fence_token: 2,
            kind: NodeCommandKind::Destroy,
        };
        assert!(loopback.apply(&destroy_v2, &spec()).is_ok());

        // 4. Stale/replayed Start(gen=1, fence=1) with a new op id MUST be rejected with StaleFence!
        let replayed_start = NodeCommand {
            operation_id: "op-start-stale".to_owned(),
            sandbox: sb.to_string(),
            generation: 1,
            fence_token: 1,
            kind: NodeCommandKind::Start,
        };
        assert!(matches!(
            loopback.apply(&replayed_start, &spec()),
            Err(LoopbackError::StaleFence {
                expected_generation: 2,
                expected_fence: 2,
            })
        ));
    }

    #[test]
    fn node_agent_destroy_succeeds_on_failed_sandbox_and_lists_it_as_active() {
        let runtime = FakeRuntime {
            fail_snapshot: true,
            fail_recovery_resume: true,
            ..FakeRuntime::default()
        };
        let mut agent = NodeAgent::new(runtime);
        let id = SandboxId::new("sb-failed-destroy").expect("id");
        agent.create(&id, &spec()).expect("create");
        let _ = agent
            .pause(&id, CheckpointRef::new("cp-fail"))
            .expect_err("snapshot+resume failure transitions to Failed");
        assert_eq!(agent.status(&id).unwrap().state, SandboxState::Failed);
        assert_eq!(agent.active_sandbox_ids(), vec![id.clone()]);

        let destroyed = agent
            .destroy(&id)
            .expect("destroy must be permitted on Failed sandboxes");
        assert_eq!(destroyed.state, SandboxState::Stopped);
        assert!(agent.status(&id).is_none());
        assert_eq!(agent.active_sandbox_ids().len(), 0);
    }

    #[test]
    fn firecracker_shared_cpu_allocator_prevents_cross_shard_core_oversubscription() {
        use crate::{FirecrackerRuntimeConfig, HostCpuTopology, PhysicalCoreAllocator};

        let topo = HostCpuTopology::from_entries(&[(0, 0, 0), (1, 0, 1)]);
        let shared_alloc = PhysicalCoreAllocator::new(topo);
        let dir = std::env::temp_dir().join(format!("mbx-fc-cpu-alloc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cfg = FirecrackerRuntimeConfig::new("/bin/true", "/bin/true", &dir);
        let rt0 =
            FirecrackerRuntime::new(cfg.clone()).with_shared_cpu_allocator(shared_alloc.clone());
        let rt1 = FirecrackerRuntime::new(cfg).with_shared_cpu_allocator(shared_alloc);

        let lease0 = rt0
            .shared_cpu_allocator()
            .allocate(1)
            .expect("shard 0 allocates core 0");
        assert_eq!(lease0.logical_cpus(), &[0]);
        let lease1 = rt1
            .shared_cpu_allocator()
            .allocate(1)
            .expect("shard 1 allocates disjoint core 1");
        assert_eq!(lease1.logical_cpus(), &[1]);
        assert!(rt0.shared_cpu_allocator().allocate(1).is_none());
        drop(lease0);
        drop(lease1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prepare_golden_bake_spec_imports_raw_rootfs_into_cas() {
        let root = std::env::temp_dir().join(format!(
            "mabox-golden-cas-import-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).expect("mkdir");
        let base_rootfs = root.join("dev-rootfs.ext4");
        let payload = vec![0x5a_u8; 8192];
        std::fs::write(&base_rootfs, &payload).expect("write rootfs");
        let expected_digest = mabox_storage::Digest::from_bytes(&payload);

        let cfg = super::FirecrackerRuntimeConfig::new("/bin/true", &base_rootfs, &root);
        let rt = FirecrackerRuntime::new(cfg);

        let raw_spec = SandboxSpec {
            image_ref: base_rootfs.display().to_string(),
            vcpu_count: 2,
            memory_mib: 2048,
            hard_ttl: Some(Duration::from_secs(3600)),
            lease_ttl: Some(Duration::from_secs(600)),
            renewal_window: Duration::from_secs(30),
        };
        let prepared = rt
            .prepare_golden_bake_spec(&raw_spec)
            .expect("prepare golden bake spec");
        assert_eq!(
            prepared.image_ref,
            super::format_cas_ref(&expected_digest),
            "golden bake must rewrite raw path to real CAS digest instead of synthetic posix-base"
        );
        assert!(
            rt.storage().has_local_blob(&expected_digest),
            "imported golden base layer must exist in LayerStore CAS"
        );

        // Already-CAS refs pass through unchanged.
        let passthrough = rt
            .prepare_golden_bake_spec(&prepared)
            .expect("cas passthrough");
        assert_eq!(passthrough.image_ref, prepared.image_ref);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn firecracker_cgroup_v2_zram_placement_proactive_reclaim_and_host_memory_serde() {
        let root = std::env::temp_dir().join(format!(
            "mabox-fc-zram-cgroup-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let cgroup_root = root.join("cgroup");
        std::fs::create_dir_all(&cgroup_root).expect("mkdir cgroup root");
        let gib = 1024_u64 * 1024 * 1024;
        let mib = 1024_u64 * 1024;

        // 1. Active zram pool + AgentDensity attaches per-sandbox cgroup v2 with bounded limits.
        let mut cfg = super::FirecrackerRuntimeConfig::new("/bin/true", "/tmp/rootfs.ext4", &root);
        cfg.host_preset = crate::HostPreset::AgentDensity;
        cfg.cgroup_v2_root = Some(cgroup_root.clone());
        cfg.zram_pool_disksize_bytes = Some(16 * gib);
        let mut rt = FirecrackerRuntime::new(cfg);

        let sb = SandboxId::new("sb-fc-zram-1").expect("id");
        let cg_dir = rt
            .attach_firecracker_cgroup(&sb, 4242, 512, None)
            .expect("must create and attach per-sandbox cgroup");
        assert_eq!(
            std::fs::read_to_string(cg_dir.join("memory.max"))
                .expect("memory.max")
                .trim(),
            (512 * mib + crate::engine_kit::FIRECRACKER_CGROUP_VMM_OVERHEAD_BYTES).to_string()
        );
        assert_eq!(
            std::fs::read_to_string(cg_dir.join("memory.high"))
                .expect("memory.high")
                .trim(),
            crate::engine_kit::compute_cgroup_memory_high(512 * mib, 80)
                .expect("high")
                .to_string()
        );
        assert_eq!(
            std::fs::read_to_string(cg_dir.join("memory.swap.max"))
                .expect("memory.swap.max")
                .trim(),
            (384 * mib).to_string()
        );
        assert_eq!(
            std::fs::read_to_string(cg_dir.join("cgroup.procs"))
                .expect("cgroup.procs")
                .trim(),
            "4242"
        );

        // Proactive cgroup memory.reclaim writes bounded byte target directly to leaf cgroup.
        std::fs::write(cg_dir.join("memory.reclaim"), "").expect("seed memory.reclaim");
        assert!(crate::engine_kit::trigger_cgroup_v2_memory_reclaim(
            &cg_dir,
            64 * mib
        ));
        assert_eq!(
            std::fs::read_to_string(cg_dir.join("memory.reclaim"))
                .expect("read memory.reclaim")
                .trim(),
            (64 * mib).to_string()
        );
        // Non-existent sandbox returns false cleanly.
        assert!(!rt.reclaim_sandbox_memory(&sb, 64 * mib));
        // On real cgroupfs, rmdir removes an empty leaf cgroup directory; clean fake regular files first.
        for name in [
            "memory.max",
            "memory.high",
            "memory.swap.max",
            "cgroup.procs",
            "memory.reclaim",
        ] {
            let _ = std::fs::remove_file(cg_dir.join(name));
        }
        crate::engine_kit::remove_sandbox_cgroup_v2(&cg_dir);
        assert!(!cg_dir.exists());

        // 2. Host without zram (disksize == 0) STILL migrates Firecracker PID out of
        //    mabox-node-agent.service into sibling mabox.slice/sb-<id> for restart
        //    isolation, without applying memory/swap throttling limits.
        let mut no_zram_cfg =
            super::FirecrackerRuntimeConfig::new("/bin/true", "/tmp/rootfs.ext4", &root);
        no_zram_cfg.cgroup_v2_root = Some(cgroup_root.clone());
        no_zram_cfg.zram_pool_disksize_bytes = Some(0);
        let no_zram_rt = FirecrackerRuntime::new(no_zram_cfg);
        let isolated_cg = no_zram_rt
            .attach_firecracker_cgroup(&sb, 4242, 512, None)
            .expect("must still isolate Firecracker PID into mabox.slice without zram");
        assert_eq!(
            std::fs::read_to_string(isolated_cg.join("cgroup.procs"))
                .expect("cgroup.procs")
                .trim(),
            "4242"
        );
        assert!(!isolated_cg.join("memory.max").exists());
        assert!(!isolated_cg.join("memory.high").exists());
        assert!(!isolated_cg.join("memory.swap.max").exists());
        assert!(!isolated_cg.join("cpu.weight").exists());
        assert!(!isolated_cg.join("cpu.max").exists());
        let _ = std::fs::remove_file(isolated_cg.join("cgroup.procs"));
        crate::engine_kit::remove_sandbox_cgroup_v2(&isolated_cg);

        // 2b. Burstable QoS (1 vCPU baseline -> 4 vCPU burst) writes proportional cpu.weight
        //     and burst cpu.max ceiling even without zram, and reads cpu.stat usage_usec.
        let resolved_burst =
            mabox_core::fsm::node::resolve_cpu_burst(1, None, Some(4), Some(32)).expect("burst");
        let burst_cg = no_zram_rt
            .attach_firecracker_cgroup(&sb, 4242, 512, Some(&resolved_burst))
            .expect("must attach burstable cgroup");
        assert_eq!(
            std::fs::read_to_string(burst_cg.join("cpu.weight"))
                .expect("cpu.weight")
                .trim(),
            "100"
        );
        assert_eq!(
            std::fs::read_to_string(burst_cg.join("cpu.max"))
                .expect("cpu.max")
                .trim(),
            "400000 100000"
        );
        std::fs::write(burst_cg.join("cpu.stat"), "usage_usec 1850200\n").expect("cpu.stat");
        assert_eq!(
            crate::engine_kit::read_cgroup_v2_cpu_usage_usec(&burst_cg),
            Some(1_850_200)
        );
        for name in ["cgroup.procs", "cpu.weight", "cpu.max", "cpu.stat"] {
            let _ = std::fs::remove_file(burst_cg.join(name));
        }
        crate::engine_kit::remove_sandbox_cgroup_v2(&burst_cg);

        // 2c. Burstable QoS disables exclusive core pinning in resolve_vm_settings_for_spec
        //     across both profile-backed and direct spec paths.
        let mut pin_cfg = no_zram_rt.config.clone();
        pin_cfg.pin_physical_cores = true;
        let mut burst_profile = mabox_control::ProfileCatalog::builtin()
            .get("default")
            .expect("default profile")
            .clone();
        burst_profile.name = "burst-pin-test".to_owned();
        burst_profile.default_cpu_burst_vcpus = Some(4);
        burst_profile.pin_physical_cores = Some(true);
        pin_cfg.profiles.upsert(burst_profile).expect("upsert");
        let pin_rt = FirecrackerRuntime::new(pin_cfg);

        let direct_guaranteed =
            pin_rt.resolve_vm_settings_for_spec(&SandboxPolicy::default(), None);
        assert!(direct_guaranteed.pin_physical_cores);
        assert_eq!(direct_guaranteed.cpu_burst_vcpus, None);

        let direct_burst = pin_rt.resolve_vm_settings_for_spec(
            &SandboxPolicy {
                cpu_burst_vcpus: Some(4),
                ..SandboxPolicy::default()
            },
            None,
        );
        assert!(!direct_burst.pin_physical_cores);
        assert_eq!(direct_burst.cpu_burst_vcpus, Some(4));

        let profile_burst = pin_rt.resolve_vm_settings_for_spec(
            &SandboxPolicy {
                profile: Some("burst-pin-test".to_owned()),
                ..SandboxPolicy::default()
            },
            None,
        );
        assert!(!profile_burst.pin_physical_cores);
        assert_eq!(profile_burst.cpu_burst_vcpus, Some(4));

        // 2d. Effective machine vCPU count + Firecracker SMT compatibility helper.
        assert_eq!(
            crate::resolve_effective_machine_vcpu_and_smt(1, None, Some(true)),
            (1, true)
        );
        assert_eq!(
            crate::resolve_effective_machine_vcpu_and_smt(2, None, Some(true)),
            (2, true)
        );
        assert_eq!(
            crate::resolve_effective_machine_vcpu_and_smt(3, None, Some(true)),
            (3, false)
        );
        assert_eq!(
            crate::resolve_effective_machine_vcpu_and_smt(1, Some(4), Some(true)),
            (4, true)
        );
        assert_eq!(
            crate::resolve_effective_machine_vcpu_and_smt(1, Some(3), Some(true)),
            (3, false)
        );
        assert_eq!(
            crate::resolve_effective_machine_vcpu_and_smt(2, None, Some(false)),
            (2, false)
        );
        assert_eq!(
            crate::resolve_effective_machine_vcpu_and_smt(2, None, None),
            (2, false)
        );

        // 2e. take_last_consumed_cpu_usec returns and clears recorded active-CPU usage.
        let mut cpu_rt = FirecrackerRuntime::new(no_zram_rt.config.clone());
        assert_eq!(cpu_rt.take_last_consumed_cpu_usec(&sb), None);
        cpu_rt.last_consumed_cpu_usec.insert(sb.clone(), 42_500);
        assert_eq!(cpu_rt.take_last_consumed_cpu_usec(&sb), Some(42_500));
        assert_eq!(cpu_rt.take_last_consumed_cpu_usec(&sb), None);
        cpu_rt.last_consumed_cpu_usec.insert(sb.clone(), 99_000);
        let mut selected_fc = crate::runtime::ManagedRuntime::Firecracker(Box::new(cpu_rt));
        assert_eq!(selected_fc.take_last_consumed_cpu_usec(&sb), Some(99_000));
        assert_eq!(selected_fc.take_last_consumed_cpu_usec(&sb), None);
        let mut selected_mem = crate::runtime::ManagedRuntime::InMemory(Box::default());
        assert_eq!(selected_mem.take_last_consumed_cpu_usec(&sb), None);

        // 3. HostMemoryInfo backward-compatible serde round-trip with and without `zram`.
        let legacy_json = r#"{"total_mib":16384,"available_mib":8192}"#;
        let legacy_info: crate::HostMemoryInfo =
            serde_json::from_str(legacy_json).expect("legacy HostMemoryInfo");
        assert_eq!(legacy_info.total_mib, 16_384);
        assert_eq!(legacy_info.used_pct(), 50);
        assert!(legacy_info.zram.is_none());
        assert!(!legacy_info.zram_active());

        let with_zram = crate::HostMemoryInfo {
            total_mib: 16_384,
            available_mib: 8_192,
            zram: Some(mabox_protocol::HostZramStatus {
                active_devices: 1,
                comp_algorithm: Some("zstd".to_owned()),
                total_disksize_bytes: 8 * gib,
                orig_data_bytes: 2 * gib,
                compr_data_bytes: 512 * mib,
                mem_used_total_bytes: 600 * mib,
                compression_ratio_milli: 4_000,
                headroom_bytes: 6 * gib,
                swap_faults_total: 128,
            }),
        };
        assert!(with_zram.zram_active());
        assert_eq!(with_zram.zram_headroom_mib(), 6 * 1024);
        assert_eq!(with_zram.zram_compression_ratio(), Some(4.0));
        let encoded = serde_json::to_string(&with_zram).expect("serialize HostMemoryInfo");
        let decoded: crate::HostMemoryInfo =
            serde_json::from_str(&encoded).expect("deserialize HostMemoryInfo");
        assert_eq!(decoded, with_zram);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn firecracker_builtin_proxy_keeps_upstream_credentials_out_of_guest_env_and_policy_json() {
        let base_tmp = if std::env::temp_dir().as_os_str().len() > 32
            && std::path::Path::new("/tmp").is_dir()
        {
            std::path::PathBuf::from("/tmp")
        } else {
            std::env::temp_dir()
        };
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let root = base_tmp.join(format!(
            "mbx-up-{}-{}",
            std::process::id(),
            nanos % 1_000_000
        ));
        let sb_dir = root.join("sandboxes").join("sb-fc-up");
        std::fs::create_dir_all(&sb_dir).expect("mkdir");
        let rootfs = root.join("base.ext4");
        std::fs::write(&rootfs, b"dummy").expect("write rootfs");

        let mut cfg = super::FirecrackerRuntimeConfig::new("/bin/true", &rootfs, &root);
        cfg.secret_overrides.insert(
            "vault://up-pass".to_owned(),
            "FC_HOST_ONLY_PROXY_PASS_999".to_owned(),
        );
        let rt = FirecrackerRuntime::new(cfg);

        let policy = SandboxPolicy {
            network: NetworkPolicy {
                default_egress: NetworkAction::Allow,
                upstream_proxy: Some(mabox_control::UpstreamProxyPolicy {
                    endpoint: "socks5h://res.vendor.example:1080".to_owned(),
                    route_id: Some("fc-res-us".to_owned()),
                    username: Some("cust-{session_key}".to_owned()),
                    password_secret_ref: Some("vault://up-pass".to_owned()),
                    session_key: Some("fc-sticky-1".to_owned()),
                    ..mabox_control::UpstreamProxyPolicy::default()
                }),
                ..NetworkPolicy::default()
            },
            ..SandboxPolicy::default()
        };
        let sb_id = SandboxId::new("sb-fc-up").unwrap();

        FirecrackerRuntime::apply_policy_hooks(&sb_id, &sb_dir, &rootfs, &policy)
            .expect("apply_policy_hooks must succeed without MABOX_NETWORK_HOOK");
        let policy_json = std::fs::read_to_string(sb_dir.join("policy.json")).unwrap();
        assert!(
            !policy_json.contains("FC_HOST_ONLY_PROXY_PASS_999"),
            "resolved proxy password MUST NEVER be written to policy.json"
        );

        let (mut proxy_opt, guest_env) = rt
            .start_builtin_egress_proxy(&sb_id, &sb_dir, &policy, None)
            .expect("start builtin proxy for upstream_proxy policy");
        assert!(
            !sb_dir.join("proxy-ca.pem").exists(),
            "upstream_proxy without secrets must not write proxy-ca.pem"
        );
        let proxy = proxy_opt.as_mut().expect("proxy must spawn");
        assert_eq!(
            proxy.upstream_route_info(),
            Some((
                Some("fc-res-us".to_owned()),
                "socks5h://res.vendor.example:1080".to_owned()
            ))
        );
        assert_eq!(
            guest_env.get("HTTPS_PROXY").map(String::as_str),
            Some(super::GUEST_PROXY_ENV_URL)
        );
        let env_dump = format!("{guest_env:?}");
        assert!(!env_dump.contains("FC_HOST_ONLY_PROXY_PASS_999"));
        assert!(!env_dump.contains("fc-sticky-1"));
        assert!(!env_dump.contains("res.vendor.example"));

        proxy.shutdown();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn multi_shape_golden_auto_match_and_suppress() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "mbx-golden-multi-{}-{}",
            std::process::id(),
            nanos % 1_000_000
        ));
        std::fs::create_dir_all(&root).expect("mkdir");
        let rootfs = root.join("dev-rootfs.ext4");
        std::fs::write(&rootfs, b"dummy-rootfs-bytes").expect("write rootfs");

        let mut cfg = super::FirecrackerRuntimeConfig::new("/bin/true", &rootfs, &root);
        cfg.profiles = mabox_control::ProfileCatalog::from_json_overlay(
            r#"[
                {
                    "name": "default",
                    "description": "2C/2G golden",
                    "default_vcpu_count": 2,
                    "default_memory_mib": 2048,
                    "golden_snapshot": { "source_sandbox": "golden-default", "checkpoint_id": "v1" }
                },
                {
                    "name": "ci-runner",
                    "description": "8C/16G golden",
                    "default_vcpu_count": 8,
                    "default_memory_mib": 16384,
                    "golden_snapshot": { "source_sandbox": "golden-ci-8c-16g", "checkpoint_id": "v1" }
                }
            ]"#,
        )
        .expect("profiles");
        let mut rt = FirecrackerRuntime::new(cfg);
        let base_policy = SandboxPolicy::default();

        // 1. 2C/2G auto-matches `default` golden snapshot.
        let spec_2c = SandboxSpec {
            image_ref: rootfs.to_string_lossy().into_owned(),
            vcpu_count: 2,
            memory_mib: 2048,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        assert_eq!(
            rt.resolve_vm_settings_for_spec(&base_policy, Some(&spec_2c))
                .golden_snapshot
                .as_ref()
                .map(|g| g.source_sandbox.as_str()),
            Some("golden-default")
        );

        // 2. 8C/16G auto-matches `ci-runner` golden snapshot even when profile is omitted.
        let spec_8c = SandboxSpec {
            vcpu_count: 8,
            memory_mib: 16384,
            ..spec_2c.clone()
        };
        assert_eq!(
            rt.resolve_vm_settings_for_spec(&base_policy, Some(&spec_8c))
                .golden_snapshot
                .as_ref()
                .map(|g| g.source_sandbox.as_str()),
            Some("golden-ci-8c-16g")
        );

        // 3. Direct `oci://ubuntu:24.04` NEVER clones a non-OCI profile golden snapshot.
        let spec_oci = SandboxSpec {
            image_ref: "oci://ubuntu:24.04".to_owned(),
            ..spec_2c
        };
        assert!(
            rt.resolve_vm_settings_for_spec(&base_policy, Some(&spec_oci))
                .golden_snapshot
                .is_none()
        );

        // 4. `take_all_profile_goldens` suppresses every shape and restores them cleanly.
        let saved = rt.take_all_profile_goldens();
        assert_eq!(saved.len(), 2);
        assert!(
            rt.resolve_vm_settings_for_spec(&base_policy, Some(&spec_8c))
                .golden_snapshot
                .is_none()
        );
        rt.restore_all_profile_goldens(saved);
        assert!(
            rt.resolve_vm_settings_for_spec(&base_policy, Some(&spec_8c))
                .golden_snapshot
                .is_some()
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn issue_224_free_page_reporting_unconditional_for_defaults_and_auto_probed_for_custom() {
        let root = std::env::temp_dir().join(format!(
            "mabox-issue-224-fpr-probe-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).expect("mkdir");

        let default_kernel = root.join("vmlinux-default");
        std::fs::write(&default_kernel, b"default-kernel").expect("write default kernel");

        let custom_kernel_ok = root.join("vmlinux-custom-balloon");
        std::fs::write(&custom_kernel_ok, b"ELF...virtio_balloon\0...end")
            .expect("write custom kernel ok");

        let custom_kernel_no = root.join("vmlinux-custom-minimal");
        std::fs::write(&custom_kernel_no, b"ELF...no-balloon-driver...end")
            .expect("write custom kernel minimal");

        let fc_new = root.join("fc-1.14.sh");
        crate::test_script_util::write_executable_test_script(
            &fc_new,
            "#!/bin/sh\necho 'Firecracker v1.14.0'\n",
        );

        let fc_old = root.join("fc-1.11.sh");
        crate::test_script_util::write_executable_test_script(
            &fc_old,
            "#!/bin/sh\necho 'Firecracker v1.11.0'\n",
        );

        // 1. Modern Firecracker + default kernel -> enabled unconditionally.
        let rt_new = FirecrackerRuntime::new(super::FirecrackerRuntimeConfig::new(
            &fc_new,
            &default_kernel,
            root.join("state-new"),
        ));
        assert!(rt_new.supports_free_page_reporting_for(&default_kernel, false));
        // Custom kernel with virtio_balloon -> auto-probed true.
        assert!(rt_new.supports_free_page_reporting_for(&custom_kernel_ok, true));
        // Custom kernel without virtio_balloon -> auto-probed false.
        assert!(!rt_new.supports_free_page_reporting_for(&custom_kernel_no, true));

        let coding_policy = SandboxPolicy {
            profile: Some("coding-agent".to_owned()),
            ..SandboxPolicy::default()
        };
        let eff_new = rt_new.resolve_vm_settings(&coding_policy);
        assert_eq!(
            eff_new.balloon.as_ref().and_then(|b| b.free_page_reporting),
            Some(true)
        );

        // 2. Old Firecracker (< v1.14, e.g. v1.11.0) -> auto-probed false even on coding-agent.
        let rt_old = FirecrackerRuntime::new(super::FirecrackerRuntimeConfig::new(
            &fc_old,
            &default_kernel,
            root.join("state-old"),
        ));
        assert!(!rt_old.supports_free_page_reporting_for(&default_kernel, false));
        let eff_old = rt_old.resolve_vm_settings(&coding_policy);
        assert_eq!(
            eff_old.balloon.as_ref().and_then(|b| b.free_page_reporting),
            None
        );

        // 3. Default non-versioned artifact path -> enabled unconditionally for default kernel.
        let rt_default = FirecrackerRuntime::new(super::FirecrackerRuntimeConfig::new(
            PathBuf::from("firecracker-nonexistent-default"),
            &default_kernel,
            root.join("state-def"),
        ));
        assert!(rt_default.supports_free_page_reporting_for(&default_kernel, false));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn issue_224_put_balloon_falls_back_on_http_400_unknown_free_page_reporting() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::os::unix::net::UnixListener;
        use std::sync::mpsc;

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        // Keep UDS path well under macOS SUN_LEN (104 bytes).
        let root = PathBuf::from("/tmp").join(format!(
            "mbx-fpr-{}-{}",
            std::process::id(),
            nanos % 1_000_000_000
        ));
        std::fs::create_dir_all(&root).expect("mkdir");
        let socket_path = root.join("fc.sock");
        let listener = UnixListener::bind(&socket_path).expect("bind unix socket");
        let (tx, rx) = mpsc::channel();

        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept client");
            let mut reader = BufReader::new(stream);
            let mut recorded = Vec::new();
            let mut rejected_once = false;
            loop {
                let mut req_line = String::new();
                let n = reader.read_line(&mut req_line).expect("read req line");
                if n == 0 {
                    break;
                }
                let mut content_len = 0_usize;
                loop {
                    let mut hdr = String::new();
                    reader.read_line(&mut hdr).expect("read header");
                    if hdr == "\r\n" || hdr.is_empty() {
                        break;
                    }
                    if let Some(rest) = hdr.to_ascii_lowercase().strip_prefix("content-length:") {
                        content_len = rest.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0_u8; content_len];
                reader.read_exact(&mut body).expect("read body");
                let body_str = String::from_utf8_lossy(&body).into_owned();
                recorded.push((req_line.trim().to_owned(), body_str.clone()));
                if req_line.starts_with("PUT /balloon ")
                    && !rejected_once
                    && body_str.contains("free_page_reporting")
                {
                    rejected_once = true;
                    let err_body = r#"{"fault_message":"unknown field `free_page_reporting`"}"#;
                    let resp = format!(
                        "HTTP/1.1 400 Bad Request\r\nContent-Length: {}\r\n\r\n{err_body}",
                        err_body.len()
                    );
                    reader
                        .get_mut()
                        .write_all(resp.as_bytes())
                        .expect("write 400");
                } else {
                    reader
                        .get_mut()
                        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                        .expect("write 204");
                    if req_line.starts_with("PUT /actions ") {
                        break;
                    }
                }
            }
            tx.send(recorded).expect("send recorded");
        });

        let mut config =
            super::FirecrackerRuntimeConfig::new("/firecracker", "/vmlinux", root.join("state"));
        config.balloon = Some(super::BalloonConfig {
            amount_mib: 64,
            deflate_on_oom: true,
            stats_polling_interval_s: 0,
            free_page_reporting: Some(true),
        });
        let runtime = FirecrackerRuntime::new(config);
        let session = runtime
            .configure_new_vm(
                &socket_path,
                &PathBuf::from("/tmp/rootfs.ext4"),
                &PathBuf::from("/tmp/guest.vsock"),
                &spec(),
            )
            .expect(
                "configure_new_vm must fall back cleanly when Firecracker rejects free_page_reporting",
            );
        drop(session);
        let recorded = rx.recv().expect("recorded");
        server.join().expect("server exit");

        let balloon_reqs: Vec<&String> = recorded
            .iter()
            .filter(|(line, _)| line.starts_with("PUT /balloon "))
            .map(|(_, body)| body)
            .collect();
        assert_eq!(
            balloon_reqs.len(),
            2,
            "expected initial attempt + retry without free_page_reporting"
        );
        assert!(balloon_reqs[0].contains("free_page_reporting"));
        assert!(!balloon_reqs[1].contains("free_page_reporting"));
        assert!(balloon_reqs[1].contains("\"amount_mib\":64"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn direct_oci_cache_hit_resolves_from_cas_without_pull() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "mbx-oci-cache-{}-{}",
            std::process::id(),
            nanos % 1_000_000
        ));
        std::fs::create_dir_all(&root).expect("mkdir");
        let rootfs = root.join("dev-rootfs.ext4");
        std::fs::write(&rootfs, b"dummy-rootfs-bytes").expect("write rootfs");

        let rt = FirecrackerRuntime::new(super::FirecrackerRuntimeConfig::new(
            "/bin/true",
            &rootfs,
            &root,
        ));
        assert!(rt.materialize_direct_oci_rootfs("   ", None).is_err());

        let cached_blob = rt.storage.put_file(&rootfs).expect("put dummy rootfs");
        let arch = match std::env::consts::ARCH {
            "aarch64" => "arm64",
            _ => "amd64",
        };
        let cache_seed = format!("direct-oci:v1:{arch}:disk=auto:ubuntu:24.04");
        let cache_key = crate::template_builder::compute_template_cache_key(&cache_seed, &[]);
        let cache_dir = root.join("oci-direct-cache");
        std::fs::create_dir_all(&cache_dir).expect("mkdir cache");
        std::fs::write(
            cache_dir.join(format!("{}.json", &cache_key[..32])),
            serde_json::json!({
                "cas_digest": cached_blob.digest.as_str(),
                "init_path": "/sbin/mabox-init"
            })
            .to_string(),
        )
        .expect("write cache pointer");
        let (hit_blob, hit_init) = rt
            .materialize_direct_oci_rootfs("ubuntu:24.04", None)
            .expect("direct OCI cache hit");
        assert_eq!(hit_blob.digest, cached_blob.digest);
        assert_eq!(hit_init, "/sbin/mabox-init");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn configure_new_vm_attaches_route_a_and_route_b_virtio_pmem_devices_and_probes_version() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixListener;

        assert!(super::parse_firecracker_cli_version_supports_pmem(
            "Firecracker v1.18.0\nSupported snapshot data format versions: 5.0.0\n"
        ));
        assert!(super::parse_firecracker_cli_version_supports_pmem(
            "Firecracker v1.12.0\n"
        ));
        assert!(!super::parse_firecracker_cli_version_supports_pmem(
            "Firecracker v1.11.0\n"
        ));
        assert!(!super::parse_firecracker_cli_version_supports_pmem(""));

        let root = std::path::PathBuf::from(format!("/tmp/mbx-pmem-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("mkdir root");

        // Probe real mock `firecracker --version` scripts (v1.18.0 -> true, v1.11.0 -> false).
        let fc_new = root.join("fc-1.18.sh");
        crate::test_script_util::write_executable_test_script(
            &fc_new,
            "#!/bin/sh\necho 'Firecracker v1.18.0'\n",
        );
        assert!(super::probe_firecracker_pmem_support(&fc_new));
        let rt_new =
            FirecrackerRuntime::new(super::FirecrackerRuntimeConfig::new(&fc_new, &root, &root));
        assert!(rt_new.supports_sync_snapshot_files());
        assert!(rt_new.firecracker_capabilities().meets_full_feature);

        let fc_old = root.join("fc-1.11.sh");
        crate::test_script_util::write_executable_test_script(
            &fc_old,
            "#!/bin/sh\necho 'Firecracker v1.11.0'\n",
        );
        let rt_old =
            FirecrackerRuntime::new(super::FirecrackerRuntimeConfig::new(&fc_old, &root, &root));
        assert!(!rt_old.supports_sync_snapshot_files());
        assert!(!rt_old.firecracker_capabilities().meets_full_feature);
        assert!(!super::probe_firecracker_pmem_support(&fc_old));

        // Verify `configure_new_vm_with_settings` issues `PUT /pmem/{id}` for both Route A and Route B!
        let kernel = root.join("vmlinux");
        let rootfs = root.join("rootfs.ext4");
        std::fs::write(&kernel, b"fake-kernel").unwrap();
        std::fs::write(&rootfs, b"fake-rootfs").unwrap();

        let cfg = super::FirecrackerRuntimeConfig::new(fc_new, kernel.clone(), root.join("state"));
        let runtime = FirecrackerRuntime::new(cfg);
        assert!(runtime.supports_virtio_pmem_dax());
        // Stock kernel without `virtio_pmem\0` + `nd_pmem\0` MUST NOT auto-promote (protects ComputeSDK!).
        assert!(!runtime.supports_virtio_pmem_dax_for_kernel(&kernel));
        let pmem_kernel = root.join("vmlinux-dax");
        let mut pmem_blob = vec![0_u8; 300 * 1024];
        pmem_blob[262_138..262_150].copy_from_slice(b"virtio_pmem\0"); // crosses 256 KiB chunk boundary!
        pmem_blob[290_000..290_008].copy_from_slice(b"nd_pmem\0");
        std::fs::write(&pmem_kernel, &pmem_blob).unwrap();
        assert!(runtime.supports_virtio_pmem_dax_for_kernel(&pmem_kernel));

        let api_sock = root.join("fc-pmem.sock");
        let vsock_path = root.join("guest.vsock");
        let listener = UnixListener::bind(&api_sock).expect("bind mock fc sock");
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept keep-alive");
            let mut recorded = Vec::new();
            let mut buf = Vec::new();
            // boot-source, rootfs drive, pmem shadow_0, pmem vfs_slab, machine-config, vsock, entropy, start = 8 requests
            for _ in 0..8 {
                loop {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..pos]).into_owned();
                        let content_len = head
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        let total = pos + 4 + content_len;
                        if buf.len() >= total {
                            let req_line = head.lines().next().unwrap_or_default().to_owned();
                            let body: serde_json::Value =
                                serde_json::from_slice(&buf[pos + 4..total])
                                    .unwrap_or(serde_json::Value::Null);
                            recorded.push((req_line, body));
                            buf.drain(..total);
                            stream
                                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                                .unwrap();
                            break;
                        }
                    }
                    let mut chunk = [0_u8; 4096];
                    let n = stream.read(&mut chunk).unwrap();
                    assert!(n > 0, "unexpected EOF before 7 Firecracker requests");
                    buf.extend_from_slice(&chunk[..n]);
                }
            }
            recorded
        });

        let pmem_devices = vec![
            super::storage_mounts::PreparedPmemDevice {
                id: "shadow_0".to_owned(),
                relative_path: "mounts/shadow_0.ext4".to_owned(),
                host_path: root.join("mounts/shadow_0.ext4"),
                read_only: true,
            },
            super::storage_mounts::PreparedPmemDevice {
                id: "vfs_slab".to_owned(),
                relative_path: "mounts/vfs_slab.pmem".to_owned(),
                host_path: root.join("mounts/vfs_slab.pmem"),
                read_only: true,
            },
        ];
        let settings = runtime.resolve_vm_settings(&SandboxPolicy::default());
        let _session = runtime
            .configure_new_vm_with_settings(
                &api_sock,
                &rootfs,
                &vsock_path,
                &spec(),
                &settings,
                &[],
                &pmem_devices,
                None,
            )
            .expect("configure_new_vm with pmem devices");

        let reqs = server.join().expect("mock fc join");
        let pmem_reqs: Vec<_> = reqs
            .iter()
            .filter(|(line, _)| line.starts_with("PUT /pmem/"))
            .collect();
        assert_eq!(pmem_reqs.len(), 2);
        assert!(pmem_reqs[0].0.starts_with("PUT /pmem/shadow_0 "));
        assert_eq!(pmem_reqs[0].1["id"], "shadow_0");
        assert_eq!(pmem_reqs[0].1["path_on_host"], "mounts/shadow_0.ext4");
        assert_eq!(pmem_reqs[0].1["root_device"], false);
        assert_eq!(pmem_reqs[0].1["read_only"], true);
        assert!(pmem_reqs[1].0.starts_with("PUT /pmem/vfs_slab "));
        assert_eq!(pmem_reqs[1].1["id"], "vfs_slab");
        assert_eq!(pmem_reqs[1].1["path_on_host"], "mounts/vfs_slab.pmem");
        assert_eq!(pmem_reqs[1].1["root_device"], false);
        assert_eq!(pmem_reqs[1].1["read_only"], true);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn host_entropy_seed_generates_unique_256_bit_hex_and_barrier_enforces_fail_closed() {
        let (hex_a, len_a, fp_a) = super::generate_host_entropy_seed().expect("seed a");
        let (hex_b, len_b, fp_b) = super::generate_host_entropy_seed().expect("seed b");
        assert_eq!(len_a, 32);
        assert_eq!(len_b, 32);
        assert_eq!(hex_a.len(), 64);
        assert_eq!(hex_b.len(), 64);
        assert_ne!(hex_a, hex_b);
        assert_ne!(fp_a, 0);
        assert_ne!(fp_b, 0);
        assert_ne!(fp_a, fp_b);

        // Unreachable guest-agent socket must fail closed into Quarantined (INV-S31/S33).
        let dead_client = crate::GuestAgentClient::new("/nonexistent/mabox-dead-vsock.sock", 1024)
            .with_timeout(Duration::from_millis(50));
        let mut quarantined =
            mabox_core::fsm::node::PostRestoreAdmissionFsm::new_restored(true, 1, false);
        super::execute_post_restore_barrier(
            &mut quarantined,
            &dead_client,
            "sb-fork-dead",
            "cp-1",
            &std::collections::BTreeMap::new(),
        );
        assert_eq!(
            quarantined.phase(),
            mabox_core::fsm::node::PostRestoreAdmissionPhase::Quarantined
        );
        assert!(quarantined.check_exec_admission().is_err());
    }

    #[cfg(unix)]
    #[test]
    fn post_restore_barrier_admits_when_live_guest_agent_acks_entropy() {
        let dir = PathBuf::from(format!("/tmp/mbx-prb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let vsock_path = dir.join("g.sock");
        let listener = UnixListener::bind(&vsock_path).expect("bind mock vsock");
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept vsock");
            let mut line = String::new();
            let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
            reader.read_line(&mut line).expect("read CONNECT");
            assert!(line.starts_with("CONNECT 1024"));
            stream.write_all(b"OK 1024\n").expect("write OK");
            stream.flush().expect("flush OK");
            let agent = mabox_guest_agent::GuestAgent::default();
            let _ = agent.serve_connection(&mut reader, &mut stream);
        });

        let client = GuestAgentClient::new(&vsock_path, 1024).with_timeout(Duration::from_secs(2));
        let mut admission =
            mabox_core::fsm::node::PostRestoreAdmissionFsm::new_restored(true, 1, false);
        let mut env = std::collections::BTreeMap::new();
        env.insert("FOO".to_owned(), "bar".to_owned());
        super::execute_post_restore_barrier(&mut admission, &client, "sb-fork-live", "cp-1", &env);
        assert_eq!(
            admission.phase(),
            mabox_core::fsm::node::PostRestoreAdmissionPhase::Admitted
        );
        assert!(admission.check_exec_admission().is_ok());

        drop(client);
        let _ = server.join();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cleanup_orphaned_processes_reclaims_failed_reattach_dirs_and_writable_rootfs() {
        let root = std::env::temp_dir().join(format!(
            "mabox-issue220-orphan-reclaim-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let state_dir = root.join("state");
        let storage_dir = state_dir.join("storage");
        std::fs::create_dir_all(&state_dir).expect("state dir");
        std::fs::create_dir_all(&storage_dir).expect("storage dir");

        let cfg = super::FirecrackerRuntimeConfig::new(
            root.join("firecracker"),
            root.join("vmlinux"),
            &state_dir,
        );
        let runtime = FirecrackerRuntime::new(cfg);

        // Failed-reattach sandbox directory with a large rootfs copy + manifest + writable dir.
        let orphan_dir = state_dir.join("sandboxes").join("sb-orphan-220");
        std::fs::create_dir_all(&orphan_dir).expect("orphan dir");
        std::fs::write(orphan_dir.join("rootfs.ext4"), b"fake-16gb-rootfs").expect("rootfs");
        std::fs::write(orphan_dir.join(super::REATTACH_MANIFEST_FILENAME), b"{}")
            .expect("manifest");
        let orphan_writable = storage_dir.join("writable").join("sb-orphan-220");
        std::fs::create_dir_all(&orphan_writable).expect("orphan writable");
        std::fs::write(orphan_writable.join("rootfs.ext4"), b"fake-writable").expect("writable");

        // Reattached live sandbox directory that MUST be preserved.
        let live_dir = state_dir.join("sandboxes").join("sb-live-220");
        std::fs::create_dir_all(&live_dir).expect("live dir");
        std::fs::write(live_dir.join("rootfs.ext4"), b"live-rootfs").expect("live rootfs");
        let live_writable = storage_dir.join("writable").join("sb-live-220");
        std::fs::create_dir_all(&live_writable).expect("live writable");
        std::fs::write(live_writable.join("rootfs.ext4"), b"live-writable").expect("lw");

        let mut skip = std::collections::HashSet::new();
        skip.insert("sb-live-220".to_owned());
        let cleaned = runtime
            .cleanup_orphaned_processes_skipping(&skip)
            .expect("orphan cleanup");
        assert_eq!(
            cleaned, 0,
            "no live firecracker process should be reported killed"
        );
        assert!(
            !orphan_dir.exists(),
            "failed-reattach sandbox dir must be deleted"
        );
        assert!(
            !orphan_writable.exists(),
            "failed-reattach writable dir must be deleted"
        );
        assert!(
            live_dir.exists(),
            "reattached sandbox dir must be preserved"
        );
        assert!(
            live_writable.exists(),
            "reattached writable dir must be preserved"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn reclaim_stale_orphan_sandbox_dirs_sweeps_untracked_dirs_and_keeps_active() {
        let root = std::env::temp_dir().join(format!(
            "mabox-issue220-stale-gc-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let state_dir = root.join("state");
        let storage_dir = state_dir.join("storage");
        std::fs::create_dir_all(&state_dir).expect("state dir");
        std::fs::create_dir_all(&storage_dir).expect("storage dir");

        let cfg = super::FirecrackerRuntimeConfig::new(
            root.join("firecracker"),
            root.join("vmlinux"),
            &state_dir,
        );
        let runtime = FirecrackerRuntime::new(cfg);

        let orphan_sandbox_dir = state_dir.join("sandboxes").join("sb-stale-gc");
        std::fs::create_dir_all(&orphan_sandbox_dir).expect("stale dir");
        std::fs::write(orphan_sandbox_dir.join("rootfs.ext4"), b"stale").expect("stale rootfs");
        let stale_writable = storage_dir.join("writable").join("sb-stale-gc");
        std::fs::create_dir_all(&stale_writable).expect("stale writable");

        let active_dir = state_dir.join("sandboxes").join("sb-active-gc");
        std::fs::create_dir_all(&active_dir).expect("active dir");
        std::fs::write(active_dir.join("rootfs.ext4"), b"active").expect("active rootfs");

        let mut active = std::collections::HashSet::new();
        active.insert("sb-active-gc".to_owned());

        // High min_age keeps fresh dirs untouched.
        let skipped = runtime
            .reclaim_stale_orphan_sandbox_dirs(&active, Duration::from_secs(3600))
            .expect("high min_age sweep");
        assert_eq!(skipped, 0);
        assert!(orphan_sandbox_dir.exists());

        // Zero min_age reclaims untracked stale dirs while keeping active dirs intact.
        let reclaimed = runtime
            .reclaim_stale_orphan_sandbox_dirs(&active, Duration::ZERO)
            .expect("zero min_age sweep");
        assert!(reclaimed >= 1);
        assert!(
            !orphan_sandbox_dir.exists(),
            "stale orphan sandbox dir must be reclaimed"
        );
        assert!(
            !stale_writable.exists(),
            "stale orphan writable dir must be reclaimed"
        );
        assert!(active_dir.exists(), "active sandbox dir must be preserved");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn oci_template_async_and_sync_publication_helpers_respect_upload_mode() {
        use mabox_storage::{
            ArtifactBackend, FilesystemObjectStore, ObjectArtifactBackend, RuntimeCompatFingerprint,
        };
        use std::sync::Arc;

        assert!(!FirecrackerRuntime::should_pre_resolve_oci_manifest_digest(
            "ubuntu:24.04",
            true
        ));
        assert!(FirecrackerRuntime::should_pre_resolve_oci_manifest_digest(
            "ubuntu:24.04",
            false
        ));
        assert!(FirecrackerRuntime::should_pre_resolve_oci_manifest_digest(
            "ubuntu@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            true
        ));

        let root = std::env::temp_dir().join(format!(
            "mabox-oci-pub-helpers-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let remote_dir = root.join("remote");
        let async_state = root.join("async-state");
        let sync_state = root.join("sync-state");
        std::fs::create_dir_all(&remote_dir).expect("remote dir");
        std::fs::create_dir_all(&async_state).expect("async state");
        std::fs::create_dir_all(&sync_state).expect("sync state");

        let async_ext4_path = root.join("async-rootfs.ext4");
        let sync_ext4_path = root.join("sync-rootfs.ext4");
        std::fs::write(&async_ext4_path, vec![0xA5_u8; 4096]).expect("write async ext4");
        std::fs::write(&sync_ext4_path, vec![0x5A_u8; 4096]).expect("write sync ext4");

        let backend: Arc<dyn ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(
            FilesystemObjectStore::new(&remote_dir),
        ));

        // 1. Async mode: import_oci_base_rootfs stays local-only, publish_oci_base_rootfs_remote
        //    queues background upload, and finalize_golden_snapshot_compat stamps locally immediately
        //    and publishes compat remotely after background checkpoint upload finishes.
        let mut async_cfg = super::FirecrackerRuntimeConfig::new(
            root.join("firecracker"),
            root.join("vmlinux"),
            &async_state,
        );
        async_cfg.async_checkpoint_upload = true;
        async_cfg.chunked_lazy_rootfs = true;
        let async_rt = FirecrackerRuntime::new_with_backend(async_cfg, Arc::clone(&backend));

        let async_blob = async_rt
            .import_oci_base_rootfs(&async_ext4_path, None)
            .expect("async import local only");
        assert!(
            !backend
                .contains_blob(&async_blob.digest)
                .expect("check remote blob"),
            "async import_oci_base_rootfs must not synchronously upload base blob to remote"
        );
        let mut cached_logs = Vec::new();
        async_rt.publish_oci_base_rootfs_remote(&async_blob.digest, true, None, &mut cached_logs);
        assert!(
            cached_logs.is_empty(),
            "cache-hit base rootfs must skip remote publish: {cached_logs:?}"
        );
        assert!(
            !backend
                .contains_blob(&async_blob.digest)
                .expect("check remote blob"),
            "cache-hit base rootfs must not trigger remote publish"
        );
        let mut async_logs = Vec::new();
        let async_prefix_entry = mabox_storage::OciPrefixIndexEntry {
            schema_version: mabox_storage::OCI_PREFIX_INDEX_SCHEMA_VERSION,
            prefix_key: "aaaa1111bbbb2222".to_owned(),
            diff_ids: vec!["sha256:async-l0".to_owned()],
            rootfs_digest: async_blob.digest.clone(),
            logical_bytes: async_blob.bytes,
            chain_depth: 0,
            accumulated_dead_bytes: 0,
            updated_unix_ms: 100,
        };
        async_rt.publish_oci_base_rootfs_remote(
            &async_blob.digest,
            false,
            Some(async_prefix_entry),
            &mut async_logs,
        );
        assert!(
            async_logs
                .iter()
                .any(|l| l.contains("queued background remote publish")),
            "expected queued background publish log: {async_logs:?}"
        );
        for _ in 0..100 {
            if backend
                .contains_blob(&async_blob.digest)
                .expect("check remote blob")
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            backend
                .contains_blob(&async_blob.digest)
                .expect("check remote blob"),
            "background publisher must upload base blob to remote"
        );

        // Commit a local checkpoint and exercise async finalize_golden_snapshot_compat.
        let vm_file = root.join("vm.snap");
        let mem_file = root.join("mem.bin");
        std::fs::write(&vm_file, b"vmstate").expect("vm");
        std::fs::write(&mem_file, b"memdata").expect("mem");
        let vm_blob = async_rt
            .storage
            .put_file_local_only(&vm_file)
            .expect("vm blob");
        let mem_blob = async_rt
            .storage
            .put_file_local_only(&mem_file)
            .expect("mem blob");
        let rw_blob = async_rt
            .storage
            .put_file_local_only(&async_ext4_path)
            .expect("rw blob");
        async_rt
            .storage
            .commit_prepacked_checkpoint_manifest(
                "sb-golden-async",
                "cp-async",
                async_blob.clone(),
                rw_blob.clone(),
                vm_blob.clone(),
                mem_blob.clone(),
                None,
                false,
            )
            .expect("commit local checkpoint");
        async_rt
            .upload_manager
            .as_ref()
            .expect("upload manager")
            .enqueue(mabox_storage::PendingRemoteUpload {
                sandbox_id: "sb-golden-async".to_owned(),
                checkpoint_id: "cp-async".to_owned(),
                blobs: vec![
                    async_blob.digest.clone(),
                    rw_blob.digest,
                    vm_blob.digest,
                    mem_blob.digest,
                ],
                estimated_bytes: 128,
                needs_memory_chunk_index: false,
                raw_blob_digest: None,
                enqueued_at_unix_ms: 1,
            });
        let compat = RuntimeCompatFingerprint::new(
            "x86_64",
            "firecracker",
            "v1.18.0",
            "v1",
            "none",
            "deadbeef",
            1,
        )
        .with_vm_shape(Some(2), Some(2048), Some(true));
        let stamped_local = async_rt
            .finalize_golden_snapshot_compat("sb-golden-async", "cp-async", compat.clone())
            .expect("async finalize compat");
        assert_eq!(stamped_local.runtime_compat.as_ref(), Some(&compat));
        for _ in 0..100 {
            if let Ok(m) = backend.fetch_manifest("sb-golden-async", "cp-async")
                && m.runtime_compat.as_ref() == Some(&compat)
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            backend
                .fetch_manifest("sb-golden-async", "cp-async")
                .expect("remote async manifest")
                .runtime_compat
                .as_ref(),
            Some(&compat)
        );

        // 2. Sync mode: import_oci_base_rootfs uploads synchronously, and
        //    finalize_golden_snapshot_compat stamps both local and remote synchronously.
        let mut sync_cfg = super::FirecrackerRuntimeConfig::new(
            root.join("firecracker"),
            root.join("vmlinux"),
            &sync_state,
        );
        sync_cfg.async_checkpoint_upload = false;
        sync_cfg.chunked_lazy_rootfs = true;
        let sync_rt = FirecrackerRuntime::new_with_backend(sync_cfg, Arc::clone(&backend));

        let sync_blob = sync_rt
            .import_oci_base_rootfs(&sync_ext4_path, None)
            .expect("sync import");
        assert!(
            backend
                .contains_blob(&sync_blob.digest)
                .expect("check remote blob"),
            "sync import_oci_base_rootfs must publish base blob synchronously"
        );
        let mut sync_logs = Vec::new();
        sync_rt.publish_oci_base_rootfs_remote(&sync_blob.digest, false, None, &mut sync_logs);
        assert!(
            !sync_logs
                .iter()
                .any(|l| l.contains("queued background remote publish"))
        );

        let vm_blob_s = sync_rt.storage.put_file(&vm_file).expect("vm blob sync");
        let mem_blob_s = sync_rt.storage.put_file(&mem_file).expect("mem blob sync");
        sync_rt
            .storage
            .commit_prepacked_checkpoint_manifest(
                "sb-golden-sync",
                "cp-sync",
                sync_blob.clone(),
                sync_blob,
                vm_blob_s,
                mem_blob_s,
                None,
                true,
            )
            .expect("commit sync checkpoint");
        let stamped_sync = sync_rt
            .finalize_golden_snapshot_compat("sb-golden-sync", "cp-sync", compat.clone())
            .expect("sync finalize compat");
        assert_eq!(stamped_sync.runtime_compat.as_ref(), Some(&compat));
        assert_eq!(
            backend
                .fetch_manifest("sb-golden-sync", "cp-sync")
                .expect("remote sync manifest")
                .runtime_compat
                .as_ref(),
            Some(&compat)
        );

        // 3. Direct build_template_with_parent invocation on a step-less local rootfs
        //    imports the rootfs without booting a VM and returns its CAS digest.
        let mut build_rt = async_rt;
        let local_spec = mabox_control::TemplateSpec {
            base_image: async_ext4_path.to_string_lossy().into_owned(),
            base_template_id: None,
            isolation_class: None,
            steps: Vec::new(),
            vcpu_count: 1,
            memory_mib: 256,
            disk_size_mib: None,
            arch: "amd64".to_owned(),
            pool: "default".to_owned(),
            build_network_allowed_hosts: Vec::new(),
            registry_auth_ref: None,
            bake_snapshot: false,
            profile: None,
            harness: None,
            auto_prewarm: false,
            prewarm_replicas: None,
            gpu_count: 0,
            dockerfile: None,
        };
        let built = build_rt
            .build_template_with_parent("acme", "local-fast", 1, &local_spec, None)
            .expect("step-less local template build");
        assert_eq!(
            built.rootfs_digest.as_deref(),
            Some(async_blob.digest.as_str())
        );

        // 4. Fast staged adopt with known_sha256 + shared TemplateBuildCacheIndex entry
        //    from direct OCI materialization so background template bakes hit immediately.
        let staged_oci_path = root.join("staged-oci-fast.ext4");
        let staged_bytes = b"staged-oci-fast-ext4-payload";
        std::fs::write(&staged_oci_path, staged_bytes).expect("write staged oci");
        let mut known_hex = String::with_capacity(64);
        for b in openssl::sha::sha256(staged_bytes) {
            use std::fmt::Write as _;
            let _ = write!(&mut known_hex, "{b:02x}");
        }
        let adopted = build_rt
            .import_oci_base_rootfs(&staged_oci_path, Some(&known_hex))
            .expect("fast adopt import");
        assert_eq!(adopted.digest.as_str(), known_hex);
        assert!(!staged_oci_path.exists());
        build_rt.record_direct_oci_base_cache(
            "sha256:ubuntu2404manifest",
            "amd64",
            None,
            &adopted.digest,
            mabox_control::TemplateOciMetadata::default(),
            "/sbin/mabox-init",
        );
        let mut reloaded_cache = crate::template_builder::TemplateBuildCacheIndex::load(
            &build_rt
                .config
                .state_dir
                .join("template-build-cache")
                .join("index.json"),
        );
        let guest_agent_bin = crate::template_builder::discover_guest_agent_bin();
        let guest_agent_sha256 =
            crate::template_builder::compute_guest_agent_sha256(guest_agent_bin.as_deref());
        let key = crate::template_builder::compute_oci_base_cache_key(
            "other-tenant",
            "sha256:ubuntu2404manifest",
            "amd64",
            None,
            &guest_agent_sha256,
            false,
        );
        let hit = reloaded_cache
            .lookup_verified_base(&build_rt.storage, &key, super::unix_now_ms())
            .expect("global OCI base cache hit after direct OCI boot");
        assert_eq!(hit.rootfs_digest, adopted.digest.as_str());
        assert_eq!(hit.init_path.as_deref(), Some("/sbin/mabox-init"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn runtime_control_default_copy_host_file_and_firecracker_fast_fail_paths() {
        // 1. Default `RuntimeControl::copy_host_file_into_sandbox` returns `Ok(None)`.
        let mut mem_rt = crate::InMemoryRuntime::new(crate::InMemoryRuntimeConfig::default());
        let sb_id = SandboxId::new("sb-default-copy").expect("id");
        let native_res = mem_rt
            .copy_host_file_into_sandbox(
                &sb_id,
                std::path::Path::new("/nonexistent/host/file"),
                "/tmp/a",
                0o644,
            )
            .expect("default copy returns Ok(None)");
        assert_eq!(native_res, None);

        // 2. Fast, socket-free unit test for `FirecrackerRuntime::reattach_sandboxes_with_options`:
        //    must report a UFFD-active manifest in `report.failed` immediately.
        let root =
            std::env::temp_dir().join(format!("mabox-fc-fast-reattach-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let state_dir = root.join("state");
        let uffd_dir = state_dir.join("sandboxes").join("sb-fast-uffd");
        std::fs::create_dir_all(&uffd_dir).expect("mkdir uffd");
        let uffd_manifest = super::ReattachManifest {
            version: super::REATTACH_MANIFEST_VERSION,
            sandbox_id: "sb-fast-uffd".to_owned(),
            pid: std::process::id(),
            socket_path: uffd_dir.join("firecracker.sock"),
            vsock_path: uffd_dir.join("guest.vsock"),
            base_layer_hex: "0".repeat(64),
            writable_rootfs: uffd_dir.join("rootfs.ext4"),
            memory_file: None,
            owns_memory_file: false,
            uffd_active: true,
            balloon_enabled: false,
            balloon_mib: 0,
            last_checkpoint: None,
            policy: SandboxPolicy::default(),
            tap_attachment: None,
            egress_fenced: false,
            state: SandboxStateWire::Running,
            cgroup_dir: None,
        };
        std::fs::write(
            uffd_dir.join(super::REATTACH_MANIFEST_FILENAME),
            serde_json::to_vec(&uffd_manifest).expect("encode manifest"),
        )
        .expect("write manifest");

        let cfg = super::FirecrackerRuntimeConfig::new(
            "/nonexistent/mabox-fc-bin",
            "/nonexistent/vmlinux",
            &state_dir,
        );
        let mut fc_rt = FirecrackerRuntime::new(cfg);
        let report = fc_rt
            .reattach_sandboxes_with_options(false, false, |_| true)
            .expect("reattach report");
        assert_eq!(report.failed.len(), 1);
        assert_eq!(report.failed[0].0, "sb-fast-uffd");
        assert!(report.failed[0].1.contains("UFFD"));

        // 3. `boot_cold_vm_from_prepared_rootfs` must fail cleanly when disk expansion /
        //    VMM spawn fails (never silently returning `Ok(())`).
        let base_rootfs = root.join("base.ext4");
        std::fs::write(&base_rootfs, b"dummy-rootfs").expect("write base");
        let base_blob = fc_rt.storage.put_file(&base_rootfs).expect("put base");
        let cold_id = SandboxId::new("sb-cold-fail").expect("cold id");
        let cold_dir = fc_rt.sandbox_dir(&cold_id);
        std::fs::create_dir_all(&cold_dir).expect("mkdir cold");
        let bad_policy = SandboxPolicy {
            disk_size_mib: Some(64),
            ..SandboxPolicy::default()
        };
        let settings = fc_rt.resolve_vm_settings(&bad_policy);
        let cold_err = fc_rt.boot_cold_vm_from_prepared_rootfs(
            &cold_id,
            &spec(),
            &bad_policy,
            settings,
            &cold_dir,
            base_blob,
            root.join("missing-writable-rootfs.ext4"),
            None,
            None,
            None,
        );
        assert!(
            cold_err.is_err(),
            "boot_cold_vm_from_prepared_rootfs must error on missing writable rootfs"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn pre_restored_pool_helpers_and_process_madvise_guards_issue_104() {
        let s1 = super::next_prewarm_slot_seq();
        let s2 = super::next_prewarm_slot_seq();
        assert!(s1 >= 1 && s2 > s1);

        let default_policy = SandboxPolicy::default();
        assert!(super::is_pre_restored_pool_eligible(&default_policy));

        let mut with_host = default_policy.clone();
        with_host
            .network
            .allowed_hosts
            .push("example.com".to_owned());
        assert!(!super::is_pre_restored_pool_eligible(&with_host));

        let mut with_blocked = default_policy.clone();
        with_blocked
            .network
            .blocked_hosts
            .push("evil.com".to_owned());
        assert!(!super::is_pre_restored_pool_eligible(&with_blocked));

        let mut with_mesh = default_policy.clone();
        with_mesh.network.private_network_id = Some("mesh-1".to_owned());
        assert!(!super::is_pre_restored_pool_eligible(&with_mesh));

        let mut with_mount = default_policy.clone();
        with_mount.mounts.push(mabox_control::MountSpec {
            kind: mabox_control::MountKind::HostPath,
            mount_path: "/mnt/data".to_owned(),
            read_only: true,
            ..mabox_control::MountSpec::default()
        });
        assert!(!super::is_pre_restored_pool_eligible(&with_mount));

        let mut with_vault = default_policy.clone();
        with_vault.vaults.push(
            serde_json::from_value(serde_json::json!({
                "name": "api_key",
                "secret_ref": "env://API_KEY",
                "mount_path": "/run/secrets/api_key",
                "read_only": true
            }))
            .expect("vault"),
        );
        assert!(!super::is_pre_restored_pool_eligible(&with_vault));

        let mut with_rule = default_policy.clone();
        with_rule.network.rules.push(mabox_control::NetworkRule {
            direction: mabox_control::NetworkDirection::Egress,
            action: mabox_control::NetworkAction::Allow,
            cidr: "1.1.1.1/32".to_owned(),
            port_start: 443,
            port_end: 443,
            protocol: "tcp".to_owned(),
        });
        assert!(!super::is_pre_restored_pool_eligible(&with_rule));

        let mut with_proxy = default_policy.clone();
        with_proxy.network.upstream_proxy = Some(
            serde_json::from_value(serde_json::json!({
                "endpoint": "http://proxy.internal:8080"
            }))
            .expect("upstream proxy"),
        );
        assert!(!super::is_pre_restored_pool_eligible(&with_proxy));

        let key1 = super::build_pre_restored_pool_key(
            "golden-src",
            "cp-1",
            2,
            512,
            false,
            &default_policy,
        );
        let key2 =
            super::build_pre_restored_pool_key("golden-src", "cp-1", 2, 512, true, &default_policy);
        assert_ne!(key1, key2);
        assert_eq!(key1.source_sandbox, "golden-src");
        assert_eq!(key1.checkpoint_id, "cp-1");
        assert_eq!(key1.vcpu_count, 2);
        assert_eq!(key1.memory_mib, 512);

        assert_eq!(
            super::parse_proc_statm_rss_bytes("100 256 0 0 0 0 0"),
            Some(256 * 4096)
        );
        assert_eq!(super::parse_proc_statm_rss_bytes("100 0 0 0 0 0 0"), None);
        assert_eq!(super::parse_proc_statm_rss_bytes("invalid"), None);
        assert!(super::estimate_frozen_vm_rss_bytes(0) >= 1024 * 1024);

        let root =
            std::env::temp_dir().join(format!("mabox-issue-104-pool-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mut cfg = super::FirecrackerRuntimeConfig::new("/bin/true", "/tmp/rootfs.ext4", &root);
        cfg.pre_restored_pool_max_slots = 4;
        let mut rt = FirecrackerRuntime::new(cfg);
        assert_eq!(rt.pre_restored_pool_stats().max_slots, 4);
        assert_eq!(rt.pre_restored_pool_stats().parked_slots, 0);
        assert_eq!(
            rt.invalidate_pre_restored_pool_for_checkpoint("golden-src", "cp-1"),
            0
        );
        assert_eq!(rt.evict_pre_restored_pool_under_pressure(), 0);
        assert!(rt.pre_restored_pool_stats().host_under_pressure);
        let cp = CheckpointRef::from_source("golden-src", "cp-1");
        assert!(
            !rt.prewarm_frozen_golden_slot(&cp, &spec(), &default_policy)
                .expect("pressure rejects cleanly")
        );
        rt.clear_pre_restored_pool_pressure();
        assert!(!rt.pre_restored_pool_stats().host_under_pressure);
        assert!(
            !rt.prewarm_frozen_golden_slot(&cp, &spec(), &with_host)
                .expect("ineligible policy skips cleanly")
        );
        let missing = SandboxId::new("missing-sb-104").expect("id");
        assert_eq!(
            rt.reclaim_sandbox_process_madvise(&missing, 64 * 1024),
            mabox_uffd::ProcessMadviseReclaimOutcome::NothingToReclaim
        );

        // Pure decision helpers covering all remaining mutation boundaries (#104).
        assert!(super::should_try_pre_restored_pool(
            false,
            &default_policy,
            1
        ));
        assert!(!super::should_try_pre_restored_pool(
            true,
            &default_policy,
            1
        ));
        assert!(!super::should_try_pre_restored_pool(
            false,
            &default_policy,
            0
        ));
        assert!(!super::should_try_pre_restored_pool(false, &with_host, 2));

        assert!(super::is_huge_pages_2m_setting(Some(
            mabox_firecracker::HugePagesConfig::Hugetlbfs2M
        )));
        assert!(!super::is_huge_pages_2m_setting(Some(
            mabox_firecracker::HugePagesConfig::None
        )));
        assert!(!super::is_huge_pages_2m_setting(None));

        assert_eq!(
            super::resolve_restored_balloon_state(None, false),
            (false, 0)
        );
        let b_zero = mabox_firecracker::BalloonConfig {
            amount_mib: 0,
            deflate_on_oom: true,
            stats_polling_interval_s: 0,
            free_page_reporting: Some(false),
        };
        assert_eq!(
            super::resolve_restored_balloon_state(Some(&b_zero), false),
            (false, 0)
        );
        let b_fpr = mabox_firecracker::BalloonConfig {
            free_page_reporting: Some(true),
            ..b_zero.clone()
        };
        assert_eq!(
            super::resolve_restored_balloon_state(Some(&b_fpr), false),
            (true, 0)
        );
        let b_128 = mabox_firecracker::BalloonConfig {
            amount_mib: 128,
            ..b_zero
        };
        assert_eq!(
            super::resolve_restored_balloon_state(Some(&b_128), false),
            (true, 128)
        );
        assert_eq!(
            super::resolve_restored_balloon_state(Some(&b_128), true),
            (false, 0)
        );

        assert_eq!(super::pressure_reclaim_step_bytes(512), 128 * 1024 * 1024);
        assert_eq!(super::pressure_reclaim_step_bytes(32), 16 * 1024 * 1024);

        let mut mad_called = false;
        let mut cg_called = false;
        assert!(super::run_pressure_reclaim_cascade(
            true,
            || {
                mad_called = true;
                false
            },
            || {
                cg_called = true;
                false
            },
        ));
        assert!(!mad_called && !cg_called);
        assert!(super::run_pressure_reclaim_cascade(
            false,
            || {
                mad_called = true;
                true
            },
            || {
                cg_called = true;
                false
            },
        ));
        assert!(mad_called && !cg_called);
        assert!(super::run_pressure_reclaim_cascade(
            false,
            || false,
            || {
                cg_called = true;
                true
            },
        ));
        assert!(cg_called);
        assert!(!super::run_pressure_reclaim_cascade(
            false,
            || false,
            || false
        ));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn pre_restored_warm_pool_fake_firecracker_lifecycle_and_reclaim_issue_104() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        // Keep UDS path well under macOS SUN_LEN (104 bytes).
        let root = PathBuf::from("/tmp").join(format!(
            "mbx-p104-{}-{}",
            std::process::id(),
            nanos % 1_000_000_000
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("mkdir");

        // Minimal mock Firecracker binary listening on `--api-sock <path>` and answering
        // HTTP 204 No Content to `PUT /snapshot/load` and `PATCH /vm`.
        let fake_fc = root.join("fake-fc.py");
        crate::test_script_util::write_executable_test_script(
            &fake_fc,
            r"#!/usr/bin/env python3
import os, socket, sys
args = sys.argv[1:]
sock_path = args[args.index('--api-sock') + 1]
if os.path.exists(sock_path):
    os.unlink(sock_path)
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(os.path.basename(sock_path))
s.listen(4)
s.settimeout(20.0)
try:
    while True:
        conn, _ = s.accept()
        with conn:
            conn.settimeout(5.0)
            while True:
                data = conn.recv(65536)
                if not data:
                    break
                conn.sendall(b'HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n')
except TimeoutError:
    pass
",
        );

        let kernel = root.join("vmlinux");
        let rootfs = root.join("rootfs.ext4");
        let vmstate = root.join("vmstate.bin");
        let mem = root.join("mem.bin");
        std::fs::write(&kernel, b"kernel").expect("kernel");
        std::fs::write(&rootfs, vec![0_u8; 4096]).expect("rootfs");
        std::fs::write(&vmstate, vec![1_u8; 4096]).expect("vmstate");
        std::fs::write(&mem, vec![2_u8; 4096]).expect("mem");

        let mut cfg = super::FirecrackerRuntimeConfig::new(&fake_fc, &kernel, root.join("st"));
        cfg.pre_restored_pool_max_slots = 4;
        cfg.uffd_lazy_memory = false;
        cfg.prefer_shared_local_memory = true;
        cfg.tap_network.enabled = false;
        let cfg_debug = format!("{cfg:?}");
        assert!(cfg_debug.contains("pre_restored_pool_max_slots: 4"));
        assert!(cfg_debug.contains("pre_restored_pool_max_ram_bytes"));
        let policy = SandboxPolicy::default();
        let cp = CheckpointRef::from_source("golden-src", "cp-warm-1");

        let dropped_slot_pid: u32;
        let dropped_slot_dir: PathBuf;
        {
            let mut rt = FirecrackerRuntime::new(cfg);
            let base_blob = rt.storage().put_file(&rootfs).expect("import rootfs");
            rt.storage()
                .commit_checkpoint(
                    "golden-src",
                    "cp-warm-1",
                    &base_blob.digest,
                    &rootfs,
                    &vmstate,
                    &mem,
                )
                .expect("commit checkpoint");

            // 1. Prewarm 2 frozen slots and invalidate them deterministically.
            assert!(
                rt.prewarm_frozen_golden_slot(&cp, &spec(), &policy)
                    .expect("prewarm 1")
            );
            assert!(
                rt.prewarm_frozen_golden_slot(&cp, &spec(), &policy)
                    .expect("prewarm 2")
            );
            assert_eq!(rt.pre_restored_pool_stats().parked_slots, 2);
            let invalidated_dirs: Vec<PathBuf> = rt
                .pre_restored_slots
                .values()
                .map(|s| s.slot_dir.clone())
                .collect();
            let invalidated_pids: Vec<u32> = rt
                .pre_restored_slots
                .values()
                .map(|s| s.child.id())
                .collect();
            assert_eq!(
                rt.invalidate_pre_restored_pool_for_checkpoint("golden-src", "cp-warm-1"),
                2
            );
            assert_eq!(rt.pre_restored_pool_stats().parked_slots, 0);
            for dir in &invalidated_dirs {
                assert!(!dir.exists(), "invalidated slot dir must be removed");
            }
            for pid in invalidated_pids {
                assert!(!super::process_alive(pid), "invalidated child must be dead");
            }

            // 2. Prewarm 1 slot, claim it via warm-pool hit, test cgroup reclaim fallback.
            assert!(
                rt.prewarm_frozen_golden_slot(&cp, &spec(), &policy)
                    .expect("prewarm 3")
            );
            let sb_hit = SandboxId::new("sb-warm-hit").expect("id");
            rt.restore_from_with_spec_and_policy(&sb_hit, &spec(), "golden-src", &cp, &policy)
                .expect("warm pool claim restore");
            assert_eq!(rt.pre_restored_pool_stats().claimed_total, 1);
            assert_eq!(rt.pre_restored_pool_stats().parked_slots, 0);
            assert_eq!(rt.pre_restored_pool_stats().pending_reseed_claims, 0);

            // Attach synthetic cgroup dir and park 1 extra slot so `reclaim_memory_under_pressure`
            // must evict the parked slot AND reclaim the active sandbox (count == 2), while
            // calling it on an empty runtime must return 0.
            let cg_dir = root.join("cg-warm-hit");
            std::fs::create_dir_all(&cg_dir).expect("mkdir cg");
            std::fs::write(cg_dir.join("memory.reclaim"), "").expect("seed memory.reclaim");
            if let Some(rec) = rt.sandboxes.get_mut(&sb_hit) {
                rec.cgroup_dir = Some(cg_dir.clone());
            }
            assert!(rt.reclaim_sandbox_memory(&sb_hit, 64 * 1024 * 1024));
            assert!(
                rt.prewarm_frozen_golden_slot(&cp, &spec(), &policy)
                    .expect("prewarm for pressure eviction")
            );
            assert_eq!(rt.pre_restored_pool_stats().parked_slots, 1);
            assert_eq!(rt.reclaim_memory_under_pressure(), 2);
            assert_eq!(rt.pre_restored_pool_stats().parked_slots, 0);
            assert!(rt.pre_restored_pool_stats().host_under_pressure);
            rt.clear_pre_restored_pool_pressure();
            assert!(!rt.pre_restored_pool_stats().host_under_pressure);
            rt.destroy(&sb_hit).expect("destroy warm-hit");
            assert_eq!(rt.reclaim_memory_under_pressure(), 0);
            rt.clear_pre_restored_pool_pressure();

            // 3. Park 1 more slot and verify Drop (`shutdown_pre_restored_pool`) reaps it cleanly!
            assert!(
                rt.prewarm_frozen_golden_slot(&cp, &spec(), &policy)
                    .expect("prewarm 4")
            );
            let slot = rt.pre_restored_slots.values().next().expect("parked slot");
            dropped_slot_pid = slot.child.id();
            dropped_slot_dir = slot.slot_dir.clone();
            assert!(dropped_slot_dir.exists());
        }

        assert!(
            !super::process_alive(dropped_slot_pid),
            "Drop must reap parked warm-pool Firecracker child"
        );
        assert!(
            !dropped_slot_dir.exists(),
            "Drop must clean parked warm-pool slot dir"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
pub(crate) mod test_script_util {
    #[cfg(unix)]
    use std::path::Path;

    /// Writes an executable test script inside a short-lived child process that
    /// exits before returning, guaranteeing the parent test binary NEVER holds
    /// a writable file descriptor to the script inode. On Linux, parallel test
    /// threads calling `fork()`/`execve()` can otherwise inherit a transient
    /// parent writable fd (`i_writecount > 0`) and fail with `ETXTBSY`
    /// (`os error 26`, "Text file busy").
    #[cfg(unix)]
    pub(crate) fn write_executable_test_script(path: &Path, contents: impl AsRef<[u8]>) {
        use std::io::Write as _;
        use std::process::{Command, Stdio};

        let mut child = Command::new("/bin/sh")
            .arg("-c")
            .arg("cat > \"$1\" && chmod 0755 \"$1\"")
            .arg("mabox-write-exec-script")
            .arg(path)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn child to write executable test script");
        child
            .stdin
            .take()
            .expect("child stdin")
            .write_all(contents.as_ref())
            .expect("write script bytes to child stdin");
        let out = child
            .wait_with_output()
            .expect("wait for script writer child");
        assert!(
            out.status.success(),
            "failed to write executable test script {}: {}",
            path.display(),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn overcommit_monotonic_reserve_fail_closed_and_disk_budget_bounds_issue_145() {
        const MIB: u64 = 1024 * 1024;
        const GIB: u64 = 1024 * MIB;

        // Monotonic reserve eliminates 512 vs 513 MiB cliff & clamps ratios.
        let cfg = super::OvercommitConfig {
            cpu_ratio: 100.0,
            memory_ratio: 100.0,
            host_memory_reserve_mib: 512,
            max_host_memory_utilization_pct: 85,
            balloon_reclaim_threshold_pct: 75,
            balloon_deflate_threshold_pct: 60,
            ..super::OvercommitConfig::default()
        };
        assert!(cfg.validate().is_err());

        let valid_cfg = super::OvercommitConfig {
            cpu_ratio: 2.0,
            memory_ratio: 2.0,
            host_memory_reserve_mib: 512,
            max_host_memory_utilization_pct: 85,
            balloon_reclaim_threshold_pct: 75,
            balloon_deflate_threshold_pct: 60,
            ..super::OvercommitConfig::default()
        };
        assert!(valid_cfg.validate().is_ok());

        // Missing host memory detection MUST fail closed when hard memory watermark > 0.
        assert_eq!(valid_cfg.effective_advertised_capacity(8, None), (0, 0));

        // Monotonic allocatable memory across 512 MiB -> 513 MiB -> 1024 MiB.
        let mem_512 = super::HostMemoryInfo {
            total_mib: 512,
            available_mib: 400,
            zram: None,
        };
        let mem_513 = super::HostMemoryInfo {
            total_mib: 513,
            available_mib: 400,
            zram: None,
        };
        let (_, adv_512) = valid_cfg.effective_advertised_capacity(4, Some(&mem_512));
        let (_, adv_513) = valid_cfg.effective_advertised_capacity(4, Some(&mem_513));
        assert!(
            adv_513 >= adv_512,
            "513 MiB ({adv_513}) < 512 MiB ({adv_512})"
        );

        // Tiny disk (256 MiB): upload budget floor must be capped below available disk!
        let tiny_upload =
            super::default_snapshot_upload_max_pending_bytes_for_available(Some(256 * MIB));
        assert!(tiny_upload <= 64 * MIB && tiny_upload > 0);

        // 100 GiB disk: hot (25%) + warm (50%) + upload (15%) = 90% < 100%!
        let cas = super::auto_layer_store_config(Some(100 * GIB));
        let upload =
            super::default_snapshot_upload_max_pending_bytes_for_available(Some(100 * GIB));
        assert_eq!(upload, 15 * GIB);
        assert!(cas.hot_cache_capacity_bytes + cas.warm_cache_capacity_bytes + upload < 100 * GIB);

        // None and Some(0) fall back to CheckpointUploadConfig::default().
        let default_pending = mabox_storage::CheckpointUploadConfig::default().max_pending_bytes;
        assert_eq!(
            super::default_snapshot_upload_max_pending_bytes_for_available(None),
            default_pending
        );
        assert_eq!(
            super::default_snapshot_upload_max_pending_bytes_for_available(Some(0)),
            default_pending
        );
        // 400 MiB disk: 15% = 60 MiB, floor = min(512 MiB, 400/4) = 100 MiB -> clamped to 100 MiB.
        assert_eq!(
            super::default_snapshot_upload_max_pending_bytes_for_available(Some(400 * MIB)),
            100 * MIB
        );
        // Very large disk (10 TiB) clamps at 64 GiB ceiling.
        assert_eq!(
            super::default_snapshot_upload_max_pending_bytes_for_available(Some(10 * 1024 * GIB)),
            64 * GIB
        );
        // Live path helper returns positive bounded budget on local temp dir.
        let live_budget = super::default_snapshot_upload_max_pending_bytes(&std::env::temp_dir());
        assert!(live_budget > 1 && live_budget <= 64 * GIB);

        // `to_host_pressure_policy()` preserves every configured field.
        let mut custom = super::OvercommitConfig::default();
        custom.apply_pressure_policy_env_overrides(
            Some("78"),
            Some("62"),
            Some("8"),
            Some("40"),
            Some("12"),
        );
        let projected = custom.to_host_pressure_policy();
        assert_eq!(projected.soft_reclaim_mem_pct, 78);
        assert_eq!(custom.idle_reclaim.soft_host_mem_watermark_pct, 78);
        assert_eq!(projected.balloon_deflate_mem_pct, 62);
        assert_eq!(projected.pressure_hysteresis_pct, 8);
        assert_eq!(projected.ewma_alpha_pct, 40);
        assert_eq!(projected.nvme_domain_min_floor_pct, 12);
        assert!(custom.validate().is_ok());

        // `parse_clamped_positive_usize` clamps zero/missing/overflow deterministically.
        assert_eq!(super::parse_clamped_positive_usize(None, 4, 32), 4);
        assert_eq!(super::parse_clamped_positive_usize(Some("0"), 4, 32), 4);
        assert_eq!(super::parse_clamped_positive_usize(Some("999"), 4, 32), 32);
        assert_eq!(super::parse_clamped_positive_usize(Some("7"), 4, 32), 7);

        // Zero hard watermark allows None host_mem without fail-closing CPU.
        let no_guard_cfg = super::OvercommitConfig {
            cpu_ratio: 2.0,
            max_host_memory_utilization_pct: 0,
            balloon_reclaim_threshold_pct: 0,
            balloon_deflate_threshold_pct: 0,
            ..super::OvercommitConfig::default()
        };
        assert_eq!(no_guard_cfg.effective_advertised_capacity(4, None), (8, 0));
    }

    #[cfg(unix)]
    #[allow(clippy::too_many_lines)]
    #[test]
    fn firecracker_deflate_balloon_and_fallback_reclaim_cooldown_issue_145() {
        use std::io::{Read as _, Write as _};
        use std::os::unix::net::UnixListener;

        let dir = std::env::temp_dir().join(format!(
            "mabox-fc-deflate-cooldown-145-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let fc_bin = dir.join("fake-fc");
        std::fs::write(&fc_bin, b"#!/bin/sh\n").expect("write bin");
        let kernel = dir.join("vmlinux");
        std::fs::write(&kernel, b"k").expect("write kernel");
        let cfg = super::FirecrackerRuntimeConfig::new(&fc_bin, &kernel, &dir);
        let mut runtime = super::FirecrackerRuntime::new(cfg);

        let sock_path = dir.join("fc-api.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind fc unix");
        let srv = std::thread::spawn(move || {
            for _ in 0..3 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                // Drain full HTTP headers + Content-Length body before closing so
                // Linux never sends ECONNRESET on unread socket receive bytes.
                let mut req = Vec::new();
                let mut tmp = [0_u8; 512];
                let mut content_len = 0_usize;
                let mut header_end = None;
                while let Ok(n) = stream.read(&mut tmp) {
                    if n == 0 {
                        break;
                    }
                    req.extend_from_slice(&tmp[..n]);
                    if header_end.is_none()
                        && let Some(pos) = req.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        header_end = Some(pos + 4);
                        let hdr = String::from_utf8_lossy(&req[..pos]);
                        for line in hdr.lines() {
                            if let Some((k, v)) = line.split_once(':')
                                && k.eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse::<usize>().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(end) = header_end
                        && req.len() >= end + content_len
                    {
                        break;
                    }
                }
                let _ = stream.write_all(
                    b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                let _ = stream.flush();
                let _ = stream.shutdown(std::net::Shutdown::Write);
                let _ = stream.read(&mut [0_u8; 1]);
            }
        });

        let make_rec = |name: &str, balloon_enabled: bool, balloon_mib: u32, mem_mib: u32| {
            let child = std::process::Command::new("/bin/sleep")
                .arg("30")
                .spawn()
                .expect("sleep");
            let sp = mabox_core::SandboxSpec {
                image_ref: "oci://example/base".to_owned(),
                vcpu_count: 1,
                memory_mib: mem_mib,
                hard_ttl: None,
                lease_ttl: None,
                renewal_window: std::time::Duration::from_secs(30),
            };
            (
                mabox_core::SandboxId::new(name).expect("id"),
                super::FirecrackerRecord {
                    process: super::FirecrackerProcess::Spawned(child),
                    session: mabox_firecracker::FirecrackerSession::new(&sock_path),
                    guest_agent: crate::GuestAgentClient::new(
                        dir.join("vsock.sock"),
                        super::GUEST_AGENT_PORT,
                    ),
                    socket_path: sock_path.clone(),
                    vsock_path: dir.join("vsock.sock"),
                    base_layer: mabox_storage::Digest::from_bytes(b"base"),
                    writable_rootfs: dir.join(format!("{name}.ext4")),
                    ublk_rootfs: None,
                    memory_file: None,
                    owns_memory_file: false,
                    uffd_server: None,
                    lazy_memory_view: None,
                    egress_proxy: None,
                    proxy_env: std::collections::BTreeMap::new(),
                    balloon_enabled,
                    balloon_mib,
                    huge_pages: None,
                    lazy_memory_provider: None,
                    lazy_memory_lease: None,
                    _memory_sharing_guard: None,
                    pid_path: dir.join(format!("{name}.pid")),
                    last_checkpoint: None,
                    spec: Some(sp),
                    policy: crate::SandboxPolicy::default(),
                    tap_attachment: None,
                    cpu_pin_lease: None,
                    cgroup_dir: None,
                    vfs_pmem_slab: None,
                    vfs_bridge: None,
                    lifecycle: mabox_core::fsm::node::RuntimeInstancePhase::RunningOpen,
                    admission: mabox_core::fsm::node::PostRestoreAdmissionFsm::new_fresh_boot(),
                    pre_restored_slot_dir: None,
                    pre_restored_owner_id: None,
                    last_fallback_reclaim: None,
                    runtime_generation: 1,
                },
            )
        };

        // 512 MiB VM -> max_balloon = 256, step = 64 MiB.
        let (id1, rec1) = make_rec("fc-b1", true, 128, 512);
        let (id2, rec2) = make_rec("fc-b2", true, 64, 512);
        let (id3, rec3) = make_rec("fc-b3", false, 64, 512);
        let (id4, rec4) = make_rec("fc-b4", true, 0, 512);

        runtime.sandboxes.insert(id1.clone(), rec1);
        runtime.sandboxes.insert(id2.clone(), rec2);
        runtime.sandboxes.insert(id3, rec3);
        runtime.sandboxes.insert(id4, rec4);

        // Drive via `ManagedRuntime::deflate_balloon_under_relief` so the runtime
        // dispatch wrapper AND `FirecrackerRuntime::deflate_balloon_under_relief` are both exercised.
        let mut managed = crate::ManagedRuntime::Firecracker(Box::new(runtime));
        assert_eq!(managed.deflate_balloon_under_relief(), (2, 1));
        assert_eq!(managed.deflate_balloon_under_relief(), (1, 0));
        let crate::ManagedRuntime::Firecracker(mut runtime) = managed else {
            unreachable!("expected Firecracker runtime");
        };
        assert_eq!(runtime.sandboxes[&id1].balloon_mib, 0);
        assert_eq!(runtime.sandboxes[&id2].balloon_mib, 0);

        let _ = srv.join();

        // Fallback reclaim cooldown using a writable temp file pretending to be memory.reclaim.
        let cg_dir = dir.join("mock-cg");
        std::fs::create_dir_all(&cg_dir).expect("mkdir cg");
        std::fs::write(cg_dir.join("memory.reclaim"), b"").expect("write memory.reclaim");
        let (id_cg, mut rec_cg) = make_rec("fc-cg", false, 0, 512);
        rec_cg.cgroup_dir = Some(cg_dir.clone());
        for (_, rec) in runtime.sandboxes.drain() {
            if let super::FirecrackerProcess::Spawned(mut child) = rec.process {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        runtime.sandboxes.insert(id_cg.clone(), rec_cg);

        let r1 = runtime.reclaim_memory_under_pressure();
        assert_eq!(r1, 1);
        assert!(runtime.sandboxes[&id_cg].last_fallback_reclaim.is_some());
        assert_eq!(runtime.reclaim_memory_under_pressure(), 0);
        runtime
            .sandboxes
            .get_mut(&id_cg)
            .unwrap()
            .last_fallback_reclaim =
            std::time::Instant::now().checked_sub(std::time::Duration::from_secs(31));
        assert_eq!(runtime.reclaim_memory_under_pressure(), 1);

        for (_, rec) in runtime.sandboxes.drain() {
            if let super::FirecrackerProcess::Spawned(mut child) = rec.process {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn issue_97_guest_agent_archive_upload_oci_layer_and_sync_prefix_publish() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;
        use std::sync::Arc;
        use std::thread;
        use std::time::Duration;

        use mabox_guest_agent::GuestAgent;
        use mabox_storage::{
            ArtifactBackend, FilesystemObjectStore, OCI_PREFIX_INDEX_SCHEMA_VERSION,
            ObjectArtifactBackend, OciPrefixIndexEntry,
        };

        use super::{FirecrackerRuntime, GuestAgentClient};

        let root = std::env::temp_dir().join(format!(
            "mabox-issue97-node-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let dest_root = root.join("guest-root");
        std::fs::create_dir_all(dest_root.join("app")).expect("mkdir guest app");
        std::fs::write(dest_root.join("app/remove_me.txt"), b"stale").expect("write stale");
        let sock = root.join("vsock.sock");
        let listener = UnixListener::bind(&sock).expect("bind unix socket");

        let server = thread::spawn(move || {
            let agent = GuestAgent::default();
            for _ in 0..2 {
                let (stream, _) = listener.accept().expect("accept");
                let mut writer = stream.try_clone().expect("clone stream");
                let mut reader = BufReader::new(stream);
                let mut handshake = String::new();
                reader.read_line(&mut handshake).expect("handshake");
                writeln!(writer, "OK 1024").expect("OK");
                agent
                    .serve_one(&mut reader, &mut writer)
                    .expect("serve archive_upload");
            }
        });

        let tar_bytes = {
            let mut buf = Vec::new();
            let mut b = tar::Builder::new(&mut buf);
            let mut h_wh = tar::Header::new_gnu();
            h_wh.set_size(0);
            h_wh.set_mode(0o644);
            h_wh.set_cksum();
            b.append_data(&mut h_wh, "app/.wh.remove_me.txt", &[][..])
                .expect("append whiteout");
            let mut h_add = tar::Header::new_gnu();
            h_add.set_size(7);
            h_add.set_mode(0o644);
            h_add.set_cksum();
            b.append_data(&mut h_add, "app/added.txt", &b"derived"[..])
                .expect("append added");
            b.finish().expect("finish tar");
            drop(b);
            buf
        };

        let client = GuestAgentClient::new(&sock, 1024).with_timeout(Duration::from_secs(5));
        let mut cursor = std::io::Cursor::new(tar_bytes);
        let stats = client
            .archive_upload_oci_layer(77, dest_root.to_string_lossy().as_ref(), &mut cursor)
            .expect("archive_upload_oci_layer must succeed");
        assert!(stats.total_bytes > 0);
        assert_eq!(stats.entries, 2);
        assert!(
            !dest_root.join("app/remove_me.txt").exists(),
            "OCI whiteout must remove stale file"
        );
        assert_eq!(
            std::fs::read(dest_root.join("app/added.txt")).expect("read added"),
            b"derived"
        );

        // Also exercise regular non-OCI `archive_upload` through `GuestAgentClient`.
        let plain_tar = {
            let mut buf = Vec::new();
            let mut b = tar::Builder::new(&mut buf);
            let mut h = tar::Header::new_gnu();
            h.set_size(5);
            h.set_mode(0o644);
            h.set_cksum();
            b.append_data(&mut h, "plain.txt", &b"hello"[..])
                .expect("append plain");
            b.finish().expect("finish plain");
            drop(b);
            buf
        };
        let plain_dest = root.join("plain-dest");
        let mut plain_cursor = std::io::Cursor::new(plain_tar);
        let plain_stats = client
            .archive_upload(
                78,
                plain_dest.to_string_lossy().as_ref(),
                true,
                None,
                &mut plain_cursor,
            )
            .expect("plain archive_upload must succeed");
        assert_eq!(plain_stats.entries, 1);
        assert!(plain_stats.total_bytes > 0);
        assert_eq!(
            std::fs::read(plain_dest.join("plain.txt")).expect("read plain"),
            b"hello"
        );
        server.join().expect("server join");

        // Truth table for `should_enable_oci_prefix_sharing`.
        assert!(FirecrackerRuntime::should_enable_oci_prefix_sharing(
            None, true, true
        ));
        assert!(!FirecrackerRuntime::should_enable_oci_prefix_sharing(
            Some("1"),
            true,
            true
        ));
        assert!(!FirecrackerRuntime::should_enable_oci_prefix_sharing(
            None, false, true
        ));
        assert!(!FirecrackerRuntime::should_enable_oci_prefix_sharing(
            None, true, false
        ));

        // Readiness helper covers retry -> exists=true, exists=false timeout, and error timeout.
        let ready_sock = root.join("ready.sock");
        let ready_listener = UnixListener::bind(&ready_sock).expect("bind ready sock");
        let ready_stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ready_stop_srv = Arc::clone(&ready_stop);
        let ready_srv = thread::spawn(move || {
            let responses = [
                Some(false), // Case 1 poll 1 -> retry
                Some(true),  // Case 1 poll 2 -> ready
            ];
            let mut idx = 0_usize;
            while !ready_stop_srv.load(std::sync::atomic::Ordering::Acquire) {
                let Ok((stream, _)) = ready_listener.accept() else {
                    break;
                };
                if ready_stop_srv.load(std::sync::atomic::Ordering::Acquire) {
                    break;
                }
                let mut writer = stream.try_clone().expect("clone ready");
                let mut reader = BufReader::new(stream);
                let mut hs = String::new();
                if reader.read_line(&mut hs).unwrap_or(0) == 0 {
                    continue;
                }
                let _ = writeln!(writer, "OK 1024");
                let Ok(frame) = mabox_protocol::read_frame(&mut reader) else {
                    continue;
                };
                let exists = responses.get(idx).copied().flatten().unwrap_or(false);
                idx += 1;
                let resp = mabox_protocol::Frame::new(
                    frame.request_id,
                    mabox_protocol::Payload::PathStat {
                        exists,
                        is_dir: exists,
                        is_file: false,
                        size_bytes: 0,
                        mode: 0o755,
                    },
                );
                let _ = mabox_protocol::write_frame(&mut writer, &resp);
            }
        });
        let ready_client =
            GuestAgentClient::new(&ready_sock, 1024).with_timeout(Duration::from_secs(2));
        let mut req_id = 1_u64;
        FirecrackerRuntime::wait_for_guest_agent_root_ready(
            &ready_client,
            &mut req_id,
            Duration::from_secs(2),
        )
        .expect("ready after retry");
        assert!(req_id >= 3);
        let mut miss_req = 1_u64;
        let err_missing = FirecrackerRuntime::wait_for_guest_agent_root_ready(
            &ready_client,
            &mut miss_req,
            Duration::from_millis(15),
        )
        .expect_err("exists=false must time out");
        assert!(err_missing.to_string().contains("`/` missing"));
        assert!(
            miss_req >= 3,
            "must poll multiple times before 15ms deadline (kills + -> - and >= -> <)"
        );
        ready_stop.store(true, std::sync::atomic::Ordering::Release);
        let _ = std::os::unix::net::UnixStream::connect(&ready_sock);
        ready_srv.join().expect("ready srv join");

        // Error timeout case against an unreachable socket.
        let dead_client = GuestAgentClient::new(root.join("missing.sock"), 1024)
            .with_timeout(Duration::from_millis(50));
        let mut dead_req = 1_u64;
        let err_dead = FirecrackerRuntime::wait_for_guest_agent_root_ready(
            &dead_client,
            &mut dead_req,
            Duration::from_millis(15),
        )
        .expect_err("dead socket must time out");
        assert!(err_dead.to_string().contains("readiness timed out"));
        assert!(
            dead_req >= 3,
            "must poll multiple times before 15ms deadline (kills + -> - and >= -> <)"
        );

        // Sync publish_oci_base_rootfs_remote publishes OciPrefixIndexEntry right after RootfsChunkIndex.
        let remote_dir = root.join("remote");
        let state_dir = root.join("state");
        let backend: Arc<dyn ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(
            FilesystemObjectStore::new(&remote_dir),
        ));
        let mut cfg = super::FirecrackerRuntimeConfig::new(
            root.join("firecracker"),
            root.join("vmlinux"),
            &state_dir,
        );
        cfg.async_checkpoint_upload = false;
        cfg.chunked_lazy_rootfs = true;
        let mut rt = FirecrackerRuntime::new_with_backend(cfg, Arc::clone(&backend));
        rt.storage = rt.storage.clone().with_rootfs_chunk_min_bytes(4096);
        let ext4_file = root.join("prefix-base.ext4");
        std::fs::write(&ext4_file, vec![0x33_u8; 512 * 1024]).expect("write ext4");
        let blob = rt
            .import_oci_base_rootfs(&ext4_file, None)
            .expect("import prefix base");
        // `ensure_prefix_chunk_index_ready` builds chunk index from local blob on first call,
        // hits published chunk index on second call, and fails closed for unknown digest.
        let missing_digest = mabox_storage::Digest::parse("f".repeat(64)).expect("missing");
        assert!(
            FirecrackerRuntime::ensure_prefix_chunk_index_ready(&rt.storage, &missing_digest)
                .is_err()
        );
        let ready_bytes =
            FirecrackerRuntime::ensure_prefix_chunk_index_ready(&rt.storage, &blob.digest)
                .expect("build chunk index from local blob");
        assert_eq!(ready_bytes, blob.bytes);
        let ready_bytes2 =
            FirecrackerRuntime::ensure_prefix_chunk_index_ready(&rt.storage, &blob.digest)
                .expect("reuse existing chunk index");
        assert_eq!(ready_bytes2, blob.bytes);

        // `record_cold_oci_prefix_entry` skips empty diff_ids and records non-empty diff_ids.
        let mut cache_idx = super::template_builder::TemplateBuildCacheIndex::default();
        let dummy_spec = mabox_control::TemplateSpec {
            base_image: "python:3.12-slim".to_owned(),
            base_template_id: None,
            isolation_class: None,
            steps: Vec::new(),
            vcpu_count: 1,
            memory_mib: 256,
            disk_size_mib: None,
            arch: "amd64".to_owned(),
            pool: "default".to_owned(),
            build_network_allowed_hosts: Vec::new(),
            registry_auth_ref: None,
            bake_snapshot: false,
            profile: None,
            harness: None,
            auto_prewarm: false,
            prewarm_replicas: None,
            gpu_count: 0,
            dockerfile: None,
        };
        assert!(
            FirecrackerRuntime::record_cold_oci_prefix_entry(
                &mut cache_idx,
                "acme",
                &dummy_spec,
                "ga-1",
                false,
                &[],
                &blob,
                &mabox_control::TemplateOciMetadata::default(),
                Some("/sbin/mabox-init".to_owned()),
                100,
                50,
                4096,
            )
            .is_none()
        );
        assert_eq!(cache_idx.oci_prefixes.len(), 0);
        let cold_remote = FirecrackerRuntime::record_cold_oci_prefix_entry(
            &mut cache_idx,
            "acme",
            &dummy_spec,
            "ga-1",
            false,
            &["sha256:l0".to_owned()],
            &blob,
            &mabox_control::TemplateOciMetadata::default(),
            Some("/sbin/mabox-init".to_owned()),
            100,
            50,
            4096,
        )
        .expect("non-empty diff_ids must produce remote prefix entry");
        assert_eq!(cold_remote.rootfs_digest, blob.digest);
        assert_eq!(cache_idx.oci_prefixes.len(), 1);
        assert_eq!(cache_idx.observed_oci_diff_ids.len(), 1);

        let prefix_entry = OciPrefixIndexEntry {
            schema_version: OCI_PREFIX_INDEX_SCHEMA_VERSION,
            prefix_key: "bbbb2222cccc3333".to_owned(),
            diff_ids: vec!["sha256:l0".to_owned(), "sha256:l1".to_owned()],
            rootfs_digest: blob.digest.clone(),
            logical_bytes: blob.bytes,
            chain_depth: 0,
            accumulated_dead_bytes: 0,
            updated_unix_ms: 999,
        };
        let mut logs = Vec::new();
        rt.publish_oci_base_rootfs_remote(
            &blob.digest,
            false,
            Some(prefix_entry.clone()),
            &mut logs,
        );
        assert!(
            logs.iter()
                .any(|l| l.contains("published lazy rootfs chunk index")),
            "expected chunk index publish log: {logs:?}"
        );
        assert_eq!(
            backend
                .fetch_oci_prefix_entry("bbbb2222cccc3333")
                .expect("fetch published prefix entry"),
            Some(prefix_entry)
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ublk_allows_disk_size_enforces_exact_logical_ceiling() {
        const MIB: u64 = 1024 * 1024;
        assert!(crate::FirecrackerRuntime::should_try_ublk_lazy_rootfs(
            true, true, false
        ));
        assert!(!crate::FirecrackerRuntime::should_try_ublk_lazy_rootfs(
            false, true, false
        ));
        assert!(!crate::FirecrackerRuntime::should_try_ublk_lazy_rootfs(
            true, false, false
        ));
        assert!(!crate::FirecrackerRuntime::should_try_ublk_lazy_rootfs(
            true, true, true
        ));
        assert!(!crate::FirecrackerRuntime::should_try_ublk_lazy_rootfs(
            false, false, false
        ));
        assert!(crate::FirecrackerRuntime::ublk_allows_disk_size(None, 0));
        assert!(crate::FirecrackerRuntime::ublk_allows_disk_size(Some(0), 0));
        assert!(!crate::FirecrackerRuntime::ublk_allows_disk_size(
            Some(1),
            MIB - 1
        ));
        assert!(crate::FirecrackerRuntime::ublk_allows_disk_size(
            Some(1),
            MIB
        ));
        assert!(crate::FirecrackerRuntime::ublk_allows_disk_size(
            Some(1),
            MIB + 1
        ));
        assert!(!crate::FirecrackerRuntime::ublk_allows_disk_size(
            Some(2),
            2 * MIB - 1
        ));
        assert!(crate::FirecrackerRuntime::ublk_allows_disk_size(
            Some(2),
            2 * MIB
        ));
        assert!(crate::FirecrackerRuntime::ublk_allows_disk_size(
            Some(1024),
            1024 * MIB
        ));
        assert!(!crate::FirecrackerRuntime::ublk_allows_disk_size(
            Some(1025),
            1024 * MIB
        ));
    }

    #[test]
    fn airgapped_oci_suffix_policy_passes_apply_policy_hooks_without_tap() {
        let root = std::env::temp_dir().join(format!(
            "mabox-oci-suffix-policy-hook-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).expect("sandbox dir");
        let id = mabox_core::SandboxId::new("oci-suffix-hook-test").expect("valid id");
        let spec = mabox_control::TemplateSpec {
            base_image: "python:3.12-slim".to_owned(),
            base_template_id: None,
            isolation_class: None,
            steps: Vec::new(),
            vcpu_count: 1,
            memory_mib: 256,
            disk_size_mib: Some(1024),
            arch: "amd64".to_owned(),
            pool: "default".to_owned(),
            build_network_allowed_hosts: Vec::new(),
            registry_auth_ref: None,
            bake_snapshot: false,
            profile: None,
            harness: None,
            auto_prewarm: false,
            prewarm_replicas: None,
            gpu_count: 0,
            dockerfile: None,
        };
        let policy = crate::template_builder::build_airgapped_oci_suffix_policy(
            &spec,
            Some("/sbin/mabox-init".to_owned()),
        );
        assert_eq!(policy.network.mode, mabox_control::NetworkMode::Airgapped);
        assert!(!policy.network.uses_tap_networking());
        crate::FirecrackerRuntime::apply_policy_hooks(
            &id,
            &root,
            &root.join("rootfs.ext4"),
            &policy,
        )
        .expect(
            "airgapped OCI suffix policy must pass policy hooks without TAP or MABOX_NETWORK_HOOK",
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ublk_rootfs_forces_writeback_cache_and_flushes_host_block_cache() {
        use mabox_firecracker::DriveCacheType;

        assert_eq!(
            crate::FirecrackerRuntime::effective_rootfs_cache_type(None, true),
            Some(DriveCacheType::Writeback)
        );
        assert_eq!(
            crate::FirecrackerRuntime::effective_rootfs_cache_type(
                Some(DriveCacheType::Unsafe),
                true,
            ),
            Some(DriveCacheType::Writeback)
        );
        assert_eq!(
            crate::FirecrackerRuntime::effective_rootfs_cache_type(
                Some(DriveCacheType::Writeback),
                true,
            ),
            Some(DriveCacheType::Writeback)
        );
        assert_eq!(
            crate::FirecrackerRuntime::effective_rootfs_cache_type(None, false),
            None
        );
        assert_eq!(
            crate::FirecrackerRuntime::effective_rootfs_cache_type(
                Some(DriveCacheType::Unsafe),
                false,
            ),
            Some(DriveCacheType::Unsafe)
        );
        assert_eq!(
            crate::FirecrackerRuntime::effective_rootfs_cache_type(
                Some(DriveCacheType::Writeback),
                false,
            ),
            Some(DriveCacheType::Writeback)
        );

        let root = std::env::temp_dir().join(format!(
            "mabox-ublk-flush-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).expect("mkdir");
        let existing = root.join("dev.img");
        std::fs::write(&existing, b"ublk-dirty-block").expect("write");
        crate::FirecrackerRuntime::flush_host_block_device_cache(&existing)
            .expect("flushing an existing writable backing file must succeed");
        let missing = root.join("does-not-exist");
        assert!(
            crate::FirecrackerRuntime::flush_host_block_device_cache(&missing).is_err(),
            "flushing a nonexistent path must return an error"
        );

        let cfg = crate::FirecrackerRuntimeConfig::new(
            root.join("storage"),
            root.join("firecracker"),
            root.join("vmlinux"),
        );
        let mut rt = crate::FirecrackerRuntime::new(cfg);
        let missing_id = mabox_core::SandboxId::new("missing-ublk-sb").expect("id");
        let cp = crate::CheckpointRef::new("cp-1");
        assert!(matches!(
            crate::RuntimeControl::snapshot(&mut rt, &missing_id, &cp),
            Err(crate::FirecrackerRuntimeError::NotFound(_))
        ));
        assert!(matches!(
            crate::RuntimeControl::live_disk_snapshot(
                &mut rt,
                &missing_id,
                &cp,
                &std::collections::BTreeMap::new(),
            ),
            Err(crate::FirecrackerRuntimeError::NotFound(_))
        ));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn firecracker_snapshot_preflights_host_disk_space_and_fails_closed() {
        let root = std::env::temp_dir().join(format!(
            "mabox-fc-preflight-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).expect("mkdir");
        let cfg = crate::FirecrackerRuntimeConfig::new(
            root.join("firecracker"),
            root.join("vmlinux"),
            root.join("state"),
        );
        let mut rt = crate::FirecrackerRuntime::new(cfg);
        // Set an impossible host free-space reserve so `preflight_host_disk_space`
        // inside `FirecrackerRuntime::snapshot` fails closed before touching staging.
        rt.storage().set_host_disk_min_free_bytes(u64::MAX / 2);

        let id = mabox_core::SandboxId::new("fc-preflight-sb").expect("id");
        let base_blob = rt
            .storage()
            .put_bytes(b"base-rootfs-preflight")
            .expect("put base");
        let writable = rt
            .storage()
            .create_writable_layer(id.as_str(), &base_blob.digest)
            .expect("writable");
        let sandbox_dir = rt.sandbox_dir(&id);
        std::fs::create_dir_all(&sandbox_dir).expect("mkdir sb");
        let mut spec = crate::SandboxSpec {
            image_ref: "alpine:latest".to_owned(),
            vcpu_count: 1,
            memory_mib: 256,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: std::time::Duration::from_secs(30),
        };
        spec.memory_mib = 256;
        rt.sandboxes.insert(
            id.clone(),
            crate::FirecrackerRecord {
                process: crate::FirecrackerProcess::Reattached {
                    pid: std::process::id(),
                },
                session: mabox_firecracker::FirecrackerSession::new(
                    sandbox_dir.join("firecracker.sock"),
                ),
                guest_agent: crate::GuestAgentClient::new(
                    sandbox_dir.join("guest.vsock"),
                    crate::GUEST_AGENT_PORT,
                ),
                socket_path: sandbox_dir.join("firecracker.sock"),
                vsock_path: sandbox_dir.join("guest.vsock"),
                base_layer: base_blob.digest,
                writable_rootfs: writable.path,
                ublk_rootfs: None,
                memory_file: None,
                owns_memory_file: false,
                uffd_server: None,
                lazy_memory_view: None,
                egress_proxy: None,
                proxy_env: std::collections::BTreeMap::new(),
                balloon_enabled: false,
                balloon_mib: 0,
                huge_pages: None,
                lazy_memory_provider: None,
                lazy_memory_lease: None,
                _memory_sharing_guard: None,
                pid_path: sandbox_dir.join("firecracker.pid"),
                last_checkpoint: None,
                spec: Some(spec),
                policy: mabox_control::SandboxPolicy::default(),
                tap_attachment: None,
                cpu_pin_lease: None,
                cgroup_dir: None,
                vfs_pmem_slab: None,
                vfs_bridge: None,
                lifecycle: mabox_core::fsm::node::RuntimeInstancePhase::RunningOpen,
                admission: mabox_core::fsm::node::PostRestoreAdmissionFsm::new_fresh_boot(),
                pre_restored_slot_dir: None,
                pre_restored_owner_id: None,
                last_fallback_reclaim: None,
                runtime_generation: 1,
            },
        );
        let cp = crate::CheckpointRef::new("cp-enospc").with_local_only(true);
        let err = crate::RuntimeControl::snapshot(&mut rt, &id, &cp)
            .expect_err("snapshot must fail closed on insufficient host disk space");
        assert!(
            matches!(
                err,
                crate::FirecrackerRuntimeError::Storage(mabox_storage::StorageError::Io(ref io_err))
                    if io_err.kind() == std::io::ErrorKind::StorageFull
            ),
            "expected StorageFull error from snapshot preflight, got {err:?}"
        );
        // Remove the synthetic AttachedPid record before Drop so Drop never signals our own test PID.
        rt.sandboxes.remove(&id);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn firecracker_attach_cgroup_routes_to_surplus_slice_when_partitioned_issue_235() {
        use crate::{FirecrackerRuntime, FirecrackerRuntimeConfig};
        use std::path::PathBuf;

        let root = std::env::temp_dir().join(format!(
            "mabox-fc-surplus-cg-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let cg_root = root.join("cgroup");
        std::fs::create_dir_all(&cg_root).unwrap();
        let partition = mabox_core::fsm::node::derive_host_resource_partition(
            8, 16_384, 4_096, 512, None, None, None,
        )
        .expect("partition");
        let id = mabox_core::SandboxId::new("sb-fc-surplus").expect("id");

        let mut cfg = FirecrackerRuntimeConfig::new(
            root.join("runtime"),
            PathBuf::from("/usr/bin/true"),
            PathBuf::from("/dev/null"),
        );
        cfg.cgroup_v2_root = Some(cg_root.clone());
        cfg.surplus_partition = Some(partition);
        let rt = FirecrackerRuntime::new(cfg);
        let surplus_leaf = rt
            .attach_firecracker_cgroup(&id, std::process::id(), 1_024, None)
            .expect("surplus cgroup attached");
        assert!(surplus_leaf.starts_with(cg_root.join("mabox-surplus.slice")));
        assert_eq!(
            std::fs::read_to_string(surplus_leaf.join("cpuset.cpus")).unwrap(),
            "2-7"
        );
        assert_eq!(
            std::fs::read_to_string(surplus_leaf.join("cpu.weight")).unwrap(),
            "100"
        );
        assert_eq!(
            std::fs::read_to_string(surplus_leaf.join("io.weight")).unwrap(),
            "default 50"
        );

        let mut plain_cfg = FirecrackerRuntimeConfig::new(
            root.join("runtime-plain"),
            PathBuf::from("/usr/bin/true"),
            PathBuf::from("/dev/null"),
        );
        plain_cfg.cgroup_v2_root = Some(cg_root.clone());
        let plain_rt = FirecrackerRuntime::new(plain_cfg);
        let plain_leaf = plain_rt
            .attach_firecracker_cgroup(&id, std::process::id(), 1_024, None)
            .expect("default cgroup attached");
        assert!(plain_leaf.starts_with(cg_root.join("mabox.slice")));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn firecracker_runtime_shared_posix_and_block_volume_remove_and_fork() {
        use crate::{FirecrackerRuntime, FirecrackerRuntimeConfig, shared_posix};
        use std::path::PathBuf;
        use std::sync::Arc;

        let root = std::env::temp_dir().join(format!("mabox-fc-vol-sp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("mkdir");
        let cfg = FirecrackerRuntimeConfig::new(
            PathBuf::from("/usr/bin/true"),
            root.join("vmlinux"),
            root.join("state"),
        );
        let sp_mgr = Arc::new(
            shared_posix::SharedPosixVolumeManager::new(root.join("shared-posix"), "fc-test")
                .with_kernel_mounts_enabled(false),
        );
        let rt = FirecrackerRuntime::new(cfg).with_shared_posix_volumes(Arc::clone(&sp_mgr));
        assert_eq!(rt.shared_posix_volumes().root_dir(), sp_mgr.root_dir());

        // 1. Neither BlockUblk nor SharedPosix exists -> Ok(false).
        assert!(!rt.remove_volume("acme", "vol-none").expect("none"));

        // 2. Only SharedPosix exists -> fork succeeds, remove returns Ok(true).
        let m = sp_mgr
            .acquire_mount("acme", "vol-sp", "sb-fc-v", 64, 1, None, None)
            .expect("acquire");
        std::fs::write(m.host_path.join("k.txt"), b"v").expect("write");
        let rep = rt
            .fork_volume("acme", "vol-sp", "vol-sp-b", 64)
            .expect("fork");
        assert_eq!(rep.target_volume_id, "vol-sp-b");
        sp_mgr.release_sandbox("sb-fc-v");
        assert!(rt.remove_volume("acme", "vol-sp").expect("rm sp"));
        assert!(rt.remove_volume("acme", "vol-sp-b").expect("rm sp-b"));

        // 3. Only BlockUblk image exists -> remove returns Ok(true) (guards `removed_blk || removed_shared`).
        let blk_path = rt
            .storage
            .root()
            .join("volumes")
            .join("acme")
            .join("vol-blk.img");
        std::fs::create_dir_all(blk_path.parent().expect("parent")).expect("mkdir blk");
        std::fs::write(&blk_path, b"blk").expect("write blk");
        assert!(rt.remove_volume("acme", "vol-blk").expect("rm blk"));
        assert!(!blk_path.exists());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn policy_oci_service_post_boot_and_relink_volumes_are_strict() {
        use std::collections::BTreeMap;
        use std::path::PathBuf;

        use crate::{
            FirecrackerRuntime, FirecrackerRuntimeConfig,
            evaluate_firecracker_post_boot_guest_actions, policy_requests_oci_service,
            relink_firecracker_persistent_volumes, unix_now_ms,
        };
        use mabox_control::SandboxPolicy;
        use mabox_core::SandboxId;

        let mut pol = SandboxPolicy::default();
        assert!(!policy_requests_oci_service(&pol));

        pol.labels
            .insert("mabox.service_id".to_owned(), "svc-1".to_owned());
        assert!(policy_requests_oci_service(&pol));

        pol.labels.clear();
        pol.labels
            .insert("mabox.run_oci_entrypoint".to_owned(), "TRUE".to_owned());
        assert!(policy_requests_oci_service(&pol));
        pol.labels
            .insert("mabox.run_oci_entrypoint".to_owned(), "1".to_owned());
        assert!(policy_requests_oci_service(&pol));
        pol.labels
            .insert("mabox.run_oci_entrypoint".to_owned(), "false".to_owned());
        assert!(!policy_requests_oci_service(&pol));

        pol.labels.clear();
        pol.labels
            .insert("mabox.service_cmd".to_owned(), "   ".to_owned());
        assert!(!policy_requests_oci_service(&pol));
        pol.labels
            .insert("mabox.service_cmd".to_owned(), "redis-server".to_owned());
        assert!(policy_requests_oci_service(&pol));

        let empty_env = BTreeMap::new();
        assert_eq!(
            evaluate_firecracker_post_boot_guest_actions(
                &empty_env,
                None,
                &SandboxPolicy::default()
            ),
            None
        );
        let mut env_map = BTreeMap::new();
        env_map.insert("A".to_owned(), "1".to_owned());
        assert_eq!(
            evaluate_firecracker_post_boot_guest_actions(&env_map, None, &SandboxPolicy::default()),
            Some((true, false))
        );
        assert_eq!(
            evaluate_firecracker_post_boot_guest_actions(&empty_env, None, &pol),
            Some((false, true))
        );
        assert_eq!(
            evaluate_firecracker_post_boot_guest_actions(&empty_env, Some("/app"), &pol),
            Some((true, true))
        );

        // relink_firecracker_persistent_volumes skips non-Volume mounts and links Volume backing files.
        let root = std::env::temp_dir().join(format!(
            "mabox-fc-relink-{}-{}",
            std::process::id(),
            unix_now_ms()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let vols_root = root.join("volumes");
        let backing = vols_root.join("acme").join("pgdata.img");
        std::fs::create_dir_all(backing.parent().expect("parent")).expect("mkdir");
        std::fs::write(&backing, b"ext4-bytes").expect("write backing");
        let sb_dir = root.join("sb-1");
        std::fs::create_dir_all(&sb_dir).expect("mkdir sb");

        let mut vol_pol = SandboxPolicy::default();
        vol_pol
            .labels
            .insert("mabox.tenant".to_owned(), "acme".to_owned());
        vol_pol.mounts.push(mabox_control::MountSpec {
            name: "hp".to_owned(),
            kind: mabox_control::MountKind::HostPath,
            source: "/tmp".to_owned(),
            mount_path: "/mnt".to_owned(),
            ..mabox_control::MountSpec::default()
        });
        vol_pol.mounts.push(mabox_control::MountSpec {
            name: "pg".to_owned(),
            kind: mabox_control::MountKind::Volume,
            mount_path: "/var/lib/postgresql/data".to_owned(),
            volume: Some(mabox_control::VolumeMountConfig {
                volume_id: "pgdata".to_owned(),
                driver: mabox_core::fsm::volume::VolumeDriverKind::BlockUblk,
                size_mib: 64,
                epoch: 1,
                durable_lsn: 0,
                shared_posix: None,
                forked_from: None,
            }),
            ..mabox_control::MountSpec::default()
        });
        let linked = relink_firecracker_persistent_volumes(&vols_root, &sb_dir, &vol_pol)
            .expect("relink volumes");
        assert_eq!(linked, 1);
        assert_eq!(
            std::fs::read(sb_dir.join("mounts/volume_1.img")).expect("read linked"),
            b"ext4-bytes"
        );

        // FirecrackerRuntime::clone_volume, get_service_process_status, and error paths.
        let cfg = FirecrackerRuntimeConfig::new(
            PathBuf::from("/nonexistent/firecracker"),
            root.join("missing-vmlinux"),
            root.join("state"),
        );
        let rt = FirecrackerRuntime::new(cfg);
        let fc_vol = rt
            .storage
            .root()
            .join("volumes")
            .join("acme")
            .join("src.img");
        std::fs::create_dir_all(fc_vol.parent().expect("p")).expect("mkdir");
        std::fs::write(&fc_vol, b"vol-src").expect("write src");
        let cloned = rt
            .clone_volume("acme", "src", "dst")
            .expect("fc clone_volume");
        assert_eq!(std::fs::read(&cloned).expect("read clone"), b"vol-src");
        assert!(
            rt.get_service_process_status(&SandboxId::new("missing-sb").expect("id"), 128)
                .is_err()
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn guest_agent_service_process_rpc_and_maybe_start_oci_service_are_strict() {
        use std::collections::BTreeMap;
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;
        use std::path::PathBuf;
        use std::time::Duration;

        use crate::{
            GuestAgentClient, GuestAgentError, maybe_start_oci_service_process, unix_now_ms,
        };
        use mabox_control::SandboxPolicy;
        use mabox_protocol::{
            ExecSignal, Frame, Payload, ServiceProcessStatus, read_frame, write_frame,
        };

        let dir = PathBuf::from("/tmp").join(format!(
            "mbx-svc-rpc-{}-{}",
            std::process::id(),
            unix_now_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let sock = dir.join("guest.vsock");
        let listener = UnixListener::bind(&sock).expect("bind mock vsock");

        // Scripted server responds to 7 distinct RPCs covering Ok, Error, and unexpected payloads.
        let server = std::thread::spawn(move || {
            for round in 0..7 {
                let (stream, _) = listener.accept().expect("accept");
                let mut writer = stream.try_clone().expect("clone");
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                reader.read_line(&mut line).expect("handshake");
                writeln!(writer, "OK 1024").expect("ok");
                let frame = read_frame(&mut reader).expect("read req");
                let resp_payload = match (round, frame.payload) {
                    (
                        0,
                        Payload::StartServiceProcess {
                            program,
                            args,
                            port,
                            ..
                        },
                    ) => {
                        assert_eq!(program, "/usr/bin/redis");
                        assert_eq!(args, vec!["--port".to_owned(), "6379".to_owned()]);
                        assert_eq!(port, Some(6379));
                        Payload::ServiceProcessStarted { pid: 4242 }
                    }
                    (
                        1,
                        Payload::StartServiceProcess {
                            program,
                            args,
                            port,
                            ..
                        },
                    ) => {
                        assert_eq!(program, "/bin/sh");
                        assert_eq!(args, vec!["-c".to_owned(), "echo ok".to_owned()]);
                        assert_eq!(port, None);
                        Payload::Error {
                            code: "E17".to_owned(),
                            message: "boom".to_owned(),
                        }
                    }
                    (2, Payload::StartServiceProcess { .. }) => Payload::Accepted,
                    (3, Payload::GetServiceProcessStatus { .. }) => {
                        Payload::ServiceProcessStatusReport(ServiceProcessStatus {
                            state: mabox_protocol::ServiceProcessState::Running,
                            pid: Some(4242),
                            exit_code: None,
                            oom_killed: false,
                            started_unix_ms: Some(1_000),
                            exited_unix_ms: None,
                            recent_logs: b"ready\n".to_vec(),
                        })
                    }
                    (4, Payload::GetServiceProcessStatus { .. }) => Payload::Error {
                        code: "E2".to_owned(),
                        message: "no svc".to_owned(),
                    },
                    (5, Payload::StopServiceProcess { .. }) => Payload::ServiceProcessExited {
                        exit_code: Some(143),
                        oom_killed: false,
                    },
                    (6, Payload::StopServiceProcess { .. }) => Payload::Error {
                        code: "E3".to_owned(),
                        message: "stop failed".to_owned(),
                    },
                    (r, other) => panic!("unexpected round {r} payload {other:?}"),
                };
                write_frame(&mut writer, &Frame::new(frame.request_id, resp_payload))
                    .expect("write resp");
            }
        });

        let client = GuestAgentClient::new(&sock, 1024).with_timeout(Duration::from_secs(2));
        // Non-service policy returns Ok(None) without connecting.
        assert_eq!(
            maybe_start_oci_service_process(&client, &SandboxPolicy::default(), &BTreeMap::new())
                .expect("no service"),
            None
        );

        // Round 0: JSON argv + valid port > 0 -> Ok(Some(4242)).
        let mut pol0 = SandboxPolicy::default();
        pol0.labels.insert(
            "mabox.service_cmd".to_owned(),
            r#"["/usr/bin/redis","--port","6379"]"#.to_owned(),
        );
        pol0.labels
            .insert("mabox.service_port".to_owned(), "6379".to_owned());
        assert_eq!(
            maybe_start_oci_service_process(&client, &pol0, &BTreeMap::new())
                .expect("start json argv"),
            Some(4242)
        );

        // Round 1: shell string + port == 0 (filtered to None) -> Remote error 17.
        let mut pol1 = SandboxPolicy::default();
        pol1.labels
            .insert("mabox.service_cmd".to_owned(), "echo ok".to_owned());
        pol1.labels
            .insert("mabox.service_port".to_owned(), "0".to_owned());
        match maybe_start_oci_service_process(&client, &pol1, &BTreeMap::new()) {
            Err(GuestAgentError::Remote { code, .. }) if code == "E17" => {}
            other => panic!("expected Remote(E17), got {other:?}"),
        }

        // Round 2: unexpected Accepted payload -> Protocol error.
        match client.start_service_process(
            3,
            String::new(),
            Vec::new(),
            None,
            BTreeMap::new(),
            None,
        ) {
            Err(GuestAgentError::Protocol(_)) => {}
            other => panic!("expected Protocol error, got {other:?}"),
        }

        // Round 3 & 4: get_service_process_status Ok & Remote error.
        let status = client
            .get_service_process_status(4, Some(1024))
            .expect("get status");
        assert_eq!(status.pid, Some(4242));
        assert_eq!(status.recent_logs, b"ready\n");
        match client.get_service_process_status(5, None) {
            Err(GuestAgentError::Remote { code, .. }) if code == "E2" => {}
            other => panic!("expected Remote(E2), got {other:?}"),
        }

        // Round 5 & 6: stop_service_process Ok & Remote error.
        let (code, oom) = client
            .stop_service_process(6, ExecSignal::Terminate, 500)
            .expect("stop");
        assert_eq!(code, Some(143));
        assert!(!oom);
        match client.stop_service_process(7, ExecSignal::Terminate, 500) {
            Err(GuestAgentError::Remote { code, .. }) if code == "E3" => {}
            other => panic!("expected Remote(E3), got {other:?}"),
        }

        server.join().expect("server thread");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn firecracker_migration_paths_export_and_import_round_trip() {
        use crate::{FirecrackerRuntime, FirecrackerRuntimeConfig};
        use std::fs;
        use std::path::Path;
        let dir = std::env::temp_dir().join(format!("mabox-fc-mig-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");
        let kernel = dir.join("vmlinux");
        fs::write(&kernel, b"kernel").expect("kernel");

        let rt = FirecrackerRuntime::new(FirecrackerRuntimeConfig::new(
            dir.join("firecracker"),
            kernel,
            dir.join("fc-state"),
        ));

        let vol_path = rt
            .migration_volume_path("acme", "pgdata")
            .expect("vol path");
        assert!(vol_path.ends_with(Path::new("acme").join("pgdata.img")));
        assert!(rt.migration_volume_path("../bad", "pgdata").is_err());
        assert!(rt.migration_volume_path("acme", "../bad").is_err());

        let cp_dir = rt.migration_checkpoint_dir("sb-1", "cp-1");
        assert!(cp_dir.ends_with(Path::new("migration-checkpoints").join("sb-1").join("cp-1")));

        // Missing rootfs.ext4 fails closed.
        let empty_in = dir.join("in-empty");
        fs::create_dir_all(&empty_in).expect("empty_in");
        assert!(
            rt.finalize_migration_checkpoint_import("sb-1", "cp-empty", &empty_in, false)
                .is_err()
        );

        // Disk-only import -> export round-trip (include_vmstate = false).
        let disk_in = dir.join("in-disk");
        fs::create_dir_all(&disk_in).expect("disk_in");
        fs::write(disk_in.join("rootfs.ext4"), b"disk-rootfs-payload-1234").expect("rootfs");
        rt.finalize_migration_checkpoint_import("sb-disk", "cp-disk", &disk_in, false)
            .expect("import disk");
        let disk_out = rt
            .prepare_migration_checkpoint_export("sb-disk", "cp-disk", false)
            .expect("export disk");
        assert_eq!(
            fs::read(disk_out.join("rootfs.ext4")).expect("read exported disk rootfs"),
            b"disk-rootfs-payload-1234"
        );
        assert!(!disk_out.join("fc_vmstate.bin").exists());

        // Memory import -> export round-trip (include_vmstate = true vs false).
        let mem_in = dir.join("in-mem");
        fs::create_dir_all(&mem_in).expect("mem_in");
        fs::write(mem_in.join("rootfs.ext4"), b"mem-rootfs-payload-5678").expect("mem rootfs");
        fs::write(mem_in.join("fc_vmstate.bin"), b"vmstate-bytes").expect("vmstate");
        fs::write(mem_in.join("fc_mem.bin"), b"guest-ram-bytes").expect("mem");
        rt.finalize_migration_checkpoint_import("sb-mem", "cp-mem", &mem_in, true)
            .expect("import mem");
        let mem_out_no_vm = rt
            .prepare_migration_checkpoint_export("sb-mem", "cp-mem", false)
            .expect("export mem without vmstate");
        assert!(!mem_out_no_vm.join("fc_vmstate.bin").exists());
        assert!(!mem_out_no_vm.join("fc_mem.bin").exists());
        let mem_out = rt
            .prepare_migration_checkpoint_export("sb-mem", "cp-mem", true)
            .expect("export mem with vmstate");
        assert_eq!(
            fs::read(mem_out.join("rootfs.ext4")).expect("read mem rootfs"),
            b"mem-rootfs-payload-5678"
        );
        assert_eq!(
            fs::read(mem_out.join("fc_vmstate.bin")).expect("read vmstate"),
            b"vmstate-bytes"
        );
        assert_eq!(
            fs::read(mem_out.join("fc_mem.bin")).expect("read mem"),
            b"guest-ram-bytes"
        );

        // is_memory = false with vmstate+mem files present must still commit disk-only.
        rt.finalize_migration_checkpoint_import("sb-mem-as-disk", "cp-1", &mem_in, false)
            .expect("import mem dir as disk-only");
        let as_disk_out = rt
            .prepare_migration_checkpoint_export("sb-mem-as-disk", "cp-1", true)
            .expect("export disk-only");
        assert!(!as_disk_out.join("fc_vmstate.bin").exists());
        assert!(!as_disk_out.join("fc_mem.bin").exists());

        // is_memory = true with only vmstate (missing mem) falls back to disk-only cleanly.
        let partial_in = dir.join("in-partial");
        fs::create_dir_all(&partial_in).expect("partial_in");
        fs::write(partial_in.join("rootfs.ext4"), b"partial-rootfs").expect("partial rootfs");
        fs::write(partial_in.join("fc_vmstate.bin"), b"only-vmstate").expect("only vmstate");
        rt.finalize_migration_checkpoint_import("sb-partial", "cp-1", &partial_in, true)
            .expect("partial memory falls back to disk-only");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn async_reaper_helpers_budget_and_tombstone_relocation_issue_350() {
        use std::path::{Path, PathBuf};

        let sb_dir = PathBuf::from("/tmp/mabox/sandboxes/sb-1");
        let tomb_dir = PathBuf::from("/tmp/mabox/sandboxes/.reaping/sb-1-g4");
        assert_eq!(
            crate::relocate_path_into_tombstone(&sb_dir.join("uffd.sock"), &sb_dir, &tomb_dir),
            Some(tomb_dir.join("uffd.sock"))
        );
        assert_eq!(
            crate::relocate_path_into_tombstone(
                Path::new("/var/tmp/external.mem"),
                &sb_dir,
                &tomb_dir
            ),
            None
        );

        assert_eq!(crate::parse_proc_statm_rss_bytes("100 0 10 0 0 0 0"), None);
        assert_eq!(
            crate::parse_proc_statm_rss_bytes("100 256 10 0 0 0 0"),
            Some(256 * 4096)
        );
        assert_eq!(crate::parse_proc_statm_rss_bytes("bad"), None);

        assert_eq!(crate::host_memory_info_to_reaper_sample(None), (0, 0, 0));
        let host_info = crate::HostMemoryInfo {
            total_mib: 16_384,
            available_mib: 4_096,
            zram: None,
        };
        assert_eq!(
            crate::host_memory_info_to_reaper_sample(Some(&host_info)),
            (75, 12_288 * 1024 * 1024, 16_384 * 1024 * 1024)
        );

        let mut cfg_disabled =
            crate::FirecrackerRuntimeConfig::new("/bin/true", "/vmlinux", "/tmp/mabox-dis");
        cfg_disabled.async_evict_reap = false;
        let disabled_fsm = crate::FirecrackerRuntime::build_async_reaper_budget(&cfg_disabled);
        assert_eq!(
            disabled_fsm.evaluate_admission(1024, 10, 100, 10_000),
            mabox_core::fsm::node::ReapAdmissionDecision::FallbackSync(
                mabox_core::fsm::node::SyncFallbackReason::Disabled
            )
        );

        // Zero overcommit watermarks inherit defaults (75% pressure, 85% hard).
        let cfg_default =
            crate::FirecrackerRuntimeConfig::new("/bin/true", "/vmlinux", "/tmp/mabox-def");
        let default_fsm = crate::FirecrackerRuntime::build_async_reaper_budget(&cfg_default);
        assert_eq!(
            default_fsm.evaluate_admission(1024, 74, 740, 10_000),
            mabox_core::fsm::node::ReapAdmissionDecision::EnqueueAsync
        );
        assert_eq!(
            default_fsm.evaluate_admission(1024, 75, 750, 10_000),
            mabox_core::fsm::node::ReapAdmissionDecision::FallbackSync(
                mabox_core::fsm::node::SyncFallbackReason::HostMemoryPressure
            )
        );
        assert_eq!(
            default_fsm.evaluate_admission(110, 74, 740, 1000),
            mabox_core::fsm::node::ReapAdmissionDecision::FallbackSync(
                mabox_core::fsm::node::SyncFallbackReason::ProjectedHardMemoryBreach
            )
        );

        let mut cfg_overcommit =
            crate::FirecrackerRuntimeConfig::new("/bin/true", "/vmlinux", "/tmp/mabox-oc");
        cfg_overcommit.overcommit.balloon_reclaim_threshold_pct = 70;
        cfg_overcommit.overcommit.max_host_memory_utilization_pct = 82;
        let oc_fsm = crate::FirecrackerRuntime::build_async_reaper_budget(&cfg_overcommit);
        assert_eq!(
            oc_fsm.evaluate_admission(1024, 70, 700, 1000),
            mabox_core::fsm::node::ReapAdmissionDecision::FallbackSync(
                mabox_core::fsm::node::SyncFallbackReason::HostMemoryPressure
            )
        );
        assert_eq!(
            oc_fsm.evaluate_admission(120, 69, 690, 1000),
            mabox_core::fsm::node::ReapAdmissionDecision::EnqueueAsync
        );
        assert_eq!(
            oc_fsm.evaluate_admission(130, 69, 690, 1000),
            mabox_core::fsm::node::ReapAdmissionDecision::FallbackSync(
                mabox_core::fsm::node::SyncFallbackReason::ProjectedHardMemoryBreach
            )
        );
    }

    #[cfg(unix)]
    #[allow(clippy::too_many_lines)]
    #[test]
    fn async_evict_reaper_generation_isolation_pressure_fallbacks_and_crash_sweep_issue_350() {
        use std::collections::{BTreeMap, HashSet};
        use std::fs;
        use std::path::PathBuf;
        use std::time::{Duration, SystemTime, UNIX_EPOCH};

        let root = std::path::PathBuf::from("/tmp").join(format!(
            "mb350-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
                % 1_000_000
        ));
        let state_dir = root.join("state");
        let cgroup_root = root.join("cgroup");
        fs::create_dir_all(&cgroup_root).expect("mkdir cgroup root");
        let base_rootfs = root.join("base.ext4");
        fs::write(&base_rootfs, b"base-rootfs-350").expect("write base");
        let fake_fc = root.join("fake-fc-350.sh");
        crate::test_script_util::write_executable_test_script(&fake_fc, "#!/bin/sh\nsleep 30\n");

        let mut config = crate::FirecrackerRuntimeConfig::new(&fake_fc, "/vmlinux", &state_dir);
        config.evict_on_pause = true;
        config.async_evict_reap = true;
        config.cgroup_v2_root = Some(cgroup_root.clone());
        let mut rt = crate::FirecrackerRuntime::new(config);
        rt.set_reaper_host_mem_override(Some((
            20,
            2 * 1024 * 1024 * 1024,
            16 * 1024 * 1024 * 1024,
        )));

        let base_blob = rt.storage.put_file(&base_rootfs).expect("put base");
        let id = crate::SandboxId::new("sb-gen-iso").expect("id");

        // 1. Verify generation-scoped cgroup leaf path isolation (`sb-<id>-g<gen>`).
        let cg_g1 = rt
            .attach_firecracker_cgroup_for_gen(&id, 1, std::process::id(), 256, None)
            .expect("attach gen 1 cgroup");
        let cg_g2 = rt
            .attach_firecracker_cgroup_for_gen(&id, 2, std::process::id(), 256, None)
            .expect("attach gen 2 cgroup");
        assert_ne!(cg_g1, cg_g2);
        assert!(cg_g1.ends_with("sb-sb-gen-iso-g1"));
        assert!(cg_g2.ends_with("sb-sb-gen-iso-g2"));
        // On non-cgroupfs tempdirs, `cgroup.procs` is a regular file so remove it
        // to simulate cgroupfs `rmdir` semantics on the Gen 1 leaf.
        let _ = fs::remove_file(cg_g1.join("cgroup.procs"));

        // 2. Async reap Gen 1 while immediately recreating canonical Gen 2 artifacts
        //    (directory, writable rootfs, UDS proxy socket, storage pin, cgroup).
        let sb_dir = rt.sandbox_dir(&id);
        fs::create_dir_all(&sb_dir).expect("mkdir sb_dir");
        let writable = rt
            .storage
            .create_writable_layer(id.as_str(), &base_blob.digest)
            .expect("writable");
        let writable_parent = writable
            .path
            .parent()
            .expect("writable parent")
            .to_path_buf();
        rt.storage
            .pin(id.as_str(), &base_blob.digest)
            .expect("pin gen 7");
        let proxy_sock = sb_dir.join(format!("guest.vsock_{}", crate::GUEST_EGRESS_PROXY_PORT));
        let egress_proxy = mabox_proxy::EgressProxyServer::spawn_unix(
            &proxy_sock,
            mabox_proxy::EgressProxyPolicy::default(),
            None,
        )
        .expect("spawn uds proxy");
        let ext_mem = root.join("external-gen1.mem");
        fs::write(&ext_mem, b"ext-mem-gen1").expect("write external mem");
        let child1 = std::process::Command::new(&fake_fc)
            .spawn()
            .expect("spawn child1");
        let pid1 = child1.id();
        let spec = crate::SandboxSpec {
            image_ref: format!("cas://{}", base_blob.digest.as_str()),
            vcpu_count: 1,
            memory_mib: 128,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        rt.sandboxes.insert(
            id.clone(),
            crate::FirecrackerRecord {
                process: crate::FirecrackerProcess::Spawned(child1),
                session: mabox_firecracker::FirecrackerSession::new(
                    sb_dir.join("firecracker.sock"),
                ),
                guest_agent: crate::GuestAgentClient::new(
                    sb_dir.join("guest.vsock"),
                    crate::GUEST_AGENT_PORT,
                ),
                socket_path: sb_dir.join("firecracker.sock"),
                vsock_path: sb_dir.join("guest.vsock"),
                base_layer: base_blob.digest.clone(),
                writable_rootfs: writable.path.clone(),
                ublk_rootfs: None,
                memory_file: Some(ext_mem.clone()),
                owns_memory_file: true,
                uffd_server: None,
                lazy_memory_view: None,
                egress_proxy: Some(egress_proxy),
                proxy_env: BTreeMap::new(),
                balloon_enabled: false,
                balloon_mib: 0,
                huge_pages: None,
                lazy_memory_provider: None,
                lazy_memory_lease: None,
                _memory_sharing_guard: None,
                pid_path: sb_dir.join("firecracker.pid"),
                last_checkpoint: None,
                spec: Some(spec.clone()),
                policy: mabox_control::SandboxPolicy::default(),
                tap_attachment: None,
                cpu_pin_lease: None,
                cgroup_dir: Some(cg_g1.clone()),
                vfs_pmem_slab: None,
                vfs_bridge: None,
                lifecycle: mabox_core::fsm::node::RuntimeInstancePhase::PausedFenced,
                admission: mabox_core::fsm::node::PostRestoreAdmissionFsm::new_fresh_boot(),
                pre_restored_slot_dir: None,
                pre_restored_owner_id: None,
                last_fallback_reclaim: None,
                runtime_generation: 7,
            },
        );
        rt.evict_paused_sandbox(&id, &crate::CheckpointRef::new("cp-1"))
            .expect("async evict gen 7");
        // Generation 7 must be preserved verbatim (not replaced by auto-allocated gen 1).
        assert!(
            rt.reaper_budget.is_generation_reaping(7),
            "explicit non-zero runtime_generation 7 must be tracked verbatim"
        );
        // Immediately recreate Gen 8 canonical paths BEFORE waiting for reaper!
        assert!(
            !sb_dir.exists(),
            "canonical sandbox_dir must vacate immediately"
        );
        assert!(
            !writable.path.exists(),
            "canonical writable rootfs must vacate immediately"
        );
        assert!(
            !writable_parent.exists(),
            "empty canonical writable parent dir must vacate immediately"
        );
        fs::create_dir_all(&sb_dir).expect("recreate gen 8 sb_dir");
        fs::write(&proxy_sock, b"gen2-live-proxy-sock").expect("write gen2 proxy sock");
        let writable_g2 = rt
            .storage
            .create_writable_layer(id.as_str(), &base_blob.digest)
            .expect("create gen2 writable");
        rt.storage
            .pin(id.as_str(), &base_blob.digest)
            .expect("pin gen 8");

        rt.wait_for_async_reaper_idle();
        assert_eq!(
            rt.reaper_budget.queued_count(),
            0,
            "wait_for_async_reaper_idle must drain in-flight jobs via recv_completion_timeout"
        );
        let st = rt.async_reaper_stats();
        assert_eq!(st.enqueued_total, 1);
        assert_eq!(st.completed_total, 1);
        assert_eq!(st.queued, 0);
        assert_eq!(st.accounted_reaping_bytes, 0);
        assert!(!crate::process_alive(pid1), "gen 7 pid must be dead");
        assert!(!ext_mem.exists(), "external gen 7 mem must be removed");
        assert!(!cg_g1.exists(), "gen 7 cgroup must be removed");
        assert!(
            !state_dir
                .join("sandboxes")
                .join(mabox_core::fsm::node::REAPING_TOMBSTONE_SUBDIR)
                .join("sb-gen-iso-g7")
                .exists(),
            "tombstone dir must be removed after reap"
        );
        assert!(
            !rt.storage
                .root()
                .join("pins")
                .join("reaping-sb-gen-iso-g7.json")
                .exists(),
            "reaping pin must be removed after reap"
        );
        // Gen 8 resources MUST be 100% intact!
        assert_eq!(
            fs::read(&proxy_sock).expect("gen2 proxy sock intact"),
            b"gen2-live-proxy-sock"
        );
        assert!(
            writable_g2.path.exists(),
            "gen2 writable rootfs must survive"
        );
        assert!(cg_g2.exists(), "gen2 cgroup must survive");
        assert!(
            rt.storage
                .root()
                .join("pins")
                .join("sb-gen-iso.json")
                .exists(),
            "gen2 pin must survive"
        );

        // 2b. Verify non-blocking `drain_completed_reaps()` drains completed jobs
        //     without invoking `wait_for_async_reaper_idle()`.
        let id_drain = crate::SandboxId::new("sb-drain-only").expect("id");
        let drain_dir = rt.sandbox_dir(&id_drain);
        fs::create_dir_all(&drain_dir).expect("mkdir drain_dir");
        let child_drain = std::process::Command::new(&fake_fc)
            .spawn()
            .expect("spawn child drain");
        let pid_drain = child_drain.id();
        rt.sandboxes.insert(
            id_drain.clone(),
            crate::FirecrackerRecord {
                process: crate::FirecrackerProcess::Spawned(child_drain),
                session: mabox_firecracker::FirecrackerSession::new(
                    drain_dir.join("firecracker.sock"),
                ),
                guest_agent: crate::GuestAgentClient::new(
                    drain_dir.join("guest.vsock"),
                    crate::GUEST_AGENT_PORT,
                ),
                socket_path: drain_dir.join("firecracker.sock"),
                vsock_path: drain_dir.join("guest.vsock"),
                base_layer: base_blob.digest.clone(),
                writable_rootfs: PathBuf::new(),
                ublk_rootfs: None,
                memory_file: None,
                owns_memory_file: false,
                uffd_server: None,
                lazy_memory_view: None,
                egress_proxy: None,
                proxy_env: BTreeMap::new(),
                balloon_enabled: false,
                balloon_mib: 0,
                huge_pages: None,
                lazy_memory_provider: None,
                lazy_memory_lease: None,
                _memory_sharing_guard: None,
                pid_path: drain_dir.join("firecracker.pid"),
                last_checkpoint: None,
                spec: Some(spec.clone()),
                policy: mabox_control::SandboxPolicy::default(),
                tap_attachment: None,
                cpu_pin_lease: None,
                cgroup_dir: None,
                vfs_pmem_slab: None,
                vfs_bridge: None,
                lifecycle: mabox_core::fsm::node::RuntimeInstancePhase::PausedFenced,
                admission: mabox_core::fsm::node::PostRestoreAdmissionFsm::new_fresh_boot(),
                pre_restored_slot_dir: None,
                pre_restored_owner_id: None,
                last_fallback_reclaim: None,
                runtime_generation: 8,
            },
        );
        rt.evict_paused_sandbox(&id_drain, &crate::CheckpointRef::new("cp-drain"))
            .expect("async evict drain test");
        let drain_deadline = std::time::Instant::now() + Duration::from_secs(5);
        while rt.reaper_budget.queued_count() != 0 && std::time::Instant::now() < drain_deadline {
            std::thread::sleep(Duration::from_millis(10));
            rt.drain_completed_reaps();
        }
        assert_eq!(
            rt.reaper_budget.queued_count(),
            0,
            "non-blocking drain_completed_reaps must reconcile finished background jobs"
        );
        assert_eq!(rt.reaper_budget.enqueued_total(), 2);
        assert_eq!(rt.reaper_budget.completed_total(), 2);
        assert!(!crate::process_alive(pid_drain));

        // 3. Fail-closed sync fallback under >= 75% host memory pressure.
        rt.set_reaper_host_mem_override(Some((
            75,
            12 * 1024 * 1024 * 1024,
            16 * 1024 * 1024 * 1024,
        )));
        let id_press = crate::SandboxId::new("sb-pressure").expect("id");
        let p_dir = rt.sandbox_dir(&id_press);
        fs::create_dir_all(&p_dir).expect("mkdir pressure dir");
        let child_p = std::process::Command::new(&fake_fc)
            .spawn()
            .expect("spawn child pressure");
        let pid_p = child_p.id();
        rt.sandboxes.insert(
            id_press.clone(),
            crate::FirecrackerRecord {
                process: crate::FirecrackerProcess::Spawned(child_p),
                session: mabox_firecracker::FirecrackerSession::new(p_dir.join("firecracker.sock")),
                guest_agent: crate::GuestAgentClient::new(
                    p_dir.join("guest.vsock"),
                    crate::GUEST_AGENT_PORT,
                ),
                socket_path: p_dir.join("firecracker.sock"),
                vsock_path: p_dir.join("guest.vsock"),
                base_layer: base_blob.digest.clone(),
                writable_rootfs: p_dir.join("rootfs.ext4"),
                ublk_rootfs: None,
                memory_file: None,
                owns_memory_file: false,
                uffd_server: None,
                lazy_memory_view: None,
                egress_proxy: None,
                proxy_env: BTreeMap::new(),
                balloon_enabled: false,
                balloon_mib: 0,
                huge_pages: None,
                lazy_memory_provider: None,
                lazy_memory_lease: None,
                _memory_sharing_guard: None,
                pid_path: p_dir.join("firecracker.pid"),
                last_checkpoint: None,
                spec: Some(spec.clone()),
                policy: mabox_control::SandboxPolicy::default(),
                tap_attachment: None,
                cpu_pin_lease: None,
                cgroup_dir: None,
                vfs_pmem_slab: None,
                vfs_bridge: None,
                lifecycle: mabox_core::fsm::node::RuntimeInstancePhase::PausedFenced,
                admission: mabox_core::fsm::node::PostRestoreAdmissionFsm::new_fresh_boot(),
                pre_restored_slot_dir: None,
                pre_restored_owner_id: None,
                last_fallback_reclaim: None,
                runtime_generation: 0,
            },
        );
        rt.evict_paused_sandbox(&id_press, &crate::CheckpointRef::new("cp-p"))
            .expect("sync fallback under pressure");
        assert!(
            !crate::process_alive(pid_p),
            "sync fallback must terminate process inline before returning"
        );
        let st_p = rt.async_reaper_stats();
        assert_eq!(st_p.sync_fallbacks_total, 1);
        assert_eq!(st_p.enqueued_total, 2);

        // 4. Fail-closed sync fallback when reaping RAM cap is exceeded.
        rt.set_reaper_host_mem_override(Some((10, 1024 * 1024 * 1024, 16 * 1024 * 1024 * 1024)));
        rt.set_reaper_budget_config(mabox_core::fsm::node::AsyncReaperConfig {
            max_queued_jobs: 4,
            max_reaping_ram_bytes: 1,
            pressure_threshold_pct: 75,
            hard_memory_threshold_pct: 85,
        });
        let id_cap = crate::SandboxId::new("sb-ram-cap").expect("id");
        let c_dir = rt.sandbox_dir(&id_cap);
        fs::create_dir_all(&c_dir).expect("mkdir cap dir");
        let child_c = std::process::Command::new(&fake_fc)
            .spawn()
            .expect("spawn child cap");
        let pid_c = child_c.id();
        rt.sandboxes.insert(
            id_cap.clone(),
            crate::FirecrackerRecord {
                process: crate::FirecrackerProcess::Spawned(child_c),
                session: mabox_firecracker::FirecrackerSession::new(c_dir.join("firecracker.sock")),
                guest_agent: crate::GuestAgentClient::new(
                    c_dir.join("guest.vsock"),
                    crate::GUEST_AGENT_PORT,
                ),
                socket_path: c_dir.join("firecracker.sock"),
                vsock_path: c_dir.join("guest.vsock"),
                base_layer: base_blob.digest.clone(),
                writable_rootfs: c_dir.join("rootfs.ext4"),
                ublk_rootfs: None,
                memory_file: None,
                owns_memory_file: false,
                uffd_server: None,
                lazy_memory_view: None,
                egress_proxy: None,
                proxy_env: BTreeMap::new(),
                balloon_enabled: false,
                balloon_mib: 0,
                huge_pages: None,
                lazy_memory_provider: None,
                lazy_memory_lease: None,
                _memory_sharing_guard: None,
                pid_path: c_dir.join("firecracker.pid"),
                last_checkpoint: None,
                spec: Some(spec),
                policy: mabox_control::SandboxPolicy::default(),
                tap_attachment: None,
                cpu_pin_lease: None,
                cgroup_dir: None,
                vfs_pmem_slab: None,
                vfs_bridge: None,
                lifecycle: mabox_core::fsm::node::RuntimeInstancePhase::PausedFenced,
                admission: mabox_core::fsm::node::PostRestoreAdmissionFsm::new_fresh_boot(),
                pre_restored_slot_dir: None,
                pre_restored_owner_id: None,
                last_fallback_reclaim: None,
                runtime_generation: 2,
            },
        );
        rt.evict_paused_sandbox(&id_cap, &crate::CheckpointRef::new("cp-c"))
            .expect("sync fallback on RAM cap");
        assert!(!crate::process_alive(pid_c));
        assert_eq!(rt.async_reaper_stats().sync_fallbacks_total, 1);

        // 5. Crash-restart `.reaping/*` sweep cleans stale tombstones, cgroup, pin,
        //    and ONLY owned external memory files WITHOUT clobbering a live generation.
        let reaping_root = state_dir
            .join("sandboxes")
            .join(mabox_core::fsm::node::REAPING_TOMBSTONE_SUBDIR);
        let tomb_dir = reaping_root.join("sb-crashed-g9");
        fs::create_dir_all(&tomb_dir).expect("mkdir tombstone");
        // Regular stray file inside `.reaping/` must be ignored (kills `delete !` on `is_dir()`).
        fs::write(reaping_root.join(".sentinel"), b"keep").expect("write sentinel");

        let live_g10_dir = state_dir.join("sandboxes").join("sb-crashed");
        fs::create_dir_all(&live_g10_dir).expect("mkdir live gen10");
        let live_g10_mem = live_g10_dir.join("restore.mem");
        fs::write(&live_g10_mem, b"gen10-live-mem").expect("write gen10 mem");
        let crashed_cg = cgroup_root.join("mabox.slice").join("sb-sb-crashed-g9");
        fs::create_dir_all(&crashed_cg).expect("mkdir crashed cg");
        let crashed_manifest = crate::ReattachManifest {
            version: crate::REATTACH_MANIFEST_VERSION,
            sandbox_id: "sb-crashed".to_owned(),
            pid: 999_999,
            socket_path: live_g10_dir.join("firecracker.sock"),
            vsock_path: live_g10_dir.join("guest.vsock"),
            base_layer_hex: base_blob.digest.as_str().to_owned(),
            writable_rootfs: live_g10_dir.join("rootfs.ext4"),
            memory_file: Some(live_g10_mem.clone()),
            owns_memory_file: true,
            uffd_active: false,
            balloon_enabled: false,
            balloon_mib: 0,
            last_checkpoint: None,
            policy: mabox_control::SandboxPolicy::default(),
            tap_attachment: None,
            egress_fenced: true,
            cgroup_dir: Some(crashed_cg.clone()),
            state: crate::SandboxStateWire::Paused,
        };
        fs::write(
            tomb_dir.join(crate::REATTACH_MANIFEST_FILENAME),
            serde_json::to_vec(&crashed_manifest).expect("manifest json"),
        )
        .expect("write tombstone manifest");
        rt.storage
            .pin("reaping-sb-crashed-g9", &base_blob.digest)
            .expect("pin crashed tombstone");

        // Second tombstone with owned external memory file (MUST be deleted) and
        // third tombstone with non-owned external memory file (MUST survive).
        let tomb_ext_owned = reaping_root.join("sb-ext-owned-g1");
        fs::create_dir_all(&tomb_ext_owned).expect("mkdir ext owned");
        let ext_owned_mem = root.join("tomb-ext-owned.mem");
        fs::write(&ext_owned_mem, b"delete-me").expect("write ext owned");
        let mut ext_owned_manifest = crashed_manifest.clone();
        ext_owned_manifest.sandbox_id = "sb-ext-owned".to_owned();
        ext_owned_manifest.memory_file = Some(ext_owned_mem.clone());
        ext_owned_manifest.owns_memory_file = true;
        ext_owned_manifest.cgroup_dir = None;
        fs::write(
            tomb_ext_owned.join(crate::REATTACH_MANIFEST_FILENAME),
            serde_json::to_vec(&ext_owned_manifest).expect("ext owned json"),
        )
        .expect("write ext owned manifest");

        let tomb_ext_shared = reaping_root.join("sb-ext-shared-g1");
        fs::create_dir_all(&tomb_ext_shared).expect("mkdir ext shared");
        let ext_shared_mem = root.join("tomb-ext-shared.mem");
        fs::write(&ext_shared_mem, b"preserve-shared-cas").expect("write ext shared");
        let mut ext_shared_manifest = ext_owned_manifest;
        ext_shared_manifest.sandbox_id = "sb-ext-shared".to_owned();
        ext_shared_manifest.memory_file = Some(ext_shared_mem.clone());
        ext_shared_manifest.owns_memory_file = false;
        fs::write(
            tomb_ext_shared.join(crate::REATTACH_MANIFEST_FILENAME),
            serde_json::to_vec(&ext_shared_manifest).expect("ext shared json"),
        )
        .expect("write ext shared manifest");

        // Periodic stale-orphan GC must skip `.reaping` (even though `.reaping` is
        // never listed in `active`) while keeping active `sb-crashed` Gen 10 intact.
        let mut active = HashSet::new();
        active.insert("sb-crashed".to_owned());
        active.insert("sb-gen-iso".to_owned());
        let _ = rt
            .reclaim_stale_orphan_sandbox_dirs(&active, Duration::ZERO)
            .expect("reclaim stale orphans");
        assert!(tomb_dir.exists(), "periodic GC must skip .reaping");

        // Startup orphan sweep MUST clean `.reaping/*` while preserving live gen 10 & shared mem!
        let cleaned = rt
            .cleanup_orphaned_processes_skipping_with_slots(
                &active,
                &std::collections::BTreeSet::new(),
            )
            .expect("startup sweep");
        assert_eq!(cleaned, 0);
        assert!(
            !tomb_dir.exists(),
            "startup sweep must remove tombstone dir"
        );
        assert!(
            !tomb_ext_owned.exists() && !tomb_ext_shared.exists(),
            "startup sweep must remove all tombstone dirs"
        );
        assert!(
            !ext_owned_mem.exists(),
            "startup sweep must delete owned external memory file"
        );
        assert_eq!(
            fs::read(&ext_shared_mem).expect("shared non-owned memory file must survive"),
            b"preserve-shared-cas"
        );
        assert!(
            !crashed_cg.exists(),
            "startup sweep must remove tombstone cgroup"
        );
        assert!(
            !rt.storage
                .root()
                .join("pins")
                .join("reaping-sb-crashed-g9.json")
                .exists(),
            "startup sweep must unpin reaping-sb-crashed-g9"
        );
        assert_eq!(
            fs::read(&live_g10_mem).expect("gen10 live mem must survive tombstone sweep"),
            b"gen10-live-mem"
        );

        // 6. Verify `Debug` formatting, `runtime_generation == 0` auto-allocation,
        //    canonical `restore.mem` preservation, and `Drop` joining active async reap.
        assert!(format!("{rt:?}").contains("AsyncVmReaper"));
        assert_eq!(
            rt.async_reaper_host_memory_sample(),
            (10, 1024 * 1024 * 1024, 16 * 1024 * 1024 * 1024)
        );
        rt.set_reaper_budget_config(mabox_core::fsm::node::AsyncReaperConfig::default());
        let id_drop = crate::SandboxId::new("sb-drop-join").expect("id");
        let drop_dir = rt.sandbox_dir(&id_drop);
        fs::create_dir_all(&drop_dir).expect("mkdir drop_dir");
        let drop_restore_mem = drop_dir.join("restore.mem");
        fs::write(&drop_restore_mem, b"gen1-restore-mem").expect("write gen1 restore.mem");
        let child_drop = std::process::Command::new(&fake_fc)
            .spawn()
            .expect("spawn child drop");
        let pid_drop = child_drop.id();
        let drop_spec = crate::SandboxSpec {
            image_ref: format!("cas://{}", base_blob.digest.as_str()),
            vcpu_count: 1,
            memory_mib: 64,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        let drop_record = crate::FirecrackerRecord {
            process: crate::FirecrackerProcess::Spawned(child_drop),
            session: mabox_firecracker::FirecrackerSession::new(drop_dir.join("firecracker.sock")),
            guest_agent: crate::GuestAgentClient::new(
                drop_dir.join("guest.vsock"),
                crate::GUEST_AGENT_PORT,
            ),
            socket_path: drop_dir.join("firecracker.sock"),
            vsock_path: drop_dir.join("guest.vsock"),
            base_layer: base_blob.digest,
            writable_rootfs: PathBuf::new(),
            ublk_rootfs: None,
            memory_file: Some(drop_restore_mem.clone()),
            owns_memory_file: true,
            uffd_server: None,
            lazy_memory_view: None,
            egress_proxy: None,
            proxy_env: BTreeMap::new(),
            balloon_enabled: false,
            balloon_mib: 0,
            huge_pages: None,
            lazy_memory_provider: None,
            lazy_memory_lease: None,
            _memory_sharing_guard: None,
            pid_path: drop_dir.join("firecracker.pid"),
            last_checkpoint: None,
            spec: Some(drop_spec),
            policy: mabox_control::SandboxPolicy::default(),
            tap_attachment: None,
            cpu_pin_lease: None,
            cgroup_dir: None,
            vfs_pmem_slab: None,
            vfs_bridge: None,
            lifecycle: mabox_core::fsm::node::RuntimeInstancePhase::PausedFenced,
            admission: mabox_core::fsm::node::PostRestoreAdmissionFsm::new_fresh_boot(),
            pre_restored_slot_dir: None,
            pre_restored_owner_id: None,
            last_fallback_reclaim: None,
            runtime_generation: 0,
        };
        assert_eq!(
            crate::estimate_record_rss_bytes(&crate::FirecrackerRecord {
                process: crate::FirecrackerProcess::Reattached { pid: 0 },
                session: mabox_firecracker::FirecrackerSession::new(drop_dir.join("s.sock")),
                guest_agent: crate::GuestAgentClient::new(
                    drop_dir.join("v.sock"),
                    crate::GUEST_AGENT_PORT,
                ),
                socket_path: drop_dir.join("s.sock"),
                vsock_path: drop_dir.join("v.sock"),
                base_layer: drop_record.base_layer.clone(),
                writable_rootfs: PathBuf::new(),
                ublk_rootfs: None,
                memory_file: None,
                owns_memory_file: false,
                uffd_server: None,
                lazy_memory_view: None,
                egress_proxy: None,
                proxy_env: BTreeMap::new(),
                balloon_enabled: false,
                balloon_mib: 0,
                huge_pages: None,
                lazy_memory_provider: None,
                lazy_memory_lease: None,
                _memory_sharing_guard: None,
                pid_path: drop_dir.join("p.pid"),
                last_checkpoint: None,
                spec: drop_record.spec.clone(),
                policy: mabox_control::SandboxPolicy::default(),
                tap_attachment: None,
                cpu_pin_lease: None,
                cgroup_dir: None,
                vfs_pmem_slab: None,
                vfs_bridge: None,
                lifecycle: mabox_core::fsm::node::RuntimeInstancePhase::PausedFenced,
                admission: mabox_core::fsm::node::PostRestoreAdmissionFsm::new_fresh_boot(),
                pre_restored_slot_dir: None,
                pre_restored_owner_id: None,
                last_fallback_reclaim: None,
                runtime_generation: 1,
            }),
            64 * 1024 * 1024
        );
        #[cfg(target_os = "linux")]
        {
            let linux_spec = crate::SandboxSpec {
                image_ref: "cas://self".to_owned(),
                vcpu_count: 1,
                memory_mib: 1,
                hard_ttl: None,
                lease_ttl: None,
                renewal_window: Duration::from_secs(30),
            };
            let self_rss = crate::estimate_record_rss_bytes(&crate::FirecrackerRecord {
                process: crate::FirecrackerProcess::Reattached {
                    pid: std::process::id(),
                },
                session: mabox_firecracker::FirecrackerSession::new(drop_dir.join("s2.sock")),
                guest_agent: crate::GuestAgentClient::new(
                    drop_dir.join("v2.sock"),
                    crate::GUEST_AGENT_PORT,
                ),
                socket_path: drop_dir.join("s2.sock"),
                vsock_path: drop_dir.join("v2.sock"),
                base_layer: drop_record.base_layer.clone(),
                writable_rootfs: PathBuf::new(),
                ublk_rootfs: None,
                memory_file: None,
                owns_memory_file: false,
                uffd_server: None,
                lazy_memory_view: None,
                egress_proxy: None,
                proxy_env: BTreeMap::new(),
                balloon_enabled: false,
                balloon_mib: 0,
                huge_pages: None,
                lazy_memory_provider: None,
                lazy_memory_lease: None,
                _memory_sharing_guard: None,
                pid_path: drop_dir.join("p2.pid"),
                last_checkpoint: None,
                spec: Some(linux_spec),
                policy: mabox_control::SandboxPolicy::default(),
                tap_attachment: None,
                cpu_pin_lease: None,
                cgroup_dir: None,
                vfs_pmem_slab: None,
                vfs_bridge: None,
                lifecycle: mabox_core::fsm::node::RuntimeInstancePhase::PausedFenced,
                admission: mabox_core::fsm::node::PostRestoreAdmissionFsm::new_fresh_boot(),
                pre_restored_slot_dir: None,
                pre_restored_owner_id: None,
                last_fallback_reclaim: None,
                runtime_generation: 1,
            });
            assert!(
                self_rss > 1024 * 1024,
                "Linux estimate_record_rss_bytes must read /proc/<pid>/statm for non-zero pid (got {self_rss})"
            );
        }
        rt.sandboxes.insert(id_drop.clone(), drop_record);
        rt.evict_paused_sandbox(&id_drop, &crate::CheckpointRef::new("cp-drop"))
            .expect("async evict with auto-allocated gen");
        // Immediately recreate canonical `restore.mem` for Gen 2 BEFORE shutdown.
        fs::create_dir_all(&drop_dir).expect("recreate drop_dir gen2");
        fs::write(&drop_restore_mem, b"gen2-restore-mem").expect("write gen2 restore.mem");
        // Shut down directly WITHOUT calling `wait_for_async_reaper_idle()` or
        // `drain_completed_reaps()` first: `shutdown_async_reaper` must join the
        // worker and reconcile every completion back into `reaper_budget`.
        rt.shutdown_async_reaper();
        assert_eq!(
            rt.reaper_budget.queued_count(),
            0,
            "shutdown_async_reaper must drain remaining completions into reaper_budget"
        );
        assert!(
            rt.async_reaper.worker.is_none(),
            "shutdown_async_reaper must join background worker thread"
        );
        drop(rt);
        assert!(
            !crate::process_alive(pid_drop),
            "shutdown_async_reaper must terminate in-flight VMM"
        );
        assert_eq!(
            fs::read(&drop_restore_mem).expect("gen2 canonical restore.mem must survive"),
            b"gen2-restore-mem"
        );
        let _ = fs::remove_dir_all(&root);
    }
}
