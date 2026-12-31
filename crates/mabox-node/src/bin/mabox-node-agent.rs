//! Firecracker node-agent entry point.
//!
//! The first transport is newline-delimited JSON over stdin/stdout. It keeps
//! the node protocol independent from HTTP, gRPC, or Kubernetes while giving
//! the single-node and cloud control planes a real executable worker to drive.

use std::collections::BTreeSet;
use std::env;
use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use mabox_control::{
    CacheNodeInfo, NodeApplyRequest, NodeEvent, NodeExecResult, NodeRole, NodeWireMessage,
    ProfileCatalog, SandboxPolicy, normalize_pool_id, read_node_frame, write_node_frame,
};
#[cfg(test)]
use mabox_core::SandboxState;
use mabox_core::{IsolationClass, RuntimeCapability, SandboxSpec};
use mabox_node::engine_kit::{
    EngineHostPresetConfig, KsmGuardrailDecision, KsmGuardrailMode, enforce_host_ksm_guardrail,
    probe_host_zram,
};
use mabox_node::{
    APPLE_MAX_CONCURRENT_MACOS_VMS, AppleVzRuntime, AppleVzRuntimeConfig, BalloonConfig,
    CloudHypervisorRuntime, CloudHypervisorRuntimeConfig, CloudRuntimePolicy, ContainerRuntime,
    ContainerRuntimeConfig, ControlTransport, CrunRuntime, CrunRuntimeConfig,
    DEFAULT_DRAIN_CONCURRENCY, DEFAULT_PEER_MAX_CONCURRENCY, DormantFsHandler, FirecrackerRuntime,
    FirecrackerRuntimeConfig, GVisorNetworkMode, GVisorPlatform, GVisorRuntime,
    GVisorRuntimeConfig, GoldenBakeRequest, HostMemoryInfo, HostPreset, HostZramStatus,
    HugePagesConfig, InMemoryRuntime, InMemoryRuntimeConfig, IsolateEngineKind, IsolateRuntime,
    IsolateRuntimeConfig, LinuxNamespaceConfig, LinuxNamespaceRuntime, LoopbackNode,
    MAX_DRAIN_CONCURRENCY, MacosVmSlotCoordinator, ManagedRuntime, NodeMetricsServerHandle,
    NodeShard, OvercommitConfig, PeerArtifactServerHandle, PeerCasChunkFetcher, PeerClientConfig,
    PeerFallbackBackend, PeerHintDirectory, PeerHrwMetadataFetcher, PeerServerConfig,
    PhysicalCoreAllocator, PreemptionProbeChain, PreemptionSeverity, RuntimeBackendKind,
    RuntimeSelection, SandboxTelemetrySnapshot, ShardedWorkerConfig, WorkerPollRequest,
    WorkerPollResponse, WslRuntime, WslRuntimeConfig, auto_worker_concurrency, auto_worker_shards,
    cleanup_sharded_orphans, detect_host_memory, detect_local_host_memory_mib,
    discover_cloud_hypervisor_bin, parse_vfio_pci_allowlist, probe_firecracker_capabilities,
    probe_host_runtime_report, probe_lazy_memory_capabilities, reattach_sharded_sandboxes,
    require_firecracker_host, resolve_availability_zone, run_sharded_worker,
    start_peer_artifact_server,
};
#[cfg(test)]
use mabox_node::{CheckpointRef, RuntimeControl};
use mabox_proxy::ingress_tunnel::{WorkerIngressRegistry, WorkerTunnelPoolHandle};
use mabox_storage::{
    CompressedObjectStore, DEFAULT_MAX_MEMORY_LAYERS, DEFAULT_REMOTE_EAGER_PREFETCH_MIB,
    DEFAULT_REMOTE_PREFETCH_CHUNKS, FilesystemObjectStore, GcsObjectStore, LayerStore,
    LayerStoreConfig, ObjectArtifactBackend, S3ObjectStore, SharedNvmeCacheBudget,
};
use mabox_uffd::{DEFAULT_PREFETCH_PAGES, is_supported as uffd_is_supported};
use mabox_vfs::{OutboundEndpointPolicy, SandboxVfsManager};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const DEFAULT_COMPRESSION_MIN_BYTES: u64 = 4 * 1024;
const DEFAULT_COMPRESSION_LEVEL: i32 = 3;
const DEFAULT_IDLE_POLL_MAX_MS: u64 = 5_000;
const DEFAULT_CONTROL_LONG_POLL_MS: u64 = 25_000;
const DEFAULT_ACTIVE_LONG_POLL_MS: u64 = 25_000;
const DEFAULT_ACTIVE_LONG_POLL_GRACE_MS: u64 = 60_000;
const DEFAULT_LOCAL_GC_INTERVAL_SECS: u64 = 600;
const DEFAULT_REMOTE_GC_INTERVAL_SECS: u64 = 300;
const DEFAULT_CACHE_ONLY_PEER_MAX_CONCURRENCY: usize = 128;
#[cfg(test)]
const SHUTDOWN_SLEEP_SLICE: Duration = Duration::from_millis(100);
const HTTP_EVENT_POOL_MAX_IDLE: usize = 16;

static SHUTTING_DOWN: AtomicBool = AtomicBool::new(false);

fn is_shutting_down() -> bool {
    SHUTTING_DOWN.load(Ordering::Acquire)
}

fn request_shutdown() {
    SHUTTING_DOWN.store(true, Ordering::SeqCst);
}

#[cfg(unix)]
fn install_shutdown_signal_handler() {
    let _ = thread::Builder::new()
        .name("mabox-node-signals".to_owned())
        .spawn(|| {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            rt.block_on(async {
                let mut sigterm =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
                let mut sigint =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()).ok();
                match (sigterm.as_mut(), sigint.as_mut()) {
                    (Some(term), Some(int)) => {
                        tokio::select! {
                            _ = term.recv() => {}
                            _ = int.recv() => {}
                        }
                    }
                    (Some(term), None) => {
                        let _ = term.recv().await;
                    }
                    (None, Some(int)) => {
                        let _ = int.recv().await;
                    }
                    (None, None) => return,
                }
                tracing::info!(
                    "mabox-node-agent received shutdown signal; draining active sandboxes"
                );
                request_shutdown();
            });
        });
}

#[cfg(not(unix))]
fn install_shutdown_signal_handler() {}

fn parse_node_role_str(raw: &str) -> Result<NodeRole, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "compute" => Ok(NodeRole::Compute),
        "cache-only" | "cache_only" | "cacheonly" => Ok(NodeRole::CacheOnly),
        other => Err(format!(
            "invalid node role {other:?}; expected 'compute' or 'cache-only'"
        )),
    }
}

fn parse_cli_invocation(
    args: &[String],
) -> Result<(String, Option<NodeRole>, Option<String>), String> {
    let mut command: Option<String> = None;
    let mut role: Option<NodeRole> = None;
    let mut availability_zone: Option<String> = None;
    let mut idx = 0_usize;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if let Some(val) = arg.strip_prefix("--role=") {
            role = Some(parse_node_role_str(val)?);
        } else if arg == "--role" {
            idx += 1;
            let val = args
                .get(idx)
                .ok_or_else(|| "--role requires a value ('compute' or 'cache-only')".to_owned())?;
            role = Some(parse_node_role_str(val)?);
        } else if let Some(val) = arg.strip_prefix("--availability-zone=") {
            availability_zone = mabox_control::normalize_availability_zone(Some(val.to_owned()));
        } else if arg == "--availability-zone" {
            idx += 1;
            let val = args
                .get(idx)
                .ok_or_else(|| "--availability-zone requires a value".to_owned())?;
            availability_zone = mabox_control::normalize_availability_zone(Some(val.to_owned()));
        } else if command.is_none() {
            command = Some(arg.to_owned());
        }
        idx += 1;
    }
    Ok((
        command.unwrap_or_else(|| "preflight".to_owned()),
        role,
        availability_zone,
    ))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    mabox_control::observability::init_tracing("mabox-node-agent");
    mabox_node::install_default_crypto_provider();
    let raw_args: Vec<String> = env::args().skip(1).collect();
    let (command, cli_role, cli_az) = parse_cli_invocation(&raw_args)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
    match command.as_str() {
        "preflight" => {
            let capabilities = require_firecracker_host()?;
            let lazy = probe_lazy_memory_capabilities();
            let host_kernel = mabox_firecracker::HostKernelCapabilities::probe_current();
            let firecracker_caps = env::var_os("MABOX_FIRECRACKER_BIN")
                .map(PathBuf::from)
                .filter(|p| p.is_file())
                .map_or_default(|p| probe_firecracker_capabilities(&p));
            let payload = serde_json::json!({
                "kvm": capabilities.kvm,
                "vsock": capabilities.vsock,
                "tun": capabilities.tun,
                "uffd": uffd_is_supported(),
                "lazy_memory": {
                    "ublk": lazy.ublk,
                    "io_uring": lazy.io_uring,
                    "soft_dirty": lazy.soft_dirty,
                    "process_vm_readv": lazy.process_vm_readv,
                    "nvme": lazy.nvme,
                },
                "host_kernel": host_kernel,
                "firecracker_caps": firecracker_caps,
            });
            println!("{payload}");
        }
        "probe" => {
            let report = probe_host_runtime_report();
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        "serve-stdio" => serve_stdio()?,
        "serve-framed-stdio" => serve_framed_stdio()?,
        "serve-tcp" => serve_tcp()?,
        "serve-control" => serve_control(cli_role, cli_az.as_deref())?,
        "bake-golden" => bake_golden()?,
        "build-template" => build_template_cli()?,
        "-h" | "--help" | "help" => print_help(),
        other => {
            eprintln!("unknown command: {other}");
            print_help();
            std::process::exit(2);
        }
    }
    Ok(())
}

fn serve_stdio() -> Result<(), Box<dyn std::error::Error>> {
    let capabilities = require_firecracker_host()?;
    eprintln!(
        "mabox-node-agent ready kvm={} vsock={} tun={}",
        capabilities.kvm, capabilities.vsock, capabilities.tun
    );
    let firecracker_bin = required_path("MABOX_FIRECRACKER_BIN")?;
    let kernel_image = required_path("MABOX_KERNEL_IMAGE")?;
    let state_dir = env::var_os("MABOX_STATE_DIR")
        .map_or_else(|| PathBuf::from("/var/lib/mabox"), PathBuf::from);
    let config = runtime_config(firecracker_bin, kernel_image, state_dir)?;
    let profiles = config.profiles.clone();
    let runtime = runtime_from_env(config)?;
    runtime.cleanup_orphaned_processes()?;
    let mut node = LoopbackNode::new(mabox_node::NodeAgent::new(runtime));
    let stdin = io::stdin();
    let mut stdout = io::BufWriter::new(io::stdout().lock());
    for line in stdin.lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let response = match serde_json::from_str::<NodeApplyRequest>(&line) {
            Ok(request) => match validated_spec(&request, &profiles) {
                Ok(spec) => {
                    match node.apply_with_policy(&request.command, &spec, &request.spec.policy) {
                        Ok(event) => serde_json::to_string(&event)?,
                        Err(error) => serde_json::json!({ "error": error.to_string() }).to_string(),
                    }
                }
                Err(error) => serde_json::json!({ "error": error.clone() }).to_string(),
            },
            Err(error) => serde_json::json!({ "error": error.to_string() }).to_string(),
        };
        writeln!(stdout, "{response}")?;
        stdout.flush()?;
    }
    Ok(())
}

fn serve_framed_stdio() -> Result<(), Box<dyn std::error::Error>> {
    let capabilities = require_firecracker_host()?;
    eprintln!(
        "mabox-node-agent framed transport ready kvm={} vsock={} tun={}",
        capabilities.kvm, capabilities.vsock, capabilities.tun
    );
    let firecracker_bin = required_path("MABOX_FIRECRACKER_BIN")?;
    let kernel_image = required_path("MABOX_KERNEL_IMAGE")?;
    let state_dir = env::var_os("MABOX_STATE_DIR")
        .map_or_else(|| PathBuf::from("/var/lib/mabox"), PathBuf::from);
    let config = runtime_config(firecracker_bin, kernel_image, state_dir)?;
    let profiles = config.profiles.clone();
    let runtime = runtime_from_env(config)?;
    runtime.cleanup_orphaned_processes()?;
    let mut node = LoopbackNode::new(mabox_node::NodeAgent::new(runtime));
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let mut stdout = io::BufWriter::new(io::stdout().lock());
    serve_framed_connection(&mut reader, &mut stdout, &mut node, &profiles)?;
    Ok(())
}

fn serve_tcp() -> Result<(), Box<dyn std::error::Error>> {
    let capabilities = require_firecracker_host()?;
    let address = env::var("MABOX_NODE_ADDR").unwrap_or_else(|_| "0.0.0.0:9090".to_owned());
    let tls_options = mabox_control::TlsServerOptions::from_env()
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
    let tls_config = match &tls_options {
        Some(opts) => Some(
            mabox_control::build_rustls_server_config(opts)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?,
        ),
        None => None,
    };
    let transport_mode = match &tls_options {
        Some(opts) if opts.client_ca_file.is_some() => "mTLS",
        Some(_) => "TLS",
        None => "TCP",
    };
    eprintln!(
        "mabox-node-agent {transport_mode} transport listening on {address} kvm={} vsock={} tun={}",
        capabilities.kvm, capabilities.vsock, capabilities.tun
    );
    let firecracker_bin = required_path("MABOX_FIRECRACKER_BIN")?;
    let kernel_image = required_path("MABOX_KERNEL_IMAGE")?;
    let state_dir = env::var_os("MABOX_STATE_DIR")
        .map_or_else(|| PathBuf::from("/var/lib/mabox"), PathBuf::from);
    let config = runtime_config(firecracker_bin, kernel_image, state_dir)?;
    let profiles = config.profiles.clone();
    let runtime = runtime_from_env(config)?;
    runtime.cleanup_orphaned_processes()?;
    let mut node = LoopbackNode::new(mabox_node::NodeAgent::new(runtime));
    let listener = TcpListener::bind(&address)?;
    for stream in listener.incoming() {
        let mut stream = stream?;
        let peer = stream.peer_addr().ok();
        if let Some(cfg) = &tls_config {
            let conn = match rustls::ServerConnection::new(Arc::clone(cfg)) {
                Ok(conn) => conn,
                Err(error) => {
                    eprintln!("mabox-node-agent TLS init failed for {peer:?}: {error}");
                    continue;
                }
            };
            let mut tls_stream = rustls::StreamOwned::new(conn, stream);
            while tls_stream.conn.is_handshaking() {
                if let Err(error) = tls_stream.conn.complete_io(&mut tls_stream.sock) {
                    eprintln!("mabox-node-agent TLS/mTLS handshake rejected {peer:?}: {error}");
                    break;
                }
            }
            if tls_stream.conn.is_handshaking() {
                continue;
            }
            let peer_id = mabox_control::extract_peer_identity(tls_stream.conn.peer_certificates())
                .map(|id| id.subject_label());
            eprintln!(
                "mabox-node-agent accepted {transport_mode} node connection from {peer:?} (peer={peer_id:?})"
            );
            if let Err(error) = serve_framed_duplex(&mut tls_stream, &mut node, &profiles) {
                eprintln!("mabox-node-agent {transport_mode} connection ended with error: {error}");
            }
        } else {
            eprintln!("mabox-node-agent accepted node connection from {peer:?}");
            if let Err(error) = serve_framed_duplex(&mut stream, &mut node, &profiles) {
                eprintln!("mabox-node-agent connection ended with error: {error}");
            }
        }
    }
    Ok(())
}

#[derive(Clone)]
struct HttpControlTransport {
    poll_client: Arc<tokio::sync::Mutex<ControlClient>>,
    event_template: Arc<ControlClient>,
    event_pool: Arc<StdMutex<Vec<ControlClient>>>,
    registration_token: Option<String>,
    rdma_topology_domain: Option<String>,
}

impl HttpControlTransport {
    fn new(poll_client: ControlClient, registration_token: Option<String>) -> Self {
        let event_template = poll_client.clone_disconnected_with_timeout(CONTROL_IO_TIMEOUT);
        let rdma_topology_domain = mabox_control::normalize_rdma_topology_domain(
            env::var("MABOX_RDMA_TOPOLOGY_DOMAIN").ok(),
        );
        Self {
            poll_client: Arc::new(tokio::sync::Mutex::new(poll_client)),
            event_template: Arc::new(event_template),
            event_pool: Arc::new(StdMutex::new(Vec::new())),
            registration_token,
            rdma_topology_domain,
        }
    }

    async fn post_event_json<T: Serialize + Send + 'static>(
        &self,
        path: String,
        body: T,
    ) -> Result<(), String> {
        let mut client = self
            .event_pool
            .lock()
            .ok()
            .and_then(|mut guard| guard.pop())
            .unwrap_or_else(|| {
                self.event_template
                    .clone_disconnected_with_timeout(CONTROL_IO_TIMEOUT)
            });
        let pool = Arc::clone(&self.event_pool);
        tokio::task::spawn_blocking(move || {
            let res = client.post_value(&path, &body);
            if res.is_ok()
                && let Ok(mut guard) = pool.lock()
                && guard.len() < HTTP_EVENT_POOL_MAX_IDLE
            {
                guard.push(client);
            }
            res.map(|_| ()).map_err(|error| error.to_string())
        })
        .await
        .map_err(|error| format!("event worker task failed: {error}"))?
    }

    async fn get_binary_with_node_token(&self, path: String) -> Result<Vec<u8>, String> {
        let mut client = self
            .event_template
            .clone_disconnected_with_timeout(Duration::from_secs(60));
        let token = self.registration_token.clone();
        tokio::task::spawn_blocking(move || {
            client
                .get_binary(&path, token.as_deref())
                .map_err(|error| error.to_string())
        })
        .await
        .map_err(|error| format!("binary get worker task failed: {error}"))?
    }

    async fn post_binary_with_node_token(&self, path: String, body: Vec<u8>) -> Result<(), String> {
        let mut client = self
            .event_template
            .clone_disconnected_with_timeout(Duration::from_secs(60));
        let token = self.registration_token.clone();
        tokio::task::spawn_blocking(move || {
            client
                .post_binary(&path, token.as_deref(), &body)
                .map_err(|error| error.to_string())
        })
        .await
        .map_err(|error| format!("binary post worker task failed: {error}"))?
    }
}

impl ControlTransport for HttpControlTransport {
    async fn poll(&self, request: WorkerPollRequest) -> Result<WorkerPollResponse, String> {
        let poll_body = NodePollRequest {
            node_id: request.node_id,
            pool: request.pool,
            availability_zone: request.availability_zone,
            role: request.role,
            capacity_cpu: request.capacity_cpu,
            capacity_memory_mib: request.capacity_memory_mib,
            now_unix_ms: request.now_unix_ms,
            registration_token: self.registration_token.clone(),
            restarted: request.restarted,
            wait_ms: request.wait_ms,
            physical_cpu: request.physical_cpu,
            physical_memory_mib: request.physical_memory_mib,
            host_memory_used_pct: request.host_memory_used_pct,
            host_cpu_used_pct: request.host_cpu_used_pct,
            preempting: request.preempting,
            active_ingress_sandboxes: request.active_ingress_sandboxes,
            recent_activity_sandboxes: request.recent_activity_sandboxes,
            cached_artifacts: request.cached_artifacts,
            peer_advertise_addr: request.peer_advertise_addr,
            mesh_advertise_addr: request.mesh_advertise_addr,
            release_id: request.release_id,
            agent_version: request.agent_version,
            supported_compat_classes: request.supported_compat_classes,
            reattach_capable: request.reattach_capable,
            reattach_mode: request.reattach_mode,
            reattached_sandboxes: request.reattached_sandboxes,
            preserved_sandboxes: request.preserved_sandboxes,
            supports_direct_exec: request.supports_direct_exec,
            isolation_classes: request.isolation_classes,
            capabilities: request.capabilities,
            capacity_cpu_millicores: request.capacity_cpu_millicores,
            capacity_gpus: request.capacity_gpus,
            gpu_model: request.gpu_model,
            gpu_vram_mib: request.gpu_vram_mib,
            cuda_driver_version: request.cuda_driver_version,
            gpu_arch: request.gpu_arch,
            cuda_checkpoint_available: request.cuda_checkpoint_available,
            trusted_tenant_scope: request.trusted_tenant_scope,
            host_zram: request.host_zram,
            surplus_telemetry: request.surplus_telemetry,
            rdma_topology_domain: self.rdma_topology_domain.clone(),
            attestation_public_key: request.attestation_public_key,
            in_flight_operation_ids: request.in_flight_operation_ids,
            live_sandboxes: request.live_sandboxes,
        };
        let mut guard = self.poll_client.clone().lock_owned().await;
        tokio::task::spawn_blocking(move || {
            guard
                .post::<_, NodePollResponse>("/v1/node/poll", &poll_body)
                .map(|resp| WorkerPollResponse {
                    commands: resp.commands,
                    execs: resp.execs,
                    edge_tunnel_addrs: resp.edge_tunnel_addrs,
                    template_builds: resp.template_builds,
                    checkpoint_deletes: resp.checkpoint_deletes,
                    volume_deletes: resp.volume_deletes,
                    volume_forks: resp.volume_forks,
                    exec_signals: resp.exec_signals,
                    data_rpcs: resp.data_rpcs,
                    artifact_prewarms: resp.artifact_prewarms,
                    private_networks: resp.private_networks,
                    cache_nodes: resp.cache_nodes,
                    orphan_reaps: resp.orphan_reaps,
                })
                .map_err(|error| error.to_string())
        })
        .await
        .map_err(|error| format!("poll worker task failed: {error}"))?
    }

    async fn post_event(
        &self,
        tenant: String,
        sandbox: String,
        event: NodeEvent,
        telemetry: SandboxTelemetrySnapshot,
    ) -> Result<(), String> {
        self.post_event_with_durability(tenant, sandbox, event, telemetry, None)
            .await
    }

    async fn post_event_with_durability(
        &self,
        tenant: String,
        sandbox: String,
        event: NodeEvent,
        telemetry: SandboxTelemetrySnapshot,
        checkpoint_remote_state: Option<mabox_control::CheckpointRemoteState>,
    ) -> Result<(), String> {
        self.post_event_with_metadata(
            tenant,
            sandbox,
            event,
            telemetry,
            checkpoint_remote_state,
            None,
        )
        .await
    }

    async fn post_event_with_metadata(
        &self,
        tenant: String,
        sandbox: String,
        event: NodeEvent,
        telemetry: SandboxTelemetrySnapshot,
        checkpoint_remote_state: Option<mabox_control::CheckpointRemoteState>,
        restore_outcome: Option<mabox_control::RestoreOutcome>,
    ) -> Result<(), String> {
        self.post_event_with_full_metadata(
            tenant,
            sandbox,
            event,
            telemetry,
            checkpoint_remote_state,
            restore_outcome,
            None,
        )
        .await
    }

    async fn post_event_with_full_metadata(
        &self,
        tenant: String,
        sandbox: String,
        event: NodeEvent,
        telemetry: SandboxTelemetrySnapshot,
        checkpoint_remote_state: Option<mabox_control::CheckpointRemoteState>,
        restore_outcome: Option<mabox_control::RestoreOutcome>,
        consumed_cpu_usec: Option<u64>,
    ) -> Result<(), String> {
        let body = NodeEventRequest {
            tenant,
            sandbox,
            event,
            registration_token: self.registration_token.clone(),
            proxy_egress_bytes: telemetry.proxy_egress_bytes,
            paused_storage_bytes: telemetry.paused_storage_bytes,
            consumed_cpu_usec,
            checkpoint_remote_state,
            restore_outcome,
        };
        self.post_event_json("/v1/event".to_owned(), body).await
    }

    async fn post_checkpoint_durability_event(
        &self,
        event: mabox_control::CheckpointDurabilityEvent,
    ) -> Result<(), String> {
        let body = CheckpointDurabilityEventRequest {
            event,
            registration_token: self.registration_token.clone(),
        };
        self.post_event_json("/v1/checkpoints/durability".to_owned(), body)
            .await
    }

    async fn post_exec_event(
        &self,
        tenant: String,
        sandbox: String,
        result: NodeExecResult,
    ) -> Result<(), String> {
        let body = ExecEventRequest {
            tenant,
            sandbox,
            result,
            registration_token: self.registration_token.clone(),
        };
        self.post_event_json("/v1/exec/event".to_owned(), body)
            .await
    }

    async fn post_template_event(
        &self,
        event: mabox_control::TemplateBuildEvent,
    ) -> Result<(), String> {
        let body = TemplateBuildEventRequest {
            event,
            registration_token: self.registration_token.clone(),
        };
        self.post_event_json("/v1/templates/event".to_owned(), body)
            .await
    }

    async fn post_checkpoint_delete_event(
        &self,
        event: mabox_control::CheckpointDeleteEvent,
    ) -> Result<(), String> {
        let body = CheckpointDeleteEventRequest {
            event,
            registration_token: self.registration_token.clone(),
        };
        self.post_event_json("/v1/checkpoints/event".to_owned(), body)
            .await
    }

    async fn post_exec_chunk(
        &self,
        operation_id: String,
        stream: mabox_control::OutputStream,
        data: Vec<u8>,
    ) -> Result<(), String> {
        let body = ExecChunkPostRequest {
            operation_id,
            stream,
            data,
            registration_token: self.registration_token.clone(),
        };
        self.post_event_json("/v1/exec/chunk".to_owned(), body)
            .await
    }

    async fn post_exec_signal_event(
        &self,
        event: mabox_control::ExecSignalEvent,
    ) -> Result<(), String> {
        let body = ExecSignalEventPostRequest {
            event,
            registration_token: self.registration_token.clone(),
        };
        self.post_event_json("/v1/exec/signal/event".to_owned(), body)
            .await
    }

    async fn take_data_rpc_upload_body(&self, rpc_id: String) -> Result<Vec<u8>, String> {
        self.get_binary_with_node_token(format!("/v1/node/data-rpc/{rpc_id}/body"))
            .await
    }

    async fn download_template_blob(
        &self,
        sha256: String,
        dest_path: PathBuf,
    ) -> Result<(), String> {
        let mut client = self
            .event_template
            .clone_disconnected_with_timeout(Duration::from_secs(300));
        let token = self.registration_token.clone();
        let path = format!("/v1/node/template-blobs/{sha256}");
        tokio::task::spawn_blocking(move || {
            client
                .download_binary_to_file(&path, token.as_deref(), &dest_path)
                .map_err(|error| error.to_string())
        })
        .await
        .map_err(|error| format!("template blob download task failed: {error}"))?
    }

    async fn post_data_rpc_chunk(&self, rpc_id: String, chunk: Vec<u8>) -> Result<(), String> {
        self.post_binary_with_node_token(format!("/v1/node/data-rpc/{rpc_id}/chunk"), chunk)
            .await
    }

    async fn complete_data_rpc(
        &self,
        rpc_id: String,
        result: mabox_control::DataRpcResultPayload,
    ) -> Result<(), String> {
        let body = DataRpcCompletePostRequest {
            result,
            registration_token: self.registration_token.clone(),
        };
        self.post_event_json(format!("/v1/node/data-rpc/{rpc_id}/complete"), body)
            .await
    }

    async fn post_emergency_checkpoint(
        &self,
        report: mabox_control::EmergencyCheckpointReport,
    ) -> Result<(), String> {
        let body = EmergencyCheckpointRequest {
            report,
            registration_token: self.registration_token.clone(),
        };
        self.post_event_json("/v1/node/emergency-checkpoint".to_owned(), body)
            .await
    }

    async fn post_emergency_checkpoint_returning(
        &self,
        report: mabox_control::EmergencyCheckpointReport,
    ) -> Result<Option<mabox_node::PeerHandoffStatus>, String> {
        let body = EmergencyCheckpointRequest {
            report,
            registration_token: self.registration_token.clone(),
        };
        let mut client = self
            .event_template
            .clone_disconnected_with_timeout(CONTROL_IO_TIMEOUT);
        tokio::task::spawn_blocking(move || {
            let val = client
                .post_value("/v1/node/emergency-checkpoint", &body)
                .map_err(|error| error.to_string())?;
            Ok(parse_peer_handoff_status_json(&val))
        })
        .await
        .map_err(|error| format!("emergency checkpoint worker task failed: {error}"))?
    }

    async fn get_sandbox_handoff_status(
        &self,
        tenant: String,
        sandbox: String,
    ) -> Result<Option<mabox_node::PeerHandoffStatus>, String> {
        let mut client = self
            .event_template
            .clone_disconnected_with_timeout(CONTROL_IO_TIMEOUT);
        let body = serde_json::json!({
            "tenant": tenant,
            "sandbox": sandbox,
            "registration_token": self.registration_token,
        });
        tokio::task::spawn_blocking(move || {
            let val = client
                .post_value("/v1/node/handoff-status", &body)
                .map_err(|error| error.to_string())?;
            Ok(parse_peer_handoff_status_json(&val))
        })
        .await
        .map_err(|error| format!("sandbox handoff poll task failed: {error}"))?
    }
}

fn parse_peer_handoff_status_json(val: &Value) -> Option<mabox_node::PeerHandoffStatus> {
    let observed = match val.get("observed").and_then(Value::as_str)? {
        "creating" | "Creating" => mabox_core::SandboxState::Creating,
        "running" | "Running" => mabox_core::SandboxState::Running,
        "paused" | "Paused" => mabox_core::SandboxState::Paused,
        "stopping" | "Stopping" => mabox_core::SandboxState::Stopping,
        "stopped" | "Stopped" => mabox_core::SandboxState::Stopped,
        "failed" | "Failed" => mabox_core::SandboxState::Failed,
        _ => return None,
    };
    let assigned_node = val
        .get("assigned_node")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let runtime_generation = val
        .get("runtime_generation")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    Some(mabox_node::PeerHandoffStatus {
        observed,
        assigned_node,
        runtime_generation,
    })
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::type_complexity
)]
fn build_control_backend_runtime(
    backend_kind: RuntimeBackendKind,
    host_report: &mabox_node::HostRuntimeReport,
    state_dir: &std::path::Path,
    node_id: &str,
    node_pool: &str,
    edge_tunnel_count: usize,
    control_endpoint: &str,
    physical_cpu: u32,
    explicit_capacity_cpu: Option<u32>,
    explicit_capacity_memory_mib: Option<u64>,
    emit_banner: bool,
    shared_storage: Option<mabox_storage::LayerStore>,
    shared_tap_pool: Option<mabox_node::TapSlotPool>,
    shared_upload_manager: Option<mabox_node::SnapshotUploadManager>,
    shared_macos_slots: Option<Arc<MacosVmSlotCoordinator>>,
    shared_cpu_allocator: Option<PhysicalCoreAllocator>,
    shared_nvidia_gpus: Option<Arc<StdMutex<BTreeSet<String>>>>,
    shared_engine_platform: Option<Arc<mabox_node::engine_kit::EnginePlatform>>,
    shared_vfs_manager: Option<Arc<SandboxVfsManager>>,
    peer_hints: Option<PeerHintDirectory>,
    peer_client_config: Option<PeerClientConfig>,
) -> Result<
    (
        ManagedRuntime,
        ProfileCatalog,
        OvercommitConfig,
        Option<u64>,
    ),
    Box<dyn std::error::Error>,
> {
    match backend_kind {
        RuntimeBackendKind::Firecracker => {
            let capabilities = require_firecracker_host()?;
            let firecracker_bin = required_path("MABOX_FIRECRACKER_BIN")?;
            let fc_caps = probe_firecracker_capabilities(&firecracker_bin);
            if fc_caps.version.is_some() && !fc_caps.meets_min_supported {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!(
                        "Firecracker {} is below minimum supported v{}.{}.{} (recommended v{}.{}.{}; see runtime-deps.toml)",
                        fc_caps.version_label(),
                        mabox_firecracker::MIN_SUPPORTED_FIRECRACKER_VERSION.0,
                        mabox_firecracker::MIN_SUPPORTED_FIRECRACKER_VERSION.1,
                        mabox_firecracker::MIN_SUPPORTED_FIRECRACKER_VERSION.2,
                        mabox_firecracker::RECOMMENDED_FIRECRACKER_VERSION.0,
                        mabox_firecracker::RECOMMENDED_FIRECRACKER_VERSION.1,
                        mabox_firecracker::RECOMMENDED_FIRECRACKER_VERSION.2,
                    ),
                )
                .into());
            }
            if fc_caps.version.is_some() && !fc_caps.meets_full_feature {
                tracing::warn!(
                    firecracker_version = %fc_caps.version_label(),
                    pmem = fc_caps.virtio_pmem,
                    sync_snapshot_files = fc_caps.sync_snapshot_files,
                    free_page_reporting = fc_caps.free_page_reporting,
                    "Firecracker binary is below full-feature baseline v1.14.0 (recommended v1.18.0); optional features will auto-degrade"
                );
            }
            let host_kernel = mabox_firecracker::HostKernelCapabilities::probe_current();
            if host_kernel.version.is_some() && !host_kernel.meets_full_feature {
                tracing::warn!(
                    host_kernel = %host_kernel.version_label(),
                    meets_min_supported = host_kernel.meets_min_supported,
                    ublk_send_zc = host_kernel.supports_ublk_and_send_zc,
                    fuse_passthrough = host_kernel.supports_fuse_passthrough,
                    "Host Linux kernel is below full-feature baseline 6.1 (recommended 6.12 LTS); some kernel fast paths are unavailable"
                );
            }
            let kernel_image = required_path("MABOX_KERNEL_IMAGE")?;
            let mut config =
                runtime_config(firecracker_bin, kernel_image, state_dir.to_path_buf())?;
            let overcommit = config.overcommit;
            let host_mem = detect_host_memory();
            let (initial_cpu, initial_memory_mib) = advertised_node_capacity(
                overcommit,
                physical_cpu,
                explicit_capacity_cpu,
                explicit_capacity_memory_mib,
                host_mem.as_ref(),
                0,
            );
            if config.overcommit.max_allocated_cpu == 0 && initial_cpu > 0 {
                config.overcommit.max_allocated_cpu = initial_cpu;
            }
            if config.overcommit.max_allocated_memory_mib == 0 && initial_memory_mib > 0 {
                config.overcommit.max_allocated_memory_mib = initial_memory_mib;
            }
            let capacity_gpus = mabox_node::engine_kit::parse_capacity_gpus(
                env::var("MABOX_CAPACITY_GPUS").ok().as_deref(),
            );
            let physical_memory_mib = explicit_capacity_memory_mib
                .or_else(|| host_mem.as_ref().map(|mem| mem.total_mib))
                .unwrap_or(initial_memory_mib)
                .max(1);
            if let Some(ctrl) = mabox_node::engine_kit::resolve_host_surplus_controller_from_env(
                usize::try_from(physical_cpu).unwrap_or(1),
                physical_memory_mib,
                capacity_gpus,
                overcommit.host_memory_reserve_mib,
            ) {
                config.surplus_partition = Some(ctrl.partition().clone());
            }
            let profiles = config.profiles.clone();
            let ublk_ready = if config.ublk_lazy_rootfs {
                let ready = mabox_ublk::probe_or_load_ublk_driver();
                #[cfg(target_os = "linux")]
                if emit_banner && !ready {
                    tracing::warn!(
                        "ublk_drv kernel module unavailable (/dev/ublk-control missing or io_uring disabled); falling back to sparse SEEK_DATA/SEEK_HOLE rootfs cloning. Run 'sudo modprobe ublk_drv' (and persist via /etc/modules-load.d/mabox-ublk.conf) to enable zero-copy ublk lazy rootfs."
                    );
                }
                ready
            } else {
                mabox_ublk::is_ublk_supported()
            };
            if emit_banner {
                let preset_name = HostPreset::from_env().map_or("balanced", HostPreset::as_str);
                eprintln!(
                    "mabox-node-agent control transport ready runtime=firecracker preset={preset_name} node_id={node_id} pool={node_pool} edge_tunnels={edge_tunnel_count} endpoint={control_endpoint} capacity_cpu={initial_cpu} capacity_memory_mib={initial_memory_mib} overcommit_cpu={:.2}x overcommit_mem={:.2}x max_host_mem_pct={} pin_physical_cores={} huge_pages={:?} hot_cache_mib={} warm_cache_mib={} kvm={} vsock={} tun={} uffd_supported={} uffd_enabled={} ublk_supported={} ublk_lazy_rootfs={} chunked_lazy_memory={} chunked_lazy_rootfs={} remote_prefetch_chunks={} remote_eager_prefetch_mib={} max_memory_layers={:?} async_checkpoint_upload={} snapshot_upload_concurrency={} snapshot_upload_max_pending_mib={} profiles={}",
                    overcommit.cpu_ratio,
                    overcommit.memory_ratio,
                    overcommit.max_host_memory_utilization_pct,
                    config.pin_physical_cores,
                    config.default_huge_pages,
                    config.storage_config.hot_cache_capacity_bytes / (1024 * 1024),
                    config.storage_config.warm_cache_capacity_bytes / (1024 * 1024),
                    capabilities.kvm,
                    capabilities.vsock,
                    capabilities.tun,
                    uffd_is_supported(),
                    config.uffd_lazy_memory,
                    ublk_ready,
                    config.ublk_lazy_rootfs,
                    config.chunked_lazy_memory,
                    config.chunked_lazy_rootfs,
                    config.remote_prefetch_chunks,
                    config.remote_eager_prefetch_mib,
                    config.max_memory_layers,
                    config.async_checkpoint_upload,
                    config.snapshot_upload_concurrency,
                    config.snapshot_upload_max_pending_bytes / (1024 * 1024),
                    profiles.list().len()
                );
            }
            let mut fc_runtime = if let Some(storage) = shared_storage {
                FirecrackerRuntime::new_with_shared_resources(
                    config,
                    storage,
                    shared_upload_manager,
                    shared_tap_pool,
                )
            } else {
                runtime_from_env_with_peers(config, peer_hints, peer_client_config)?
            };
            if let Some(cpu_allocator) = shared_cpu_allocator {
                fc_runtime = fc_runtime.with_shared_cpu_allocator(cpu_allocator);
            }
            let runtime = ManagedRuntime::Firecracker(Box::new(fc_runtime));
            Ok((runtime, profiles, overcommit, None))
        }
        RuntimeBackendKind::CloudHypervisor => {
            let ch_bin = env::var_os("MABOX_CLOUD_HYPERVISOR_BIN")
                .map(PathBuf::from)
                .or_else(|| host_report.cloud_hypervisor.binary.clone())
                .or_else(discover_cloud_hypervisor_bin)
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::NotFound,
                        "cloud-hypervisor binary not found; install cloud-hypervisor or set MABOX_CLOUD_HYPERVISOR_BIN",
                    )
                })?;
            let kernel_image = required_path("MABOX_KERNEL_IMAGE")?;
            let profiles = ProfileCatalog::from_env()?;
            let host_settings = resolve_engine_host_settings(RuntimeBackendKind::CloudHypervisor)?;
            let overcommit = host_settings.overcommit;
            let host_mem = detect_host_memory();
            let (initial_cpu, initial_memory_mib) = advertised_node_capacity(
                overcommit,
                physical_cpu,
                explicit_capacity_cpu,
                explicit_capacity_memory_mib,
                host_mem.as_ref(),
                0,
            );
            let ch_state_dir = state_dir.join("cloud-hypervisor");
            let mut cfg = CloudHypervisorRuntimeConfig::new(ch_bin, kernel_image, &ch_state_dir);
            cfg.initramfs = env::var_os("MABOX_INITRAMFS_IMAGE").map(PathBuf::from);
            cfg.storage_config = mabox_node::layer_store_config_from_env();
            cfg.tap_config = mabox_node::TapNetworkConfig::from_env()
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
            cfg.host_preset = host_settings.host_preset;
            cfg.vfio_pci_allowlist =
                parse_vfio_pci_allowlist(env::var("MABOX_VFIO_PCI_DEVICES").ok().as_deref())
                    .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
            let ch_runtime = CloudHypervisorRuntime::new(cfg)
                .map_err(|err| io::Error::other(err.to_string()))?;
            if emit_banner {
                eprintln!(
                    "mabox-node-agent control transport ready runtime=cloud-hypervisor version={} preset={} node_id={node_id} pool={node_pool} edge_tunnels={edge_tunnel_count} endpoint={control_endpoint} capacity_cpu={initial_cpu} capacity_memory_mib={initial_memory_mib} vfio_gpus={} profiles={}",
                    host_report
                        .cloud_hypervisor
                        .version
                        .as_deref()
                        .unwrap_or("unknown"),
                    host_settings.host_preset.as_str(),
                    ch_runtime.total_vfio_gpu_count(),
                    profiles.list().len(),
                );
            }
            Ok((
                ManagedRuntime::CloudHypervisor(Box::new(ch_runtime)),
                profiles,
                overcommit,
                None,
            ))
        }
        RuntimeBackendKind::AppleVz => {
            let kernel = host_report
                .apple_vz
                .kernel_path
                .clone()
                .or_else(|| {
                    host_report
                        .apple_vz
                        .macos_guest_available
                        .then(|| state_dir.join("vz").join("unused-linux-kernel"))
                })
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::NotFound,
                        "apple-vz kernel image missing (and no macOS guest bundle found)",
                    )
                })?;
            let rootfs = host_report
                .apple_vz
                .rootfs_path
                .clone()
                .or_else(|| {
                    host_report
                        .apple_vz
                        .macos_guest_available
                        .then(|| state_dir.join("vz").join("unused-linux-rootfs"))
                })
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::NotFound,
                        "apple-vz rootfs image missing (and no macOS guest bundle found)",
                    )
                })?;
            let profiles = ProfileCatalog::from_env()?;
            let detected_mem = explicit_capacity_memory_mib
                .or_else(detect_local_host_memory_mib)
                .unwrap_or(4096);
            let mut cfg = AppleVzRuntimeConfig::new(state_dir.join("vz"), kernel, rootfs);
            cfg.profiles = profiles.clone();
            if let Some(storage) = shared_storage {
                cfg.storage = storage;
            }
            if let Some(coordinator) = shared_macos_slots {
                cfg.macos_slot_coordinator = coordinator;
            }
            if emit_banner {
                eprintln!(
                    "mabox-node-agent control transport ready runtime=apple-vz node_id={node_id} pool={node_pool} endpoint={control_endpoint} capacity_cpu={} capacity_memory_mib={detected_mem} save_restore={} macos_guest={} max_macos_vms={} xcode={:?}",
                    explicit_capacity_cpu.unwrap_or(physical_cpu),
                    host_report.apple_vz.save_restore_supported,
                    host_report.apple_vz.macos_guest_available,
                    cfg.macos_slot_coordinator.max_active_slots(),
                    host_report.apple_vz.xcode_versions,
                );
            }
            Ok((
                ManagedRuntime::AppleVz(Box::new(AppleVzRuntime::new(cfg))),
                profiles,
                OvercommitConfig::default(),
                Some(detected_mem),
            ))
        }
        RuntimeBackendKind::GVisor => {
            let runsc_bin = host_report
                .gvisor
                .binary
                .clone()
                .or_else(|| env::var_os("MABOX_RUNSC_BIN").map(PathBuf::from))
                .unwrap_or_else(|| PathBuf::from("runsc"));
            let bundle_root = env::var_os("MABOX_BUNDLE_ROOT")
                .map_or_else(|| state_dir.join("bundles"), PathBuf::from);
            let profiles = ProfileCatalog::from_env()?;
            let detected_mem = explicit_capacity_memory_mib
                .or_else(detect_local_host_memory_mib)
                .unwrap_or(4096);
            let initial_cpu = explicit_capacity_cpu.unwrap_or(physical_cpu);
            let platform = GVisorPlatform::parse(env::var("MABOX_GVISOR_PLATFORM").ok().as_deref())
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
            let default_network_mode = if cfg!(target_os = "linux") {
                GVisorNetworkMode::Sandbox
            } else {
                GVisorNetworkMode::None
            };
            let network_mode = match env::var("MABOX_GVISOR_NETWORK") {
                Ok(raw) if !raw.trim().is_empty() => GVisorNetworkMode::parse(Some(&raw))
                    .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?,
                _ => default_network_mode,
            };
            let capacity_gpus = env::var("MABOX_CAPACITY_GPUS")
                .ok()
                .and_then(|v| v.trim().parse::<u32>().ok())
                .unwrap_or(0);
            let gpu_devices: Vec<String> =
                env::var("MABOX_GPU_DEVICES").ok().map_or_default(|raw| {
                    raw.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                        .collect()
                });
            let capacity_cpu_millicores = env::var("MABOX_CAPACITY_CPU_MILLICORES")
                .ok()
                .and_then(|v| v.trim().parse::<u64>().ok())
                .unwrap_or(0);
            let nvproxy_env = env::var("MABOX_GVISOR_NVPROXY").is_ok_and(|raw| {
                matches!(
                    raw.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes"
                )
            });
            let cloud_only = env::var("MABOX_CLOUD_ONLY")
                .is_ok_and(|value| value.eq_ignore_ascii_case("true"))
                || env::var("MABOX_PROFILE").is_ok_and(|value| value.eq_ignore_ascii_case("cloud"));
            let read_only_rootfs = env::var("MABOX_GVISOR_READ_ONLY_ROOTFS").is_ok_and(|raw| {
                matches!(
                    raw.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes"
                )
            });
            let use_overlayfs = env::var("MABOX_GVISOR_OVERLAYFS").map_or(true, |raw| {
                matches!(
                    raw.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes"
                )
            });
            let pull_remote_oci = env::var("MABOX_GVISOR_PULL_OCI").map_or(true, |raw| {
                matches!(
                    raw.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes"
                )
            });
            let run_oci_entrypoint = env::var("MABOX_GVISOR_RUN_OCI_ENTRYPOINT").is_ok_and(|raw| {
                matches!(
                    raw.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes"
                )
            });
            let host_settings = resolve_engine_host_settings(RuntimeBackendKind::GVisor)?;
            let mut cfg =
                GVisorRuntimeConfig::new(runsc_bin, bundle_root, state_dir.join("gvisor"))
                    .with_capacity(initial_cpu, detected_mem)
                    .with_gpus(capacity_gpus, gpu_devices)
                    .with_network_mode(network_mode)
                    .with_read_only_rootfs(read_only_rootfs)
                    .with_overlayfs(use_overlayfs)
                    .with_pull_remote_oci_images(pull_remote_oci)
                    .with_run_oci_entrypoint(run_oci_entrypoint)
                    .with_host_preset(host_settings.host_preset)
                    .with_prefer_lazy_oci_vfs(host_settings.prefer_lazy_oci_vfs);
            if let Some(gpu_alloc) = shared_nvidia_gpus {
                cfg = cfg.with_shared_gpu_allocator(gpu_alloc);
            }
            if let Some(slots) = host_settings.net_prewarm_slots {
                cfg = cfg.with_net_prewarm_slots(slots);
            }
            if let Some(pin) = host_settings.pin_physical_cores {
                cfg = cfg.with_pin_physical_cores(pin);
            }
            if let Some(pct) = host_settings.cgroup_memory_high_pct {
                cfg = cfg.with_cgroup_memory_high_pct(pct);
            }
            if let Some(pct) = host_settings.cgroup_memory_swap_max_pct {
                cfg = cfg.with_cgroup_memory_swap_max_pct(pct);
            }
            if let Some(platform) = shared_engine_platform {
                cfg = cfg.with_shared_platform(platform);
            }
            if let Some(vfs_mgr) = shared_vfs_manager {
                cfg = cfg.with_vfs_manager(vfs_mgr);
            } else if let Ok(vfs_mgr) =
                SandboxVfsManager::new(state_dir.join("vfs"), OutboundEndpointPolicy::from_env())
            {
                cfg = cfg.with_vfs_manager(Arc::new(vfs_mgr));
            }
            cfg.platform = platform;
            cfg.capacity_cpu_millicores = capacity_cpu_millicores;
            cfg.local_dev = !cloud_only;
            if nvproxy_env {
                cfg.nvproxy = true;
            }
            let gvisor_gpu_arch = env::var("MABOX_GPU_ARCH")
                .ok()
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
                .or_else(|| host_report.gvisor.gpu_arch.clone());
            let gvisor_cuda_driver = env::var("MABOX_CUDA_DRIVER_VERSION")
                .ok()
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
                .or_else(|| host_report.gvisor.cuda_driver_version.clone());
            let gvisor_gpu_vram_mib = env::var("MABOX_GPU_VRAM_MIB")
                .ok()
                .and_then(|v| v.trim().parse::<u32>().ok())
                .filter(|&v| v > 0)
                .unwrap_or(host_report.gvisor.gpu_vram_mib);
            let gvisor_cuda_checkpoint_bin = env::var_os("MABOX_CUDA_CHECKPOINT_BIN")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .or_else(|| host_report.gvisor.cuda_checkpoint_binary.clone());
            cfg.runsc_version.clone_from(&host_report.gvisor.version);
            cfg.gpu_arch = gvisor_gpu_arch;
            cfg.cuda_driver_version = gvisor_cuda_driver;
            cfg.gpu_vram_mib = gvisor_gpu_vram_mib;
            cfg.cuda_checkpoint_bin = gvisor_cuda_checkpoint_bin;
            cfg = cfg.with_cuda_mps_pipe_directory_env(
                env::var_os("MABOX_CUDA_MPS_PIPE_DIRECTORY").as_deref(),
            );
            if let Some(pause_bin) = env::var_os("MABOX_PAUSE_BIN").filter(|v| !v.is_empty()) {
                cfg = cfg.with_pause_bin(PathBuf::from(pause_bin));
            }
            if let Some(storage) = shared_storage {
                cfg = cfg.with_storage(storage);
            }
            cfg.default_rootfs_dir = env::var_os("MABOX_ROOTFS_DIR")
                .map(PathBuf::from)
                .or_else(|| host_report.linux_ns.rootfs_dir.clone());
            if let Some(ctrl) = mabox_node::engine_kit::resolve_host_surplus_controller_from_env(
                usize::try_from(physical_cpu).unwrap_or(1),
                detected_mem.max(1),
                capacity_gpus,
                host_settings.overcommit.host_memory_reserve_mib,
            ) {
                cfg.surplus_partition = Some(ctrl.partition().clone());
            }
            cfg.profiles = profiles.clone();
            if emit_banner {
                eprintln!(
                    "mabox-node-agent control transport ready runtime=gvisor preset={} platform={} network={} overlayfs={} pull_oci={} ro_rootfs={} nvproxy={} gpus={} cuda_checkpoint={} remote_storage={} cpu_ratio={} mem_ratio={} node_id={node_id} pool={node_pool} endpoint={control_endpoint} capacity_cpu={initial_cpu} capacity_memory_mib={detected_mem}",
                    host_settings.host_preset.as_str(),
                    platform.as_str(),
                    network_mode.as_str(),
                    cfg.use_overlayfs,
                    cfg.pull_remote_oci_images,
                    cfg.read_only_rootfs,
                    cfg.nvproxy,
                    capacity_gpus,
                    cfg.cuda_checkpoint_available(),
                    cfg.storage.as_ref().is_some_and(LayerStore::has_remote),
                    host_settings.overcommit.cpu_ratio,
                    host_settings.overcommit.memory_ratio,
                );
            }
            Ok((
                ManagedRuntime::GVisor(Box::new(GVisorRuntime::new(cfg))),
                profiles,
                host_settings.overcommit,
                Some(detected_mem),
            ))
        }
        RuntimeBackendKind::Crun => {
            let profiles = ProfileCatalog::from_env()?;
            let detected_mem = explicit_capacity_memory_mib
                .or_else(detect_local_host_memory_mib)
                .unwrap_or(4096);
            let default_rootfs = env::var_os("MABOX_ROOTFS_DIR")
                .map(PathBuf::from)
                .or_else(|| host_report.linux_ns.rootfs_dir.clone())
                .unwrap_or_else(|| state_dir.join("rootfs"));
            let mut cfg = CrunRuntimeConfig::new(state_dir.join("crun"), default_rootfs);
            if let Some(bin) = env::var_os("MABOX_CRUN_BIN") {
                cfg = cfg.with_crun_bin(PathBuf::from(bin));
            }
            if let Ok(scope) = env::var("MABOX_TRUSTED_TENANT_SCOPE")
                && !scope.trim().is_empty()
            {
                cfg = cfg.with_trusted_tenant_scope(scope.trim().to_owned());
            }
            if env::var("MABOX_TRUSTED_INTERNAL_CLUSTER").is_ok_and(|raw| {
                matches!(
                    raw.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes"
                )
            }) {
                cfg = cfg.with_trusted_internal_cluster(true);
            }
            let cloud_only = env::var("MABOX_CLOUD_ONLY")
                .is_ok_and(|value| value.eq_ignore_ascii_case("true"))
                || env::var("MABOX_PROFILE").is_ok_and(|value| value.eq_ignore_ascii_case("cloud"));
            cfg.local_dev = !cloud_only;
            // Production general-OCI / CI / HTTP Serverless defaults (ADR-016):
            // writable overlayfs upperdir, remote OCI pull via mabox-oci, executable /tmp
            // for CI toolchains, and veth+nftables networking with mandatory IMDS blocking.
            let read_only_rootfs = env::var("MABOX_CRUN_READ_ONLY_ROOTFS").is_ok_and(|raw| {
                matches!(
                    raw.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes"
                )
            });
            let use_overlayfs = env::var("MABOX_CRUN_OVERLAYFS").map_or(true, |raw| {
                matches!(
                    raw.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes"
                )
            });
            let allow_tmp_exec =
                env::var("MABOX_CRUN_ALLOW_TMP_EXEC").map_or(!read_only_rootfs, |raw| {
                    matches!(
                        raw.trim().to_ascii_lowercase().as_str(),
                        "1" | "true" | "yes"
                    )
                });
            let pull_remote_oci = env::var("MABOX_CRUN_PULL_OCI").map_or(true, |raw| {
                matches!(
                    raw.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes"
                )
            });
            let run_oci_entrypoint = env::var("MABOX_CRUN_RUN_OCI_ENTRYPOINT").is_ok_and(|raw| {
                matches!(
                    raw.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes"
                )
            });
            let default_net_mode = if cfg!(target_os = "linux") {
                mabox_node::CrunNetworkMode::VethNftables
            } else {
                mabox_node::CrunNetworkMode::Airgapped
            };
            let network_mode = match env::var("MABOX_CRUN_NETWORK_MODE") {
                Ok(raw) if !raw.trim().is_empty() => mabox_node::CrunNetworkMode::parse(Some(&raw))
                    .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?,
                _ => default_net_mode,
            };
            let host_settings = resolve_engine_host_settings(RuntimeBackendKind::Crun)?;
            cfg = cfg
                .with_read_only_rootfs(read_only_rootfs)
                .with_overlayfs(use_overlayfs)
                .with_allow_tmp_exec(allow_tmp_exec)
                .with_pull_remote_oci_images(pull_remote_oci)
                .with_run_oci_entrypoint(run_oci_entrypoint)
                .with_network_mode(network_mode)
                .with_host_preset(host_settings.host_preset)
                .with_prefer_lazy_oci_vfs(host_settings.prefer_lazy_oci_vfs);
            if let Some(slots) = host_settings.net_prewarm_slots {
                cfg = cfg.with_net_prewarm_slots(slots);
            }
            if let Some(pin) = host_settings.pin_physical_cores {
                cfg = cfg.with_pin_physical_cores(pin);
            }
            if let Some(pct) = host_settings.cgroup_memory_high_pct {
                cfg = cfg.with_cgroup_memory_high_pct(pct);
            }
            if let Some(pct) = host_settings.cgroup_memory_swap_max_pct {
                cfg = cfg.with_cgroup_memory_swap_max_pct(pct);
            }
            if let Some(platform) = shared_engine_platform {
                cfg = cfg.with_shared_platform(platform);
            }
            if let Some(vfs_mgr) = shared_vfs_manager {
                cfg = cfg.with_vfs_manager(vfs_mgr);
            } else if let Ok(vfs_mgr) =
                SandboxVfsManager::new(state_dir.join("vfs"), OutboundEndpointPolicy::from_env())
            {
                cfg = cfg.with_vfs_manager(Arc::new(vfs_mgr));
            }
            if let Some(pause_bin) = env::var_os("MABOX_PAUSE_BIN").filter(|v| !v.is_empty()) {
                cfg = cfg.with_pause_bin(PathBuf::from(pause_bin));
            }
            cfg = cfg.with_gpu_env_overrides(
                env::var("MABOX_CAPACITY_GPUS").ok().as_deref(),
                env::var("MABOX_GPU_DEVICES").ok().as_deref(),
                env::var("MABOX_GPU_VRAM_MIB").ok().as_deref(),
                host_report.crun.gpu_vram_mib,
                env::var_os("MABOX_CUDA_MPS_PIPE_DIRECTORY").as_deref(),
                shared_nvidia_gpus,
            );
            cfg = cfg.with_hpc_env_overrides(
                env::var("MABOX_CRUN_ENABLE_RDMA").ok().as_deref(),
                &host_report.crun.rdma_devices,
                env::var("MABOX_CRUN_SHM_SIZE_BYTES").ok().as_deref(),
                env::var("MABOX_CRUN_RLIMIT_NOFILE").ok().as_deref(),
                env::var("MABOX_CRUN_PIDS_LIMIT").ok().as_deref(),
                env::var("MABOX_CRUN_ALLOW_TMP_EXEC").ok().as_deref(),
                env::var("MABOX_CRUN_OMIT_CFS_CPU_QUOTA").ok().as_deref(),
                env::var("MABOX_CRUN_CDI_SPECS").ok().as_deref(),
            );
            if let Some(storage) = shared_storage {
                cfg.storage = storage;
            }
            if emit_banner {
                eprintln!(
                    "mabox-node-agent control transport ready runtime=crun preset={} seccomp={} ro_rootfs={} overlayfs={} net={} pull_oci={} cpu_ratio={} mem_ratio={} trusted_tenant_scope={:?} node_id={node_id} pool={node_pool} endpoint={control_endpoint} capacity_memory_mib={detected_mem}",
                    host_settings.host_preset.as_str(),
                    cfg.enable_seccomp,
                    cfg.read_only_rootfs,
                    cfg.use_overlayfs,
                    cfg.network_mode.as_str(),
                    cfg.pull_remote_oci_images,
                    host_settings.overcommit.cpu_ratio,
                    host_settings.overcommit.memory_ratio,
                    cfg.trusted_tenant_scope,
                );
            }
            let runtime = CrunRuntime::new(cfg)?;
            Ok((
                ManagedRuntime::Crun(Box::new(runtime)),
                profiles,
                host_settings.overcommit,
                Some(detected_mem),
            ))
        }
        RuntimeBackendKind::Isolate => {
            let profiles = ProfileCatalog::from_env()?;
            let detected_mem = explicit_capacity_memory_mib
                .or_else(detect_local_host_memory_mib)
                .unwrap_or(4096);
            let runtime_sel = RuntimeSelection::parse(env::var("MABOX_RUNTIME").ok().as_deref())
                .unwrap_or(RuntimeSelection::Isolate);
            let engine = if let Some(preferred) = runtime_sel.preferred_isolate_engine() {
                preferred
            } else if let Ok(raw) = env::var("MABOX_ISOLATE_ENGINE")
                && !raw.trim().is_empty()
            {
                IsolateEngineKind::parse(Some(&raw))
                    .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?
            } else if host_report.isolate.wasmtime_available {
                IsolateEngineKind::Wasmtime
            } else if host_report.isolate.workerd_available {
                IsolateEngineKind::Workerd
            } else {
                IsolateEngineKind::Wasmtime
            };
            let precompile_wasm = env::var("MABOX_ISOLATE_PRECOMPILE").map_or(true, |raw| {
                matches!(
                    raw.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes"
                )
            });
            let pull_remote_oci = env::var("MABOX_ISOLATE_PULL_OCI").map_or(true, |raw| {
                matches!(
                    raw.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes"
                )
            });
            let readiness_ms = env::var("MABOX_ISOLATE_READINESS_TIMEOUT_MS")
                .ok()
                .and_then(|v| v.trim().parse::<u64>().ok())
                .unwrap_or(5_000);
            let readiness_timeout = (readiness_ms > 0).then(|| Duration::from_millis(readiness_ms));
            let isolate_user_id = env::var("MABOX_ISOLATE_RUN_AS_UID")
                .ok()
                .and_then(|v| v.trim().parse::<u32>().ok());
            let isolate_group_id = env::var("MABOX_ISOLATE_RUN_AS_GID")
                .ok()
                .and_then(|v| v.trim().parse::<u32>().ok());
            let host_settings = resolve_engine_host_settings(RuntimeBackendKind::Isolate)?;
            let mut cfg = IsolateRuntimeConfig::new(state_dir.join("isolate"), engine)
                .with_precompile_wasm(precompile_wasm)
                .with_pull_remote_oci_images(pull_remote_oci)
                .with_readiness_timeout(readiness_timeout)
                .with_run_as_uid_gid(isolate_user_id, isolate_group_id)
                .with_host_preset(host_settings.host_preset);
            if let Some(pin) = host_settings.pin_physical_cores {
                cfg = cfg.with_pin_physical_cores(pin);
            }
            if let Some(bin) = env::var_os("MABOX_WASMTIME_BIN") {
                cfg = cfg.with_wasmtime_bin(PathBuf::from(bin));
            }
            if let Some(bin) = env::var_os("MABOX_WORKERD_BIN") {
                cfg = cfg.with_workerd_bin(PathBuf::from(bin));
            }
            if let Some(storage) = shared_storage {
                cfg.storage = storage;
            }
            if emit_banner {
                eprintln!(
                    "mabox-node-agent control transport ready runtime=isolate preset={} engine={} precompile={} pull_oci={} readiness_ms={} cpu_ratio={} mem_ratio={} run_as_uid={:?} run_as_gid={:?} per_tenant_process={} node_id={node_id} pool={node_pool} endpoint={control_endpoint} capacity_memory_mib={detected_mem}",
                    host_settings.host_preset.as_str(),
                    engine.as_str(),
                    cfg.precompile_wasm,
                    cfg.pull_remote_oci_images,
                    readiness_ms,
                    host_settings.overcommit.cpu_ratio,
                    host_settings.overcommit.memory_ratio,
                    cfg.run_as_uid,
                    cfg.run_as_gid,
                    cfg.require_per_tenant_process_isolation,
                );
            }
            let runtime = IsolateRuntime::new(cfg)?;
            Ok((
                ManagedRuntime::Isolate(Box::new(runtime)),
                profiles,
                host_settings.overcommit,
                Some(detected_mem),
            ))
        }
        RuntimeBackendKind::LinuxNamespace => {
            let rootfs = host_report.linux_ns.rootfs_dir.clone().ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "linux-ns rootfs dir missing")
            })?;
            let profiles = ProfileCatalog::from_env()?;
            let detected_mem = explicit_capacity_memory_mib
                .or_else(detect_local_host_memory_mib)
                .unwrap_or(4096);
            let mut cfg = LinuxNamespaceConfig::new(state_dir.join("linux-ns"), rootfs);
            if let Some(storage) = shared_storage {
                cfg.storage = storage;
            }
            if emit_banner {
                eprintln!(
                    "mabox-node-agent control transport ready runtime=linux-ns node_id={node_id} endpoint={control_endpoint} capacity_memory_mib={detected_mem}"
                );
            }
            Ok((
                ManagedRuntime::LinuxNamespace(Box::new(LinuxNamespaceRuntime::new(cfg))),
                profiles,
                OvercommitConfig::default(),
                Some(detected_mem),
            ))
        }
        RuntimeBackendKind::Wsl => {
            let profiles = ProfileCatalog::from_env()?;
            let detected_mem = explicit_capacity_memory_mib
                .or_else(detect_local_host_memory_mib)
                .unwrap_or(4096);
            let cfg = WslRuntimeConfig::new(state_dir.join("wsl"));
            if emit_banner {
                eprintln!(
                    "mabox-node-agent control transport ready runtime=wsl node_id={node_id} endpoint={control_endpoint} capacity_memory_mib={detected_mem}"
                );
            }
            Ok((
                ManagedRuntime::Wsl(Box::new(WslRuntime::new(cfg))),
                profiles,
                OvercommitConfig::default(),
                Some(detected_mem),
            ))
        }
        RuntimeBackendKind::Container => {
            let engine_bin = host_report
                .container
                .binary
                .clone()
                .unwrap_or_else(|| PathBuf::from("docker"));
            let profiles = ProfileCatalog::from_env()?;
            let detected_mem = explicit_capacity_memory_mib
                .or_else(detect_local_host_memory_mib)
                .unwrap_or(4096);
            let initial_cpu = explicit_capacity_cpu.unwrap_or(physical_cpu);
            let mut cfg = ContainerRuntimeConfig::new(engine_bin, state_dir.to_path_buf())
                .with_node_id(node_id.to_owned())
                .with_capacity(initial_cpu, detected_mem);
            cfg.profiles = profiles.clone();
            if emit_banner {
                eprintln!(
                    "mabox-node-agent control transport ready runtime=container engine={} default_image={} node_id={node_id} endpoint={control_endpoint} capacity_cpu={initial_cpu} capacity_memory_mib={detected_mem} profiles={}",
                    cfg.engine_bin.display(),
                    cfg.default_image,
                    profiles.list().len()
                );
            }
            let runtime = ManagedRuntime::Container(Box::new(ContainerRuntime::new(cfg)));
            Ok((
                runtime,
                profiles,
                OvercommitConfig::default(),
                Some(detected_mem),
            ))
        }
        RuntimeBackendKind::InMemory => {
            let profiles = ProfileCatalog::from_env()?;
            let detected_mem = explicit_capacity_memory_mib.unwrap_or(4096);
            let initial_cpu = explicit_capacity_cpu.unwrap_or(physical_cpu);
            let cfg = InMemoryRuntimeConfig {
                capacity_vcpus: initial_cpu,
                capacity_memory_mib: detected_mem,
                fail_every: None,
            };
            if emit_banner {
                eprintln!(
                    "mabox-node-agent control transport ready runtime=in-memory node_id={node_id} endpoint={control_endpoint} capacity_cpu={initial_cpu} capacity_memory_mib={detected_mem}"
                );
            }
            let runtime = ManagedRuntime::InMemory(Box::new(InMemoryRuntime::new(cfg)));
            Ok((
                runtime,
                profiles,
                OvercommitConfig::default(),
                Some(detected_mem),
            ))
        }
    }
}

fn resolve_unified_nvme_cache_capacity_bytes() -> u64 {
    if let Some(mib) = env::var("MABOX_NVME_CACHE_CAPACITY_MIB")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&v| v > 0)
    {
        return mib.saturating_mul(1024 * 1024);
    }
    let hot = env::var("MABOX_HOT_CACHE_MIB")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&v| v > 0)
        .map(|mib| mib.saturating_mul(1024 * 1024));
    let warm = env::var("MABOX_WARM_CACHE_MIB")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&v| v > 0)
        .map(|mib| mib.saturating_mul(1024 * 1024));
    match (hot, warm) {
        (Some(h), Some(w)) => h.saturating_add(w),
        (None, Some(w)) => w,
        (Some(h), None) => h,
        (None, None) => LayerStoreConfig::default().warm_cache_capacity_bytes,
    }
}

#[allow(clippy::too_many_lines)]
fn serve_control(
    cli_role: Option<NodeRole>,
    cli_availability_zone: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    let cloud_only = env::var("MABOX_CLOUD_ONLY")
        .is_ok_and(|value| value.eq_ignore_ascii_case("true"))
        || env::var("MABOX_PROFILE").is_ok_and(|value| value.eq_ignore_ascii_case("cloud"));
    let node_role = match cli_role {
        Some(role) => role,
        None => match env::var("MABOX_NODE_ROLE").ok() {
            Some(raw) => parse_node_role_str(&raw)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?,
            None => NodeRole::Compute,
        },
    };
    let auto_detect_az =
        parse_bool_env_default(env::var("MABOX_AUTO_DETECT_AZ").ok().as_deref(), cloud_only);
    let availability_zone = resolve_availability_zone(cli_availability_zone, auto_detect_az);
    let requested_runtime = match env::var("MABOX_RUNTIME").ok().as_deref() {
        Some(raw) if !raw.trim().is_empty() => RuntimeSelection::parse(Some(raw))
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?,
        _ if cfg!(target_os = "macos") => RuntimeSelection::AppleVz,
        _ => RuntimeSelection::Firecracker,
    };
    let allow_cloud_apple_vz = (cfg!(target_os = "macos")
        && matches!(
            requested_runtime,
            RuntimeSelection::Auto | RuntimeSelection::AppleVz
        ))
        || env::var("MABOX_CLOUD_APPLE_VZ").is_ok_and(|value| {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes"
            )
        });
    let cloud_runtime_policy = CloudRuntimePolicy::from_env(allow_cloud_apple_vz)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    // Explicit anti-KSM security invariant (INV-SEC1 / MultiTenantIsolation.tla):
    // warn loudly on single-tenant/dev nodes and fail closed on multi-tenant
    // production hosts if `/sys/kernel/mm/ksm/run == 1`.
    let local_dev_mode = env::var("MABOX_LOCAL_DEV").is_ok_and(|raw| {
        matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes"
        )
    });
    let ksm_mode = if local_dev_mode || cloud_runtime_policy.trusted_tenant_scope.is_some() {
        KsmGuardrailMode::SingleTenantDev
    } else {
        KsmGuardrailMode::MultiTenantStrict
    };
    let ksm_report = enforce_host_ksm_guardrail(ksm_mode)
        .map_err(|err| io::Error::new(io::ErrorKind::PermissionDenied, err.to_string()))?;
    if ksm_report.decision == KsmGuardrailDecision::Warn {
        tracing::warn!(
            ksm_state = ?ksm_report.state,
            ksm_run_path = %ksm_report.ksm_run_path.display(),
            "host KSM is enabled on single-tenant/dev node; NEVER enable cross-tenant KSM in multi-tenant production (INV-SEC1)"
        );
        eprintln!(
            "WARNING: host KSM state is {:?} at {} — cross-tenant KSM is forbidden in multi-tenant production (INV-SEC1 / MultiTenantIsolation.tla); disable via `echo 0 > /sys/kernel/mm/ksm/run` or `deploy/production/setup-zram.sh`",
            ksm_report.state,
            ksm_report.ksm_run_path.display()
        );
    }
    if let Some(zram) = probe_host_zram() {
        tracing::info!(
            active_devices = zram.active_devices,
            comp_algorithm = zram.comp_algorithm.as_deref().unwrap_or("unknown"),
            disksize_mib = zram.total_disksize_mib(),
            headroom_mib = zram.headroom_mib(),
            compression_ratio = zram.compression_ratio(),
            "probed active host zram compressed swap pool (per-cgroup isolation, KSM disabled)"
        );
    }
    let host_report = probe_host_runtime_report();
    let backend_kind = if node_role.is_cache_only() {
        RuntimeBackendKind::InMemory
    } else {
        requested_runtime
            .resolve_for_node_with_policy(&host_report, cloud_only, &cloud_runtime_policy)
            .map_err(|error| io::Error::new(io::ErrorKind::Unsupported, error))?
    };
    let control_endpoint = env::var("MABOX_CONTROL_ENDPOINT")?;
    let mut control = ControlClient::parse(&control_endpoint)?;
    if cloud_only && control.api_token.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cloud-only worker requires MABOX_CONTROL_API_TOKEN",
        )
        .into());
    }
    let registration_token = env::var("MABOX_NODE_REGISTRATION_TOKEN")
        .ok()
        .filter(|value| !value.is_empty());
    let node_id = env::var("MABOX_NODE_ID").unwrap_or_else(|_| "node-agent".to_owned());
    let node_pool_raw = env::var("MABOX_NODE_POOL").unwrap_or_default();
    let node_pool = normalize_pool_id(&node_pool_raw).to_owned();
    let static_edge_tunnel_addrs = parse_edge_tunnel_addrs(
        env::var("MABOX_EDGE_TUNNEL_ADDRS").ok().as_deref(),
        env::var("MABOX_EDGE_TUNNEL_ADDR").ok().as_deref(),
    );
    let edge_tunnel_secret = env::var("MABOX_EDGE_TUNNEL_SECRET")
        .ok()
        .filter(|value| !value.is_empty())
        .or_else(|| registration_token.clone())
        .unwrap_or_default();
    let explicit_capacity_cpu = env::var("MABOX_CAPACITY_CPU")
        .ok()
        .and_then(|value| value.parse::<u32>().ok());
    let physical_cpu_usize =
        std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    let physical_cpu = u32::try_from(physical_cpu_usize).unwrap_or(u32::MAX);
    let explicit_capacity_memory_mib = env::var("MABOX_CAPACITY_MEMORY_MIB")
        .ok()
        .and_then(|value| value.parse::<u64>().ok());
    let poll_interval = Duration::from_millis(
        env::var("MABOX_CONTROL_POLL_MS")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(500)
            .clamp(10, 60_000),
    );
    let idle_poll_max = Duration::from_millis(
        env::var("MABOX_CONTROL_IDLE_POLL_MAX_MS")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(DEFAULT_IDLE_POLL_MAX_MS)
            .clamp(10, 300_000),
    );
    let (long_poll_ms, active_long_poll_ms) = parse_control_long_poll_config(
        env::var("MABOX_CONTROL_LONG_POLL_MS").ok().as_deref(),
        env::var("MABOX_CONTROL_ACTIVE_LONG_POLL_MS")
            .ok()
            .as_deref(),
    );
    let active_long_poll_grace = Duration::from_millis(
        env::var("MABOX_CONTROL_ACTIVE_GRACE_MS")
            .ok()
            .and_then(|value| value.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_ACTIVE_LONG_POLL_GRACE_MS),
    );
    let max_long_poll_ms = long_poll_ms
        .unwrap_or(0)
        .max(active_long_poll_ms.unwrap_or(0));
    if max_long_poll_ms > 0 {
        control.read_timeout = CONTROL_IO_TIMEOUT
            .max(Duration::from_millis(max_long_poll_ms).saturating_add(CONTROL_IO_TIMEOUT));
    }
    let local_gc_interval_secs = env::var("MABOX_LOCAL_GC_INTERVAL_SECS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(DEFAULT_LOCAL_GC_INTERVAL_SECS);
    let local_gc_interval =
        (local_gc_interval_secs > 0).then(|| Duration::from_secs(local_gc_interval_secs));
    let remote_gc_interval_secs = env::var("MABOX_REMOTE_GC_INTERVAL_SECS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(DEFAULT_REMOTE_GC_INTERVAL_SECS);
    let remote_gc_interval =
        (remote_gc_interval_secs > 0).then(|| Duration::from_secs(remote_gc_interval_secs));
    let storage_min_free_bytes = env::var("MABOX_STORAGE_MIN_FREE_BYTES")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok());
    let state_dir = env::var_os("MABOX_STATE_DIR")
        .map_or_else(|| PathBuf::from("/var/lib/mabox"), PathBuf::from);
    let cloud_artifact_rootfs =
        env::var("MABOX_ARTIFACT_ROOTFS").unwrap_or_else(|_| "/rootfs.ext4".to_owned());
    let ingress_registry = Arc::new(WorkerIngressRegistry::new());
    let dormant_handler = Arc::new(DormantFsHandler::new());
    ingress_registry.set_dormant_agent_connector(dormant_handler.mux_connector());
    let tunnel_pool = Arc::new(StdMutex::new(WorkerTunnelPoolHandle::spawn(
        static_edge_tunnel_addrs.clone(),
        node_id.clone(),
        node_pool.clone(),
        edge_tunnel_secret,
        Duration::from_secs(2),
        Arc::clone(&ingress_registry),
    )?));
    let edge_tunnel_count = tunnel_pool.lock().map_or(0, |pool| pool.endpoint_count());

    let shared_macos_slots = (backend_kind == RuntimeBackendKind::AppleVz).then(|| {
        let max_slots = env::var("MABOX_MACOS_MAX_ACTIVE_VMS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(APPLE_MAX_CONCURRENT_MACOS_VMS);
        Arc::new(MacosVmSlotCoordinator::new(max_slots))
    });
    let shared_cpu_allocator =
        (backend_kind == RuntimeBackendKind::Firecracker).then(PhysicalCoreAllocator::detect_host);
    let shared_nvidia_gpus = (backend_kind == RuntimeBackendKind::GVisor)
        .then(|| Arc::new(StdMutex::new(BTreeSet::new())));

    let peer_auth_token = env::var("MABOX_PEER_AUTH_TOKEN")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .or_else(|| registration_token.clone());
    let peer_listen_addr = env::var("MABOX_PEER_LISTEN_ADDR")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .or_else(|| node_role.is_cache_only().then(|| "0.0.0.0:9201".to_owned()));
    let peer_advertise_addr_env =
        mabox_control::normalize_peer_advertise_addr(env::var("MABOX_PEER_ADVERTISE_ADDR").ok());
    let peer_hints = PeerHintDirectory::default();
    let peer_tls_client = load_peer_tls_client_config()?;
    let peer_client_config = PeerClientConfig {
        auth_token: peer_auth_token.clone(),
        tls_client_config: peer_tls_client,
        ..PeerClientConfig::default()
    };
    let nvme_domain_min_floor_pct = env::var("MABOX_NVME_DOMAIN_MIN_FLOOR_PCT")
        .ok()
        .and_then(|v| v.trim().parse::<u8>().ok())
        .unwrap_or(mabox_core::fsm::node::DEFAULT_NVME_DOMAIN_MIN_FLOOR_PCT)
        .min(mabox_core::fsm::node::MAX_NVME_DOMAIN_MIN_FLOOR_PCT);
    let unified_nvme_budget = Arc::new(SharedNvmeCacheBudget::new_with_min_domain_floor_pct(
        resolve_unified_nvme_cache_capacity_bytes(),
        nvme_domain_min_floor_pct,
    ));
    let host_vfs_manager = SandboxVfsManager::new_with_shared_nvme_budget(
        state_dir.join("vfs"),
        OutboundEndpointPolicy::from_env(),
        Arc::clone(&unified_nvme_budget),
    )
    .map(Arc::new)
    .ok();
    let shared_nvidia_gpus = shared_nvidia_gpus.or_else(|| {
        matches!(backend_kind, RuntimeBackendKind::Crun)
            .then(|| Arc::new(StdMutex::new(BTreeSet::new())))
    });

    // Construct the shared node-wide `LayerStore` (including any configured
    // remote object store such as S3/R2/GCS/OSS + Peer CAS fallback) BEFORE
    // building the initial runtime shard for every non-Firecracker backend
    // (`GVisor`, `Crun`, `Isolate`, `LinuxNamespace`, `AppleVz`) as well as
    // `CacheOnly` nodes (Issue #279). Firecracker builds its own tuned
    // `LayerStore` inside `runtime_from_env_with_peers`.
    let prebuilt_shared_storage =
        if should_prebuild_shared_layer_store(backend_kind, node_role.is_cache_only()) {
            Some(build_node_shared_layer_store(
                backend_kind,
                node_role.is_cache_only(),
                &state_dir,
                &unified_nvme_budget,
                storage_min_free_bytes,
                Some(peer_hints.clone()),
                Some(peer_client_config.clone()),
            )?)
        } else {
            None
        };

    let (first_runtime, profiles, mut overcommit, fallback_memory_mib) =
        build_control_backend_runtime(
            backend_kind,
            &host_report,
            &state_dir,
            &node_id,
            &node_pool,
            edge_tunnel_count,
            &control_endpoint,
            physical_cpu,
            if node_role.is_cache_only() {
                Some(0)
            } else {
                explicit_capacity_cpu
            },
            if node_role.is_cache_only() {
                Some(0)
            } else {
                explicit_capacity_memory_mib
            },
            true,
            prebuilt_shared_storage.clone(),
            None,
            None,
            shared_macos_slots.clone(),
            shared_cpu_allocator.clone(),
            shared_nvidia_gpus.clone(),
            None,
            host_vfs_manager.clone(),
            Some(peer_hints.clone()),
            Some(peer_client_config.clone()),
        )?;
    apply_pressure_policy_env_overrides(&mut overcommit);
    overcommit
        .validate()
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
    // Share ONE initialized LayerStore (and its single GcsObjectStore Tokio runtime,
    // `known_remote`, `verified_cache`, and `lazy_memory_cache`), ONE node-wide
    // pre-allocated `TapSlotPool`, and ONE bounded `CheckpointUploadManager` pool
    // across all worker shards.
    let shared_storage = if let Some(store) = prebuilt_shared_storage {
        Some(store)
    } else {
        first_runtime
            .shared_storage()
            .map(|store| store.with_shared_nvme_budget(Arc::clone(&unified_nvme_budget)))
    };
    if let (Some(store), Some(min_free_bytes)) = (&shared_storage, storage_min_free_bytes) {
        store.set_host_disk_min_free_bytes(min_free_bytes);
    }
    let shared_tap_pool = first_runtime.shared_tap_pool();
    let shared_upload_manager = first_runtime.shared_upload_manager();
    let shared_engine_platform = first_runtime.shared_engine_platform();
    if let Some(vfs) = &host_vfs_manager {
        let peer_backend = Arc::new(PeerFallbackBackend::new(
            None,
            peer_hints.clone(),
            peer_client_config.clone(),
        ));
        vfs.set_peer_chunk_fetcher(Some(Arc::new(PeerCasChunkFetcher::new(
            shared_storage.clone(),
            peer_backend,
        ))));
        vfs.set_peer_metadata_fetcher(Some(Arc::new(PeerHrwMetadataFetcher::new(
            peer_hints.clone(),
            peer_client_config.clone(),
        ))));
    }
    let reattach_enabled = env::var("MABOX_REATTACH_ON_RESTART").map_or(true, |raw| {
        !matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "no" | "off"
        )
    });

    let default_shards = if backend_kind == RuntimeBackendKind::InMemory {
        1
    } else {
        auto_worker_shards(physical_cpu_usize)
    };
    let shard_count = env::var("MABOX_NODE_SHARDS")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(default_shards);
    let default_concurrency = auto_worker_concurrency(physical_cpu_usize);
    let concurrency = mabox_node::parse_clamped_positive_usize(
        env::var("MABOX_NODE_CONCURRENCY").ok().as_deref(),
        default_concurrency,
        256,
    );

    let mut shard_vec: Vec<NodeShard> = Vec::with_capacity(shard_count);
    shard_vec.push(Arc::new(tokio::sync::Mutex::new(LoopbackNode::new(
        mabox_node::NodeAgent::new(first_runtime),
    ))));
    for _ in 1..shard_count {
        let (rt, _, _, _) = build_control_backend_runtime(
            backend_kind,
            &host_report,
            &state_dir,
            &node_id,
            &node_pool,
            edge_tunnel_count,
            &control_endpoint,
            physical_cpu,
            explicit_capacity_cpu,
            explicit_capacity_memory_mib,
            false,
            shared_storage.clone(),
            shared_tap_pool.clone(),
            shared_upload_manager.clone(),
            shared_macos_slots.clone(),
            shared_cpu_allocator.clone(),
            shared_nvidia_gpus.clone(),
            shared_engine_platform.clone(),
            host_vfs_manager.clone(),
            Some(peer_hints.clone()),
            Some(peer_client_config.clone()),
        )?;
        shard_vec.push(Arc::new(tokio::sync::Mutex::new(LoopbackNode::new(
            mabox_node::NodeAgent::new(rt),
        ))));
    }
    let (peer_server_handle, peer_advertise_addr) = if let Some(listen_addr) = peer_listen_addr {
        if let Some(storage) = shared_storage.clone() {
            let (tls_server_config, tls_client_auth_required) = load_peer_tls_server_config()?;
            let default_peer_concurrency = if node_role.is_cache_only() {
                DEFAULT_CACHE_ONLY_PEER_MAX_CONCURRENCY
            } else {
                DEFAULT_PEER_MAX_CONCURRENCY
            };
            let max_concurrent_transfers = env::var("MABOX_PEER_MAX_CONCURRENCY")
                .ok()
                .and_then(|v| v.trim().parse::<usize>().ok())
                .filter(|&v| v > 0)
                .unwrap_or(default_peer_concurrency);
            let max_bandwidth_bytes_per_sec = env::var("MABOX_PEER_MAX_BANDWIDTH_MIB_S")
                .ok()
                .and_then(|v| v.trim().parse::<u64>().ok())
                .filter(|&v| v > 0)
                .map(|mib_s| mib_s.saturating_mul(1024 * 1024));
            let allow_insecure_no_auth = !cloud_only
                && parse_bool_env_default(
                    env::var("MABOX_PEER_ALLOW_INSECURE_NO_AUTH")
                        .ok()
                        .as_deref(),
                    false,
                );
            let handle = start_peer_artifact_server(
                Arc::new(storage),
                PeerServerConfig {
                    listen_addr: listen_addr.clone(),
                    auth_token: peer_auth_token.clone(),
                    tls_server_config,
                    tls_client_auth_required,
                    allow_insecure_no_auth,
                    allow_upstream_fetch: node_role.is_cache_only(),
                    vfs_read_cache: host_vfs_manager
                        .as_ref()
                        .map(|v| Arc::clone(v.read_cache())),
                    max_concurrent_transfers,
                    max_bandwidth_bytes_per_sec,
                    ..PeerServerConfig::default()
                },
            )?;
            let derived_advertise = peer_advertise_addr_env
                .or_else(|| (!handle.addr().ip().is_unspecified()).then(|| handle.base_url()));
            tracing::info!(
                listen_addr = %handle.addr(),
                advertise_addr = ?derived_advertise,
                role = %node_role.as_str(),
                availability_zone = ?availability_zone,
                allow_upstream_fetch = node_role.is_cache_only(),
                max_concurrent_transfers,
                max_bandwidth_bytes_per_sec = ?max_bandwidth_bytes_per_sec,
                node_id = %node_id,
                pool = %node_pool,
                "mabox-node-agent Peer CAS server listening"
            );
            (Some(handle), derived_advertise)
        } else {
            tracing::warn!(
                listen_addr = %listen_addr,
                runtime = ?backend_kind,
                "MABOX_PEER_LISTEN_ADDR ignored because runtime backend has no shared LayerStore"
            );
            (None, peer_advertise_addr_env)
        }
    } else {
        (None, peer_advertise_addr_env)
    };
    let node_metrics = Arc::new(mabox_node::NodeMetrics::new());
    node_metrics.set_host_disk_probe_path(state_dir.clone());
    if let Some(pool) = &shared_tap_pool {
        node_metrics.set_tap_pool(pool.clone());
    }
    let metrics_server_handle = if let Some(raw_addr) = env::var("MABOX_NODE_METRICS_ADDR")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
    {
        let addr: SocketAddr = raw_addr.parse().map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid MABOX_NODE_METRICS_ADDR {raw_addr:?}: {err}"),
            )
        })?;
        let handle = mabox_node::start_node_metrics_server(
            addr,
            node_id.clone(),
            node_pool.clone(),
            Arc::clone(&node_metrics),
        )?;
        tracing::info!(
            address = %handle.local_addr(),
            node_id = %node_id,
            pool = %node_pool,
            "mabox-node-agent metrics server listening"
        );
        Some(handle)
    } else {
        None
    };

    let (otlp_receiver_handle, mut otlp_telemetry_worker_handle) =
        start_native_otlp_telemetry_from_env(
            &state_dir,
            &node_id,
            &node_pool,
            Arc::clone(&node_metrics),
        )?;

    let reattached_sandboxes = if reattach_enabled {
        let report = reattach_sharded_sandboxes(&shard_vec, Some(ingress_registry.as_ref()))?;
        node_metrics.record_reattach(report.reattached.len(), report.failed.len());
        if !report.reattached.is_empty() || !report.failed.is_empty() {
            tracing::info!(
                reattached = report.reattached.len(),
                failed = report.failed.len(),
                "mabox-node-agent startup reattach complete"
            );
        }
        report.reattached_ids().into_iter().collect()
    } else {
        let empty = std::collections::HashSet::new();
        let _ = cleanup_sharded_orphans(&shard_vec, &empty)?;
        Vec::new()
    };
    let shards = Arc::new(shard_vec);

    let preemption_probe = Arc::new(StdMutex::new((
        PreemptionProbeChain::from_env(),
        PreemptionSeverity::None,
    )));
    let preemption_checker: Arc<dyn Fn() -> bool + Send + Sync> = Arc::new(move || {
        preemption_probe
            .lock()
            .is_ok_and(|mut state| {
                let (probe, last_severity) = &mut *state;
                if let Some(notice) = probe.poll_notice() {
                    if notice.severity > *last_severity {
                        eprintln!(
                            "mabox-node-agent detected preemption signal provider={} severity={} detail={}",
                            notice.provider,
                            notice.severity.as_str(),
                            notice.detail
                        );
                        *last_severity = notice.severity;
                    }
                    notice.severity.is_active()
                } else {
                    false
                }
            })
    });

    let tunnel_pool_reconciler = Arc::clone(&tunnel_pool);
    let on_edge_tunnel_addrs: Arc<dyn Fn(Vec<String>) + Send + Sync> =
        Arc::new(move |dynamic_addrs| {
            let merged = merge_edge_tunnel_addrs(&static_edge_tunnel_addrs, &dynamic_addrs);
            if let Ok(pool) = tunnel_pool_reconciler.lock() {
                pool.reconcile_endpoints(merged);
            }
        });

    let release_id = env::var("MABOX_RELEASE_ID")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_owned());
    let mut supported_compat_classes = env::var_os("MABOX_RUNTIME_SLOTS_DIR")
        .map(PathBuf::from)
        .and_then(|dir| {
            mabox_storage::RuntimeSlotRegistry::open(
                dir,
                mabox_storage::DEFAULT_RETAINED_RUNTIME_SLOTS,
            )
            .ok()
        })
        .map_or_default(|reg| reg.supported_compat_classes());
    if let Some(host_compat) = shards
        .first()
        .and_then(|s| s.blocking_lock().agent().runtime().host_compat_class_id())
        && !supported_compat_classes.contains(&host_compat)
    {
        supported_compat_classes.push(host_compat);
    }
    if backend_kind == RuntimeBackendKind::AppleVz {
        if host_report.apple_vz.artifacts_ready {
            supported_compat_classes.push("apple-vz-linux".to_owned());
        }
        if host_report.apple_vz.macos_guest_available {
            supported_compat_classes.push("apple-vz-macos".to_owned());
        }
        for ver in &host_report.apple_vz.xcode_versions {
            supported_compat_classes.push(format!("xcode-{ver}"));
        }
    }
    let reattach_capable = env::var("MABOX_REATTACH_ENABLED")
        .is_ok_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
    let state_dir_for_reattach = env::var_os("MABOX_STATE_DIR")
        .filter(|v| !v.is_empty())
        .map_or_else(|| PathBuf::from("/var/lib/mabox/state"), PathBuf::from);
    let mut initial_reattached_sandboxes = Vec::new();
    if reattach_capable {
        let verified = mabox_vm_shim::discover_verified_shims(&state_dir_for_reattach);
        for item in verified {
            let observed = match item.descriptor.state {
                mabox_vm_shim::ShimSandboxState::Running => {
                    mabox_control::SandboxStateWire::Running
                }
                mabox_vm_shim::ShimSandboxState::Paused => mabox_control::SandboxStateWire::Paused,
                mabox_vm_shim::ShimSandboxState::Stopped => continue,
            };
            if observed == mabox_control::SandboxStateWire::Running {
                ingress_registry.register(
                    item.descriptor.sandbox_id.clone(),
                    mabox_proxy::ingress_tunnel::SandboxIngressTarget::firecracker_vsock(
                        item.descriptor.vsock_uds_path.clone(),
                    ),
                );
            }
            initial_reattached_sandboxes.push(mabox_control::ReattachedSandbox {
                tenant: item.descriptor.tenant,
                sandbox: item.descriptor.sandbox_id,
                generation: item.descriptor.generation,
                fence_token: item.descriptor.fence_token,
                observed,
            });
        }
        if !initial_reattached_sandboxes.is_empty() {
            eprintln!(
                "mabox-node-agent verified {} live shim(s) for zero-pause Track A reattach",
                initial_reattached_sandboxes.len()
            );
        }
    }
    let handover_flag = Arc::new(AtomicBool::new(false));
    let stream_drain_timeout = env::var("MABOX_AGENT_STREAM_DRAIN_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|v| *v > 0)
        .map_or(Duration::from_secs(300), Duration::from_secs);
    let drain_concurrency = env::var("MABOX_DRAIN_CONCURRENCY")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|v| *v > 0)
        .map_or(DEFAULT_DRAIN_CONCURRENCY, |v| {
            v.clamp(1, MAX_DRAIN_CONCURRENCY)
        });
    let capacity_cpu_millicores = env::var("MABOX_CAPACITY_CPU_MILLICORES")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let capacity_gpus = env::var("MABOX_CAPACITY_GPUS")
        .ok()
        .and_then(|value| value.trim().parse::<u32>().ok())
        .unwrap_or_else(|| mabox_node::default_advertised_gpu_capacity(backend_kind, &host_report));
    let gpu_model = env::var("MABOX_GPU_MODEL")
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    let gpu_vram_mib = env::var("MABOX_GPU_VRAM_MIB")
        .ok()
        .and_then(|value| value.trim().parse::<u32>().ok())
        .filter(|&v| v > 0)
        .unwrap_or_else(|| {
            if backend_kind == RuntimeBackendKind::GVisor {
                host_report.gvisor.gpu_vram_mib
            } else {
                0
            }
        });
    let cuda_driver_version = env::var("MABOX_CUDA_DRIVER_VERSION")
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .or_else(|| {
            if backend_kind == RuntimeBackendKind::GVisor {
                host_report.gvisor.cuda_driver_version.clone()
            } else {
                None
            }
        });
    let gpu_arch = env::var("MABOX_GPU_ARCH")
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .or_else(|| {
            if backend_kind == RuntimeBackendKind::GVisor {
                host_report.gvisor.gpu_arch.clone()
            } else {
                None
            }
        })
        .and_then(|raw| mabox_core::fsm::node::normalize_gpu_arch(&raw));
    let cuda_checkpoint_bin_present = env::var_os("MABOX_CUDA_CHECKPOINT_BIN")
        .is_some_and(|v| !v.is_empty())
        || host_report.gvisor.cuda_checkpoint_binary.is_some();
    let cuda_checkpoint_available = backend_kind == RuntimeBackendKind::GVisor
        && capacity_gpus > 0
        && cuda_checkpoint_bin_present
        && gpu_arch.is_some()
        && cuda_driver_version
            .as_deref()
            .and_then(mabox_core::fsm::node::NvidiaDriverVersion::parse)
            .is_some_and(mabox_core::fsm::node::NvidiaDriverVersion::supports_cuda_checkpoint);
    let isolation_classes = vec![backend_kind.isolation_class()];
    let capabilities = backend_kind
        .default_capabilities_with_gpu_checkpoint(capacity_gpus > 0, cuda_checkpoint_available);
    let trusted_tenant_scope = cloud_runtime_policy.trusted_tenant_scope;
    let capabilities = backend_kind
        .append_rdma_capability_if_available(capabilities, host_report.crun.rdma_available);
    let checkpoint_on_shutdown =
        parse_bool_env_default(env::var("MABOX_SHUTDOWN_CHECKPOINT").ok().as_deref(), true);
    let drain_strategy = mabox_control::DrainStrategy::from_env_or_checkpoint_flag(
        env::var("MABOX_DRAIN_STRATEGY").ok().as_deref(),
        checkpoint_on_shutdown,
    );
    let drain_handoff_timeout = env::var("MABOX_DRAIN_HANDOFF_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&v| v > 0)
        .map(Duration::from_secs);
    let allowed_rootfs_dirs = mabox_control::parse_allowed_rootfs_dirs(
        env::var("MABOX_ALLOWED_ROOTFS_DIRS").ok().as_deref(),
    )
    .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
    let lifecycle_events =
        mabox_node::lifecycle_events::NodeLifecycleEventBus::with_default_capacity(node_id.clone());
    let lifecycle_events_sock = mabox_node::engine_kit::parse_non_empty_env_path(env::var_os(
        "MABOX_LIFECYCLE_EVENTS_SOCK",
    ));
    let surplus_controller = mabox_node::engine_kit::resolve_host_surplus_controller_from_env(
        physical_cpu_usize,
        explicit_capacity_memory_mib
            .or_else(detect_local_host_memory_mib)
            .or(fallback_memory_mib)
            .unwrap_or(4_096),
        capacity_gpus,
        overcommit.host_memory_reserve_mib,
    );
    let worker_config = ShardedWorkerConfig {
        node_id,
        pool: node_pool,
        availability_zone,
        role: node_role,
        physical_cpu,
        overcommit,
        explicit_cpu: if node_role.is_cache_only() {
            Some(0)
        } else {
            explicit_capacity_cpu
        },
        explicit_memory_mib: if node_role.is_cache_only() {
            Some(0)
        } else {
            explicit_capacity_memory_mib
        },
        fallback_memory_mib,
        scale_explicit_with_overcommit: true,
        lifecycle_concurrency: concurrency,
        exec_concurrency: concurrency.saturating_mul(4).max(32),
        drain_concurrency,
        long_poll_ms,
        active_long_poll_ms,
        active_long_poll_grace,
        idle_poll_initial: poll_interval,
        idle_poll_max,
        local_gc_interval,
        remote_gc_interval,
        cloud_only,
        cloud_artifact_rootfs,
        allowed_rootfs_dirs,
        profiles,
        log_prefix: "mabox-node-agent",
        on_sandbox_started: None,
        preemption_checker: Some(preemption_checker),
        ingress_registry: Some(ingress_registry),
        on_edge_tunnel_addrs: Some(on_edge_tunnel_addrs),
        release_id,
        agent_version: env!("CARGO_PKG_VERSION").to_owned(),
        supported_compat_classes,
        reattach_capable,
        initial_reattached_sandboxes,
        preserved_sandboxes: reattached_sandboxes,
        handover_flag: Some(Arc::clone(&handover_flag)),
        preserve_on_shutdown: reattach_enabled,
        checkpoint_on_shutdown,
        drain_strategy: Some(drain_strategy),
        drain_handoff_timeout,
        peer_advertise_addr,
        peer_hints: Some(peer_hints),
        metrics: Some(node_metrics),
        isolation_classes,
        capabilities,
        capacity_cpu_millicores,
        capacity_gpus,
        gpu_model,
        gpu_vram_mib,
        cuda_driver_version,
        gpu_arch,
        cuda_checkpoint_available,
        trusted_tenant_scope,
        dormant_handler: Some(dormant_handler),
        mesh_advertise_addr: env::var("MABOX_MESH_ADVERTISE_ADDR")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty()),
        private_mesh: None,
        vfs_manager: host_vfs_manager,
        peer_client_config: Some(peer_client_config),
        attestation_signer: None,
        lifecycle_events: Some(Arc::clone(&lifecycle_events)),
        surplus_controller,
    };

    install_shutdown_signal_handler();
    let transport = HttpControlTransport::new(control, registration_token);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let lifecycle_event_server = lifecycle_events_sock.and_then(|sock_path| {
        let _guard = rt.enter();
        match mabox_node::lifecycle_events::start_local_lifecycle_event_server(
            &sock_path,
            Arc::clone(&lifecycle_events),
            mabox_node::lifecycle_events::DEFAULT_SUBSCRIBER_WRITE_TIMEOUT,
        ) {
            Ok(handle) => {
                tracing::info!(
                    socket_path = %handle.socket_path().display(),
                    "mabox-node-agent local lifecycle event stream listening"
                );
                Some(handle)
            }
            Err(error) => {
                tracing::warn!(
                    socket_path = %sock_path.display(),
                    error = %error,
                    "failed to bind optional local lifecycle event socket"
                );
                None
            }
        }
    });
    let listener_handles = Arc::new(StdMutex::new((
        peer_server_handle,
        metrics_server_handle,
        otlp_receiver_handle,
    )));
    let watcher_listeners = Arc::clone(&listener_handles);
    let handover_watcher_flag = Arc::clone(&handover_flag);
    let report = rt.block_on(async move {
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(is_shutting_down());
        let watcher = tokio::spawn(async move {
            #[cfg(unix)]
            let mut sigusr2 =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::user_defined2()).ok();
            loop {
                if is_shutting_down() {
                    let _ = shutdown_tx.send(true);
                    break;
                }
                #[cfg(unix)]
                if let Some(sig) = sigusr2.as_mut() {
                    tokio::select! {
                        Some(()) = sig.recv() => {
                            handover_watcher_flag.store(true, Ordering::Release);
                            // Release Peer CAS and /metrics listeners immediately so
                            // `v_new` can bind the same host ports without EADDRINUSE
                            // while `v_old` finishes side-by-side stream draining.
                            let listeners_to_drop = Arc::clone(&watcher_listeners);
                            let _ = tokio::task::spawn_blocking(move || {
                                release_handover_listeners(&listeners_to_drop);
                            })
                            .await;
                            let _ = shutdown_tx.send(true);
                            break;
                        }
                        () = tokio::time::sleep(Duration::from_millis(50)) => {}
                    }
                    continue;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
        let report = run_sharded_worker(transport, shards, worker_config, shutdown_rx, None).await;
        watcher.abort();
        report
    });
    // Explicitly bound Tokio runtime teardown so an abandoned blocking HTTP
    // long-poll thread never delays SIGTERM exit past systemd TimeoutStopSec.
    rt.shutdown_timeout(Duration::from_secs(2));
    drop(lifecycle_event_server);
    release_handover_listeners(&listener_handles);
    if let Some(mut worker) = otlp_telemetry_worker_handle.take() {
        worker.shutdown();
    }
    if let Ok(mut pool) = tunnel_pool.lock() {
        if handover_flag.load(Ordering::Acquire) {
            let drained = pool.drain_and_shutdown(stream_drain_timeout);
            eprintln!(
                "mabox-node-agent Track A side-by-side stream drain completed drained_all={drained}"
            );
        } else {
            pool.shutdown();
        }
    }
    tracing::info!(
        checkpointed = report.checkpointed,
        peer_handed_off = report.peer_handed_off,
        destroyed = report.destroyed,
        failed = report.failed,
        "mabox-node-agent shutdown drain completed"
    );
    Ok(())
}

fn start_native_otlp_telemetry_from_env(
    state_dir: &std::path::Path,
    node_id: &str,
    node_pool: &str,
    node_metrics: Arc<mabox_node::NodeMetrics>,
) -> Result<
    (
        Option<mabox_node::OtlpHttpReceiverHandle>,
        Option<mabox_node::OtlpTelemetryWorkerHandle>,
    ),
    Box<dyn std::error::Error>,
> {
    let spool_dir_env = env::var("MABOX_TELEMETRY_SPOOL_DIR")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty());
    let otlp_addr_env = env::var("MABOX_OTLP_LISTEN_ADDR")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty());
    if spool_dir_env.is_none() && otlp_addr_env.is_none() {
        return Ok((None, None));
    }

    let spool_dir = spool_dir_env.map_or_else(|| state_dir.join("telemetry-spool"), PathBuf::from);
    let mut spool_cfg =
        mabox_storage::telemetry_spool::OtlpDiskSpoolConfig::new(&spool_dir, "mabox-node", node_id);
    if let Ok(raw) = env::var("MABOX_TELEMETRY_SEGMENT_BYTES")
        && let Ok(bytes) = raw.trim().parse::<u64>()
        && bytes > 0
    {
        spool_cfg.max_segment_bytes = bytes;
    }
    if let Ok(raw) = env::var("MABOX_TELEMETRY_SEAL_INTERVAL_SECS")
        && let Ok(secs) = raw.trim().parse::<u64>()
        && secs > 0
    {
        spool_cfg.max_segment_age = Duration::from_secs(secs);
    }
    let spool = mabox_storage::telemetry_spool::OtlpDiskSpool::open(spool_cfg)?;

    let flush_interval = env::var("MABOX_TELEMETRY_FLUSH_INTERVAL_SECS")
        .ok()
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .filter(|secs| *secs > 0)
        .map_or(mabox_node::DEFAULT_OTLP_FLUSH_INTERVAL, Duration::from_secs);
    let remote_prefix = env::var("MABOX_TELEMETRY_REMOTE_PREFIX")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "telemetry/otlp".to_owned());

    let storage_backend = env::var("MABOX_STORAGE_BACKEND").unwrap_or_else(|_| "local".to_owned());
    let storage_endpoint = env::var("MABOX_OBJECT_STORE_ENDPOINT").ok();
    let remote_store =
        build_remote_raw_object_store(&storage_backend, storage_endpoint.as_deref())?;

    let worker = mabox_node::start_otlp_telemetry_worker(
        spool.clone(),
        node_metrics,
        node_id.to_owned(),
        node_pool.to_owned(),
        flush_interval,
        remote_store.clone(),
        remote_prefix.clone(),
    )?;
    tracing::info!(
        spool_dir = %spool_dir.display(),
        remote_shipper = remote_store.is_some(),
        remote_prefix = %remote_prefix,
        flush_interval_secs = flush_interval.as_secs(),
        "mabox-node-agent native OTLP disk spool & shipper started"
    );

    let receiver = if let Some(raw_addr) = otlp_addr_env {
        let addr: SocketAddr = raw_addr.parse().map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid MABOX_OTLP_LISTEN_ADDR {raw_addr:?}: {err}"),
            )
        })?;
        // Fail closed on non-loopback binds unless explicitly disabled.
        let require_auth =
            env::var("MABOX_OTLP_REQUIRE_AUTH")
                .ok()
                .map_or(!addr.ip().is_loopback(), |raw| {
                    matches!(
                        raw.trim().to_ascii_lowercase().as_str(),
                        "1" | "true" | "yes"
                    )
                });
        let auth = mabox_node::OtlpIngestAuthRegistry::new(node_id, require_auth);
        let handle = mabox_node::start_otlp_http_receiver(
            addr,
            spool,
            auth,
            mabox_node::DEFAULT_OTLP_MAX_BODY_BYTES,
        )?;
        tracing::info!(
            address = %handle.local_addr(),
            require_auth,
            "mabox-node-agent host OTLP/HTTP (:4318) receiver listening"
        );
        Some(handle)
    } else {
        None
    };

    Ok((receiver, Some(worker)))
}

fn release_handover_listeners(
    listeners: &StdMutex<(
        Option<PeerArtifactServerHandle>,
        Option<NodeMetricsServerHandle>,
        Option<mabox_node::OtlpHttpReceiverHandle>,
    )>,
) {
    let (peer, metrics, otlp_rx) = match listeners.lock() {
        Ok(mut guard) => (guard.0.take(), guard.1.take(), guard.2.take()),
        Err(poisoned) => {
            let mut guard = poisoned.into_inner();
            (guard.0.take(), guard.1.take(), guard.2.take())
        }
    };
    if let Some(mut handle) = peer {
        handle.shutdown();
    }
    if let Some(mut handle) = metrics {
        handle.shutdown();
    }
    if let Some(mut handle) = otlp_rx {
        handle.shutdown();
    }
}

fn serve_framed_connection<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    node: &mut LoopbackNode<mabox_node::FirecrackerRuntime>,
    profiles: &ProfileCatalog,
) -> Result<(), Box<dyn std::error::Error>> {
    while let Some(message) = read_node_frame(reader)? {
        let response = apply_framed_message(message, node, profiles);
        write_node_frame(writer, &response)?;
        writer.flush()?;
    }
    Ok(())
}

fn serve_framed_duplex<S: Read + Write>(
    stream: &mut S,
    node: &mut LoopbackNode<mabox_node::FirecrackerRuntime>,
    profiles: &ProfileCatalog,
) -> Result<(), Box<dyn std::error::Error>> {
    while let Some(message) = read_node_frame(stream)? {
        let response = apply_framed_message(message, node, profiles);
        write_node_frame(stream, &response)?;
        stream.flush()?;
    }
    Ok(())
}

fn apply_framed_message(
    message: NodeWireMessage,
    node: &mut LoopbackNode<mabox_node::FirecrackerRuntime>,
    profiles: &ProfileCatalog,
) -> NodeWireMessage {
    match message {
        NodeWireMessage::Apply(request) => match validated_spec(&request, profiles) {
            Ok(spec) => {
                match node.apply_with_policy(&request.command, &spec, &request.spec.policy) {
                    Ok(event) => NodeWireMessage::Event(event),
                    Err(error) => NodeWireMessage::Error {
                        message: error.to_string(),
                    },
                }
            }
            Err(error) => NodeWireMessage::Error { message: error },
        },
        other => NodeWireMessage::Error {
            message: format!("unexpected node message: {other:?}"),
        },
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct IdleBackoff {
    base: Duration,
    max: Duration,
    current: Duration,
}

#[cfg(test)]
impl IdleBackoff {
    fn new(base: Duration, max: Duration) -> Self {
        let max = max.max(base);
        Self {
            base,
            max,
            current: base,
        }
    }

    fn on_work(&mut self) -> Duration {
        self.current = self.base;
        Duration::ZERO
    }

    fn on_idle(&mut self) -> Duration {
        let sleep = self.current;
        self.current = self.current.saturating_mul(2).min(self.max);
        sleep
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct DrainReport {
    checkpointed: usize,
    destroyed: usize,
    failed: usize,
}

#[cfg(test)]
fn drain_active_sandboxes<R>(node: &mut LoopbackNode<R>) -> DrainReport
where
    R: RuntimeControl,
    R::Error: fmt::Display,
{
    let mut report = DrainReport::default();
    let active_ids = node.agent().active_sandbox_ids();
    let timestamp = unix_now_ms();
    for (index, id) in active_ids.into_iter().enumerate() {
        let Some(status) = node.agent().status(&id) else {
            continue;
        };
        if status.state == SandboxState::Running {
            let checkpoint = CheckpointRef::new(format!("preempt-{timestamp}-{index}"));
            match node.agent_mut().pause(&id, checkpoint) {
                Ok(_) => report.checkpointed += 1,
                Err(error) => {
                    eprintln!(
                        "mabox-node-agent preemption checkpoint failed sandbox_id={} error={error}",
                        id.as_str()
                    );
                    report.failed += 1;
                }
            }
        }
        if node
            .agent()
            .status(&id)
            .is_some_and(|s| matches!(s.state, SandboxState::Running | SandboxState::Paused))
        {
            match node.agent_mut().destroy(&id) {
                Ok(_) => report.destroyed += 1,
                Err(error) => {
                    eprintln!(
                        "mabox-node-agent preemption destroy failed sandbox_id={} error={error}",
                        id.as_str()
                    );
                    report.failed += 1;
                }
            }
        }
    }
    report
}

#[cfg(test)]
fn sleep_interruptible(duration: Duration, shutting_down: &AtomicBool) {
    if duration.is_zero() || shutting_down.load(Ordering::Acquire) {
        return;
    }
    let deadline = Instant::now() + duration;
    loop {
        if shutting_down.load(Ordering::Acquire) {
            return;
        }
        let now = Instant::now();
        if now >= deadline {
            return;
        }
        let slice = deadline
            .saturating_duration_since(now)
            .min(SHUTDOWN_SLEEP_SLICE);
        thread::sleep(slice);
    }
}

#[cfg(test)]
fn parse_meminfo_total_mib(meminfo: &str) -> Option<u64> {
    mabox_node::parse_meminfo(meminfo).map(|info| info.total_mib)
}

fn advertised_node_capacity(
    overcommit: OvercommitConfig,
    physical_cpu: u32,
    explicit_cpu: Option<u32>,
    explicit_memory_mib: Option<u64>,
    host_mem: Option<&HostMemoryInfo>,
    host_cpu_used_pct: u8,
) -> (u32, u64) {
    if let Some(mem) = host_mem
        && overcommit.is_under_hard_memory_pressure(mem)
    {
        return (0, 0);
    }
    if overcommit.is_under_hard_cpu_pressure(host_cpu_used_pct) {
        return (0, 0);
    }
    let synthetic_mem = explicit_memory_mib.map(|total| HostMemoryInfo {
        total_mib: total,
        available_mib: total,
        zram: None,
    });
    let effective_mem = synthetic_mem.as_ref().or(host_mem);
    let (computed_cpu, computed_mem) = overcommit
        .effective_advertised_capacity(explicit_cpu.unwrap_or(physical_cpu), effective_mem);
    (
        explicit_cpu.map_or(computed_cpu, |v| {
            if (overcommit.cpu_ratio - 1.0).abs() < f64::EPSILON {
                v
            } else {
                computed_cpu
            }
        }),
        explicit_memory_mib.map_or(computed_mem, |v| {
            if (overcommit.memory_ratio - 1.0).abs() < f64::EPSILON {
                v
            } else {
                computed_mem
            }
        }),
    )
}

#[derive(Debug, Deserialize)]
struct NodePollResponse {
    commands: Vec<mabox_control::NodeDispatch>,
    #[serde(default)]
    execs: Vec<mabox_control::NodeExecDispatch>,
    #[serde(default)]
    edge_tunnel_addrs: Vec<String>,
    #[serde(default)]
    template_builds: Vec<mabox_control::NodeTemplateBuildDispatch>,
    #[serde(default)]
    checkpoint_deletes: Vec<mabox_control::NodeCheckpointDeleteDispatch>,
    #[serde(default)]
    volume_deletes: Vec<mabox_control::NodeVolumeDeleteDispatch>,
    #[serde(default)]
    volume_forks: Vec<mabox_control::NodeVolumeForkDispatch>,
    #[serde(default)]
    exec_signals: Vec<mabox_control::NodeExecSignalDispatch>,
    #[serde(default)]
    data_rpcs: Vec<mabox_control::NodeDataRpcDispatch>,
    #[serde(default)]
    artifact_prewarms: Vec<mabox_control::NodeArtifactPrewarmDispatch>,
    #[serde(default)]
    private_networks: Vec<mabox_control::NodePrivateNetworkSync>,
    #[serde(default)]
    cache_nodes: Vec<CacheNodeInfo>,
    #[serde(default)]
    orphan_reaps: Vec<mabox_control::NodeOrphanReapDirective>,
}

#[derive(Debug, Serialize)]
struct ExecChunkPostRequest {
    operation_id: String,
    stream: mabox_control::OutputStream,
    data: Vec<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    registration_token: Option<String>,
}

#[derive(Debug, Serialize)]
struct ExecSignalEventPostRequest {
    event: mabox_control::ExecSignalEvent,
    #[serde(skip_serializing_if = "Option::is_none")]
    registration_token: Option<String>,
}

#[derive(Debug, Serialize)]
struct DataRpcCompletePostRequest {
    result: mabox_control::DataRpcResultPayload,
    #[serde(skip_serializing_if = "Option::is_none")]
    registration_token: Option<String>,
}

#[derive(Debug, Serialize)]
struct TemplateBuildEventRequest {
    #[serde(flatten)]
    event: mabox_control::TemplateBuildEvent,
    #[serde(skip_serializing_if = "Option::is_none")]
    registration_token: Option<String>,
}

#[derive(Debug, Serialize)]
struct CheckpointDeleteEventRequest {
    #[serde(flatten)]
    event: mabox_control::CheckpointDeleteEvent,
    #[serde(skip_serializing_if = "Option::is_none")]
    registration_token: Option<String>,
}

#[derive(Debug, Serialize)]
struct CheckpointDurabilityEventRequest {
    #[serde(flatten)]
    event: mabox_control::CheckpointDurabilityEvent,
    #[serde(skip_serializing_if = "Option::is_none")]
    registration_token: Option<String>,
}

#[derive(Debug, Serialize)]
#[allow(clippy::struct_excessive_bools)]
struct NodePollRequest {
    node_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pool: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    availability_zone: Option<String>,
    #[serde(skip_serializing_if = "NodeRole::is_default")]
    role: NodeRole,
    capacity_cpu: u32,
    capacity_memory_mib: u64,
    now_unix_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    registration_token: Option<String>,
    restarted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    wait_ms: Option<u64>,
    #[serde(skip_serializing_if = "is_zero_u32")]
    physical_cpu: u32,
    #[serde(skip_serializing_if = "is_zero_u64")]
    physical_memory_mib: u64,
    #[serde(skip_serializing_if = "is_zero_u8")]
    host_memory_used_pct: u8,
    #[serde(skip_serializing_if = "is_zero_u8")]
    host_cpu_used_pct: u8,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    preempting: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    active_ingress_sandboxes: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    recent_activity_sandboxes: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    cached_artifacts: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    peer_advertise_addr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mesh_advertise_addr: Option<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    release_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    agent_version: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    supported_compat_classes: Vec<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    reattach_capable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    reattach_mode: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    reattached_sandboxes: Vec<mabox_control::ReattachedSandbox>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    preserved_sandboxes: Vec<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    supports_direct_exec: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    isolation_classes: Vec<IsolationClass>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    capabilities: Vec<RuntimeCapability>,
    #[serde(skip_serializing_if = "is_zero_u64")]
    capacity_cpu_millicores: u64,
    #[serde(skip_serializing_if = "is_zero_u32")]
    capacity_gpus: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    gpu_model: Option<String>,
    #[serde(skip_serializing_if = "is_zero_u32")]
    gpu_vram_mib: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    cuda_driver_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    gpu_arch: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    cuda_checkpoint_available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    trusted_tenant_scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    host_zram: Option<HostZramStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    surplus_telemetry: Option<mabox_control::HostSurplusTelemetry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rdma_topology_domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    attestation_public_key: Option<mabox_control::AttestationPublicKey>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    in_flight_operation_ids: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    live_sandboxes: Option<Vec<mabox_control::LiveSandboxInventoryEntry>>,
}

#[derive(Serialize)]
struct EmergencyCheckpointRequest {
    #[serde(flatten)]
    report: mabox_control::EmergencyCheckpointReport,
    #[serde(skip_serializing_if = "Option::is_none")]
    registration_token: Option<String>,
}

fn parse_edge_tunnel_addrs(addrs_csv: Option<&str>, single_addr: Option<&str>) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(csv) = addrs_csv {
        for part in csv.split(',') {
            let trimmed = part.trim();
            if !trimmed.is_empty() && !out.iter().any(|existing| existing == trimmed) {
                out.push(trimmed.to_owned());
            }
        }
    }
    if out.is_empty()
        && let Some(single) = single_addr.map(str::trim).filter(|s| !s.is_empty())
    {
        out.push(single.to_owned());
    }
    out
}

fn merge_edge_tunnel_addrs(static_addrs: &[String], dynamic_addrs: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(static_addrs.len() + dynamic_addrs.len());
    for raw in static_addrs.iter().chain(dynamic_addrs.iter()) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && !out.iter().any(|existing| existing == trimmed) {
            out.push(trimmed.to_owned());
        }
    }
    out
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_zero_u32(value: &u32) -> bool {
    *value == 0
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_zero_u8(value: &u8) -> bool {
    *value == 0
}

#[derive(Debug, Serialize)]
struct NodeEventRequest {
    tenant: String,
    sandbox: String,
    event: NodeEvent,
    #[serde(skip_serializing_if = "Option::is_none")]
    registration_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    proxy_egress_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    paused_storage_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    consumed_cpu_usec: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    checkpoint_remote_state: Option<mabox_control::CheckpointRemoteState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    restore_outcome: Option<mabox_control::RestoreOutcome>,
}

#[derive(Debug, Serialize)]
struct ExecEventRequest {
    tenant: String,
    sandbox: String,
    result: NodeExecResult,
    #[serde(skip_serializing_if = "Option::is_none")]
    registration_token: Option<String>,
}

fn unix_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}

struct ControlClient {
    use_tls: bool,
    host: String,
    port: u16,
    host_header: String,
    base_path: String,
    api_token: Option<String>,
    read_timeout: Duration,
    connection: Option<BufReader<mabox_control::http_client::TransportStream>>,
    cached_addrs: Vec<SocketAddr>,
    resolved_at: Option<Instant>,
}

impl ControlClient {
    fn clone_disconnected_with_timeout(&self, read_timeout: Duration) -> Self {
        Self {
            use_tls: self.use_tls,
            host: self.host.clone(),
            port: self.port,
            host_header: self.host_header.clone(),
            base_path: self.base_path.clone(),
            api_token: self.api_token.clone(),
            read_timeout,
            connection: None,
            cached_addrs: self.cached_addrs.clone(),
            resolved_at: self.resolved_at,
        }
    }
}

// A Kubernetes Service can briefly have no endpoints while its backing pod is
// starting or being replaced. In that state kube-proxy commonly rejects a
// ClusterIP connection with ECONNREFUSED. Cache DNS results for 30 seconds on
// healthy paths, and immediately invalidate the cache on connect failure so a
// rollout does not turn into a permanently unhealthy node agent.
const CONTROL_CONNECT_ATTEMPTS: usize = 4;
const CONTROL_RESOLVE_TIMEOUT: Duration = Duration::from_secs(2);
const CONTROL_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const CONTROL_CONNECT_BACKOFF: Duration = Duration::from_millis(100);
const CONTROL_DNS_CACHE_TTL: Duration = Duration::from_secs(30);
const CONTROL_IO_TIMEOUT: Duration = Duration::from_secs(5);
const CONTROL_MAX_HEADER_LINE_BYTES: usize = 8 * 1024;
const CONTROL_MAX_HEADER_BYTES: usize = 64 * 1024;
const CONTROL_MAX_INTERIM_RESPONSES: usize = 8;
const CONTROL_MAX_BODY_BYTES: usize = 64 * 1024 * 1024;

impl fmt::Debug for ControlClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ControlClient")
            .field("use_tls", &self.use_tls)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("host_header", &self.host_header)
            .field("base_path", &self.base_path)
            .field("api_token", &self.api_token.as_ref().map(|_| "[REDACTED]"))
            .field("read_timeout", &self.read_timeout)
            .field("connection", &self.connection.is_some())
            .field("cached_addrs", &self.cached_addrs)
            .field("resolved_at", &self.resolved_at)
            .finish()
    }
}

impl ControlClient {
    #[cfg(test)]
    fn new(host: String, port: u16, api_token: Option<String>) -> Self {
        let host_header = if port == 80 {
            host.clone()
        } else {
            format!("{host}:{port}")
        };
        Self {
            use_tls: false,
            host,
            port,
            host_header,
            base_path: String::new(),
            api_token,
            read_timeout: CONTROL_IO_TIMEOUT,
            connection: None,
            cached_addrs: Vec::new(),
            resolved_at: None,
        }
    }

    fn parse(endpoint: &str) -> Result<Self, io::Error> {
        if !endpoint.trim().starts_with("http://") && !endpoint.trim().starts_with("https://") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "control endpoint must use http:// or https://",
            ));
        }
        let parsed = mabox_control::http_client::HttpEndpoint::parse(endpoint)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        let api_token = env::var("MABOX_CONTROL_API_TOKEN")
            .ok()
            .filter(|value| !value.trim().is_empty());
        if api_token
            .as_deref()
            .is_some_and(|value| value.contains('\r') || value.contains('\n'))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "control API token must not contain newlines",
            ));
        }
        Ok(Self {
            use_tls: parsed.use_tls,
            host: parsed.host,
            port: parsed.port,
            host_header: parsed.host_header,
            base_path: parsed.base_path,
            api_token,
            read_timeout: CONTROL_IO_TIMEOUT,
            connection: None,
            cached_addrs: Vec::new(),
            resolved_at: None,
        })
    }

    fn post<T: Serialize, R: for<'de> Deserialize<'de>>(
        &mut self,
        path: &str,
        body: &T,
    ) -> Result<R, Box<dyn std::error::Error>> {
        let value = self.post_value(path, body)?;
        serde_json::from_value(value).map_err(Into::into)
    }

    fn post_value<T: Serialize>(
        &mut self,
        path: &str,
        body: &T,
    ) -> Result<Value, Box<dyn std::error::Error>> {
        let body = serde_json::to_vec(body)?;
        let full_path = format!("{}{}", self.base_path, path);
        let request = render_control_request(
            &self.host_header,
            &full_path,
            self.api_token.as_deref(),
            &body,
        );

        let response = self.send_request(&request)?;
        let value: Value = serde_json::from_slice(&response.body)?;
        if response.status / 100 != 2 {
            return Err(io::Error::other(
                value
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("control request failed"),
            )
            .into());
        }
        Ok(value)
    }

    fn get_binary(
        &mut self,
        path: &str,
        node_token: Option<&str>,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let full_path = format!("{}{}", self.base_path, path);
        let mut request = Vec::with_capacity(256 + self.host_header.len() + full_path.len());
        let _ = write!(
            request,
            "GET {full_path} HTTP/1.1\r\nHost: {}\r\nConnection: keep-alive\r\n",
            self.host_header
        );
        if let Some(tok) = self.api_token.as_deref() {
            let _ = write!(request, "Authorization: Bearer {tok}\r\n");
        }
        if let Some(tok) = node_token {
            let _ = write!(request, "X-Mabox-Node-Token: {tok}\r\n");
        }
        request.extend_from_slice(b"\r\n");
        let response = self.send_request(&request)?;
        if response.status / 100 != 2 {
            return Err(io::Error::other(format!(
                "control GET {path} failed with status {}: {}",
                response.status,
                String::from_utf8_lossy(&response.body)
            ))
            .into());
        }
        Ok(response.body)
    }

    fn download_binary_to_file(
        &mut self,
        path: &str,
        node_token: Option<&str>,
        dest_path: &std::path::Path,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let full_path = format!("{}{}", self.base_path, path);
        let mut request = Vec::with_capacity(256 + self.host_header.len() + full_path.len());
        let _ = write!(
            request,
            "GET {full_path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
            self.host_header
        );
        if let Some(tok) = self.api_token.as_deref() {
            let _ = write!(request, "Authorization: Bearer {tok}\r\n");
        }
        if let Some(tok) = node_token {
            let _ = write!(request, "X-Mabox-Node-Token: {tok}\r\n");
        }
        request.extend_from_slice(b"\r\n");

        let mut stream = self.connect()?;
        stream.write_all(&request)?;
        stream.flush()?;
        let mut reader = BufReader::new(stream);

        let mut status_line = String::new();
        reader.read_line(&mut status_line)?;
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| io::Error::other(format!("invalid HTTP status line: {status_line}")))?;

        let mut content_length: Option<u64> = None;
        let mut chunked = false;
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line)?;
            if n == 0 {
                break;
            }
            if line.trim_end_matches(['\r', '\n']).is_empty() {
                break;
            }
            if let Some((name, val)) = line.split_once(':') {
                if name.trim().eq_ignore_ascii_case("content-length") {
                    content_length = val.trim().parse::<u64>().ok();
                } else if name.trim().eq_ignore_ascii_case("transfer-encoding")
                    && val.to_ascii_lowercase().contains("chunked")
                {
                    chunked = true;
                }
            }
        }

        if status / 100 != 2 {
            let mut err_buf = Vec::new();
            let _ = reader.take(4096).read_to_end(&mut err_buf);
            return Err(io::Error::other(format!(
                "control GET {path} failed with status {status}: {}",
                String::from_utf8_lossy(&err_buf).trim()
            ))
            .into());
        }

        let mut out_file = std::fs::File::create(dest_path)?;
        if chunked {
            let mut buf = vec![0_u8; 64 * 1024];
            loop {
                let mut size_line = String::new();
                if reader.read_line(&mut size_line)? == 0 {
                    break;
                }
                let hex = size_line.split(';').next().unwrap_or("").trim();
                let chunk_len = usize::from_str_radix(hex, 16)
                    .map_err(|_| io::Error::other(format!("invalid chunk length: {hex}")))?;
                if chunk_len == 0 {
                    break;
                }
                let mut remaining = chunk_len;
                while remaining != 0 {
                    let want = remaining.min(buf.len());
                    reader.read_exact(&mut buf[..want])?;
                    out_file.write_all(&buf[..want])?;
                    remaining -= want;
                }
                let mut crlf = [0_u8; 2];
                reader.read_exact(&mut crlf)?;
            }
        } else if let Some(len) = content_length {
            let mut limited = reader.take(len);
            let copied = io::copy(&mut limited, &mut out_file)?;
            if copied != len {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!("truncated template blob download: got {copied} of {len} bytes"),
                )
                .into());
            }
        } else {
            io::copy(&mut reader, &mut out_file)?;
        }
        out_file.flush()?;
        Ok(())
    }

    fn post_binary(
        &mut self,
        path: &str,
        node_token: Option<&str>,
        body: &[u8],
    ) -> Result<(), Box<dyn std::error::Error>> {
        let full_path = format!("{}{}", self.base_path, path);
        let mut request =
            Vec::with_capacity(256 + self.host_header.len() + full_path.len() + body.len());
        let _ = write!(
            request,
            "POST {full_path} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: keep-alive\r\n",
            self.host_header,
            body.len()
        );
        if let Some(tok) = self.api_token.as_deref() {
            let _ = write!(request, "Authorization: Bearer {tok}\r\n");
        }
        if let Some(tok) = node_token {
            let _ = write!(request, "X-Mabox-Node-Token: {tok}\r\n");
        }
        request.extend_from_slice(b"\r\n");
        request.extend_from_slice(body);
        let response = self.send_request(&request)?;
        if response.status / 100 != 2 {
            return Err(io::Error::other(format!(
                "control POST {path} failed with status {}: {}",
                response.status,
                String::from_utf8_lossy(&response.body)
            ))
            .into());
        }
        Ok(())
    }

    fn send_request(&mut self, request: &[u8]) -> Result<ControlHttpResponse, io::Error> {
        for attempt in 0..2_u8 {
            let reused = self.connection.is_some();
            if self.connection.is_none() {
                let stream = self.connect()?;
                self.connection = Some(BufReader::new(stream));
            }
            let outcome = {
                let reader = self
                    .connection
                    .as_mut()
                    .expect("control connection initialized above");
                if let Err(error) = reader.get_mut().write_all(request) {
                    Err(ControlTransportError::Write(error))
                } else {
                    read_control_http_response(reader).map_err(ControlTransportError::Read)
                }
            };
            match outcome {
                Ok(response) => {
                    if !response.keep_alive {
                        self.connection = None;
                    }
                    return Ok(response);
                }
                Err(error) => {
                    self.connection = None;
                    if reused && attempt == 0 && error.is_retryable_on_reused() {
                        continue;
                    }
                    return Err(error.into_io_error());
                }
            }
        }
        unreachable!("keep-alive request loop returns on attempt 0 or 1")
    }

    fn has_fresh_dns_cache(&self) -> bool {
        !self.cached_addrs.is_empty()
            && self
                .resolved_at
                .is_some_and(|resolved_at| resolved_at.elapsed() < CONTROL_DNS_CACHE_TTL)
    }

    fn invalidate_dns_cache(&mut self) {
        self.cached_addrs.clear();
        self.resolved_at = None;
    }

    /// Connects to the control endpoint with TTL-cached DNS, invalidation on
    /// connect failure, bounded retry, and native TLS when using `https://`.
    fn connect(&mut self) -> Result<mabox_control::http_client::TransportStream, io::Error> {
        let mut last_error = None;
        if self.has_fresh_dns_cache() {
            for &address in &self.cached_addrs {
                match mabox_control::http_client::connect_transport(
                    &self.host,
                    self.use_tls,
                    address,
                    CONTROL_CONNECT_TIMEOUT,
                    self.read_timeout,
                    CONTROL_IO_TIMEOUT,
                ) {
                    Ok(stream) => return Ok(stream),
                    Err(error) => last_error = Some(error),
                }
            }
            self.invalidate_dns_cache();
        }

        for attempt in 0..CONTROL_CONNECT_ATTEMPTS {
            let addresses = self.resolve_addresses_fresh()?;
            if addresses.is_empty() {
                self.invalidate_dns_cache();
                return Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    format!(
                        "control endpoint {}:{} resolved to no addresses",
                        self.host, self.port
                    ),
                ));
            }
            for &address in &addresses {
                match mabox_control::http_client::connect_transport(
                    &self.host,
                    self.use_tls,
                    address,
                    CONTROL_CONNECT_TIMEOUT,
                    self.read_timeout,
                    CONTROL_IO_TIMEOUT,
                ) {
                    Ok(stream) => return Ok(stream),
                    Err(error) => last_error = Some(error),
                }
            }
            self.invalidate_dns_cache();
            if attempt + 1 < CONTROL_CONNECT_ATTEMPTS {
                let multiplier = 1_u32 << attempt;
                thread::sleep(CONTROL_CONNECT_BACKOFF.saturating_mul(multiplier));
            }
        }
        Err(last_error.unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!(
                    "unable to connect to control endpoint {}:{}",
                    self.host, self.port
                ),
            )
        }))
    }

    fn resolve_addresses_fresh(&mut self) -> Result<Vec<SocketAddr>, io::Error> {
        let addresses = self.resolve_addresses()?;
        if !addresses.is_empty() {
            self.cached_addrs.clone_from(&addresses);
            self.resolved_at = Some(Instant::now());
        }
        Ok(addresses)
    }

    fn resolve_addresses(&self) -> Result<Vec<SocketAddr>, io::Error> {
        let (sender, receiver) = mpsc::sync_channel(1);
        let host = self.host.clone();
        let port = self.port;
        thread::spawn(move || {
            let result = (host.as_str(), port)
                .to_socket_addrs()
                .map(Iterator::collect::<Vec<_>>);
            let _ = sender.send(result);
        });
        match receiver.recv_timeout(CONTROL_RESOLVE_TIMEOUT) {
            Ok(result) => result,
            Err(mpsc::RecvTimeoutError::Timeout) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "timed out resolving control endpoint {}:{}",
                    self.host, self.port
                ),
            )),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(io::Error::other(
                "control endpoint resolver stopped unexpectedly",
            )),
        }
    }
}

fn render_control_request(host: &str, path: &str, api_token: Option<&str>, body: &[u8]) -> Vec<u8> {
    let mut request = Vec::with_capacity(192 + host.len() + path.len() + body.len());
    let _ = write!(
        request,
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body.len(),
    );
    if let Some(token) = api_token {
        let _ = write!(request, "Authorization: Bearer {token}\r\n");
    }
    request.extend_from_slice(b"Connection: keep-alive\r\n\r\n");
    request.extend_from_slice(body);
    request
}

struct ControlHttpResponse {
    status: u16,
    body: Vec<u8>,
    keep_alive: bool,
}

enum ControlBodyFraming {
    Bodyless,
    Chunked,
    ContentLength(usize),
    ReadToEof,
}

struct ControlResponseHeaders {
    status: u16,
    framing: ControlBodyFraming,
    keep_alive: bool,
}

#[derive(Debug)]
enum ControlHttpReadError {
    BeforeHeaders(io::Error),
    AfterHeaders(io::Error),
    InvalidResponse(&'static str),
}

enum ControlTransportError {
    Write(io::Error),
    Read(ControlHttpReadError),
}

impl ControlTransportError {
    fn is_retryable_on_reused(&self) -> bool {
        match self {
            Self::Write(_) => true,
            Self::Read(ControlHttpReadError::BeforeHeaders(error)) => matches!(
                error.kind(),
                io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::BrokenPipe
            ),
            Self::Read(
                ControlHttpReadError::AfterHeaders(_) | ControlHttpReadError::InvalidResponse(_),
            ) => false,
        }
    }

    fn into_io_error(self) -> io::Error {
        match self {
            Self::Write(error)
            | Self::Read(
                ControlHttpReadError::BeforeHeaders(error)
                | ControlHttpReadError::AfterHeaders(error),
            ) => error,
            Self::Read(ControlHttpReadError::InvalidResponse(message)) => {
                io::Error::new(io::ErrorKind::InvalidData, message)
            }
        }
    }
}

fn read_control_http_response<R: BufRead>(
    reader: &mut R,
) -> Result<ControlHttpResponse, ControlHttpReadError> {
    let headers = read_control_http_headers(reader)?;
    let body = match headers.framing {
        ControlBodyFraming::Bodyless => Vec::new(),
        ControlBodyFraming::Chunked => {
            read_control_chunked_body(reader).map_err(ControlHttpReadError::AfterHeaders)?
        }
        ControlBodyFraming::ContentLength(length) => {
            if length > CONTROL_MAX_BODY_BYTES {
                return Err(ControlHttpReadError::InvalidResponse(
                    "control response body exceeds limit",
                ));
            }
            let mut body = vec![0_u8; length];
            reader
                .read_exact(&mut body)
                .map_err(ControlHttpReadError::AfterHeaders)?;
            body
        }
        ControlBodyFraming::ReadToEof => {
            let mut body = Vec::new();
            let limit = u64::try_from(CONTROL_MAX_BODY_BYTES.saturating_add(1)).unwrap_or(u64::MAX);
            reader
                .by_ref()
                .take(limit)
                .read_to_end(&mut body)
                .map_err(ControlHttpReadError::AfterHeaders)?;
            if body.len() > CONTROL_MAX_BODY_BYTES {
                return Err(ControlHttpReadError::InvalidResponse(
                    "control response body exceeds limit",
                ));
            }
            body
        }
    };

    Ok(ControlHttpResponse {
        status: headers.status,
        body,
        keep_alive: headers.keep_alive,
    })
}

fn read_control_http_headers<R: BufRead>(
    reader: &mut R,
) -> Result<ControlResponseHeaders, ControlHttpReadError> {
    let mut line = Vec::with_capacity(128);
    let mut interim_count = 0_usize;
    loop {
        let parsed = read_single_control_http_headers(reader, &mut line, interim_count > 0)?;
        if (100..200).contains(&parsed.status) && parsed.status != 101 {
            interim_count += 1;
            if interim_count > CONTROL_MAX_INTERIM_RESPONSES {
                return Err(ControlHttpReadError::InvalidResponse(
                    "too many HTTP 1xx interim control responses",
                ));
            }
            continue;
        }
        return Ok(parsed);
    }
}

#[allow(clippy::too_many_lines)]
fn read_single_control_http_headers<R: BufRead>(
    reader: &mut R,
    line: &mut Vec<u8>,
    after_interim: bool,
) -> Result<ControlResponseHeaders, ControlHttpReadError> {
    let status_bytes = match read_control_status_line(reader, line) {
        Ok(bytes) => bytes,
        Err(ControlHttpReadError::BeforeHeaders(error)) if after_interim => {
            return Err(ControlHttpReadError::AfterHeaders(error));
        }
        Err(error) => return Err(error),
    };
    let status_str = std::str::from_utf8(line)
        .map_err(|_| ControlHttpReadError::InvalidResponse("invalid control response"))?;
    let mut parts = status_str.split_whitespace();
    let version = parts.next().ok_or(ControlHttpReadError::InvalidResponse(
        "invalid control response",
    ))?;
    if !version.starts_with("HTTP/1.") {
        return Err(ControlHttpReadError::InvalidResponse(
            "invalid control response",
        ));
    }
    let is_http_1_0 = version == "HTTP/1.0";
    let status = parts
        .next()
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or(ControlHttpReadError::InvalidResponse(
            "missing control status",
        ))?;

    let mut total_header_bytes = status_bytes;
    let mut content_length = None;
    let mut chunked = false;
    let mut connection_close = false;
    let mut connection_keep_alive = false;

    loop {
        let bytes = read_control_http_line(reader, line, CONTROL_MAX_HEADER_LINE_BYTES)
            .map_err(ControlHttpReadError::AfterHeaders)?;
        if bytes == 0 {
            return Err(ControlHttpReadError::InvalidResponse(
                "invalid control response",
            ));
        }
        total_header_bytes = total_header_bytes.saturating_add(bytes);
        if total_header_bytes > CONTROL_MAX_HEADER_BYTES {
            return Err(ControlHttpReadError::InvalidResponse(
                "control response headers exceed limit",
            ));
        }
        if line.is_empty() {
            break;
        }
        let header_line = std::str::from_utf8(line)
            .map_err(|_| ControlHttpReadError::InvalidResponse("invalid control response"))?;
        let Some((name, value)) = header_line.split_once(':') else {
            return Err(ControlHttpReadError::InvalidResponse(
                "invalid control response",
            ));
        };
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            let parsed = value.parse::<usize>().map_err(|_| {
                ControlHttpReadError::InvalidResponse("invalid Content-Length header")
            })?;
            if let Some(existing) = content_length
                && existing != parsed
            {
                return Err(ControlHttpReadError::InvalidResponse(
                    "conflicting Content-Length headers",
                ));
            }
            content_length = Some(parsed);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if control_header_contains_token(value, "chunked") {
                chunked = true;
            }
        } else if name.eq_ignore_ascii_case("connection") {
            if control_header_contains_token(value, "close") {
                connection_close = true;
            }
            if control_header_contains_token(value, "keep-alive") {
                connection_keep_alive = true;
            }
        }
    }

    let bodyless = (100..200).contains(&status) || status == 204 || status == 304;
    let framing = if bodyless {
        ControlBodyFraming::Bodyless
    } else if chunked {
        ControlBodyFraming::Chunked
    } else if let Some(length) = content_length {
        ControlBodyFraming::ContentLength(length)
    } else {
        ControlBodyFraming::ReadToEof
    };
    let keep_alive = !matches!(framing, ControlBodyFraming::ReadToEof)
        && !connection_close
        && (!is_http_1_0 || connection_keep_alive);

    Ok(ControlResponseHeaders {
        status,
        framing,
        keep_alive,
    })
}

fn read_control_status_line<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
) -> Result<usize, ControlHttpReadError> {
    buf.clear();
    let limit = u64::try_from(CONTROL_MAX_HEADER_LINE_BYTES.saturating_add(1)).unwrap_or(u64::MAX);
    let read = match reader.by_ref().take(limit).read_until(b'\n', buf) {
        Ok(read) => read,
        Err(error) if buf.is_empty() => return Err(ControlHttpReadError::BeforeHeaders(error)),
        Err(error) => return Err(ControlHttpReadError::AfterHeaders(error)),
    };
    if read == 0 {
        return Err(ControlHttpReadError::BeforeHeaders(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "control peer closed connection before response headers",
        )));
    }
    if buf.last() != Some(&b'\n') {
        if buf.len() > CONTROL_MAX_HEADER_LINE_BYTES {
            return Err(ControlHttpReadError::InvalidResponse(
                "control status line exceeds limit",
            ));
        }
        return Err(ControlHttpReadError::InvalidResponse(
            "invalid control response",
        ));
    }
    buf.pop();
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    Ok(read)
}

fn read_control_http_line<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_len: usize,
) -> io::Result<usize> {
    buf.clear();
    let limit = u64::try_from(max_len.saturating_add(1)).unwrap_or(u64::MAX);
    let read = reader.by_ref().take(limit).read_until(b'\n', buf)?;
    if read == 0 {
        return Ok(0);
    }
    if buf.last() != Some(&b'\n') {
        if buf.len() > max_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "control HTTP line exceeds limit",
            ));
        }
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "unexpected EOF reading control HTTP line",
        ));
    }
    buf.pop();
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    Ok(read)
}

fn read_control_chunked_body<R: BufRead>(reader: &mut R) -> io::Result<Vec<u8>> {
    let mut body = Vec::new();
    let mut line = Vec::with_capacity(64);
    loop {
        let bytes = read_control_http_line(reader, &mut line, CONTROL_MAX_HEADER_LINE_BYTES)?;
        if bytes == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF reading chunk size",
            ));
        }
        let line_str = std::str::from_utf8(&line)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk header"))?;
        let size_hex = line_str.split(';').next().unwrap_or_default().trim();
        if size_hex.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing chunk size",
            ));
        }
        let chunk_size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))?;
        if chunk_size == 0 {
            let mut trailer_bytes = 0_usize;
            loop {
                let read =
                    read_control_http_line(reader, &mut line, CONTROL_MAX_HEADER_LINE_BYTES)?;
                if read == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "unexpected EOF reading chunk trailers",
                    ));
                }
                if line.is_empty() {
                    return Ok(body);
                }
                trailer_bytes = trailer_bytes.saturating_add(read);
                if trailer_bytes > CONTROL_MAX_HEADER_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "chunked trailers exceed limit",
                    ));
                }
            }
        }
        if body.len().saturating_add(chunk_size) > CONTROL_MAX_BODY_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "control response body exceeds limit",
            ));
        }
        let start = body.len();
        body.resize(start + chunk_size, 0);
        reader.read_exact(&mut body[start..])?;
        let mut crlf = [0_u8; 2];
        reader.read_exact(&mut crlf)?;
        if &crlf != b"\r\n" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing CRLF after chunk payload",
            ));
        }
    }
}

fn control_header_contains_token(value: &str, token: &str) -> bool {
    value
        .split(',')
        .any(|part| part.trim().eq_ignore_ascii_case(token))
}

fn required_path(name: &str) -> Result<PathBuf, io::Error> {
    env::var_os(name).map(PathBuf::from).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{name} must point to a Firecracker artifact"),
        )
    })
}

fn parse_bool_env_default(value: Option<&str>, default: bool) -> bool {
    match value.map(str::trim) {
        Some(raw) if raw.eq_ignore_ascii_case("true") || raw == "1" => true,
        Some(raw) if raw.eq_ignore_ascii_case("false") || raw == "0" => false,
        _ => default,
    }
}

fn parse_balloon_config(
    balloon_mib: Option<&str>,
    free_page_reporting: Option<&str>,
) -> Option<BalloonConfig> {
    let amount_mib = balloon_mib.and_then(|value| value.trim().parse::<u32>().ok());
    let free_page_reporting = free_page_reporting.and_then(|value| {
        let trimmed = value.trim();
        if trimmed.eq_ignore_ascii_case("true") || trimmed == "1" {
            Some(true)
        } else if trimmed.eq_ignore_ascii_case("false") || trimmed == "0" {
            Some(false)
        } else {
            None
        }
    });
    if amount_mib.is_none() && free_page_reporting != Some(true) {
        return None;
    }
    Some(BalloonConfig {
        amount_mib: amount_mib.unwrap_or(0),
        deflate_on_oom: true,
        stats_polling_interval_s: 0,
        free_page_reporting,
    })
}

fn parse_uffd_prefetch_pages(value: Option<&str>) -> usize {
    value
        .and_then(|raw| raw.trim().parse::<usize>().ok())
        .filter(|pages| *pages > 0)
        .unwrap_or(DEFAULT_PREFETCH_PAGES)
}

fn parse_max_memory_layers(value: Option<&str>) -> Option<usize> {
    match value.map(str::trim) {
        None | Some("") => Some(DEFAULT_MAX_MEMORY_LAYERS),
        Some(raw) if raw.eq_ignore_ascii_case("none") || raw == "0" => None,
        Some(raw) => raw
            .parse::<usize>()
            .ok()
            .filter(|count| *count > 0)
            .or(Some(DEFAULT_MAX_MEMORY_LAYERS)),
    }
}

fn parse_control_long_poll_config(
    long_poll_raw: Option<&str>,
    active_long_poll_raw: Option<&str>,
) -> (Option<u64>, Option<u64>) {
    let long_poll_ms = match long_poll_raw.map(str::trim).filter(|raw| !raw.is_empty()) {
        // ADR-013 zero-config Pareto default: keep an instant-wakeup 25 s long-poll
        // open even on idle hosts so the very first sandbox never pays a 500 ms+ sleep.
        None => Some(DEFAULT_CONTROL_LONG_POLL_MS),
        // Explicit `MABOX_CONTROL_LONG_POLL_MS=0` opts into Cloud Run scale-to-zero
        // adaptive backoff when idle.
        Some(raw) => raw.parse::<u64>().ok().filter(|value| *value > 0),
    };
    let active_long_poll_ms = match active_long_poll_raw
        .map(str::trim)
        .filter(|raw| !raw.is_empty())
    {
        Some(raw) => raw.parse::<u64>().ok().filter(|value| *value > 0),
        None if long_poll_ms.is_none() => Some(DEFAULT_ACTIVE_LONG_POLL_MS),
        None => None,
    };
    (long_poll_ms, active_long_poll_ms)
}

fn parse_overcommit_ratio(value: Option<&str>, default: f64) -> f64 {
    value
        .and_then(|raw| raw.trim().parse::<f64>().ok())
        .filter(|ratio| ratio.is_finite() && *ratio >= 1.0)
        .unwrap_or(default)
}

fn parse_pre_restored_pool_slots_env(raw: Option<&str>) -> Result<usize, String> {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(0);
    };
    let parsed = raw.parse::<usize>().map_err(|_| {
        format!(
            "invalid MABOX_PRE_RESTORED_POOL_SLOTS `{raw}` (expected integer 0..={})",
            mabox_core::fsm::node::MAX_PRE_RESTORED_POOL_SLOTS
        )
    })?;
    if parsed > mabox_core::fsm::node::MAX_PRE_RESTORED_POOL_SLOTS {
        return Err(format!(
            "MABOX_PRE_RESTORED_POOL_SLOTS `{parsed}` exceeds maximum {}",
            mabox_core::fsm::node::MAX_PRE_RESTORED_POOL_SLOTS
        ));
    }
    Ok(parsed)
}

fn parse_huge_pages_env(
    raw: Option<&str>,
    default: Option<HugePagesConfig>,
) -> Result<Option<HugePagesConfig>, String> {
    match raw.map(str::trim).filter(|value| !value.is_empty()) {
        None => Ok(default),
        Some(value)
            if value.eq_ignore_ascii_case("none")
                || value.eq_ignore_ascii_case("off")
                || value == "0" =>
        {
            Ok(None)
        }
        Some(value)
            if value.eq_ignore_ascii_case("2m")
                || value.eq_ignore_ascii_case("2mib")
                || value.eq_ignore_ascii_case("hugetlbfs2m") =>
        {
            Ok(Some(HugePagesConfig::Hugetlbfs2M))
        }
        Some(other) => Err(format!(
            "invalid MABOX_HUGE_PAGES `{other}` (expected `none` or `2M`)"
        )),
    }
}

#[derive(Clone, Copy, Debug)]
struct ResolvedEngineHostSettings {
    host_preset: HostPreset,
    overcommit: OvercommitConfig,
    pin_physical_cores: Option<bool>,
    net_prewarm_slots: Option<usize>,
    cgroup_memory_high_pct: Option<u8>,
    cgroup_memory_swap_max_pct: Option<u8>,
    prefer_lazy_oci_vfs: bool,
}

#[allow(clippy::too_many_arguments)]
fn resolve_engine_host_settings_from_values(
    backend: RuntimeBackendKind,
    host_preset: HostPreset,
    cpu_ratio: Option<&str>,
    memory_ratio: Option<&str>,
    reserve_mib: Option<&str>,
    max_util_pct: Option<&str>,
    max_cpu_util_pct: Option<&str>,
    pin_physical_cores: Option<&str>,
    net_prewarm_slots: Option<&str>,
    cgroup_memory_high_pct: Option<&str>,
    cgroup_memory_swap_max_pct: Option<&str>,
    lazy_oci_vfs: Option<&str>,
) -> ResolvedEngineHostSettings {
    let base = EngineHostPresetConfig::resolve(backend, host_preset);
    let mut overcommit = base.overcommit;
    if cpu_ratio.is_some() {
        overcommit.cpu_ratio = parse_overcommit_ratio(cpu_ratio, overcommit.cpu_ratio);
    }
    if memory_ratio.is_some() {
        overcommit.memory_ratio = parse_overcommit_ratio(memory_ratio, overcommit.memory_ratio);
    }
    if let Some(reserve) = reserve_mib.and_then(|v| v.trim().parse::<u64>().ok()) {
        overcommit.host_memory_reserve_mib = reserve;
    }
    if let Some(pct) = max_util_pct.and_then(|v| v.trim().parse::<u8>().ok()) {
        overcommit.max_host_memory_utilization_pct = pct.min(99);
    }
    if let Some(pct) = max_cpu_util_pct.and_then(|v| v.trim().parse::<u8>().ok()) {
        overcommit.max_host_cpu_utilization_pct = pct.min(99);
    }
    let pin_override = pin_physical_cores.and_then(|raw| {
        let lower = raw.trim().to_ascii_lowercase();
        match lower.as_str() {
            "1" | "true" | "yes" => Some(true),
            "0" | "false" | "no" => Some(false),
            _ => None,
        }
    });
    let prewarm_override = net_prewarm_slots.and_then(|v| v.trim().parse::<usize>().ok());
    let mem_high_override =
        cgroup_memory_high_pct.and_then(|v| v.trim().parse::<u8>().ok().map(|p| p.min(99)));
    let swap_max_override =
        cgroup_memory_swap_max_pct.and_then(|v| v.trim().parse::<u8>().ok().map(|p| p.min(100)));
    let prefer_lazy_oci_vfs = lazy_oci_vfs.is_some_and(|raw| {
        matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes"
        )
    });
    ResolvedEngineHostSettings {
        host_preset,
        overcommit,
        pin_physical_cores: pin_override,
        net_prewarm_slots: prewarm_override,
        cgroup_memory_high_pct: mem_high_override,
        cgroup_memory_swap_max_pct: swap_max_override,
        prefer_lazy_oci_vfs,
    }
}

fn resolve_engine_host_settings(
    backend: RuntimeBackendKind,
) -> Result<ResolvedEngineHostSettings, Box<dyn std::error::Error>> {
    let host_preset =
        HostPreset::from_env().map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
    let mut resolved = resolve_engine_host_settings_from_values(
        backend,
        host_preset,
        env::var("MABOX_CPU_OVERCOMMIT_RATIO").ok().as_deref(),
        env::var("MABOX_MEMORY_OVERCOMMIT_RATIO").ok().as_deref(),
        env::var("MABOX_HOST_MEMORY_RESERVE_MIB")
            .or_else(|_| env::var("MABOX_MEMORY_RESERVE_MIB"))
            .ok()
            .as_deref(),
        env::var("MABOX_MAX_HOST_MEMORY_UTILIZATION_PCT")
            .or_else(|_| env::var("MABOX_MEMORY_MAX_UTILIZATION_PCT"))
            .ok()
            .as_deref(),
        env::var("MABOX_MAX_HOST_CPU_UTILIZATION_PCT")
            .or_else(|_| env::var("MABOX_CPU_MAX_UTILIZATION_PCT"))
            .ok()
            .as_deref(),
        env::var("MABOX_PIN_PHYSICAL_CORES").ok().as_deref(),
        env::var("MABOX_NET_PREWARM_SLOTS").ok().as_deref(),
        env::var("MABOX_CGROUP_MEMORY_HIGH_PCT").ok().as_deref(),
        env::var("MABOX_CGROUP_MEMORY_SWAP_MAX_PCT").ok().as_deref(),
        env::var("MABOX_LAZY_OCI_VFS").ok().as_deref(),
    );
    apply_pressure_policy_env_overrides(&mut resolved.overcommit);
    resolved
        .overcommit
        .validate()
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
    Ok(resolved)
}

fn apply_pressure_policy_env_overrides(overcommit: &mut OvercommitConfig) {
    overcommit.apply_pressure_policy_env_overrides(
        env::var("MABOX_BALLOON_RECLAIM_THRESHOLD_PCT")
            .ok()
            .as_deref(),
        env::var("MABOX_BALLOON_DEFLATE_MEM_PCT").ok().as_deref(),
        env::var("MABOX_PRESSURE_HYSTERESIS_PCT").ok().as_deref(),
        env::var("MABOX_PRESSURE_EWMA_ALPHA_PCT").ok().as_deref(),
        env::var("MABOX_NVME_DOMAIN_MIN_FLOOR_PCT").ok().as_deref(),
    );
}

fn parse_overcommit_config(
    preset: HostPreset,
    cpu_ratio: Option<&str>,
    memory_ratio: Option<&str>,
    reserve_mib: Option<&str>,
    max_util_pct: Option<&str>,
    balloon_reclaim_pct: Option<&str>,
    max_cpu_util_pct: Option<&str>,
) -> OvercommitConfig {
    let preset_defaults = preset.defaults();
    let cpu_ratio = parse_overcommit_ratio(cpu_ratio, preset_defaults.cpu_overcommit_ratio);
    let memory_ratio =
        parse_overcommit_ratio(memory_ratio, preset_defaults.memory_overcommit_ratio);
    let host_memory_reserve_mib = reserve_mib
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .unwrap_or(512);
    let default_max_pct = if memory_ratio > 1.0 {
        preset_defaults.max_host_memory_utilization_pct.max(85)
    } else {
        preset_defaults.max_host_memory_utilization_pct
    };
    let default_balloon_pct = if memory_ratio > 1.0 {
        preset_defaults.balloon_reclaim_threshold_pct.max(75)
    } else {
        preset_defaults.balloon_reclaim_threshold_pct
    };
    let max_host_memory_utilization_pct = max_util_pct
        .and_then(|raw| raw.trim().parse::<u8>().ok())
        .map_or(default_max_pct, |pct| pct.min(99));
    let max_host_cpu_utilization_pct = max_cpu_util_pct
        .and_then(|raw| raw.trim().parse::<u8>().ok())
        .map_or(0, |pct| pct.min(99));
    let balloon_reclaim_threshold_pct = balloon_reclaim_pct
        .and_then(|raw| raw.trim().parse::<u8>().ok())
        .map_or(default_balloon_pct, |pct| pct.min(99));
    let fc_preset = EngineHostPresetConfig::resolve(RuntimeBackendKind::Firecracker, preset);
    let mut idle_reclaim = fc_preset.idle_reclaim;
    idle_reclaim.soft_host_mem_watermark_pct = balloon_reclaim_threshold_pct;
    OvercommitConfig {
        cpu_ratio,
        memory_ratio,
        host_memory_reserve_mib,
        max_host_memory_utilization_pct,
        max_host_cpu_utilization_pct,
        balloon_reclaim_threshold_pct,
        max_allocated_cpu: 0,
        max_allocated_memory_mib: 0,
        host_preset: preset,
        idle_reclaim,
        ..OvercommitConfig::default()
    }
}

#[allow(clippy::too_many_lines)]
fn runtime_config(
    firecracker_bin: PathBuf,
    kernel_image: PathBuf,
    state_dir: PathBuf,
) -> Result<FirecrackerRuntimeConfig, Box<dyn std::error::Error>> {
    let preset =
        HostPreset::from_env().map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
    let preset_defaults = preset.defaults();
    let mut config = FirecrackerRuntimeConfig::new(firecracker_bin, kernel_image, state_dir);
    config.host_preset = preset;
    config.cgroup_memory_high_pct = env::var("MABOX_CGROUP_MEMORY_HIGH_PCT")
        .ok()
        .and_then(|v| v.trim().parse::<u8>().ok().map(|p| p.min(99)));
    config.cgroup_memory_swap_max_pct = env::var("MABOX_CGROUP_MEMORY_SWAP_MAX_PCT")
        .ok()
        .and_then(|v| v.trim().parse::<u8>().ok().map(|p| p.min(100)));
    config.zram_overcommit_enabled =
        env::var("MABOX_ZRAM_OVERCOMMIT").ok().and_then(|raw| {
            match raw.trim().to_ascii_lowercase().as_str() {
                "1" | "true" | "yes" => Some(true),
                "0" | "false" | "no" => Some(false),
                _ => None,
            }
        });
    if let Ok(boot_args) = env::var("MABOX_BOOT_ARGS") {
        config.boot_args = boot_args;
    }
    config.incremental_snapshots = parse_bool_env_default(
        env::var("MABOX_INCREMENTAL_SNAPSHOTS").ok().as_deref(),
        true,
    );
    config.evict_on_pause =
        parse_bool_env_default(env::var("MABOX_EVICT_ON_PAUSE").ok().as_deref(), false);
    config.async_evict_reap =
        parse_bool_env_default(env::var("MABOX_ASYNC_EVICT_REAP").ok().as_deref(), true);
    config.uffd_lazy_memory = parse_bool_env_default(
        env::var("MABOX_UFFD_LAZY_MEMORY").ok().as_deref(),
        preset_defaults.uffd_lazy_memory,
    );
    config.prefer_shared_local_memory = parse_bool_env_default(
        env::var("MABOX_PREFER_SHARED_LOCAL_MEMORY").ok().as_deref(),
        true,
    );
    config.uffd_prefetch_pages =
        parse_uffd_prefetch_pages(env::var("MABOX_UFFD_PREFETCH_PAGES").ok().as_deref());
    let remote_storage_configured = env::var("MABOX_STORAGE_BACKEND").is_ok_and(|value| {
        let trimmed = value.trim();
        !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("local")
    });
    config.chunked_lazy_memory = parse_bool_env_default(
        env::var("MABOX_CHUNKED_LAZY_MEMORY").ok().as_deref(),
        remote_storage_configured,
    );
    config.chunked_lazy_rootfs = parse_bool_env_default(
        env::var("MABOX_CHUNKED_LAZY_ROOTFS").ok().as_deref(),
        remote_storage_configured,
    );
    config.ublk_lazy_rootfs = parse_bool_env_default(
        env::var("MABOX_UBLK_LAZY_ROOTFS").ok().as_deref(),
        remote_storage_configured,
    );
    config.remote_prefetch_chunks = env::var("MABOX_REMOTE_PREFETCH_CHUNKS")
        .ok()
        .and_then(|value| value.trim().parse::<usize>().ok())
        .unwrap_or(DEFAULT_REMOTE_PREFETCH_CHUNKS)
        .min(256);
    config.remote_eager_prefetch_mib = env::var("MABOX_REMOTE_EAGER_PREFETCH_MIB")
        .ok()
        .and_then(|value| value.trim().parse::<usize>().ok())
        .unwrap_or(DEFAULT_REMOTE_EAGER_PREFETCH_MIB)
        .min(2_048);
    config.max_memory_layers =
        parse_max_memory_layers(env::var("MABOX_MAX_MEMORY_LAYERS").ok().as_deref());
    config.overcommit = parse_overcommit_config(
        preset,
        env::var("MABOX_CPU_OVERCOMMIT_RATIO").ok().as_deref(),
        env::var("MABOX_MEMORY_OVERCOMMIT_RATIO").ok().as_deref(),
        env::var("MABOX_MEMORY_RESERVE_MIB")
            .or_else(|_| env::var("MABOX_HOST_MEMORY_RESERVE_MIB"))
            .ok()
            .as_deref(),
        env::var("MABOX_MEMORY_MAX_UTILIZATION_PCT")
            .or_else(|_| env::var("MABOX_MAX_HOST_MEMORY_UTILIZATION_PCT"))
            .ok()
            .as_deref(),
        env::var("MABOX_BALLOON_RECLAIM_THRESHOLD_PCT")
            .ok()
            .as_deref(),
        env::var("MABOX_CPU_MAX_UTILIZATION_PCT")
            .or_else(|_| env::var("MABOX_MAX_HOST_CPU_UTILIZATION_PCT"))
            .ok()
            .as_deref(),
    );
    apply_pressure_policy_env_overrides(&mut config.overcommit);
    config
        .overcommit
        .validate()
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
    config.profiles = ProfileCatalog::from_env()?;
    config.storage_config = mabox_node::layer_store_config_from_env_for_path(&config.state_dir);
    config.tap_network = mabox_node::TapNetworkConfig::from_env()
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
    config.pin_physical_cores = parse_bool_env_default(
        env::var("MABOX_PIN_PHYSICAL_CORES").ok().as_deref(),
        preset_defaults.pin_physical_cores,
    );
    config.default_huge_pages = parse_huge_pages_env(
        env::var("MABOX_HUGE_PAGES").ok().as_deref(),
        preset_defaults.default_huge_pages,
    )
    .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
    config.pre_restored_pool_max_slots = parse_pre_restored_pool_slots_env(
        env::var("MABOX_PRE_RESTORED_POOL_SLOTS").ok().as_deref(),
    )
    .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
    config.async_checkpoint_upload = parse_bool_env_default(
        env::var("MABOX_ASYNC_CHECKPOINT_UPLOAD").ok().as_deref(),
        true,
    );
    config.snapshot_upload_concurrency = mabox_node::parse_clamped_positive_usize(
        env::var("MABOX_SNAPSHOT_UPLOAD_CONCURRENCY")
            .ok()
            .as_deref(),
        mabox_node::DEFAULT_SNAPSHOT_UPLOAD_CONCURRENCY,
        32,
    );
    config.snapshot_upload_max_pending_bytes =
        match env::var("MABOX_SNAPSHOT_UPLOAD_MAX_PENDING_MIB")
            .ok()
            .and_then(|value| value.trim().parse::<u64>().ok())
        {
            Some(mib) => mib.saturating_mul(1024 * 1024),
            None => mabox_node::default_snapshot_upload_max_pending_bytes(&config.state_dir),
        };
    config.balloon = parse_balloon_config(
        env::var("MABOX_BALLOON_MIB").ok().as_deref(),
        env::var("MABOX_FREE_PAGE_REPORTING").ok().as_deref(),
    );
    config.lazy_memory_socket = env::var_os("MABOX_LAZY_MEMORY_SOCKET")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from);
    config.lazy_memory_timeout = env::var("MABOX_LAZY_MEMORY_TIMEOUT_MS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|value| *value > 0)
        .map_or(config.lazy_memory_timeout, Duration::from_millis);
    if let Ok(raw_template) = env::var("MABOX_CPU_TEMPLATE")
        && !raw_template.trim().is_empty()
    {
        config.cpu_template = mabox_node::FirecrackerCpuTemplate::parse(&raw_template);
    }
    if let Some(path) = env::var_os("MABOX_CPU_CONFIG_FILE").filter(|v| !v.is_empty()) {
        let raw = std::fs::read_to_string(&path)?;
        let parsed: serde_json::Value = serde_json::from_str(&raw)?;
        config.cpu_config_json = Some(parsed.to_string());
    }
    config.runtime_slots_dir = env::var_os("MABOX_RUNTIME_SLOTS_DIR")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from);
    config.host_virtualization_tier = env::var("MABOX_VIRTUALIZATION_TIER")
        .ok()
        .map(|v| v.trim().to_ascii_lowercase())
        .filter(|v| !v.is_empty());
    Ok(config)
}

fn env_non_empty_path(name: &str) -> Option<PathBuf> {
    env::var_os(name)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn load_peer_tls_server_config() -> Result<(Option<Arc<rustls::ServerConfig>>, bool), io::Error> {
    let cert_file = env_non_empty_path("MABOX_PEER_TLS_CERT_FILE");
    let key_file = env_non_empty_path("MABOX_PEER_TLS_KEY_FILE");
    let client_ca_file = env_non_empty_path("MABOX_PEER_TLS_CLIENT_CA_FILE");
    match (cert_file, key_file) {
        (None, None) => Ok((None, false)),
        (Some(cert_file), Some(key_file)) => {
            let client_auth_required = client_ca_file.is_some();
            let opts = mabox_control::TlsServerOptions {
                cert_file,
                key_file,
                client_ca_file,
                allow_unauthenticated_clients: false,
            };
            let cfg = mabox_control::build_rustls_server_config(&opts)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
            Ok((Some(cfg), client_auth_required))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "MABOX_PEER_TLS_CERT_FILE and MABOX_PEER_TLS_KEY_FILE must both be set",
        )),
    }
}

fn load_peer_tls_client_config() -> Result<Option<Arc<rustls::ClientConfig>>, io::Error> {
    let ca_file = env_non_empty_path("MABOX_PEER_TLS_CA_FILE")
        .or_else(|| env_non_empty_path("MABOX_TLS_CA_FILE"));
    let client_cert_file = env_non_empty_path("MABOX_PEER_TLS_CLIENT_CERT_FILE")
        .or_else(|| env_non_empty_path("MABOX_TLS_CLIENT_CERT_FILE"));
    let client_key_file = env_non_empty_path("MABOX_PEER_TLS_CLIENT_KEY_FILE")
        .or_else(|| env_non_empty_path("MABOX_TLS_CLIENT_KEY_FILE"));
    if ca_file.is_none() && client_cert_file.is_none() && client_key_file.is_none() {
        return Ok(None);
    }
    if client_cert_file.is_some() != client_key_file.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "MABOX_PEER_TLS_CLIENT_CERT_FILE and MABOX_PEER_TLS_CLIENT_KEY_FILE must both be set",
        ));
    }
    let opts = mabox_control::TlsClientOptions {
        ca_file,
        client_cert_file,
        client_key_file,
    };
    let cfg = mabox_control::build_rustls_client_config(&opts)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
    Ok(Some(cfg))
}

fn runtime_from_env(
    config: FirecrackerRuntimeConfig,
) -> Result<FirecrackerRuntime, Box<dyn std::error::Error>> {
    runtime_from_env_with_peers(config, None, None)
}

fn runtime_from_env_with_peers(
    config: FirecrackerRuntimeConfig,
    peer_hints: Option<PeerHintDirectory>,
    peer_client_config: Option<PeerClientConfig>,
) -> Result<FirecrackerRuntime, Box<dyn std::error::Error>> {
    let backend = env::var("MABOX_STORAGE_BACKEND").unwrap_or_else(|_| "local".to_owned());
    let endpoint = env::var("MABOX_OBJECT_STORE_ENDPOINT").ok();
    let provider = env::var("MABOX_OBJECT_STORE_PROVIDER").ok();
    let cloud_only = env::var("MABOX_CLOUD_ONLY")
        .is_ok_and(|value| value.eq_ignore_ascii_case("true"))
        || env::var("MABOX_PROFILE").is_ok_and(|value| value.eq_ignore_ascii_case("cloud"));
    validate_storage_config(
        cloud_only,
        &backend,
        endpoint.as_deref(),
        provider.as_deref(),
    )?;
    runtime_from_storage_backend_with_peers(
        config,
        &backend,
        endpoint.as_deref(),
        peer_hints,
        peer_client_config,
    )
}

fn validate_storage_config(
    cloud_only: bool,
    backend: &str,
    endpoint: Option<&str>,
    provider: Option<&str>,
) -> Result<(), io::Error> {
    match backend {
        "local" => Ok(()),
        "object" => {
            let endpoint = endpoint.filter(|v| !v.trim().is_empty()).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "MABOX_OBJECT_STORE_ENDPOINT is required when MABOX_STORAGE_BACKEND=object",
                )
            })?;
            if let Some(root) = endpoint.strip_prefix("file://") {
                let trimmed = root.trim();
                let path = std::path::Path::new(trimmed);
                if trimmed.is_empty()
                    || !(path.is_absolute() || trimmed.starts_with('/'))
                    || path
                        .components()
                        .any(|c| matches!(c, std::path::Component::ParentDir))
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "file:// MABOX_OBJECT_STORE_ENDPOINT must be a normalized absolute path",
                    ));
                }
                return Ok(());
            }
            if cloud_only && !matches!(provider, Some("gcs" | "s3" | "oss" | "r2")) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "remote object store requires MABOX_OBJECT_STORE_PROVIDER=gcs, s3, oss, or r2",
                ));
            }
            Ok(())
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unsupported MABOX_STORAGE_BACKEND value: {other}"),
        )),
    }
}

fn validated_spec(
    request: &NodeApplyRequest,
    profiles: &ProfileCatalog,
) -> Result<SandboxSpec, String> {
    let spec = request.spec.to_spec().map_err(|error| error.to_string())?;
    let cloud_only = env::var("MABOX_CLOUD_ONLY")
        .is_ok_and(|value| value.eq_ignore_ascii_case("true"))
        || env::var("MABOX_PROFILE").is_ok_and(|value| value.eq_ignore_ascii_case("cloud"));
    let profile_rootfs = request
        .spec
        .policy
        .profile
        .as_deref()
        .and_then(|name| profiles.get(name))
        .and_then(|profile| profile.rootfs_ref.as_deref());
    let allowed_dirs = mabox_control::parse_allowed_rootfs_dirs(
        env::var("MABOX_ALLOWED_ROOTFS_DIRS").ok().as_deref(),
    )
    .map_err(|error| error.to_string())?;
    let allowed_template_cas = request.spec.policy.template.is_some()
        && mabox_storage::parse_cas_ref(&spec.image_ref).is_some_and(|r| r.is_ok());
    if !allowed_template_cas {
        validate_cloud_image_ref(&spec.image_ref, cloud_only, profile_rootfs, &allowed_dirs)?;
    }
    Ok(spec)
}

fn is_cloud_remote_oci_allowed_for_runtime(runtime_env: Option<&str>, image_ref: &str) -> bool {
    let runtime_norm = runtime_env.unwrap_or("").trim().to_ascii_lowercase();
    let scheme_allowed = match runtime_norm.as_str() {
        "crun" | "gvisor" | "isolate" | "wasmtime" | "workerd" => true,
        "" | "auto" | "firecracker" => image_ref.starts_with("oci://"),
        _ => false,
    };
    scheme_allowed && mabox_control::is_valid_cloud_remote_oci_image_ref(image_ref)
}

fn validate_cloud_image_ref(
    image_ref: &str,
    cloud_only: bool,
    profile_rootfs: Option<&str>,
    allowed_rootfs_dirs: &[PathBuf],
) -> Result<(), String> {
    if !cloud_only {
        return Ok(());
    }
    let expected = env::var("MABOX_ARTIFACT_ROOTFS").unwrap_or_else(|_| "/rootfs.ext4".to_owned());
    let allowed_controlled_macos = matches!(
        image_ref.trim().to_ascii_lowercase().as_str(),
        "macos" | "macos://default"
    );
    let allowed_dir = mabox_control::is_path_in_allowed_rootfs_dirs(image_ref, allowed_rootfs_dirs);
    let runtime_env = env::var("MABOX_RUNTIME").ok();
    let allowed_remote_oci =
        is_cloud_remote_oci_allowed_for_runtime(runtime_env.as_deref(), image_ref);
    if image_ref == expected
        || profile_rootfs.is_some_and(|allowed| image_ref == allowed)
        || allowed_controlled_macos
        || allowed_dir
        || allowed_remote_oci
    {
        return Ok(());
    }
    Err(format!(
        "cloud-only worker accepts only controlled artifact rootfs {expected}, an allowlisted profile/directory rootfs, or a Ready template CAS rootfs"
    ))
}

#[cfg(test)]
fn runtime_from_storage_backend(
    config: FirecrackerRuntimeConfig,
    backend: &str,
    endpoint: Option<&str>,
) -> Result<FirecrackerRuntime, Box<dyn std::error::Error>> {
    runtime_from_storage_backend_with_peers(config, backend, endpoint, None, None)
}

fn build_remote_raw_object_store(
    backend: &str,
    endpoint: Option<&str>,
) -> Result<Option<Arc<dyn mabox_storage::ObjectStore>>, Box<dyn std::error::Error>> {
    match backend {
        "local" => Ok(None),
        "object" => {
            let endpoint = endpoint.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "MABOX_OBJECT_STORE_ENDPOINT is required for the object backend",
                )
            })?;
            let store: Arc<dyn mabox_storage::ObjectStore> =
                if let Some(root) = endpoint.strip_prefix("file://") {
                    Arc::new(FilesystemObjectStore::new_local_fast(root))
                } else {
                    let provider = env::var("MABOX_OBJECT_STORE_PROVIDER").map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "MABOX_OBJECT_STORE_PROVIDER is required for a remote object store",
                        )
                    })?;
                    if !matches!(provider.as_str(), "gcs" | "s3" | "oss" | "r2") {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "MABOX_OBJECT_STORE_PROVIDER must be gcs, s3, oss, or r2",
                        )
                        .into());
                    }
                    let bucket = env::var("MABOX_OBJECT_STORE_BUCKET").map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "MABOX_OBJECT_STORE_BUCKET is required for a remote object store",
                        )
                    })?;
                    if provider == "gcs" {
                        Arc::new(GcsObjectStore::new(endpoint, &bucket)?)
                    } else {
                        let explicit_region = env::var("MABOX_OBJECT_STORE_REGION").ok();
                        let access_key = env::var("MABOX_OBJECT_STORE_ACCESS_KEY_ID").ok();
                        let secret_key = env::var("MABOX_OBJECT_STORE_SECRET_ACCESS_KEY").ok();
                        let session_token = env::var("MABOX_OBJECT_STORE_SESSION_TOKEN").ok();
                        Arc::new(S3ObjectStore::new_for_provider(
                            Some(&provider),
                            endpoint,
                            &bucket,
                            explicit_region.as_deref(),
                            access_key.as_deref(),
                            secret_key.as_deref(),
                            session_token.as_deref(),
                        )?)
                    }
                };
            Ok(Some(store))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unsupported MABOX_STORAGE_BACKEND value: {other}"),
        )
        .into()),
    }
}

fn build_remote_artifact_backend(
    backend: &str,
    endpoint: Option<&str>,
) -> Result<Option<Arc<dyn mabox_storage::ArtifactBackend>>, Box<dyn std::error::Error>> {
    match backend {
        "local" => Ok(None),
        "object" => {
            let endpoint = endpoint.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "MABOX_OBJECT_STORE_ENDPOINT is required for the object backend",
                )
            })?;
            let remote = if let Some(root) = endpoint.strip_prefix("file://") {
                // Keep `put` durable while skipping redundant `fsync` on local
                // cache hydration from shared POSIX stores (3FS/CPFS/Lustre/NFS).
                Arc::new(
                    ObjectArtifactBackend::new(FilesystemObjectStore::new_local_fast(root))
                        .with_positive_existence_cache(),
                ) as Arc<dyn mabox_storage::ArtifactBackend>
            } else {
                let provider = env::var("MABOX_OBJECT_STORE_PROVIDER").map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "MABOX_OBJECT_STORE_PROVIDER is required for a remote object store",
                    )
                })?;
                if !matches!(provider.as_str(), "gcs" | "s3" | "oss" | "r2") {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "MABOX_OBJECT_STORE_PROVIDER must be gcs, s3, oss, or r2",
                    )
                    .into());
                }
                let bucket = env::var("MABOX_OBJECT_STORE_BUCKET").map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "MABOX_OBJECT_STORE_BUCKET is required for a remote object store",
                    )
                })?;
                if provider == "gcs" {
                    let store = GcsObjectStore::new(endpoint, &bucket)?;
                    if remote_compression_enabled() {
                        let store = CompressedObjectStore::with_min_bytes_and_level(
                            store,
                            remote_compression_minimum_bytes(),
                            remote_compression_level(),
                        );
                        let store = if remote_precompression_enabled() {
                            store.with_prepared_transport()
                        } else {
                            store
                        };
                        Arc::new(ObjectArtifactBackend::new(store).with_positive_existence_cache())
                            as Arc<dyn mabox_storage::ArtifactBackend>
                    } else {
                        Arc::new(ObjectArtifactBackend::new(store).with_positive_existence_cache())
                            as Arc<dyn mabox_storage::ArtifactBackend>
                    }
                } else {
                    let explicit_region = env::var("MABOX_OBJECT_STORE_REGION").ok();
                    let access_key = env::var("MABOX_OBJECT_STORE_ACCESS_KEY_ID").ok();
                    let secret_key = env::var("MABOX_OBJECT_STORE_SECRET_ACCESS_KEY").ok();
                    let session_token = env::var("MABOX_OBJECT_STORE_SESSION_TOKEN").ok();
                    let store = S3ObjectStore::new_for_provider(
                        Some(&provider),
                        endpoint,
                        &bucket,
                        explicit_region.as_deref(),
                        access_key.as_deref(),
                        secret_key.as_deref(),
                        session_token.as_deref(),
                    )?;
                    if remote_compression_enabled() {
                        let store = CompressedObjectStore::with_min_bytes_and_level(
                            store,
                            remote_compression_minimum_bytes(),
                            remote_compression_level(),
                        );
                        let store = if remote_precompression_enabled() {
                            store.with_prepared_transport()
                        } else {
                            store
                        };
                        Arc::new(ObjectArtifactBackend::new(store).with_positive_existence_cache())
                            as Arc<dyn mabox_storage::ArtifactBackend>
                    } else {
                        Arc::new(ObjectArtifactBackend::new(store).with_positive_existence_cache())
                            as Arc<dyn mabox_storage::ArtifactBackend>
                    }
                }
            };
            Ok(Some(remote))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unsupported MABOX_STORAGE_BACKEND value: {other}"),
        )
        .into()),
    }
}

fn should_prebuild_shared_layer_store(
    backend_kind: RuntimeBackendKind,
    is_cache_only: bool,
) -> bool {
    is_cache_only
        || matches!(
            backend_kind,
            RuntimeBackendKind::GVisor
                | RuntimeBackendKind::Crun
                | RuntimeBackendKind::Isolate
                | RuntimeBackendKind::LinuxNamespace
                | RuntimeBackendKind::AppleVz
        )
}

fn node_shared_layer_store_config(unified_nvme_budget: &SharedNvmeCacheBudget) -> LayerStoreConfig {
    LayerStoreConfig {
        hot_cache_capacity_bytes: unified_nvme_budget.total_capacity_bytes(),
        warm_cache_capacity_bytes: unified_nvme_budget.total_capacity_bytes(),
        ..LayerStoreConfig::default()
    }
}

fn node_shared_layer_store_root(
    backend_kind: RuntimeBackendKind,
    is_cache_only: bool,
    state_dir: &std::path::Path,
) -> PathBuf {
    if is_cache_only {
        state_dir.join("storage")
    } else {
        match backend_kind {
            RuntimeBackendKind::CloudHypervisor => {
                state_dir.join("cloud-hypervisor").join("storage")
            }
            RuntimeBackendKind::GVisor => state_dir.join("gvisor").join("storage"),
            RuntimeBackendKind::Crun => state_dir.join("crun").join("cas"),
            RuntimeBackendKind::Isolate => state_dir.join("isolate").join("cas"),
            RuntimeBackendKind::LinuxNamespace => state_dir.join("linux-ns").join("cas"),
            RuntimeBackendKind::AppleVz => state_dir.join("vz").join("cas"),
            _ => state_dir.join("storage"),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn assemble_node_shared_layer_store(
    backend_kind: RuntimeBackendKind,
    is_cache_only: bool,
    state_dir: &std::path::Path,
    remote_backend: Option<Arc<dyn mabox_storage::ArtifactBackend>>,
    unified_nvme_budget: &Arc<SharedNvmeCacheBudget>,
    storage_min_free_bytes: Option<u64>,
    peer_hints: Option<PeerHintDirectory>,
    peer_client_config: Option<PeerClientConfig>,
) -> LayerStore {
    let cache_root = node_shared_layer_store_root(backend_kind, is_cache_only, state_dir);
    let store_cfg = node_shared_layer_store_config(unified_nvme_budget);
    let store = match (remote_backend, is_cache_only, peer_hints) {
        (Some(remote), false, Some(hints)) => {
            let effective = Arc::new(PeerFallbackBackend::new(
                Some(remote),
                hints,
                peer_client_config.unwrap_or_default(),
            )) as Arc<dyn mabox_storage::ArtifactBackend>;
            LayerStore::with_backend(cache_root, store_cfg, effective)
        }
        (Some(remote), _, _) => LayerStore::with_backend(cache_root, store_cfg, remote),
        (None, _, _) => LayerStore::with_config(cache_root, store_cfg),
    }
    .with_shared_nvme_budget(Arc::clone(unified_nvme_budget));
    if let Some(min_free_bytes) = storage_min_free_bytes {
        store.set_host_disk_min_free_bytes(min_free_bytes);
    }
    store
}

fn build_node_shared_layer_store(
    backend_kind: RuntimeBackendKind,
    is_cache_only: bool,
    state_dir: &std::path::Path,
    unified_nvme_budget: &Arc<SharedNvmeCacheBudget>,
    storage_min_free_bytes: Option<u64>,
    peer_hints: Option<PeerHintDirectory>,
    peer_client_config: Option<PeerClientConfig>,
) -> Result<LayerStore, Box<dyn std::error::Error>> {
    let storage_backend = env::var("MABOX_STORAGE_BACKEND").unwrap_or_else(|_| "local".to_owned());
    let endpoint = env::var("MABOX_OBJECT_STORE_ENDPOINT").ok();
    let remote_backend = build_remote_artifact_backend(&storage_backend, endpoint.as_deref())?;
    Ok(assemble_node_shared_layer_store(
        backend_kind,
        is_cache_only,
        state_dir,
        remote_backend,
        unified_nvme_budget,
        storage_min_free_bytes,
        peer_hints,
        peer_client_config,
    ))
}

#[allow(clippy::too_many_lines)]
fn runtime_from_storage_backend_with_peers(
    config: FirecrackerRuntimeConfig,
    backend: &str,
    endpoint: Option<&str>,
    peer_hints: Option<PeerHintDirectory>,
    peer_client_config: Option<PeerClientConfig>,
) -> Result<FirecrackerRuntime, Box<dyn std::error::Error>> {
    match build_remote_artifact_backend(backend, endpoint)? {
        None => {
            if let Some(hints) = peer_hints {
                let peer_backend = Arc::new(PeerFallbackBackend::new(
                    None,
                    hints,
                    peer_client_config.unwrap_or_default(),
                )) as Arc<dyn mabox_storage::ArtifactBackend>;
                Ok(FirecrackerRuntime::new_with_backend(config, peer_backend))
            } else {
                Ok(FirecrackerRuntime::new(config))
            }
        }
        Some(remote) => {
            let effective_backend = if let Some(hints) = peer_hints {
                Arc::new(PeerFallbackBackend::new(
                    Some(remote),
                    hints,
                    peer_client_config.unwrap_or_default(),
                )) as Arc<dyn mabox_storage::ArtifactBackend>
            } else {
                remote
            };
            Ok(FirecrackerRuntime::new_with_backend(
                config,
                effective_backend,
            ))
        }
    }
}

fn remote_compression_enabled() -> bool {
    !env::var("MABOX_OBJECT_STORE_COMPRESSION").is_ok_and(|value| {
        value.eq_ignore_ascii_case("false") || value.eq_ignore_ascii_case("none")
    })
}

fn parse_compression_minimum_bytes(value: Option<&str>) -> u64 {
    value
        .and_then(|raw| raw.trim().parse().ok())
        .unwrap_or(DEFAULT_COMPRESSION_MIN_BYTES)
}

fn remote_compression_minimum_bytes() -> u64 {
    parse_compression_minimum_bytes(
        env::var("MABOX_OBJECT_STORE_COMPRESSION_MIN_BYTES")
            .ok()
            .as_deref(),
    )
}

fn parse_compression_level(value: Option<&str>) -> i32 {
    value
        .and_then(|raw| raw.trim().parse().ok())
        .unwrap_or(DEFAULT_COMPRESSION_LEVEL)
}

fn remote_compression_level() -> i32 {
    parse_compression_level(
        env::var("MABOX_OBJECT_STORE_COMPRESSION_LEVEL")
            .ok()
            .as_deref(),
    )
}

fn remote_precompression_enabled() -> bool {
    env::var("MABOX_OBJECT_STORE_PRECOMPRESS_IMPORT")
        .is_ok_and(|value| value.eq_ignore_ascii_case("true"))
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum BakeGoldenHugePagesMode {
    #[default]
    Auto,
    None,
    Size2M,
}

fn parse_bake_golden_huge_pages_mode(raw: &str) -> Result<BakeGoldenHugePagesMode, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "auto" => Ok(BakeGoldenHugePagesMode::Auto),
        "none" | "4k" | "4kib" | "off" | "false" => Ok(BakeGoldenHugePagesMode::None),
        "2m" | "2mb" | "2mib" | "hugetlbfs2m" => Ok(BakeGoldenHugePagesMode::Size2M),
        other => Err(format!(
            "invalid --huge-pages {other:?} (expected auto, none, or 2m)"
        )),
    }
}

fn resolve_bake_golden_huge_pages(
    mode: BakeGoldenHugePagesMode,
    memory_mib: u32,
    host_default: Option<HugePagesConfig>,
    host_has_free_2m: bool,
) -> Result<Option<HugePagesConfig>, String> {
    match mode {
        BakeGoldenHugePagesMode::None => Ok(Some(HugePagesConfig::None)),
        BakeGoldenHugePagesMode::Size2M => {
            if !host_has_free_2m {
                return Err(format!(
                    "--huge-pages 2m requires at least {} free 2 MiB hugepages in /sys/kernel/mm/hugepages/hugepages-2048kB/free_hugepages (configure vm.nr_hugepages first)",
                    u64::from(memory_mib).div_ceil(2).saturating_add(16)
                ));
            }
            Ok(Some(HugePagesConfig::Hugetlbfs2M))
        }
        BakeGoldenHugePagesMode::Auto => {
            if (host_default == Some(HugePagesConfig::Hugetlbfs2M) || memory_mib >= 4096)
                && host_has_free_2m
            {
                Ok(Some(HugePagesConfig::Hugetlbfs2M))
            } else {
                Ok(None)
            }
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct BakeGoldenCliArgs {
    profile: String,
    rootfs: String,
    vcpu: u8,
    memory_mib: u32,
    sandbox_id: String,
    checkpoint_id: String,
    warmup_cmd: Option<String>,
    ready_timeout_secs: u64,
    out_profiles_json: Option<PathBuf>,
    huge_pages: BakeGoldenHugePagesMode,
}

fn parse_bake_golden_args(
    args: &[String],
    default_rootfs: &str,
    now_unix_ms: u64,
) -> Result<BakeGoldenCliArgs, String> {
    let mut profile = "default".to_owned();
    let mut rootfs = default_rootfs.to_owned();
    let mut vcpu = 1_u8;
    let mut memory_mib = 256_u32;
    let mut sandbox_id: Option<String> = None;
    let mut checkpoint_id: Option<String> = None;
    let mut warmup_cmd: Option<String> = None;
    let mut ready_timeout_secs = 30_u64;
    let mut out_profiles_json: Option<PathBuf> = None;
    let mut huge_pages = BakeGoldenHugePagesMode::Auto;

    let mut idx = 0;
    while idx < args.len() {
        let flag = args[idx].as_str();
        let next_val = |idx: &mut usize, name: &str| -> Result<String, String> {
            *idx += 1;
            args.get(*idx)
                .cloned()
                .ok_or_else(|| format!("missing value for {name}"))
        };
        match flag {
            "--profile" => profile = next_val(&mut idx, "--profile")?,
            "--rootfs" => rootfs = next_val(&mut idx, "--rootfs")?,
            "--vcpu" => {
                let raw = next_val(&mut idx, "--vcpu")?;
                vcpu = raw
                    .parse::<u8>()
                    .map_err(|e| format!("invalid --vcpu {raw:?}: {e}"))?;
            }
            "--memory-mib" => {
                let raw = next_val(&mut idx, "--memory-mib")?;
                memory_mib = raw
                    .parse::<u32>()
                    .map_err(|e| format!("invalid --memory-mib {raw:?}: {e}"))?;
            }
            "--sandbox-id" => sandbox_id = Some(next_val(&mut idx, "--sandbox-id")?),
            "--checkpoint-id" => checkpoint_id = Some(next_val(&mut idx, "--checkpoint-id")?),
            "--warmup-cmd" => warmup_cmd = Some(next_val(&mut idx, "--warmup-cmd")?),
            "--ready-timeout-secs" => {
                let raw = next_val(&mut idx, "--ready-timeout-secs")?;
                ready_timeout_secs = raw
                    .parse::<u64>()
                    .map_err(|e| format!("invalid --ready-timeout-secs {raw:?}: {e}"))?;
            }
            "--out-profiles-json" => {
                out_profiles_json = Some(PathBuf::from(next_val(&mut idx, "--out-profiles-json")?));
            }
            "--huge-pages" => {
                let raw = next_val(&mut idx, "--huge-pages")?;
                huge_pages = parse_bake_golden_huge_pages_mode(&raw)?;
            }
            "-h" | "--help" => {
                return Err(
                    "usage: mabox-node-agent bake-golden [--profile default] [--rootfs /rootfs.ext4] [--vcpu 1] [--memory-mib 256] [--sandbox-id golden-default] [--checkpoint-id golden-<ts>] [--warmup-cmd <sh>] [--ready-timeout-secs 30] [--huge-pages auto|none|2m] [--out-profiles-json <path>]".to_owned()
                );
            }
            other => return Err(format!("unknown bake-golden flag: {other}")),
        }
        idx += 1;
    }

    if profile.trim().is_empty() {
        return Err("--profile must not be empty".to_owned());
    }
    if vcpu == 0 {
        return Err("--vcpu must be at least 1".to_owned());
    }
    if memory_mib == 0 {
        return Err("--memory-mib must be at least 1".to_owned());
    }
    if ready_timeout_secs == 0 {
        return Err("--ready-timeout-secs must be at least 1".to_owned());
    }
    let sandbox_id = sandbox_id.unwrap_or_else(|| format!("golden-{profile}"));
    let checkpoint_id = checkpoint_id.unwrap_or_else(|| format!("golden-{now_unix_ms}"));
    Ok(BakeGoldenCliArgs {
        profile,
        rootfs,
        vcpu,
        memory_mib,
        sandbox_id,
        checkpoint_id,
        warmup_cmd,
        ready_timeout_secs,
        out_profiles_json,
        huge_pages,
    })
}

/// Upserts `profile` into a JSON array of [`mabox_control::RuntimeProfile`]s on
/// disk at `out_path`, preserving any previously baked shapes (e.g., `2C/2G`
/// `default` alongside `8C/16G` `ci-runner`).
fn merge_profiles_json_overlay(
    out_path: &std::path::Path,
    profile: mabox_control::RuntimeProfile,
) -> Result<Vec<mabox_control::RuntimeProfile>, Box<dyn std::error::Error>> {
    let mut existing: Vec<mabox_control::RuntimeProfile> = if out_path.is_file() {
        let raw = std::fs::read_to_string(out_path)?;
        if raw.trim().is_empty() {
            Vec::new()
        } else {
            serde_json::from_str(&raw)?
        }
    } else {
        Vec::new()
    };
    if let Some(slot) = existing.iter_mut().find(|p| p.name == profile.name) {
        *slot = profile;
    } else {
        existing.push(profile);
    }
    let encoded = serde_json::to_vec_pretty(&existing)?;
    std::fs::write(out_path, encoded)?;
    Ok(existing)
}

fn bake_golden() -> Result<(), Box<dyn std::error::Error>> {
    let cli_args: Vec<String> = env::args().skip(2).collect();
    let default_rootfs =
        env::var("MABOX_ARTIFACT_ROOTFS").unwrap_or_else(|_| "/rootfs.ext4".to_owned());
    let parsed = parse_bake_golden_args(&cli_args, &default_rootfs, unix_now_ms())
        .map_err(|message| io::Error::new(io::ErrorKind::InvalidInput, message))?;

    let _capabilities = require_firecracker_host()?;
    let firecracker_bin = required_path("MABOX_FIRECRACKER_BIN")?;
    let kernel_image = required_path("MABOX_KERNEL_IMAGE")?;
    let state_dir = env::var_os("MABOX_STATE_DIR")
        .map_or_else(|| PathBuf::from("/var/lib/mabox"), PathBuf::from);
    let mut config = runtime_config(firecracker_bin, kernel_image, state_dir)?;
    let resolved_huge_pages = resolve_bake_golden_huge_pages(
        parsed.huge_pages,
        parsed.memory_mib,
        config.default_huge_pages,
        mabox_node::host_has_free_2m_hugepages(parsed.memory_mib),
    )
    .map_err(|message| io::Error::new(io::ErrorKind::InvalidInput, message))?;
    // Enable dirty tracking on 4 KiB golden snapshots so cloned sandboxes
    // support incremental checkpoints; disable dirty tracking on 2 MiB
    // `hugetlbfs` snapshots so KVM keeps 2 MiB EPT mappings intact (#248).
    config.incremental_snapshots = resolved_huge_pages != Some(HugePagesConfig::Hugetlbfs2M);
    config.chunked_lazy_memory = true;
    config.chunked_lazy_rootfs = true;
    config.golden_working_set_capture = Some(mabox_node::WorkingSetCaptureConfig::default());
    let tap_enabled = config.tap_network.enabled;
    let mut runtime = runtime_from_env(config)?;

    let spec = SandboxSpec {
        image_ref: parsed.rootfs,
        vcpu_count: parsed.vcpu,
        memory_mib: parsed.memory_mib,
        hard_ttl: Some(Duration::from_secs(3600)),
        lease_ttl: Some(Duration::from_secs(600)),
        renewal_window: Duration::from_secs(30),
    };

    let warmup_command = parsed
        .warmup_cmd
        .map(|cmd| ("/bin/sh".to_owned(), vec!["-c".to_owned(), cmd]));
    let mut bake_policy = SandboxPolicy::default();
    if tap_enabled {
        bake_policy.network.mode = mabox_control::NetworkMode::Tap;
    }
    let request = GoldenBakeRequest {
        profile_name: parsed.profile,
        sandbox_id: parsed.sandbox_id,
        checkpoint_id: parsed.checkpoint_id,
        spec,
        policy: bake_policy,
        warmup_command,
        ready_timeout: Duration::from_secs(parsed.ready_timeout_secs),
        huge_pages: resolved_huge_pages,
    };
    let baked = runtime.bake_golden_snapshot(&request)?;
    let profiles_overlay = if let Some(out_path) = &parsed.out_profiles_json {
        merge_profiles_json_overlay(out_path, baked.profile.clone())?
    } else {
        vec![baked.profile.clone()]
    };
    let chunk_count = baked
        .manifest
        .memory_chunk_index
        .as_ref()
        .map_or(0, |idx| idx.chunks.len());
    let chunked_blob_bytes = baked
        .manifest
        .memory_chunk_index
        .as_ref()
        .map_or(0, |idx| idx.chunked_blob.bytes);
    let output = serde_json::json!({
        "profile_name": baked.profile_name,
        "golden_snapshot": baked.golden_snapshot,
        "huge_pages": baked.manifest.runtime_compat.as_ref().and_then(|c| c.huge_pages.as_deref()),
        "cold_boot_ready_ms": baked.cold_boot_ready_ms,
        "pause_commit_ms": baked.pause_commit_ms,
        "bake_total_ms": baked.bake_total_ms,
        "memory_bytes": baked.manifest.memory.as_ref().map_or(0, |b| b.bytes),
        "memory_chunk_count": chunk_count,
        "memory_chunked_blob_bytes": chunked_blob_bytes,
        "profiles_json": profiles_overlay,
    });
    println!("{}", serde_json::to_string_pretty(&output)?);
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn build_template_cli() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().skip(2).collect();
    let mut template_id = "custom-oci".to_owned();
    let mut base_image: Option<String> = None;
    let mut vcpu: u8 = 1;
    let mut memory_mib: u32 = 512;
    let mut disk_size_mib: Option<u32> = None;
    let mut arch = match env::consts::ARCH {
        "aarch64" => "arm64".to_owned(),
        _ => "amd64".to_owned(),
    };
    let mut bake_snapshot = true;
    let mut steps = Vec::new();
    let mut build_allowed_hosts = Vec::new();
    let mut registry_auth_ref = None;

    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--template-id" | "--id" => {
                idx += 1;
                template_id.clone_from(args.get(idx).ok_or("missing value for --template-id")?);
            }
            "--from-image" | "--image" => {
                idx += 1;
                base_image = Some(
                    args.get(idx)
                        .ok_or("missing value for --from-image")?
                        .clone(),
                );
            }
            "--run" => {
                idx += 1;
                let cmd = args.get(idx).ok_or("missing value for --run")?.clone();
                steps.push(mabox_control::TemplateBuildStep::Run {
                    cmd,
                    cwd: None,
                    env: std::collections::BTreeMap::new(),
                });
            }
            "--workdir" => {
                idx += 1;
                let path = args.get(idx).ok_or("missing value for --workdir")?.clone();
                steps.push(mabox_control::TemplateBuildStep::Workdir { path });
            }
            "--allow-host" => {
                idx += 1;
                build_allowed_hosts.push(
                    args.get(idx)
                        .ok_or("missing value for --allow-host")?
                        .clone(),
                );
            }
            "--auth-ref" => {
                idx += 1;
                registry_auth_ref =
                    Some(args.get(idx).ok_or("missing value for --auth-ref")?.clone());
            }
            "--vcpu" => {
                idx += 1;
                vcpu = args.get(idx).ok_or("missing value for --vcpu")?.parse()?;
            }
            "--memory-mib" => {
                idx += 1;
                memory_mib = args
                    .get(idx)
                    .ok_or("missing value for --memory-mib")?
                    .parse()?;
            }
            "--disk-mib" => {
                idx += 1;
                disk_size_mib = Some(
                    args.get(idx)
                        .ok_or("missing value for --disk-mib")?
                        .parse()?,
                );
            }
            "--arch" => {
                idx += 1;
                arch.clone_from(args.get(idx).ok_or("missing value for --arch")?);
            }
            "--no-snapshot" => bake_snapshot = false,
            "-h" | "--help" => {
                println!(
                    "usage: mabox-node-agent build-template --from-image <oci-ref> [--template-id NAME] [--run CMD]... [--workdir DIR] [--allow-host HOST]... [--auth-ref env://VAR] [--vcpu 1] [--memory-mib 512] [--disk-mib N] [--arch amd64|arm64] [--no-snapshot]"
                );
                return Ok(());
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unknown build-template flag: {other}"),
                )
                .into());
            }
        }
        idx += 1;
    }

    let base_image = base_image.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "--from-image <oci-ref> is required",
        )
    })?;
    let _capabilities = require_firecracker_host()?;
    let firecracker_bin = required_path("MABOX_FIRECRACKER_BIN")?;
    let kernel_image = required_path("MABOX_KERNEL_IMAGE")?;
    let state_dir = env::var_os("MABOX_STATE_DIR")
        .map_or_else(|| PathBuf::from("/var/lib/mabox"), PathBuf::from);
    let mut config = runtime_config(firecracker_bin, kernel_image, state_dir)?;
    config.incremental_snapshots = true;
    config.chunked_lazy_memory = true;
    config.chunked_lazy_rootfs = true;
    config.golden_working_set_capture = Some(mabox_node::WorkingSetCaptureConfig::default());
    let mut runtime = runtime_from_env(config)?;

    let spec = mabox_control::TemplateSpec {
        base_image,
        base_template_id: None,
        isolation_class: None,
        steps,
        vcpu_count: vcpu,
        memory_mib,
        gpu_count: 0,
        dockerfile: None,
        disk_size_mib,
        arch,
        pool: env::var("MABOX_NODE_POOL").unwrap_or_else(|_| "default".to_owned()),
        build_network_allowed_hosts: build_allowed_hosts,
        registry_auth_ref,
        bake_snapshot,
        profile: None,
        harness: None,
        auto_prewarm: false,
        prewarm_replicas: None,
    };
    spec.validate()?;
    let outcome = runtime.build_template("default", &template_id, 1, &spec)?;
    let out = serde_json::json!({
        "template_id": template_id,
        "resolved_oci_digest": outcome.resolved_oci_digest,
        "rootfs_digest": outcome.rootfs_digest,
        "golden_snapshot": outcome.golden_snapshot,
        "init_path": outcome.init_path,
        "oci_metadata": outcome.oci_metadata,
        "cache_key": outcome.cache_key,
        "logs": outcome.logs,
    });
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

fn print_help() {
    println!(
        "mabox-node-agent\n\n  preflight            Check mandatory Firecracker host capabilities\n  probe                Report Firecracker and local container capabilities as JSON\n  serve-stdio          Apply newline-delimited JSON commands\n  serve-framed-stdio   Apply length-delimited native node frames\n  serve-tcp            Listen for length-delimited native node frames\n  serve-control        Poll the native control server and apply commands\n  bake-golden          Cold-boot baseline VM, bake read-only Golden Snapshot, emit RuntimeProfile JSON\n\nEnvironment for serve modes\n  MABOX_RUNTIME (default firecracker; local non-cloud serve-control also accepts auto, container, in-memory)\n  MABOX_CONTAINER_ENGINE (optional docker or podman executable for container runtime)\n  MABOX_LOCAL_DEFAULT_IMAGE (default alpine:3.20 when mapping /rootfs.ext4 in container runtime)\n  MABOX_FIRECRACKER_BIN\n  MABOX_KERNEL_IMAGE\n  MABOX_STATE_DIR (default /var/lib/mabox)\n  MABOX_NODE_ADDR (serve-tcp default 0.0.0.0:9090)\n  MABOX_CONTROL_ENDPOINT (serve-control, http://host:port)\n  MABOX_NODE_ID (serve-control default node-agent)\n  MABOX_CAPACITY_MEMORY_MIB (auto-detected from /proc/meminfo when unset)\n  MABOX_CONTROL_POLL_MS (serve-control base poll interval, default 500)\n  MABOX_CONTROL_IDLE_POLL_MAX_MS (serve-control adaptive idle backoff cap, default 5000)\n  MABOX_CONTROL_LONG_POLL_MS (long-poll wait_ms sent to control server, default 25000; set 0 for scale-to-zero idle backoff)\n  MABOX_CONTROL_ACTIVE_LONG_POLL_MS (adaptive long-poll wait_ms while sandboxes are running when MABOX_CONTROL_LONG_POLL_MS=0, default 25000; 0 disables)\n  MABOX_CONTROL_ACTIVE_GRACE_MS (grace window before reverting to idle backoff after last active sandbox, default 60000)\n  MABOX_NODE_SHARDS (consistent-hash shard count, auto-derived as (nproc/6).clamp(4,32) when unset)\n  MABOX_NODE_CONCURRENCY (lifecycle concurrency budget, auto-derived as (nproc/2).clamp(8,64) when unset)\n  MABOX_HOST_PRESET (semantic host preset: balanced [default], agent-density, or ci-dedicated; explicit env vars override preset defaults)\n  MABOX_HUGE_PAGES (optional host default hugetlbfs setting: none or 2M; defaults to 2M under ci-dedicated)\n  MABOX_LOCAL_GC_INTERVAL_SECS (periodic local LayerStore GC interval, default 600; 0 disables)\n  MABOX_HOT_CACHE_MIB (node-local hot CAS cache capacity in MiB, auto-derived as min(25% avail disk, 32 GiB) when unset)\n  MABOX_WARM_CACHE_MIB (node-local warm CAS cache capacity in MiB, auto-derived as min(50% avail disk, 96 GiB) when unset)\n  MABOX_CHECKPOINT_TIMING (emit checkpoint phase timings when set)\n  MABOX_OBJECT_STORE_COMPRESSION (set false or none to disable zstd transport)\n  MABOX_OBJECT_STORE_COMPRESSION_MIN_BYTES (default 4096)\n  MABOX_OBJECT_STORE_COMPRESSION_LEVEL (default 3)\n  MABOX_OBJECT_STORE_PRECOMPRESS_IMPORT (opt in to prepared zstd during CAS import)\n  MABOX_INCREMENTAL_SNAPSHOTS (Firecracker diff snapshots after the first full snapshot, default true)\n  MABOX_EVICT_ON_PAUSE (terminate paused VM and delete local disk after checkpoint commit, default false)
  MABOX_ASYNC_EVICT_REAP (reap evicted paused VMs asynchronously off the hot pause critical path with bounded queue/RAM/pressure guardrails, default true)\n  MABOX_UFFD_LAZY_MEMORY (serve restored VM memory lazily via built-in userfaultfd server when supported, default true)\n  MABOX_PREFER_SHARED_LOCAL_MEMORY (map local full/Golden Snapshot memory via MAP_PRIVATE File page-cache sharing across VMs instead of private UFFDIO_COPY pages, default true)\n  MABOX_UFFD_PREFETCH_PAGES (contiguous pages prefetched per UFFD fault, default 16, range 1..=64)\n  MABOX_CHUNKED_LAZY_MEMORY (publish seekable 256 KiB chunked memory blobs for cross-node Range-GET UFFD, default true)\n  MABOX_CHUNKED_LAZY_ROOTFS (publish seekable 256 KiB chunked rootfs indices for cross-node ublk lazy rootfs, default true with remote storage)\n  MABOX_UBLK_LAZY_ROOTFS (mount remote chunked rootfs via Linux /dev/ublkb<id> CoW without full rootfs download on cold nodes, default true with remote storage)\n  MABOX_REMOTE_PREFETCH_CHUNKS (logical look-ahead chunks coalesced per cold-node Range-GET miss, default 16)
  MABOX_REMOTE_EAGER_PREFETCH_MIB (compressed MiB eagerly streamed in parallel during cold-node remote lazy restore, default 64; 0 disables)\n  MABOX_MAX_MEMORY_LAYERS (max incremental memory layers before automatic compaction, default 8; 0 or none disables)\n  MABOX_CPU_OVERCOMMIT_RATIO (CPU oversubscription multiplier >= 1.0, default 1.0)\n  MABOX_MEMORY_OVERCOMMIT_RATIO (memory oversubscription multiplier >= 1.0, default 1.0)\n  MABOX_MEMORY_RESERVE_MIB (physical host RAM reserved before memory overcommit, default 512)\n  MABOX_MEMORY_MAX_UTILIZATION_PCT (hard physical RAM watermark 1..=99 that soft-cordons and rejects launches; default 85 when memory overcommit > 1.0)\n  MABOX_CPU_MAX_UTILIZATION_PCT (optional hard physical CPU watermark 1..=99 that locally soft-cordons capacity to 0; default 0 = governed by control-plane scheduler/autoscaler)\n  MABOX_BALLOON_RECLAIM_THRESHOLD_PCT (soft physical RAM watermark 1..=99 that proactively inflates virtio-balloon; default 75 when memory overcommit > 1.0)\n  MABOX_PROXY_AUDIT (emit built-in vsock egress proxy JSON audit events when set)\n  MABOX_PROFILES_JSON (optional JSON overlay of workload trimming RuntimeProfile entries)\n  MABOX_BALLOON_MIB (optional Firecracker virtio-balloon target size in MiB)\n  MABOX_FREE_PAGE_REPORTING (enable virtio-balloon free page reporting when true)\n  MABOX_LAZY_MEMORY_SOCKET (optional node-local shared ublk provider socket)\n  MABOX_LAZY_MEMORY_TIMEOUT_MS (lazy provider request timeout, default 1000)\n  MABOX_TLS_CERT_FILE / MABOX_TLS_KEY_FILE / MABOX_TLS_CLIENT_CA_FILE (native rustls TLS/mTLS for serve-tcp)\n  MABOX_TLS_CA_FILE / MABOX_TLS_CLIENT_CERT_FILE / MABOX_TLS_CLIENT_KEY_FILE (native rustls TLS/mTLS client for serve-control)\n  MABOX_TAP_NETWORKING (enable built-in virtio-net/TAP + nftables L3 CIDR firewalling when true; default false/air-gapped)\n  MABOX_TAP_SUBNET / MABOX_TAP_DNS / MABOX_TAP_UPSTREAM_IFACE / MABOX_TAP_MTU / MABOX_TAP_NAT / MABOX_TAP_RX_RATE_MIB_S / MABOX_TAP_TX_RATE_MIB_S\n  MABOX_PIN_PHYSICAL_CORES (pin Firecracker vCPUs onto distinct physical host CPU cores tpc=1 and set smt=false; default false)\n  MABOX_PREEMPTION_PROBES (cloud-agnostic preemption probe list: comma-separated file,gcp,aws,azure,http or auto)\n  MABOX_PREEMPTING_FILE / MABOX_PREEMPTION_HTTP_URL / MABOX_PREEMPTION_HTTP_HEADER / MABOX_GCP_PREEMPTION_PROBE / MABOX_AWS_PREEMPTION_PROBE / MABOX_AZURE_PREEMPTION_PROBE\n  MABOX_PEER_LISTEN_ADDR / MABOX_PEER_ADVERTISE_ADDR / MABOX_PEER_AUTH_TOKEN / MABOX_PEER_MAX_CONCURRENCY / MABOX_PEER_MAX_BANDWIDTH_MIB_S / MABOX_PEER_TLS_* (authenticated read-only intra-cluster Peer CAS server & 3-tier fallback)\n  MABOX_NODE_ROLE / --role (compute [default] | cache-only dedicated Tier-2 AZ cache node)\n  MABOX_AVAILABILITY_ZONE / --availability-zone / MABOX_AUTO_DETECT_AZ (AZ-aware Peer CAS routing & Tier-2 discovery)\n  MABOX_NVME_CACHE_CAPACITY_MIB (unified host NVMe cache budget shared across LayerStore and mabox-vfs)\n  MABOX_DRAIN_STRATEGY (peer | remote | destroy; default remote when MABOX_SHUTDOWN_CHECKPOINT=true else destroy)\n  MABOX_DRAIN_HANDOFF_TIMEOUT_SECS (grace window for peer-based drain handoff before fallback, default 30)\n  MABOX_DRAIN_CONCURRENCY (bounded parallel shard drain concurrency on shutdown/preemption, default 8, range 1..=64)"
    );
}

#[cfg(test)]
mod tests {
    use super::{
        BalloonConfig, ControlClient, DrainReport, FirecrackerRuntimeConfig, HostMemoryInfo,
        HostPreset, HugePagesConfig, IdleBackoff, NodePollRequest, advertised_node_capacity,
        drain_active_sandboxes, is_cloud_remote_oci_allowed_for_runtime, parse_balloon_config,
        parse_bool_env_default, parse_compression_level, parse_compression_minimum_bytes,
        parse_control_long_poll_config, parse_huge_pages_env, parse_max_memory_layers,
        parse_meminfo_total_mib, parse_overcommit_config, parse_uffd_prefetch_pages,
        runtime_from_storage_backend, sleep_interruptible, validate_cloud_image_ref,
        validate_storage_config,
    };
    use mabox_core::{SandboxId, SandboxSpec};
    use mabox_node::{
        CheckpointRef, InMemoryRuntime, InMemoryRuntimeConfig, LoopbackNode, NodeAgent,
    };
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::thread;
    use std::time::{Duration, Instant};

    fn read_test_post_request(reader: &mut BufReader<TcpStream>) -> Option<(String, Vec<u8>)> {
        let mut request_line = String::new();
        if reader
            .read_line(&mut request_line)
            .expect("request line should read")
            == 0
        {
            return None;
        }
        let mut content_length = 0_usize;
        let mut saw_keep_alive = false;
        loop {
            let mut line = String::new();
            let bytes = reader
                .read_line(&mut line)
                .expect("header line should read");
            assert!(bytes > 0, "unexpected EOF in request headers");
            if line == "\r\n" || line == "\n" {
                break;
            }
            if let Some((name, value)) = line.split_once(':') {
                if name.trim().eq_ignore_ascii_case("content-length") {
                    content_length = value
                        .trim()
                        .parse()
                        .expect("content-length should be numeric");
                } else if name.trim().eq_ignore_ascii_case("connection")
                    && value.trim().eq_ignore_ascii_case("keep-alive")
                {
                    saw_keep_alive = true;
                }
            }
        }
        assert!(
            saw_keep_alive,
            "ControlClient must send Connection: keep-alive"
        );
        let mut body = vec![0_u8; content_length];
        reader
            .read_exact(&mut body)
            .expect("request body should read");
        Some((request_line, body))
    }

    #[test]
    fn control_endpoint_supports_http_and_https_with_default_ports() {
        let client = ControlClient::parse("http://control.mabox.svc:8080").expect("endpoint");
        assert!(!client.use_tls);
        assert_eq!(client.host, "control.mabox.svc");
        assert_eq!(client.port, 8080);

        let tls_default =
            ControlClient::parse("https://mabox-control.a.run.app").expect("https endpoint");
        assert!(tls_default.use_tls);
        assert_eq!(tls_default.host, "mabox-control.a.run.app");
        assert_eq!(tls_default.port, 443);

        let tls_custom =
            ControlClient::parse("https://control.mabox.svc:8443/api").expect("https custom");
        assert!(tls_custom.use_tls);
        assert_eq!(tls_custom.port, 8443);
        assert_eq!(tls_custom.base_path, "/api");

        let plain_default = ControlClient::parse("http://control.mabox.svc").expect("http default");
        assert!(!plain_default.use_tls);
        assert_eq!(plain_default.port, 80);

        assert!(ControlClient::parse("ftp://control.mabox.svc").is_err());
        assert!(ControlClient::parse("control.mabox.svc:8080").is_err());
    }

    #[test]
    fn control_connect_resolves_and_uses_a_bounded_socket_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let port = listener.local_addr().expect("listener address").port();
        let acceptor = thread::spawn(move || listener.accept().expect("connection"));
        let mut client = ControlClient::new("localhost".to_owned(), port, None);

        let stream = client.connect().expect("control endpoint should connect");
        assert_eq!(stream.peer_addr().expect("peer address").port(), port);
        assert!(stream.nodelay().expect("nodelay should be readable"));
        assert!(client.has_fresh_dns_cache());
        drop(stream);
        acceptor.join().expect("acceptor should finish");
    }

    #[test]
    fn control_client_reuses_keep_alive_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let port = listener.local_addr().expect("listener address").port();
        let accept_count = Arc::new(AtomicUsize::new(0));
        let request_count = Arc::new(AtomicUsize::new(0));
        let server_accepts = Arc::clone(&accept_count);
        let server_requests = Arc::clone(&request_count);

        let server = thread::spawn(move || {
            while server_requests.load(Ordering::SeqCst) < 3 {
                let (stream, _) = listener.accept().expect("client should connect");
                server_accepts.fetch_add(1, Ordering::SeqCst);
                let mut reader = BufReader::new(stream);
                while let Some((request_line, _)) = read_test_post_request(&mut reader) {
                    assert!(request_line.starts_with("POST /v1/node/poll "));
                    let seq = server_requests.fetch_add(1, Ordering::SeqCst) + 1;
                    if seq == 2 {
                        let body = "{\"seq\":2}";
                        let response = format!(
                            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
                            body.len()
                        );
                        reader
                            .get_mut()
                            .write_all(response.as_bytes())
                            .expect("chunked response should write");
                    } else {
                        let body = format!("{{\"seq\":{seq}}}");
                        let response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                            body.len()
                        );
                        reader
                            .get_mut()
                            .write_all(response.as_bytes())
                            .expect("content-length response should write");
                    }
                    if seq >= 3 {
                        break;
                    }
                }
            }
        });

        let mut client = ControlClient::new("127.0.0.1".to_owned(), port, None);
        for expected in 1..=3_u64 {
            let reply = client
                .post_value("/v1/node/poll", &serde_json::json!({ "seq": expected }))
                .expect("request should succeed");
            assert_eq!(reply["seq"], expected);
        }

        drop(client);
        server.join().expect("server should finish");
        assert_eq!(request_count.load(Ordering::SeqCst), 3);
        assert_eq!(accept_count.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn control_client_reconnects_after_server_closes_idle_keep_alive_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let port = listener.local_addr().expect("listener address").port();
        let accept_count = Arc::new(AtomicUsize::new(0));
        let server_accepts = Arc::clone(&accept_count);
        let (closed_tx, closed_rx) = mpsc::sync_channel(1);

        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("first connection");
            server_accepts.fetch_add(1, Ordering::SeqCst);
            let mut reader = BufReader::new(stream);
            let _ = read_test_post_request(&mut reader).expect("first request");
            let body1 = "{\"step\":1}";
            let response1 = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body1}",
                body1.len()
            );
            reader
                .get_mut()
                .write_all(response1.as_bytes())
                .expect("first response");
            drop(reader);
            closed_tx.send(()).expect("notify socket closed");

            let (stream, _) = listener.accept().expect("second connection");
            server_accepts.fetch_add(1, Ordering::SeqCst);
            let mut reader = BufReader::new(stream);
            let _ = read_test_post_request(&mut reader).expect("second request");
            let body2 = "{\"step\":2}";
            let response2 = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body2}",
                body2.len()
            );
            reader
                .get_mut()
                .write_all(response2.as_bytes())
                .expect("second response");
        });

        let mut client = ControlClient::new("127.0.0.1".to_owned(), port, None);
        let first = client
            .post_value("/v1/node/poll", &serde_json::json!({ "step": 1 }))
            .expect("first request should succeed");
        assert_eq!(first["step"], 1);
        closed_rx.recv().expect("server close signal");

        let second = client
            .post_value("/v1/node/poll", &serde_json::json!({ "step": 2 }))
            .expect("second request should reconnect transparently");
        assert_eq!(second["step"], 2);

        drop(client);
        server.join().expect("server should finish");
        assert_eq!(accept_count.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn control_client_invalidates_stale_dns_cache_on_connect_error() {
        let dead_listener = TcpListener::bind("127.0.0.1:0").expect("dead listener");
        let dead_addr: SocketAddr = dead_listener.local_addr().expect("dead addr");
        drop(dead_listener);

        let live_listener = TcpListener::bind("127.0.0.1:0").expect("live listener");
        let live_port = live_listener.local_addr().expect("live addr").port();
        let acceptor = thread::spawn(move || live_listener.accept().expect("live connection"));

        let mut client = ControlClient::new("localhost".to_owned(), live_port, None);
        client.cached_addrs = vec![dead_addr];
        client.resolved_at = Some(Instant::now());

        let stream = client
            .connect()
            .expect("stale cached addr should invalidate and re-resolve");
        assert_eq!(stream.peer_addr().expect("peer addr").port(), live_port);
        assert!(client.has_fresh_dns_cache());
        assert!(
            client
                .cached_addrs
                .iter()
                .all(|addr| addr.port() == live_port)
        );
        drop(stream);
        acceptor.join().expect("acceptor should finish");
    }

    #[test]
    fn storage_backend_defaults_to_local_and_accepts_file_object_store() {
        let config = || {
            FirecrackerRuntimeConfig::new(
                PathBuf::from("/firecracker"),
                PathBuf::from("/vmlinux"),
                PathBuf::from("/tmp/mabox-test"),
            )
        };
        assert!(runtime_from_storage_backend(config(), "local", None).is_ok());
        assert!(
            runtime_from_storage_backend(config(), "object", Some("file:///tmp/mabox-remote"),)
                .is_ok()
        );
        assert!(validate_storage_config(true, "local", None, None).is_ok());
        assert!(validate_storage_config(true, "object", None, Some("s3")).is_err());
        assert!(
            validate_storage_config(
                true,
                "object",
                Some("https://storage.googleapis.com"),
                Some("gcs")
            )
            .is_ok()
        );
        assert!(
            validate_storage_config(true, "object", Some("https://object"), Some("s3")).is_ok()
        );
        assert!(
            validate_storage_config(
                true,
                "object",
                Some("https://acct123.r2.cloudflarestorage.com"),
                Some("r2")
            )
            .is_ok()
        );
        assert!(
            validate_storage_config(true, "object", Some("file:///mnt/shared/mabox-cas"), None)
                .is_ok()
        );
        assert!(
            validate_storage_config(true, "object", Some("file://relative/path"), None).is_err()
        );
        assert!(validate_storage_config(true, "object", Some("file:///mnt/../etc"), None).is_err());
        assert!(validate_storage_config(true, "unknown", None, None).is_err());
        assert!(validate_cloud_image_ref("/etc/passwd", true, None, &[]).is_err());
        assert!(validate_cloud_image_ref("/rootfs.ext4", true, None, &[]).is_ok());
        assert!(
            validate_cloud_image_ref(
                "/artifacts/python.ext4",
                true,
                Some("/artifacts/python.ext4"),
                &[]
            )
            .is_ok()
        );
        assert!(
            validate_cloud_image_ref("/etc/passwd", true, Some("/artifacts/python.ext4"), &[])
                .is_err()
        );
        let allowed_dirs = mabox_control::parse_allowed_rootfs_dirs(Some("/mnt/shared/images"))
            .expect("parse allowed dirs");
        assert!(
            validate_cloud_image_ref(
                "/mnt/shared/images/task-001.ext4",
                true,
                None,
                &allowed_dirs
            )
            .is_ok()
        );
        assert!(
            validate_cloud_image_ref(
                "/mnt/shared/images/../secret.ext4",
                true,
                None,
                &allowed_dirs
            )
            .is_err()
        );
        assert!(
            validate_cloud_image_ref(
                "/mnt/shared/images-evil/task.ext4",
                true,
                None,
                &allowed_dirs
            )
            .is_err()
        );
        assert_eq!(parse_uffd_prefetch_pages(None), 16);
        assert_eq!(parse_uffd_prefetch_pages(Some("0")), 16);
        assert_eq!(parse_uffd_prefetch_pages(Some("32")), 32);
    }

    #[test]
    fn cloud_remote_oci_allowed_for_runtime_admits_explicit_firecracker_oci() {
        assert!(validate_cloud_image_ref("oci://ubuntu:24.04", true, None, &[]).is_ok());
        assert!(validate_cloud_image_ref("python:3.12-slim", true, None, &[]).is_err());
        assert!(
            validate_cloud_image_ref(
                "oci://169.254.169.254/computeMetadata/v1:latest",
                true,
                None,
                &[]
            )
            .is_err()
        );
        assert!(is_cloud_remote_oci_allowed_for_runtime(
            None,
            "oci://ubuntu:24.04"
        ));
        assert!(is_cloud_remote_oci_allowed_for_runtime(
            Some(""),
            "oci://ubuntu:24.04"
        ));
        assert!(is_cloud_remote_oci_allowed_for_runtime(
            Some("auto"),
            "oci://ubuntu:24.04"
        ));
        assert!(is_cloud_remote_oci_allowed_for_runtime(
            Some("firecracker"),
            "oci://ubuntu:24.04"
        ));
        assert!(!is_cloud_remote_oci_allowed_for_runtime(
            Some("firecracker"),
            "python:3.12-slim"
        ));
        for runtime in ["crun", "gvisor", "isolate", "wasmtime", "workerd"] {
            assert!(is_cloud_remote_oci_allowed_for_runtime(
                Some(runtime),
                "python:3.12-slim"
            ));
        }
        assert!(!is_cloud_remote_oci_allowed_for_runtime(
            Some("apple-vz"),
            "oci://ubuntu:24.04"
        ));
        assert!(!is_cloud_remote_oci_allowed_for_runtime(
            Some("firecracker"),
            "oci://169.254.169.254/v1:latest"
        ));
    }

    #[test]
    fn parse_meminfo_extracts_total_mib() {
        let sample = "\
MemTotal:       16384000 kB
MemFree:         8192000 kB
MemAvailable:   12000000 kB
";
        assert_eq!(parse_meminfo_total_mib(sample), Some(16_000));
        assert_eq!(parse_meminfo_total_mib("MemTotal: 4096 MiB\n"), Some(4096));
        assert_eq!(parse_meminfo_total_mib("MemTotal: 16 GiB\n"), Some(16_384));
        assert_eq!(parse_meminfo_total_mib("MemFree: 1024 kB\n"), None);
        assert_eq!(parse_meminfo_total_mib("MemTotal: invalid kB\n"), None);
    }

    #[test]
    fn idle_backoff_doubles_to_max_and_resets_on_work() {
        let mut backoff = IdleBackoff::new(Duration::from_millis(500), Duration::from_millis(5000));
        let sleeps = [
            backoff.on_idle(),
            backoff.on_idle(),
            backoff.on_idle(),
            backoff.on_idle(),
            backoff.on_idle(),
        ];
        assert_eq!(
            sleeps,
            [
                Duration::from_millis(500),
                Duration::from_millis(1000),
                Duration::from_millis(2000),
                Duration::from_millis(4000),
                Duration::from_millis(5000),
            ]
        );
        assert_eq!(backoff.on_idle(), Duration::from_millis(5000));
        assert_eq!(backoff.on_work(), Duration::ZERO);
        assert_eq!(backoff.on_idle(), Duration::from_millis(500));
    }

    #[test]
    fn node_poll_request_omits_wait_ms_by_default_and_serializes_when_set() {
        let short_poll = NodePollRequest {
            node_id: "node-1".to_owned(),
            pool: String::new(),
            availability_zone: None,
            role: super::NodeRole::Compute,
            capacity_cpu: 4,
            capacity_memory_mib: 8192,
            now_unix_ms: 1000,
            registration_token: None,
            restarted: false,
            wait_ms: None,
            physical_cpu: 0,
            physical_memory_mib: 0,
            host_memory_used_pct: 0,
            host_cpu_used_pct: 0,
            preempting: false,
            active_ingress_sandboxes: Vec::new(),
            recent_activity_sandboxes: Vec::new(),
            cached_artifacts: Vec::new(),
            peer_advertise_addr: None,
            mesh_advertise_addr: None,
            release_id: String::new(),
            agent_version: String::new(),
            supported_compat_classes: Vec::new(),
            reattach_capable: false,
            reattach_mode: None,
            reattached_sandboxes: Vec::new(),
            preserved_sandboxes: Vec::new(),
            supports_direct_exec: false,
            isolation_classes: Vec::new(),
            capabilities: Vec::new(),
            capacity_cpu_millicores: 0,
            capacity_gpus: 0,
            gpu_model: None,
            gpu_vram_mib: 0,
            cuda_driver_version: None,
            gpu_arch: None,
            cuda_checkpoint_available: false,
            trusted_tenant_scope: None,
            host_zram: None,
            surplus_telemetry: None,
            rdma_topology_domain: None,
            attestation_public_key: None,
            in_flight_operation_ids: Vec::new(),
            live_sandboxes: None,
        };
        let short_json = serde_json::to_value(&short_poll).expect("short poll JSON");
        assert!(short_json.get("wait_ms").is_none());
        assert!(short_json.get("supports_direct_exec").is_none());
        assert!(short_json.get("in_flight_operation_ids").is_none());
        assert!(short_json.get("live_sandboxes").is_none());

        let long_poll = NodePollRequest {
            wait_ms: Some(25_000),
            ..short_poll
        };
        let long_json = serde_json::to_value(&long_poll).expect("long poll JSON");
        assert_eq!(long_json["wait_ms"], 25_000);
    }

    #[test]
    fn adr013_zero_config_presets_long_poll_and_huge_pages_env_parsers() {
        let balanced_oc =
            parse_overcommit_config(HostPreset::Balanced, None, None, None, None, None, None);
        assert!((balanced_oc.cpu_ratio - 1.5).abs() < f64::EPSILON);
        assert!((balanced_oc.memory_ratio - 1.25).abs() < f64::EPSILON);
        assert_eq!(balanced_oc.max_host_memory_utilization_pct, 85);
        assert_eq!(balanced_oc.balloon_reclaim_threshold_pct, 75);

        let density_oc =
            parse_overcommit_config(HostPreset::AgentDensity, None, None, None, None, None, None);
        assert!((density_oc.cpu_ratio - 2.0).abs() < f64::EPSILON);
        assert!((density_oc.memory_ratio - 2.0).abs() < f64::EPSILON);
        assert_eq!(density_oc.max_host_memory_utilization_pct, 85);
        assert_eq!(density_oc.balloon_reclaim_threshold_pct, 75);

        // ADR-013 zero-config long-poll defaults to 25 s; explicit 0 enables scale-to-zero active-only mode.
        assert_eq!(
            parse_control_long_poll_config(None, None),
            (Some(25_000), None)
        );
        assert_eq!(
            parse_control_long_poll_config(Some("0"), None),
            (None, Some(25_000))
        );
        assert_eq!(
            parse_control_long_poll_config(Some("0"), Some("0")),
            (None, None)
        );
        assert_eq!(
            parse_control_long_poll_config(Some("12000"), None),
            (Some(12_000), None)
        );
        assert_eq!(
            parse_huge_pages_env(None, Some(HugePagesConfig::Hugetlbfs2M)).expect("default 2M"),
            Some(HugePagesConfig::Hugetlbfs2M)
        );
        assert_eq!(
            parse_huge_pages_env(Some("none"), Some(HugePagesConfig::Hugetlbfs2M))
                .expect("override none"),
            None
        );
        assert_eq!(
            parse_huge_pages_env(Some("2M"), None).expect("explicit 2M"),
            Some(HugePagesConfig::Hugetlbfs2M)
        );
        assert!(parse_huge_pages_env(Some("4G"), None).is_err());

        assert_eq!(super::parse_pre_restored_pool_slots_env(None).unwrap(), 0);
        assert_eq!(
            super::parse_pre_restored_pool_slots_env(Some("  ")).unwrap(),
            0
        );
        assert_eq!(
            super::parse_pre_restored_pool_slots_env(Some("4")).unwrap(),
            4
        );
        assert_eq!(
            super::parse_pre_restored_pool_slots_env(Some("32")).unwrap(),
            32
        );
        assert!(super::parse_pre_restored_pool_slots_env(Some("33")).is_err());
        assert!(super::parse_pre_restored_pool_slots_env(Some("abc")).is_err());
    }

    #[test]
    fn compression_and_runtime_env_parsers_match_wave3_defaults() {
        assert_eq!(parse_compression_minimum_bytes(None), 4 * 1024);
        assert_eq!(parse_compression_minimum_bytes(Some("16384")), 16_384);
        assert_eq!(parse_compression_level(None), 3);
        assert_eq!(parse_compression_level(Some("5")), 5);
        assert_eq!(parse_max_memory_layers(None), Some(8));
        assert_eq!(parse_max_memory_layers(Some("4")), Some(4));
        assert_eq!(parse_max_memory_layers(Some("0")), None);
        assert_eq!(parse_max_memory_layers(Some("none")), None);

        let ci_oc =
            parse_overcommit_config(HostPreset::CiDedicated, None, None, None, None, None, None);
        assert!((ci_oc.cpu_ratio - 1.0).abs() < f64::EPSILON);
        assert!((ci_oc.memory_ratio - 1.0).abs() < f64::EPSILON);
        assert_eq!(ci_oc.max_host_memory_utilization_pct, 0);
        assert_eq!(ci_oc.max_host_cpu_utilization_pct, 0);

        let cloud_oc = parse_overcommit_config(
            HostPreset::Balanced,
            Some("4.0"),
            Some("2.0"),
            Some("512"),
            None,
            None,
            Some("92"),
        );
        assert!((cloud_oc.cpu_ratio - 4.0).abs() < f64::EPSILON);
        assert!((cloud_oc.memory_ratio - 2.0).abs() < f64::EPSILON);
        assert_eq!(cloud_oc.max_host_memory_utilization_pct, 85);
        assert_eq!(cloud_oc.max_host_cpu_utilization_pct, 92);
        assert_eq!(cloud_oc.balloon_reclaim_threshold_pct, 75);
        assert_eq!(
            advertised_node_capacity(
                cloud_oc,
                4,
                None,
                None,
                Some(&HostMemoryInfo {
                    total_mib: 16_384,
                    available_mib: 10_000,
                    zram: None,
                }),
                40,
            ),
            (16, (16_384 - 512) * 2)
        );
        assert_eq!(
            advertised_node_capacity(
                cloud_oc,
                4,
                None,
                None,
                Some(&HostMemoryInfo {
                    total_mib: 16_384,
                    available_mib: 2_000,
                    zram: None,
                }),
                40,
            ),
            (0, 0)
        );
        assert_eq!(
            advertised_node_capacity(
                cloud_oc,
                4,
                None,
                None,
                Some(&HostMemoryInfo {
                    total_mib: 16_384,
                    available_mib: 10_000,
                    zram: None,
                }),
                94,
            ),
            (0, 0)
        );
        assert!(parse_bool_env_default(None, true));
        assert!(!parse_bool_env_default(Some("false"), true));
        assert!(!parse_bool_env_default(Some("0"), true));
        assert!(!parse_bool_env_default(None, false));
        assert!(parse_bool_env_default(Some("true"), false));

        assert_eq!(parse_balloon_config(None, None), None);
        assert_eq!(parse_balloon_config(None, Some("false")), None);
        assert_eq!(
            parse_balloon_config(Some("128"), None),
            Some(BalloonConfig {
                amount_mib: 128,
                deflate_on_oom: true,
                stats_polling_interval_s: 0,
                free_page_reporting: None,
            })
        );
        assert_eq!(
            parse_balloon_config(None, Some("true")),
            Some(BalloonConfig {
                amount_mib: 0,
                deflate_on_oom: true,
                stats_polling_interval_s: 0,
                free_page_reporting: Some(true),
            })
        );
    }

    #[test]
    fn drain_active_sandboxes_checkpoints_running_and_destroys_all() {
        let runtime = InMemoryRuntime::new(InMemoryRuntimeConfig::default());
        let mut node = LoopbackNode::new(NodeAgent::new(runtime));
        let spec = SandboxSpec {
            image_ref: "memory://local".to_owned(),
            vcpu_count: 1,
            memory_mib: 64,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        let running_id = SandboxId::new("spot-running").expect("valid id");
        let paused_id = SandboxId::new("spot-paused").expect("valid id");
        node.agent_mut()
            .create(&running_id, &spec)
            .expect("create running");
        node.agent_mut()
            .create(&paused_id, &spec)
            .expect("create paused");
        node.agent_mut()
            .pause(&paused_id, CheckpointRef::new("already-paused"))
            .expect("pause paused_id");

        let report = drain_active_sandboxes(&mut node);
        assert_eq!(
            report,
            DrainReport {
                checkpointed: 1,
                destroyed: 2,
                failed: 0,
            }
        );
        assert_eq!(node.agent().active_sandbox_ids(), Vec::<SandboxId>::new());

        // Verify interruptible sleep returns immediately when shutting_down is set.
        let flag = AtomicBool::new(true);
        let started = Instant::now();
        sleep_interruptible(Duration::from_secs(5), &flag);
        assert!(started.elapsed() < Duration::from_millis(50));
    }

    #[test]
    fn default_crypto_provider_installs_cleanly_for_unified_rustls_features() {
        mabox_node::install_default_crypto_provider();
        assert!(
            rustls::crypto::CryptoProvider::get_default().is_some(),
            "rustls default CryptoProvider must be installed at node-agent startup"
        );
    }

    #[test]
    fn parse_bake_golden_args_defaults_and_overrides() {
        let defaults = super::parse_bake_golden_args(&[], "/rootfs.ext4", 1_700_000_000_000)
            .expect("defaults should parse");
        assert_eq!(defaults.profile, "default");
        assert_eq!(defaults.rootfs, "/rootfs.ext4");
        assert_eq!(defaults.vcpu, 1);
        assert_eq!(defaults.memory_mib, 256);
        assert_eq!(defaults.sandbox_id, "golden-default");
        assert_eq!(defaults.checkpoint_id, "golden-1700000000000");
        assert_eq!(defaults.warmup_cmd, None);

        let args: Vec<String> = [
            "--profile",
            "coding-agent",
            "--rootfs",
            "/custom/rootfs.ext4",
            "--vcpu",
            "2",
            "--memory-mib",
            "512",
            "--checkpoint-id",
            "v2",
            "--warmup-cmd",
            "python3 -c 'import sys'",
            "--ready-timeout-secs",
            "45",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        let custom = super::parse_bake_golden_args(&args, "/rootfs.ext4", 99)
            .expect("custom args should parse");
        assert_eq!(custom.profile, "coding-agent");
        assert_eq!(custom.rootfs, "/custom/rootfs.ext4");
        assert_eq!(custom.vcpu, 2);
        assert_eq!(custom.memory_mib, 512);
        assert_eq!(custom.sandbox_id, "golden-coding-agent");
        assert_eq!(custom.checkpoint_id, "v2");
        assert_eq!(
            custom.warmup_cmd.as_deref(),
            Some("python3 -c 'import sys'")
        );
        assert_eq!(custom.ready_timeout_secs, 45);

        assert!(
            super::parse_bake_golden_args(
                &["--vcpu".to_owned(), "0".to_owned()],
                "/rootfs.ext4",
                1
            )
            .is_err()
        );
        assert!(
            super::parse_bake_golden_args(&["--unknown".to_owned()], "/rootfs.ext4", 1).is_err()
        );
        assert_eq!(defaults.huge_pages, super::BakeGoldenHugePagesMode::Auto);
    }

    #[test]
    fn bake_golden_huge_pages_arg_parsing_and_auto_resolution() {
        let hp_2m = super::parse_bake_golden_args(
            &["--huge-pages".to_owned(), "2m".to_owned()],
            "/rootfs.ext4",
            1,
        )
        .expect("--huge-pages 2m should parse");
        assert_eq!(hp_2m.huge_pages, super::BakeGoldenHugePagesMode::Size2M);

        let hp_none = super::parse_bake_golden_args(
            &["--huge-pages".to_owned(), "none".to_owned()],
            "/rootfs.ext4",
            1,
        )
        .expect("--huge-pages none should parse");
        assert_eq!(hp_none.huge_pages, super::BakeGoldenHugePagesMode::None);
        assert!(
            super::parse_bake_golden_args(
                &["--huge-pages".to_owned(), "1g".to_owned()],
                "/rootfs.ext4",
                1
            )
            .is_err()
        );

        assert_eq!(
            super::resolve_bake_golden_huge_pages(
                super::BakeGoldenHugePagesMode::Auto,
                2048,
                None,
                true
            ),
            Ok(None)
        );
        assert_eq!(
            super::resolve_bake_golden_huge_pages(
                super::BakeGoldenHugePagesMode::Auto,
                4096,
                None,
                true
            ),
            Ok(Some(mabox_node::HugePagesConfig::Hugetlbfs2M))
        );
        assert_eq!(
            super::resolve_bake_golden_huge_pages(
                super::BakeGoldenHugePagesMode::Auto,
                4096,
                None,
                false
            ),
            Ok(None)
        );
        assert_eq!(
            super::resolve_bake_golden_huge_pages(
                super::BakeGoldenHugePagesMode::Auto,
                2048,
                Some(mabox_node::HugePagesConfig::Hugetlbfs2M),
                true
            ),
            Ok(Some(mabox_node::HugePagesConfig::Hugetlbfs2M))
        );
        assert!(
            super::resolve_bake_golden_huge_pages(
                super::BakeGoldenHugePagesMode::Size2M,
                4096,
                None,
                false
            )
            .is_err(),
            "explicit --huge-pages 2m must fail closed when host lacks free 2 MiB hugepages"
        );
        assert_eq!(
            super::resolve_bake_golden_huge_pages(
                super::BakeGoldenHugePagesMode::None,
                8192,
                Some(mabox_node::HugePagesConfig::Hugetlbfs2M),
                true
            ),
            Ok(Some(mabox_node::HugePagesConfig::None))
        );
    }

    #[test]
    fn merge_profiles_json_overlay_preserves_multi_shape_golden_entries() {
        let dir = std::env::temp_dir().join(format!(
            "mabox-profiles-merge-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("profiles.json");
        let catalog = mabox_control::ProfileCatalog::builtin();
        let mut p2 = catalog.get("default").expect("default").clone();
        p2.default_vcpu_count = 2;
        p2.default_memory_mib = 2048;
        let first = super::merge_profiles_json_overlay(&path, p2).expect("write 2c2g");
        assert_eq!(first.len(), 1);

        let mut p8 = catalog.get("ci-runner").expect("ci-runner").clone();
        p8.default_vcpu_count = 8;
        p8.default_memory_mib = 16384;
        let second = super::merge_profiles_json_overlay(&path, p8.clone()).expect("merge 8c16g");
        assert_eq!(second.len(), 2);
        assert!(
            second
                .iter()
                .any(|p| p.name == "default" && p.default_vcpu_count == 2)
        );
        assert!(
            second
                .iter()
                .any(|p| p.name == "ci-runner" && p.default_vcpu_count == 8)
        );

        // Upserting an existing profile name replaces it in place without duplication.
        p8.default_memory_mib = 32768;
        let third = super::merge_profiles_json_overlay(&path, p8).expect("upsert 8c32g");
        assert_eq!(third.len(), 2);
        assert_eq!(
            third
                .iter()
                .find(|p| p.name == "ci-runner")
                .map(|p| p.default_memory_mib),
            Some(32768)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn edge_tunnel_addrs_and_poll_request_encode_active_active_multi_pool() {
        assert_eq!(
            super::parse_edge_tunnel_addrs(
                Some("edge-a.internal:9443, edge-b.internal:9443, edge-a.internal:9443"),
                Some("ignored:9443"),
            ),
            vec![
                "edge-a.internal:9443".to_owned(),
                "edge-b.internal:9443".to_owned()
            ]
        );
        assert_eq!(
            super::parse_edge_tunnel_addrs(None, Some("edge-single:9443")),
            vec!["edge-single:9443".to_owned()]
        );
        assert_eq!(
            super::parse_edge_tunnel_addrs(Some(" , "), None),
            Vec::<String>::new()
        );

        let req = super::NodePollRequest {
            node_id: "w-1".to_owned(),
            pool: "gcp-us".to_owned(),
            availability_zone: Some("us-central1-a".to_owned()),
            role: super::NodeRole::Compute,
            capacity_cpu: 6,
            capacity_memory_mib: 12_288,
            now_unix_ms: 1_000,
            registration_token: None,
            restarted: false,
            wait_ms: None,
            physical_cpu: 4,
            physical_memory_mib: 8_192,
            host_memory_used_pct: 30,
            host_cpu_used_pct: 64,
            preempting: false,
            active_ingress_sandboxes: vec!["sb-vnc".to_owned()],
            recent_activity_sandboxes: vec!["sb-exec".to_owned()],
            cached_artifacts: vec!["cp:tmpl-py-v1/golden-v1".to_owned()],
            peer_advertise_addr: Some("http://10.0.0.2:9201".to_owned()),
            mesh_advertise_addr: None,
            release_id: String::new(),
            agent_version: String::new(),
            supported_compat_classes: Vec::new(),
            reattach_capable: false,
            reattach_mode: None,
            reattached_sandboxes: Vec::new(),
            preserved_sandboxes: Vec::new(),
            supports_direct_exec: true,
            isolation_classes: vec![super::IsolationClass::MicroVm],
            capabilities: vec![
                super::RuntimeCapability::InvokeHttp,
                super::RuntimeCapability::PosixExec,
            ],
            capacity_cpu_millicores: 6_000,
            capacity_gpus: 0,
            gpu_model: None,
            gpu_vram_mib: 0,
            cuda_driver_version: None,
            gpu_arch: None,
            cuda_checkpoint_available: false,
            trusted_tenant_scope: None,
            host_zram: None,
            surplus_telemetry: None,
            rdma_topology_domain: None,
            attestation_public_key: None,
            in_flight_operation_ids: Vec::new(),
            live_sandboxes: None,
        };
        let encoded = serde_json::to_value(&req).expect("serialize poll");
        assert_eq!(encoded["supports_direct_exec"], true);
        assert_eq!(encoded["pool"], "gcp-us");
        assert_eq!(encoded["host_cpu_used_pct"], 64);
        assert_eq!(encoded["active_ingress_sandboxes"][0], "sb-vnc");
        assert_eq!(encoded["recent_activity_sandboxes"][0], "sb-exec");
        assert_eq!(encoded["cached_artifacts"][0], "cp:tmpl-py-v1/golden-v1");
    }

    #[test]
    fn control_http_reader_skips_100_continue_interim_responses() {
        let wire = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: keep-alive\r\n\r\n{\"ok\":1}\n";
        let mut reader = std::io::BufReader::new(std::io::Cursor::new(&wire[..]));
        let response = super::read_control_http_response(&mut reader).expect("parse after 100");
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"{\"ok\":1}\n");
        assert!(response.keep_alive);
    }

    #[test]
    fn release_handover_listeners_frees_metrics_port_immediately_for_v_new() {
        let metrics = std::sync::Arc::new(mabox_node::NodeMetrics::new());
        let bind_addr: std::net::SocketAddr = "127.0.0.1:0".parse().expect("addr");
        let handle = mabox_node::start_node_metrics_server(
            bind_addr,
            "node-old".to_owned(),
            "default".to_owned(),
            std::sync::Arc::clone(&metrics),
        )
        .expect("start metrics server");
        let bound = handle.local_addr();
        let holders = std::sync::Mutex::new((None, Some(handle), None));

        super::release_handover_listeners(&holders);

        // `v_new` must be able to bind the exact same address immediately with zero EADDRINUSE.
        let rebound = mabox_node::start_node_metrics_server(
            bound,
            "node-new".to_owned(),
            "default".to_owned(),
            metrics,
        )
        .expect("v_new must rebind metrics port immediately after handover listener release");
        drop(rebound);
    }

    #[test]
    fn engine_host_settings_inherit_semantic_presets_and_honor_explicit_overrides() {
        let gv_density = super::resolve_engine_host_settings_from_values(
            super::RuntimeBackendKind::GVisor,
            HostPreset::AgentDensity,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        );
        assert!((gv_density.overcommit.cpu_ratio - 3.0).abs() < f64::EPSILON);
        assert!((gv_density.overcommit.memory_ratio - 2.0).abs() < f64::EPSILON);
        assert!(gv_density.pin_physical_cores.is_none());
        assert!(gv_density.cgroup_memory_swap_max_pct.is_none());
        assert!(!gv_density.prefer_lazy_oci_vfs);

        let crun_override = super::resolve_engine_host_settings_from_values(
            super::RuntimeBackendKind::Crun,
            HostPreset::Balanced,
            Some("4.0"),
            Some("1.75"),
            Some("1024"),
            Some("88"),
            Some("92"),
            Some("true"),
            Some("12"),
            Some("78"),
            Some("60"),
            Some("true"),
        );
        assert!((crun_override.overcommit.cpu_ratio - 4.0).abs() < f64::EPSILON);
        assert!((crun_override.overcommit.memory_ratio - 1.75).abs() < f64::EPSILON);
        assert_eq!(crun_override.overcommit.host_memory_reserve_mib, 1024);
        assert_eq!(crun_override.overcommit.max_host_memory_utilization_pct, 88);
        assert_eq!(crun_override.overcommit.max_host_cpu_utilization_pct, 92);
        assert_eq!(crun_override.pin_physical_cores, Some(true));
        assert_eq!(crun_override.net_prewarm_slots, Some(12));
        assert_eq!(crun_override.cgroup_memory_high_pct, Some(78));
        assert_eq!(crun_override.cgroup_memory_swap_max_pct, Some(60));
        assert!(crun_override.prefer_lazy_oci_vfs);
    }

    #[test]
    fn cli_invocation_parses_cache_only_role_and_availability_zone() {
        let args: Vec<String> = vec![
            "serve-control",
            "--role",
            "cache-only",
            "--availability-zone",
            "US-East-1A",
        ]
        .into_iter()
        .map(ToOwned::to_owned)
        .collect();
        let (cmd, role, az) = super::parse_cli_invocation(&args).expect("parse cli");
        assert_eq!(cmd, "serve-control");
        assert_eq!(role, Some(super::NodeRole::CacheOnly));
        assert_eq!(az.as_deref(), Some("us-east-1a"));

        let eq_args: Vec<String> = vec![
            "--role=compute",
            "--availability-zone=eu-west-1b",
            "serve-control",
        ]
        .into_iter()
        .map(ToOwned::to_owned)
        .collect();
        let (cmd2, role2, az2) = super::parse_cli_invocation(&eq_args).expect("parse eq cli");
        assert_eq!(cmd2, "serve-control");
        assert_eq!(role2, Some(super::NodeRole::Compute));
        assert_eq!(az2.as_deref(), Some("eu-west-1b"));

        let bad_args: Vec<String> = vec!["serve-control", "--role", "invalid-role"]
            .into_iter()
            .map(ToOwned::to_owned)
            .collect();
        assert!(super::parse_cli_invocation(&bad_args).is_err());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn control_client_download_binary_to_file_covers_content_length_chunked_eof_and_errors() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::time::{SystemTime, UNIX_EPOCH};

        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "mabox-agent-dl-test-{}-{stamp}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");

        // Build a >64 KiB payload so chunked streaming executes multiple loop iterations.
        let big_chunk: Vec<u8> = (0..(70 * 1024))
            .map(|i| u8::try_from((i * 31) % 256).unwrap_or(0))
            .collect();
        let tail_chunk = b"tail!".to_vec();
        let mut expected_chunked = big_chunk.clone();
        expected_chunked.extend_from_slice(&tail_chunk);

        let mut chunked_wire = Vec::new();
        chunked_wire.extend_from_slice(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        );
        chunked_wire.extend_from_slice(format!("{:x}\r\n", big_chunk.len()).as_bytes());
        chunked_wire.extend_from_slice(&big_chunk);
        chunked_wire.extend_from_slice(b"\r\n");
        chunked_wire.extend_from_slice(format!("{:x};ext=1\r\n", tail_chunk.len()).as_bytes());
        chunked_wire.extend_from_slice(&tail_chunk);
        chunked_wire.extend_from_slice(b"\r\n0\r\n\r\n");

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().expect("addr").port();
        let captured_requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let captured_clone = std::sync::Arc::clone(&captured_requests);

        let server = std::thread::spawn(move || {
            for _ in 0..7 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                let mut req_buf = [0_u8; 4096];
                let n = stream.read(&mut req_buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&req_buf[..n]).into_owned();
                captured_clone.lock().expect("lock").push(req.clone());

                let first_line = req.lines().next().unwrap_or("");
                let path = first_line.split_whitespace().nth(1).unwrap_or("");
                let resp: Vec<u8> = match path {
                    "/ok-cl" => {
                        b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nTransfer-Encoding: identity\r\nConnection: close\r\n\r\nhello-blob!"
                            .to_vec()
                    }
                    "/ok-lf" => b"HTTP/1.1 200 OK\nContent-Length: 4\n\nabcd".to_vec(),
                    "/truncated" => {
                        b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\nshort"
                            .to_vec()
                    }
                    "/chunked" => chunked_wire.clone(),
                    "/eof" => b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nraw-eof-body".to_vec(),
                    "/not-found" => {
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 7\r\nConnection: close\r\n\r\nmissing"
                            .to_vec()
                    }
                    "/v1/node/template-blobs/deadbeef" => {
                        b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\ntmplblob"
                            .to_vec()
                    }
                    _ => b"HTTP/1.1 500 Internal Server Error\r\n\r\n".to_vec(),
                };
                let _ = stream.write_all(&resp);
                let _ = stream.flush();
            }
        });

        let mut client =
            super::ControlClient::new("127.0.0.1".to_owned(), port, Some("api-tok".to_owned()));

        // 1. Happy path with Content-Length + CRLF headers + auth/node tokens.
        let p_cl = dir.join("ok-cl.bin");
        client
            .download_binary_to_file("/ok-cl", Some("node-tok"), &p_cl)
            .expect("ok-cl download");
        assert_eq!(std::fs::read(&p_cl).expect("read ok-cl"), b"hello-blob!");

        // 2. LF-only header terminator.
        let p_lf = dir.join("ok-lf.bin");
        client
            .download_binary_to_file("/ok-lf", None, &p_lf)
            .expect("ok-lf download");
        assert_eq!(std::fs::read(&p_lf).expect("read ok-lf"), b"abcd");

        // 3. Truncated Content-Length MUST error.
        let p_trunc = dir.join("trunc.bin");
        let err_trunc = client
            .download_binary_to_file("/truncated", None, &p_trunc)
            .expect_err("truncated download must fail");
        assert!(err_trunc.to_string().contains("truncated"));

        // 4. Chunked transfer encoding (>64 KiB + tail chunk).
        let p_chunked = dir.join("chunked.bin");
        client
            .download_binary_to_file("/chunked", None, &p_chunked)
            .expect("chunked download");
        assert_eq!(
            std::fs::read(&p_chunked).expect("read chunked"),
            expected_chunked
        );

        // 5. Connection-close EOF body without Content-Length.
        let p_eof = dir.join("eof.bin");
        client
            .download_binary_to_file("/eof", None, &p_eof)
            .expect("eof download");
        assert_eq!(std::fs::read(&p_eof).expect("read eof"), b"raw-eof-body");

        // 6. Non-2xx HTTP status MUST error with status and message.
        let p_404 = dir.join("404.bin");
        let err_404 = client
            .download_binary_to_file("/not-found", None, &p_404)
            .expect_err("404 download must fail");
        let err_404_msg = err_404.to_string();
        assert!(err_404_msg.contains("404") && err_404_msg.contains("missing"));

        // 7. HttpControlTransport::download_template_blob end-to-end.
        let transport = super::HttpControlTransport::new(
            super::ControlClient::new("127.0.0.1".to_owned(), port, Some("api-tok".to_owned())),
            Some("node-tok".to_owned()),
        );
        let p_blob = dir.join("tmplblob.bin");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio rt");
        rt.block_on(
            <super::HttpControlTransport as mabox_node::ControlTransport>::download_template_blob(
                &transport,
                "deadbeef".to_owned(),
                p_blob.clone(),
            ),
        )
        .expect("transport download_template_blob");
        assert_eq!(std::fs::read(&p_blob).expect("read blob"), b"tmplblob");

        server.join().expect("server thread");

        let reqs = captured_requests.lock().expect("lock");
        assert!(reqs[0].contains("Authorization: Bearer api-tok\r\n"));
        assert!(reqs[0].contains("X-Mabox-Node-Token: node-tok\r\n"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn http_control_transport_posts_consumed_cpu_usec_metadata() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let make_event = || super::NodeEvent {
            operation_id: "op-cpu-1".to_owned(),
            sandbox: "sb-cpu-1".to_owned(),
            generation: 1,
            fence_token: 1,
            observed: mabox_control::SandboxStateWire::Stopped,
            checkpoint: None,
            error: None,
            attestation: None,
        };

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio rt");

        // 1. Closed-port checks immediately reject no-op `Ok(())` mutations on both
        //    `post_event_with_metadata` and `post_event_with_full_metadata`.
        let dead_listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
        let dead_port = dead_listener.local_addr().expect("addr").port();
        drop(dead_listener);
        let dead_transport = super::HttpControlTransport::new(
            super::ControlClient::new("127.0.0.1".to_owned(), dead_port, None),
            None,
        );
        assert!(
            rt.block_on(
                <super::HttpControlTransport as mabox_node::ControlTransport>::post_event_with_metadata(
                    &dead_transport,
                    "t-1".to_owned(),
                    "sb-cpu-1".to_owned(),
                    make_event(),
                    mabox_node::SandboxTelemetrySnapshot::default(),
                    None,
                    None,
                ),
            )
            .is_err()
        );
        assert!(
            rt.block_on(
                <super::HttpControlTransport as mabox_node::ControlTransport>::post_event_with_full_metadata(
                    &dead_transport,
                    "t-1".to_owned(),
                    "sb-cpu-1".to_owned(),
                    make_event(),
                    mabox_node::SandboxTelemetrySnapshot::default(),
                    None,
                    None,
                    Some(123_456),
                ),
            )
            .is_err()
        );

        // 2. Live loopback capture verifies `consumed_cpu_usec` reaches `/v1/event`.
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind live");
        let port = listener.local_addr().expect("addr").port();
        let captured = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let captured_srv = std::sync::Arc::clone(&captured);
        let server = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                let mut buf = [0_u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                *captured_srv.lock().expect("lock") =
                    String::from_utf8_lossy(&buf[..n]).into_owned();
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                );
                let _ = stream.flush();
            }
        });

        let live_transport = super::HttpControlTransport::new(
            super::ControlClient::new("127.0.0.1".to_owned(), port, None),
            None,
        );
        rt.block_on(
            <super::HttpControlTransport as mabox_node::ControlTransport>::post_event_with_full_metadata(
                &live_transport,
                "t-1".to_owned(),
                "sb-cpu-1".to_owned(),
                make_event(),
                mabox_node::SandboxTelemetrySnapshot::default(),
                None,
                None,
                Some(123_456),
            ),
        )
        .expect("live post_event_with_full_metadata");
        server.join().expect("server join");

        let body = captured.lock().expect("lock");
        assert!(body.contains("POST /v1/event"));
        assert!(body.contains("\"consumed_cpu_usec\":123456"));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn shared_layer_store_wires_remote_backend_for_gvisor_crun_and_linux_ns() {
        let base = std::env::temp_dir().join(format!(
            "mabox-node-agent-shared-store-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("mkdir");

        assert!(super::should_prebuild_shared_layer_store(
            super::RuntimeBackendKind::GVisor,
            false
        ));
        assert!(super::should_prebuild_shared_layer_store(
            super::RuntimeBackendKind::Crun,
            false
        ));
        assert!(super::should_prebuild_shared_layer_store(
            super::RuntimeBackendKind::Isolate,
            false
        ));
        assert!(super::should_prebuild_shared_layer_store(
            super::RuntimeBackendKind::LinuxNamespace,
            false
        ));
        assert!(super::should_prebuild_shared_layer_store(
            super::RuntimeBackendKind::AppleVz,
            false
        ));
        assert!(super::should_prebuild_shared_layer_store(
            super::RuntimeBackendKind::Firecracker,
            true
        ));
        assert!(!super::should_prebuild_shared_layer_store(
            super::RuntimeBackendKind::Firecracker,
            false
        ));

        assert_eq!(
            super::node_shared_layer_store_root(
                super::RuntimeBackendKind::CloudHypervisor,
                false,
                &base
            ),
            base.join("cloud-hypervisor").join("storage")
        );
        assert_eq!(
            super::node_shared_layer_store_root(super::RuntimeBackendKind::GVisor, false, &base),
            base.join("gvisor").join("storage")
        );
        assert_eq!(
            super::node_shared_layer_store_root(super::RuntimeBackendKind::Crun, false, &base),
            base.join("crun").join("cas")
        );
        assert_eq!(
            super::node_shared_layer_store_root(super::RuntimeBackendKind::Isolate, false, &base),
            base.join("isolate").join("cas")
        );
        assert_eq!(
            super::node_shared_layer_store_root(
                super::RuntimeBackendKind::LinuxNamespace,
                false,
                &base
            ),
            base.join("linux-ns").join("cas")
        );
        assert_eq!(
            super::node_shared_layer_store_root(super::RuntimeBackendKind::AppleVz, false, &base),
            base.join("vz").join("cas")
        );
        assert_eq!(
            super::node_shared_layer_store_root(
                super::RuntimeBackendKind::Firecracker,
                false,
                &base
            ),
            base.join("storage")
        );
        assert_eq!(
            super::node_shared_layer_store_root(super::RuntimeBackendKind::GVisor, true, &base),
            base.join("storage")
        );

        let budget = Arc::new(mabox_storage::SharedNvmeCacheBudget::new(64 * 1024 * 1024));
        let cfg = super::node_shared_layer_store_config(&budget);
        assert_eq!(cfg.hot_cache_capacity_bytes, 64 * 1024 * 1024);
        assert_eq!(cfg.warm_cache_capacity_bytes, 64 * 1024 * 1024);
        let remote_obj = mabox_storage::FilesystemObjectStore::new(base.join("remote-obj"));
        let remote_backend: Arc<dyn mabox_storage::ArtifactBackend> =
            Arc::new(mabox_storage::ObjectArtifactBackend::new(remote_obj));

        let gv_store = super::assemble_node_shared_layer_store(
            super::RuntimeBackendKind::GVisor,
            false,
            &base,
            Some(Arc::clone(&remote_backend)),
            &budget,
            Some(128 * 1024 * 1024),
            Some(mabox_node::PeerHintDirectory::default()),
            Some(mabox_node::PeerClientConfig::default()),
        );
        assert!(
            gv_store.has_remote(),
            "gVisor store must wire remote backend"
        );
        assert_eq!(gv_store.host_disk_min_free_bytes(), 128 * 1024 * 1024);

        let local_store = super::assemble_node_shared_layer_store(
            super::RuntimeBackendKind::Crun,
            false,
            &base,
            None,
            &budget,
            None,
            Some(mabox_node::PeerHintDirectory::default()),
            Some(mabox_node::PeerClientConfig::default()),
        );
        assert!(
            !local_store.has_remote(),
            "local-only store must remain non-remote"
        );

        let _ = std::fs::remove_dir_all(&base);
    }
}
