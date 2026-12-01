//! Firecracker node-agent entry point.
//!
//! The first transport is newline-delimited JSON over stdin/stdout. It keeps
//! the node protocol independent from HTTP, gRPC, or Kubernetes while giving
//! the single-node and cloud control planes a real executable worker to drive.

use std::env;
use std::fmt;
use std::io::{self, BufRead, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Duration;

use mabox_control::{
    NodeApplyRequest, NodeEvent, NodeExecResult, NodeWireMessage, SandboxStateWire,
    read_node_frame, write_node_frame,
};
use mabox_core::SandboxSpec;
use mabox_node::{
    FirecrackerRuntime, FirecrackerRuntimeConfig, LoopbackNode, probe_lazy_memory_capabilities,
    require_firecracker_host,
};
use mabox_storage::{
    CompressedObjectStore, FilesystemObjectStore, GcsObjectStore, ObjectArtifactBackend,
    S3ObjectStore,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let command = env::args().nth(1).unwrap_or_else(|| "preflight".to_owned());
    match command.as_str() {
        "preflight" => {
            let capabilities = require_firecracker_host()?;
            let lazy = probe_lazy_memory_capabilities();
            println!(
                "{{\"kvm\":{},\"vsock\":{},\"tun\":{},\"lazy_memory\":{{\"ublk\":{},\"io_uring\":{},\"soft_dirty\":{},\"process_vm_readv\":{},\"nvme\":{}}}}}",
                capabilities.kvm,
                capabilities.vsock,
                capabilities.tun,
                lazy.ublk,
                lazy.io_uring,
                lazy.soft_dirty,
                lazy.process_vm_readv,
                lazy.nvme
            );
        }
        "serve-stdio" => serve_stdio()?,
        "serve-framed-stdio" => serve_framed_stdio()?,
        "serve-tcp" => serve_tcp()?,
        "serve-control" => serve_control()?,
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
    let runtime = runtime_from_env(runtime_config(firecracker_bin, kernel_image, state_dir))?;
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
            Ok(request) => match validated_spec(&request) {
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
    let runtime = runtime_from_env(runtime_config(firecracker_bin, kernel_image, state_dir))?;
    runtime.cleanup_orphaned_processes()?;
    let mut node = LoopbackNode::new(mabox_node::NodeAgent::new(runtime));
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let mut stdout = io::BufWriter::new(io::stdout().lock());
    serve_framed_connection(&mut reader, &mut stdout, &mut node)?;
    Ok(())
}

fn serve_tcp() -> Result<(), Box<dyn std::error::Error>> {
    let capabilities = require_firecracker_host()?;
    let address = env::var("MABOX_NODE_ADDR").unwrap_or_else(|_| "0.0.0.0:9090".to_owned());
    eprintln!(
        "mabox-node-agent TCP transport listening on {address} kvm={} vsock={} tun={}",
        capabilities.kvm, capabilities.vsock, capabilities.tun
    );
    let firecracker_bin = required_path("MABOX_FIRECRACKER_BIN")?;
    let kernel_image = required_path("MABOX_KERNEL_IMAGE")?;
    let state_dir = env::var_os("MABOX_STATE_DIR")
        .map_or_else(|| PathBuf::from("/var/lib/mabox"), PathBuf::from);
    let runtime = runtime_from_env(runtime_config(firecracker_bin, kernel_image, state_dir))?;
    runtime.cleanup_orphaned_processes()?;
    let mut node = LoopbackNode::new(mabox_node::NodeAgent::new(runtime));
    let listener = TcpListener::bind(&address)?;
    for stream in listener.incoming() {
        let stream = stream?;
        let peer = stream.peer_addr().ok();
        eprintln!("mabox-node-agent accepted node connection from {peer:?}");
        let mut reader = stream.try_clone()?;
        let mut writer = stream;
        if let Err(error) = serve_framed_connection(&mut reader, &mut writer, &mut node) {
            eprintln!("mabox-node-agent connection ended with error: {error}");
        }
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn serve_control() -> Result<(), Box<dyn std::error::Error>> {
    let capabilities = require_firecracker_host()?;
    let control_endpoint = env::var("MABOX_CONTROL_ENDPOINT")?;
    let control = ControlClient::parse(&control_endpoint)?;
    let cloud_only =
        env::var("MABOX_CLOUD_ONLY").is_ok_and(|value| value.eq_ignore_ascii_case("true"));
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
    let capacity_cpu = env::var("MABOX_CAPACITY_CPU")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or_else(|| {
            std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get)
        })
        .try_into()
        .unwrap_or(u32::MAX);
    let capacity_memory_mib = env::var("MABOX_CAPACITY_MEMORY_MIB")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    let poll_interval = Duration::from_millis(
        env::var("MABOX_CONTROL_POLL_MS")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(500),
    );
    eprintln!(
        "mabox-node-agent control transport ready node_id={node_id} endpoint={control_endpoint} kvm={} vsock={} tun={}",
        capabilities.kvm, capabilities.vsock, capabilities.tun
    );
    let firecracker_bin = required_path("MABOX_FIRECRACKER_BIN")?;
    let kernel_image = required_path("MABOX_KERNEL_IMAGE")?;
    let state_dir = env::var_os("MABOX_STATE_DIR")
        .map_or_else(|| PathBuf::from("/var/lib/mabox"), PathBuf::from);
    let runtime = runtime_from_env(runtime_config(firecracker_bin, kernel_image, state_dir))?;
    runtime.cleanup_orphaned_processes()?;
    let mut node = LoopbackNode::new(mabox_node::NodeAgent::new(runtime));
    let mut restarted = true;
    let mut registered = false;
    loop {
        let poll = NodePollRequest {
            node_id: node_id.clone(),
            capacity_cpu,
            capacity_memory_mib,
            now_unix_ms: unix_now_ms(),
            registration_token: registration_token.clone(),
            restarted,
        };
        match control.post::<_, NodePollResponse>("/v1/node/poll", &poll) {
            Ok(response) => {
                if !registered {
                    eprintln!(
                        "mabox-node-agent registered with control endpoint={control_endpoint} node_id={node_id}"
                    );
                    registered = true;
                }
                restarted = false;
                for dispatch in response.commands {
                    let command = dispatch.request.command.clone();
                    let event = match validated_spec(&dispatch.request) {
                        Ok(spec) => match node.apply_with_policy(
                            &command,
                            &spec,
                            &dispatch.request.spec.policy,
                        ) {
                            Ok(event) => event,
                            Err(error) => failed_event(&command, error.to_string()),
                        },
                        Err(error) => failed_event(&command, error.clone()),
                    };
                    let request = NodeEventRequest {
                        tenant: dispatch.tenant,
                        sandbox: command.sandbox.clone(),
                        event,
                        registration_token: registration_token.clone(),
                    };
                    if let Err(error) = control.post_value("/v1/event", &request) {
                        eprintln!("mabox-node-agent event delivery failed: {error}");
                    }
                }
                for dispatch in response.execs {
                    let request = dispatch.request;
                    let sandbox = request.sandbox.clone();
                    let result = match node.exec(&request) {
                        Ok(result) => result,
                        Err(error) => failed_exec_result(&request, error.to_string()),
                    };
                    let event = ExecEventRequest {
                        tenant: dispatch.tenant,
                        sandbox,
                        result,
                        registration_token: registration_token.clone(),
                    };
                    if let Err(error) = control.post_value("/v1/exec/event", &event) {
                        eprintln!("mabox-node-agent exec event delivery failed: {error}");
                    }
                }
            }
            Err(error) => {
                if registered {
                    eprintln!(
                        "mabox-node-agent lost control registration endpoint={control_endpoint} node_id={node_id}"
                    );
                    registered = false;
                }
                eprintln!("mabox-node-agent control poll unavailable: {error}");
            }
        }
        std::thread::sleep(poll_interval);
    }
}

fn serve_framed_connection<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    node: &mut LoopbackNode<mabox_node::FirecrackerRuntime>,
) -> Result<(), Box<dyn std::error::Error>> {
    while let Some(message) = read_node_frame(reader)? {
        let response = match message {
            NodeWireMessage::Apply(request) => match validated_spec(&request) {
                Ok(spec) => {
                    match node.apply_with_policy(&request.command, &spec, &request.spec.policy) {
                        Ok(event) => NodeWireMessage::Event(event),
                        Err(error) => NodeWireMessage::Error {
                            message: error.to_string(),
                        },
                    }
                }
                Err(error) => NodeWireMessage::Error {
                    message: error.clone(),
                },
            },
            other => NodeWireMessage::Error {
                message: format!("unexpected node message: {other:?}"),
            },
        };
        write_node_frame(writer, &response)?;
        writer.flush()?;
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
struct NodePollResponse {
    commands: Vec<mabox_control::NodeDispatch>,
    #[serde(default)]
    execs: Vec<mabox_control::NodeExecDispatch>,
}

#[derive(Debug, Serialize)]
struct NodePollRequest {
    node_id: String,
    capacity_cpu: u32,
    capacity_memory_mib: u64,
    now_unix_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    registration_token: Option<String>,
    restarted: bool,
}

#[derive(Debug, Serialize)]
struct NodeEventRequest {
    tenant: String,
    sandbox: String,
    event: NodeEvent,
    #[serde(skip_serializing_if = "Option::is_none")]
    registration_token: Option<String>,
}

#[derive(Debug, Serialize)]
struct ExecEventRequest {
    tenant: String,
    sandbox: String,
    result: NodeExecResult,
    #[serde(skip_serializing_if = "Option::is_none")]
    registration_token: Option<String>,
}

fn failed_event(command: &mabox_control::NodeCommand, message: String) -> NodeEvent {
    NodeEvent {
        operation_id: command.operation_id.clone(),
        sandbox: command.sandbox.clone(),
        generation: command.generation,
        fence_token: command.fence_token,
        observed: SandboxStateWire::Failed,
        checkpoint: None,
        error: Some(message),
    }
}

fn failed_exec_result(request: &mabox_control::NodeExecRequest, message: String) -> NodeExecResult {
    NodeExecResult {
        operation_id: request.operation_id.clone(),
        sandbox: request.sandbox.clone(),
        generation: request.generation,
        fence_token: request.fence_token,
        request_id: request.request.request_id,
        stdout: Vec::new(),
        stderr: Vec::new(),
        exit_code: -1,
        error: Some(message),
    }
}

fn unix_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}

#[derive(Clone)]
struct ControlClient {
    host: String,
    port: u16,
    api_token: Option<String>,
}

// A Kubernetes Service can briefly have no endpoints while its backing pod is
// starting or being replaced. In that state kube-proxy commonly rejects a
// ClusterIP connection with ECONNREFUSED. Resolve the Service on every
// connection operation and try every returned address so a rollout does not
// turn that normal transition into a permanently unhealthy node agent.
const CONTROL_CONNECT_ATTEMPTS: usize = 4;
const CONTROL_RESOLVE_TIMEOUT: Duration = Duration::from_secs(2);
const CONTROL_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const CONTROL_CONNECT_BACKOFF: Duration = Duration::from_millis(100);

impl fmt::Debug for ControlClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ControlClient")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("api_token", &self.api_token.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl ControlClient {
    fn parse(endpoint: &str) -> Result<Self, io::Error> {
        let authority = endpoint
            .strip_prefix("http://")
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "control endpoint must use http://",
                )
            })?
            .split('/')
            .next()
            .unwrap_or_default();
        let (host, port) = authority.rsplit_once(':').ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "control endpoint must include host:port",
            )
        })?;
        if host.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "control endpoint host must not be empty",
            ));
        }
        let port = port.parse::<u16>().map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid control port: {error}"),
            )
        })?;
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
            host: host.to_owned(),
            port,
            api_token,
        })
    }

    fn post<T: Serialize, R: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
        body: &T,
    ) -> Result<R, Box<dyn std::error::Error>> {
        let value = self.post_value(path, body)?;
        serde_json::from_value(value).map_err(Into::into)
    }

    fn post_value<T: Serialize>(
        &self,
        path: &str,
        body: &T,
    ) -> Result<Value, Box<dyn std::error::Error>> {
        let body = serde_json::to_vec(body)?;
        let mut stream = self.connect()?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        write!(
            stream,
            "POST {path} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{}Connection: close\r\n\r\n",
            self.host,
            body.len(),
            self.api_token
                .as_deref()
                .map_or(String::new(), |token| format!(
                    "Authorization: Bearer {token}\r\n"
                )),
        )?;
        stream.write_all(&body)?;
        let mut response = Vec::new();
        stream.read_to_end(&mut response)?;
        let separator = response
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid control response")
            })?;
        let headers = std::str::from_utf8(&response[..separator])?;
        let status = headers
            .split_whitespace()
            .nth(1)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing control status"))?
            .parse::<u16>()?;
        let value: Value = serde_json::from_slice(&response[separator + 4..])?;
        if status / 100 != 2 {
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

    /// Connects to the control endpoint with DNS refresh and bounded retry.
    ///
    /// Kubernetes Service records and endpoint slices can change while a
    /// node-agent is running. A single `TcpStream::connect` only observes the
    /// current resolver result and can fail during that transition. Keeping
    /// this retry at the transport boundary also covers the first heartbeat,
    /// before the outer poll loop has had a chance to run again.
    fn connect(&self) -> Result<TcpStream, io::Error> {
        let addresses = self.resolve_addresses()?;
        if addresses.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!(
                    "control endpoint {}:{} resolved to no addresses",
                    self.host, self.port
                ),
            ));
        }
        let mut last_error = None;
        for attempt in 0..CONTROL_CONNECT_ATTEMPTS {
            for address in &addresses {
                match TcpStream::connect_timeout(address, CONTROL_CONNECT_TIMEOUT) {
                    Ok(stream) => return Ok(stream),
                    Err(error) => last_error = Some(error),
                }
            }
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

fn required_path(name: &str) -> Result<PathBuf, io::Error> {
    env::var_os(name).map(PathBuf::from).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{name} must point to a Firecracker artifact"),
        )
    })
}

fn runtime_config(
    firecracker_bin: PathBuf,
    kernel_image: PathBuf,
    state_dir: PathBuf,
) -> FirecrackerRuntimeConfig {
    let mut config = FirecrackerRuntimeConfig::new(firecracker_bin, kernel_image, state_dir);
    if let Ok(boot_args) = env::var("MABOX_BOOT_ARGS") {
        config.boot_args = boot_args;
    }
    config.incremental_snapshots = env::var("MABOX_INCREMENTAL_SNAPSHOTS")
        .is_ok_and(|value| value.eq_ignore_ascii_case("true"));
    config.lazy_memory_socket = env::var_os("MABOX_LAZY_MEMORY_SOCKET")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from);
    config.lazy_memory_timeout = env::var("MABOX_LAZY_MEMORY_TIMEOUT_MS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|value| *value > 0)
        .map_or(config.lazy_memory_timeout, Duration::from_millis);
    config
}

fn runtime_from_env(
    config: FirecrackerRuntimeConfig,
) -> Result<FirecrackerRuntime, Box<dyn std::error::Error>> {
    let backend = env::var("MABOX_STORAGE_BACKEND").unwrap_or_else(|_| "local".to_owned());
    let endpoint = env::var("MABOX_OBJECT_STORE_ENDPOINT").ok();
    let provider = env::var("MABOX_OBJECT_STORE_PROVIDER").ok();
    let cloud_only =
        env::var("MABOX_CLOUD_ONLY").is_ok_and(|value| value.eq_ignore_ascii_case("true"));
    validate_storage_config(
        cloud_only,
        &backend,
        endpoint.as_deref(),
        provider.as_deref(),
    )?;
    runtime_from_storage_backend(config, &backend, endpoint.as_deref())
}

fn validate_storage_config(
    cloud_only: bool,
    backend: &str,
    endpoint: Option<&str>,
    provider: Option<&str>,
) -> Result<(), io::Error> {
    if !cloud_only {
        return Ok(());
    }
    if backend != "object" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cloud-only worker requires MABOX_STORAGE_BACKEND=object",
        ));
    }
    if endpoint.is_none_or(str::is_empty) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cloud-only worker requires MABOX_OBJECT_STORE_ENDPOINT",
        ));
    }
    if endpoint.is_some_and(|value| value.starts_with("file://")) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cloud-only worker requires a remote object-store endpoint",
        ));
    }
    if !matches!(provider, Some("gcs" | "s3" | "oss")) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cloud-only worker requires MABOX_OBJECT_STORE_PROVIDER=gcs, s3, or oss",
        ));
    }
    Ok(())
}

fn validated_spec(request: &NodeApplyRequest) -> Result<SandboxSpec, String> {
    let spec = request.spec.to_spec().map_err(|error| error.to_string())?;
    let cloud_only =
        env::var("MABOX_CLOUD_ONLY").is_ok_and(|value| value.eq_ignore_ascii_case("true"));
    validate_cloud_image_ref(&spec.image_ref, cloud_only)?;
    Ok(spec)
}

fn validate_cloud_image_ref(image_ref: &str, cloud_only: bool) -> Result<(), String> {
    if !cloud_only {
        return Ok(());
    }
    let expected = env::var("MABOX_ARTIFACT_ROOTFS").unwrap_or_else(|_| "/rootfs.ext4".to_owned());
    if image_ref != expected {
        return Err(format!(
            "cloud-only worker accepts only controlled artifact rootfs {expected}"
        ));
    }
    Ok(())
}

fn runtime_from_storage_backend(
    config: FirecrackerRuntimeConfig,
    backend: &str,
    endpoint: Option<&str>,
) -> Result<FirecrackerRuntime, Box<dyn std::error::Error>> {
    match backend {
        "local" => Ok(FirecrackerRuntime::new(config)),
        "object" => {
            let endpoint = endpoint.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "MABOX_OBJECT_STORE_ENDPOINT is required for the object backend",
                )
            })?;
            let backend = if let Some(root) = endpoint.strip_prefix("file://") {
                Arc::new(
                    ObjectArtifactBackend::new(FilesystemObjectStore::new(root))
                        .with_positive_existence_cache(),
                ) as Arc<dyn mabox_storage::ArtifactBackend>
            } else {
                let provider = env::var("MABOX_OBJECT_STORE_PROVIDER").map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "MABOX_OBJECT_STORE_PROVIDER is required for a remote object store",
                    )
                })?;
                if !matches!(provider.as_str(), "gcs" | "s3" | "oss") {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "MABOX_OBJECT_STORE_PROVIDER must be gcs, s3, or oss",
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
                        let store =
                            CompressedObjectStore::new(store, remote_compression_minimum_bytes());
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
                    let region = env::var("MABOX_OBJECT_STORE_REGION")
                        .unwrap_or_else(|_| "us-east-1".to_owned());
                    let access_key = env::var("MABOX_OBJECT_STORE_ACCESS_KEY_ID").ok();
                    let secret_key = env::var("MABOX_OBJECT_STORE_SECRET_ACCESS_KEY").ok();
                    let session_token = env::var("MABOX_OBJECT_STORE_SESSION_TOKEN").ok();
                    let store = S3ObjectStore::new(
                        endpoint,
                        &bucket,
                        &region,
                        access_key.as_deref(),
                        secret_key.as_deref(),
                        session_token.as_deref(),
                    )?;
                    if remote_compression_enabled() {
                        let store =
                            CompressedObjectStore::new(store, remote_compression_minimum_bytes());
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
            Ok(FirecrackerRuntime::new_with_backend(config, backend))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unsupported MABOX_STORAGE_BACKEND value: {other}"),
        )
        .into()),
    }
}

fn remote_compression_enabled() -> bool {
    !env::var("MABOX_OBJECT_STORE_COMPRESSION").is_ok_and(|value| {
        value.eq_ignore_ascii_case("false") || value.eq_ignore_ascii_case("none")
    })
}

fn remote_compression_minimum_bytes() -> u64 {
    env::var("MABOX_OBJECT_STORE_COMPRESSION_MIN_BYTES")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(8 * 1024 * 1024)
}

fn remote_precompression_enabled() -> bool {
    env::var("MABOX_OBJECT_STORE_PRECOMPRESS_IMPORT")
        .is_ok_and(|value| value.eq_ignore_ascii_case("true"))
}

fn print_help() {
    println!(
        "mabox-node-agent\n\n  preflight            Check mandatory Firecracker host capabilities\n  serve-stdio          Apply newline-delimited JSON commands\n  serve-framed-stdio   Apply length-delimited native node frames\n  serve-tcp            Listen for length-delimited native node frames\n  serve-control        Poll the native control server and apply commands\n\nEnvironment for serve modes\n  MABOX_FIRECRACKER_BIN\n  MABOX_KERNEL_IMAGE\n  MABOX_STATE_DIR (default /var/lib/mabox)\n  MABOX_NODE_ADDR (serve-tcp default 0.0.0.0:9090)\n  MABOX_CONTROL_ENDPOINT (serve-control, http://host:port)\n  MABOX_NODE_ID (serve-control default node-agent)\n  MABOX_CONTROL_POLL_MS (serve-control default 500)\n  MABOX_CHECKPOINT_TIMING (emit checkpoint phase timings when set)\n  MABOX_OBJECT_STORE_COMPRESSION (set false or none to disable zstd transport)\n  MABOX_OBJECT_STORE_COMPRESSION_MIN_BYTES (default 8388608)\n  MABOX_OBJECT_STORE_PRECOMPRESS_IMPORT (opt in to prepared zstd during CAS import)\n  MABOX_INCREMENTAL_SNAPSHOTS (opt in to Firecracker diff snapshots after the first full snapshot)\n  MABOX_LAZY_MEMORY_SOCKET (optional node-local shared ublk provider socket)\n  MABOX_LAZY_MEMORY_TIMEOUT_MS (lazy provider request timeout, default 1000)"
    );
}

#[cfg(test)]
mod tests {
    use super::{
        ControlClient, FirecrackerRuntimeConfig, runtime_from_storage_backend,
        validate_cloud_image_ref, validate_storage_config,
    };
    use std::path::PathBuf;

    #[test]
    fn control_endpoint_requires_http_host_and_port() {
        let client = ControlClient::parse("http://control.mabox.svc:8080").expect("endpoint");
        assert_eq!(client.host, "control.mabox.svc");
        assert_eq!(client.port, 8080);
        assert!(ControlClient::parse("https://control.mabox.svc:8443").is_err());
        assert!(ControlClient::parse("http://control.mabox.svc").is_err());
    }

    #[test]
    fn control_connect_resolves_and_uses_a_bounded_socket_timeout() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener");
        let port = listener.local_addr().expect("listener address").port();
        let acceptor = std::thread::spawn(move || listener.accept().expect("connection"));
        let client = ControlClient {
            host: "localhost".to_owned(),
            port,
            api_token: None,
        };

        let stream = client.connect().expect("control endpoint should connect");
        assert_eq!(stream.peer_addr().expect("peer address").port(), port);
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
        assert!(validate_storage_config(true, "local", None, None).is_err());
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
            validate_storage_config(true, "object", Some("file:///tmp/object"), Some("s3"))
                .is_err()
        );
        assert!(validate_cloud_image_ref("/etc/passwd", true).is_err());
        assert!(validate_cloud_image_ref("/rootfs.ext4", true).is_ok());
    }
}
