//! Firecracker node-agent entry point.
//!
//! The first transport is newline-delimited JSON over stdin/stdout. It keeps
//! the node protocol independent from HTTP, gRPC, or Kubernetes while giving
//! the single-node and cloud control planes a real executable worker to drive.

use std::env;
use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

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
    let mut control = ControlClient::parse(&control_endpoint)?;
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
        let mut had_work = false;
        match control.post::<_, NodePollResponse>("/v1/node/poll", &poll) {
            Ok(response) => {
                if !registered {
                    eprintln!(
                        "mabox-node-agent registered with control endpoint={control_endpoint} node_id={node_id}"
                    );
                    registered = true;
                }
                restarted = false;
                had_work = !response.commands.is_empty() || !response.execs.is_empty();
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
        if !had_work {
            std::thread::sleep(poll_interval);
        }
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

struct ControlClient {
    host: String,
    port: u16,
    api_token: Option<String>,
    connection: Option<BufReader<TcpStream>>,
    cached_addrs: Vec<SocketAddr>,
    resolved_at: Option<Instant>,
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
const CONTROL_MAX_BODY_BYTES: usize = 64 * 1024 * 1024;

impl fmt::Debug for ControlClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ControlClient")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("api_token", &self.api_token.as_ref().map(|_| "[REDACTED]"))
            .field("connection", &self.connection.is_some())
            .field("cached_addrs", &self.cached_addrs)
            .field("resolved_at", &self.resolved_at)
            .finish()
    }
}

impl ControlClient {
    fn new(host: String, port: u16, api_token: Option<String>) -> Self {
        Self {
            host,
            port,
            api_token,
            connection: None,
            cached_addrs: Vec::new(),
            resolved_at: None,
        }
    }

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
        Ok(Self::new(host.to_owned(), port, api_token))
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
        let request = render_control_request(&self.host, path, self.api_token.as_deref(), &body);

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
    /// connect failure, and bounded retry.
    ///
    /// Kubernetes Service records and endpoint slices can change while a
    /// node-agent is running. Keeping cached addresses for 30 seconds avoids
    /// per-request resolver overhead, while invalidating on any connect error
    /// ensures rollouts immediately observe updated endpoints.
    fn connect(&mut self) -> Result<TcpStream, io::Error> {
        let mut last_error = None;
        if self.has_fresh_dns_cache() {
            for address in &self.cached_addrs {
                match TcpStream::connect_timeout(address, CONTROL_CONNECT_TIMEOUT) {
                    Ok(stream) => {
                        configure_control_stream(&stream)?;
                        return Ok(stream);
                    }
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
            for address in &addresses {
                match TcpStream::connect_timeout(address, CONTROL_CONNECT_TIMEOUT) {
                    Ok(stream) => {
                        configure_control_stream(&stream)?;
                        return Ok(stream);
                    }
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

fn configure_control_stream(stream: &TcpStream) -> io::Result<()> {
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(CONTROL_IO_TIMEOUT))?;
    stream.set_write_timeout(Some(CONTROL_IO_TIMEOUT))?;
    Ok(())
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
    let status_bytes = read_control_status_line(reader, &mut line)?;
    let status_str = std::str::from_utf8(&line)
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
        let bytes = read_control_http_line(reader, &mut line, CONTROL_MAX_HEADER_LINE_BYTES)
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
        let header_line = std::str::from_utf8(&line)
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
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::thread;
    use std::time::Instant;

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
    fn control_endpoint_requires_http_host_and_port() {
        let client = ControlClient::parse("http://control.mabox.svc:8080").expect("endpoint");
        assert_eq!(client.host, "control.mabox.svc");
        assert_eq!(client.port, 8080);
        assert!(ControlClient::parse("https://control.mabox.svc:8443").is_err());
        assert!(ControlClient::parse("http://control.mabox.svc").is_err());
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
