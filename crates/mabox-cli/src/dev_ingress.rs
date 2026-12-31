//! Local `mabox dev` TCP port-publishing & auto-wake ingress manager.
//!
//! Automatically binds host loopback TCP listeners for sandboxes carrying
//! `mabox.publish_ports` (e.g. `"5432:5432,127.0.0.1:8080:80"`) or explicitly
//! registered by `mabox compose` / the Docker Engine API shim. Every incoming
//! TCP connection transparently wakes `Paused`/`Dormant` sandboxes via
//! [`ControlServer::wake_sandbox_typed`] (resetting the autopause idle timer)
//! and splices traffic over `GUEST_INGRESS_VSOCK_PORT` (`1026`).

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use mabox_control::http_server::{ControlServer, InterceptDecision, InterceptedRequest};
#[cfg(unix)]
use mabox_core::SandboxId;
use mabox_node::NodeShard;
#[cfg(unix)]
use mabox_node::worker_shard_index;
#[cfg(unix)]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Mutex as AsyncMutex, oneshot, watch};
use tokio::task::JoinHandle;

#[cfg(unix)]
const MAX_WS_UPGRADE_HEAD_BYTES: usize = 16_384;
const MAX_LOCAL_DOMAIN_BODY_BYTES: usize = 33_554_432;
#[cfg(unix)]
const VSOCK_INGRESS_RETRY_ATTEMPTS: usize = 12;
#[cfg(unix)]
const VSOCK_INGRESS_RETRY_BACKOFF: Duration = Duration::from_millis(150);
const RECLAIM_BIND_RETRY_ATTEMPTS: usize = 25;
const RECLAIM_BIND_RETRY_BACKOFF: Duration = Duration::from_millis(10);

/// Binds a local TCP ingress listener, retrying briefly on `EADDRINUSE` only
/// when `retry_on_addr_in_use` is true (i.e. right after reclaiming/closing a
/// previous binding in this process).
///
/// On Linux, a concurrent `fork()..execve()` child spawn in the same process
/// temporarily duplicates the fd table until `execve` fires `O_CLOEXEC`; while
/// that child refcount is > 0, closing our `TcpListener` does not immediately
/// unhash the port in the kernel for ~0.5–10 ms.
async fn bind_tcp_listener_with_reclaim_retry(
    bind_addr: SocketAddr,
    retry_on_addr_in_use: bool,
) -> std::io::Result<TcpListener> {
    let mut last_err = match TcpListener::bind(bind_addr).await {
        Ok(listener) => return Ok(listener),
        Err(err) => err,
    };
    if !retry_on_addr_in_use || last_err.kind() != std::io::ErrorKind::AddrInUse {
        return Err(last_err);
    }
    for _ in 1..RECLAIM_BIND_RETRY_ATTEMPTS {
        tokio::time::sleep(RECLAIM_BIND_RETRY_BACKOFF).await;
        match TcpListener::bind(bind_addr).await {
            Ok(listener) => return Ok(listener),
            Err(err) => last_err = err,
        }
    }
    Err(last_err)
}

#[cfg(unix)]
// Live guest-vsock retry I/O shell; pure port parsing and binding lifecycle are
// verified directly in unit tests.
#[cfg_attr(mutants, mutants::skip)]
async fn connect_vsock_ingress_with_retry(
    vsock_path: &std::path::Path,
    guest_port: u16,
    max_attempts: usize,
    backoff: Duration,
) -> Option<tokio::net::UnixStream> {
    let attempts = max_attempts.max(1);
    for attempt in 0..attempts {
        match crate::local_attach::connect_vsock_ingress_async(vsock_path, guest_port).await {
            Ok(stream) => return Some(stream),
            Err(_) if attempt.saturating_add(1) < attempts => {
                tokio::time::sleep(backoff).await;
            }
            Err(_) => break,
        }
    }
    None
}

/// Extracts published host->guest port mappings from a sandbox's policy labels.
fn extract_sandbox_publish_specs(
    labels: Option<&serde_json::Map<String, serde_json::Value>>,
) -> Vec<PublishedPortSpec> {
    let mut specs = Vec::new();
    if let Some(raw) = labels
        .and_then(|l| l.get("mabox.publish_ports"))
        .and_then(|v| v.as_str())
    {
        specs.extend(parse_publish_ports(raw));
    }
    if let (Some(hp), Some(gp)) = (
        labels
            .and_then(|l| l.get("mabox.service_host_port"))
            .and_then(|v| v.as_str())
            .and_then(|s| s.parse::<u16>().ok()),
        labels
            .and_then(|l| l.get("mabox.service_port"))
            .and_then(|v| v.as_str())
            .and_then(|s| s.parse::<u16>().ok()),
    ) && gp > 0
    {
        specs.push(PublishedPortSpec {
            bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            host_port: hp,
            guest_port: gp,
        });
    }
    specs
}

/// Selects the first active/paused sandbox matching `target` and resolves its target guest port.
fn select_domain_sandbox(
    items: &[serde_json::Value],
    target: &LocalDomainTarget,
) -> Option<(String, String, u16)> {
    let needle = target.name.to_ascii_lowercase();
    for item in items {
        let observed = item
            .get("observed")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        if matches!(observed, "Stopped" | "Failed") {
            continue;
        }
        let Some(sandbox_id) = item.get("sandbox").and_then(|v| v.as_str()) else {
            continue;
        };
        let tenant = item
            .get("tenant")
            .and_then(|v| v.as_str())
            .unwrap_or("default");
        let labels = item.pointer("/policy/labels").and_then(|v| v.as_object());
        let docker_name = labels
            .and_then(|l| l.get("mabox.docker.container_name"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim_start_matches('/').to_ascii_lowercase());
        let compose_svc = labels
            .and_then(|l| l.get("mabox.compose.service"))
            .and_then(|v| v.as_str())
            .map(str::to_ascii_lowercase);
        let private_dns = item
            .pointer("/policy/network/private_dns_name")
            .and_then(|v| v.as_str())
            .map(str::to_ascii_lowercase);

        let matched = sandbox_id.eq_ignore_ascii_case(&needle)
            || docker_name.as_deref() == Some(needle.as_str())
            || compose_svc.as_deref() == Some(needle.as_str())
            || private_dns.as_deref() == Some(needle.as_str());
        if !matched {
            continue;
        }

        let guest_port = if let Some(explicit) = target.explicit_port {
            explicit
        } else if let Some(sp) = labels
            .and_then(|l| l.get("mabox.service_port"))
            .and_then(|v| v.as_str())
            .and_then(|s| s.parse::<u16>().ok())
            .filter(|&p| p > 0)
        {
            sp
        } else if let Some(raw_ports) = labels
            .and_then(|l| l.get("mabox.publish_ports"))
            .and_then(|v| v.as_str())
            && let Some(first) = parse_publish_ports(raw_ports).first()
        {
            first.guest_port
        } else {
            80
        };
        return Some((tenant.to_owned(), sandbox_id.to_owned(), guest_port));
    }
    None
}

fn format_request_target(path: &str, query: &str) -> String {
    if query.is_empty() {
        path.to_owned()
    } else {
        format!("{path}?{query}")
    }
}

fn is_websocket_upgrade(headers: &[(String, String)]) -> bool {
    headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("upgrade") && v.eq_ignore_ascii_case("websocket"))
}

#[cfg_attr(not(any(unix, test)), allow(dead_code))]
fn build_upstream_http_wire(
    method: &str,
    req_target: &str,
    headers: &[(String, String)],
    original_host: &str,
    body_len: usize,
) -> String {
    let mut wire = format!("{method} {req_target} HTTP/1.1\r\n");
    for (k, v) in headers {
        let lower = k.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "connection" | "transfer-encoding" | "content-length"
        ) {
            continue;
        }
        let _ = write!(wire, "{k}: {v}\r\n");
    }
    let _ = write!(
        wire,
        "X-Forwarded-Host: {original_host}\r\nX-Forwarded-Proto: http\r\nContent-Length: {body_len}\r\nConnection: close\r\n\r\n"
    );
    wire
}

#[cfg_attr(not(any(unix, test)), allow(dead_code))]
fn parse_ws_upgrade_response(head_buf: &[u8]) -> Option<Vec<(String, String)>> {
    let head_str = String::from_utf8_lossy(head_buf);
    let mut lines = head_str.split("\r\n");
    let status_ok = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .is_some_and(|s| s == "101");
    if !status_ok {
        return None;
    }
    let mut resp_headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            resp_headers.push((k.trim().to_owned(), v.trim().to_owned()));
        }
    }
    Some(resp_headers)
}

/// Parsed host->guest TCP port binding specification.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub(crate) struct PublishedPortSpec {
    pub bind_ip: IpAddr,
    pub host_port: u16,
    pub guest_port: u16,
}

/// Parses a comma-separated list of port mappings such as
/// `"5432:5432,127.0.0.1:8080:80,6379"`.
#[must_use]
pub(crate) fn parse_publish_ports(raw: &str) -> Vec<PublishedPortSpec> {
    let mut out = Vec::new();
    for entry in raw.split(',') {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Strip optional `/tcp` suffix; ignore explicit `/udp` for TCP ingress.
        let (addr_part, proto) = match trimmed.rsplit_once('/') {
            Some((left, right)) => (left, right),
            None => (trimmed, "tcp"),
        };
        if !proto.eq_ignore_ascii_case("tcp") {
            continue;
        }
        let parts: Vec<&str> = addr_part.split(':').collect();
        let parsed = match parts.as_slice() {
            [single] => single.parse::<u16>().ok().map(|p| PublishedPortSpec {
                bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                host_port: p,
                guest_port: p,
            }),
            [host, guest] => match (host.parse::<u16>(), guest.parse::<u16>()) {
                (Ok(h), Ok(g)) if g > 0 => Some(PublishedPortSpec {
                    bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    host_port: h,
                    guest_port: g,
                }),
                _ => None,
            },
            [ip_str, host, guest] => {
                let ip = if ip_str.is_empty() || *ip_str == "0.0.0.0" {
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                } else {
                    ip_str
                        .parse::<IpAddr>()
                        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
                };
                match (host.parse::<u16>(), guest.parse::<u16>()) {
                    (Ok(h), Ok(g)) if g > 0 => Some(PublishedPortSpec {
                        bind_ip: ip,
                        host_port: h,
                        guest_port: g,
                    }),
                    _ => None,
                }
            }
            _ => None,
        };
        if let Some(spec) = parsed {
            out.push(spec);
        }
    }
    out
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
struct BindingKey {
    sandbox_id: String,
    guest_port: u16,
    requested_host_port: u16,
}

struct ActiveBinding {
    bound_addr: SocketAddr,
    shutdown: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

/// Spawns the live TCP accept -> wake -> vsock splice I/O shell for one bound
/// local ingress listener.
#[cfg_attr(mutants, mutants::skip)]
fn spawn_tcp_ingress_forwarder(
    listener: TcpListener,
    mut shutdown_rx: oneshot::Receiver<()>,
    srv: Arc<ControlServer>,
    shards: Arc<Vec<NodeShard>>,
    tenant_owned: String,
    sb_owned: String,
    guest_port: u16,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let (mut client, _peer) = tokio::select! {
                biased;
                _ = &mut shutdown_rx => break,
                res = listener.accept() => match res {
                    Ok(pair) => pair,
                    Err(_) => break,
                },
            };
            let srv = Arc::clone(&srv);
            let shards = Arc::clone(&shards);
            let tenant = tenant_owned.clone();
            let sandbox = sb_owned.clone();
            tokio::spawn(async move {
                // Transparently wake Paused / Dormant sandboxes and refresh
                // autopause activity before dialing vsock ingress.
                let _ = srv.wake_sandbox_typed(&tenant, &sandbox, 15_000).await;
                #[cfg(unix)]
                {
                    let Ok(sb_id) = SandboxId::new(sandbox.clone()) else {
                        return;
                    };
                    let vsock_path = {
                        let shard = &shards[worker_shard_index(&sandbox, shards.len())];
                        let mut guard = shard.lock().await;
                        let _ = guard.agent_mut().runtime_mut().ensure_slot_resident(&sb_id);
                        guard.agent().runtime().sandbox_vsock_path(&sb_id)
                    };
                    let Some(vsock_path) = vsock_path else {
                        return;
                    };
                    let upstream = connect_vsock_ingress_with_retry(
                        &vsock_path,
                        guest_port,
                        VSOCK_INGRESS_RETRY_ATTEMPTS,
                        VSOCK_INGRESS_RETRY_BACKOFF,
                    )
                    .await;
                    if let Some(mut guest_stream) = upstream {
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut guest_stream).await;
                    }
                }
                #[cfg(not(unix))]
                {
                    let _ = (&mut client, shards, guest_port);
                }
            });
        }
        drop(listener);
    })
}

/// Manages active host TCP ingress listeners for `mabox dev`.
pub(crate) struct LocalIngressManager {
    control_server: Arc<ControlServer>,
    shards: Arc<Vec<NodeShard>>,
    bindings: AsyncMutex<HashMap<BindingKey, ActiveBinding>>,
}

impl LocalIngressManager {
    #[must_use]
    pub(crate) fn new(control_server: Arc<ControlServer>, shards: Arc<Vec<NodeShard>>) -> Self {
        Self {
            control_server,
            shards,
            bindings: AsyncMutex::new(HashMap::new()),
        }
    }

    /// Binds a host TCP listener forwarding to `(tenant, sandbox_id, guest_port)`
    /// with transparent auto-wake on paused/dormant sandboxes, returning the
    /// actual bound local address (supports ephemeral `host_port = 0`).
    #[allow(clippy::too_many_lines)]
    pub(crate) async fn bind_port(
        &self,
        tenant: &str,
        sandbox_id: &str,
        spec: PublishedPortSpec,
    ) -> Result<SocketAddr, String> {
        let key = BindingKey {
            sandbox_id: sandbox_id.to_owned(),
            guest_port: spec.guest_port,
            requested_host_port: spec.host_port,
        };
        let mut guard = self.bindings.lock().await;
        if let Some(existing) = guard.get(&key) {
            return Ok(existing.bound_addr);
        }
        // If another sandbox previously held this exact explicit host port and has since
        // terminated (e.g. a reconciler tick racing with `docker restart`), reclaim it cleanly.
        let conflicting: Vec<(BindingKey, String)> = guard
            .iter()
            .filter(|(k, b)| {
                k.sandbox_id != sandbox_id
                    && b.bound_addr.ip() == spec.bind_ip
                    && b.bound_addr.port() == spec.host_port
            })
            .map(|(k, _)| (k.clone(), k.sandbox_id.clone()))
            .collect();
        let mut reclaimed_any = false;
        for (old_key, old_sb) in conflicting {
            let old_stopped = match self.control_server.get_sandbox_typed(tenant, &old_sb).await {
                Ok(sb) => matches!(
                    sb.observed,
                    mabox_core::SandboxState::Stopped | mabox_core::SandboxState::Failed
                ),
                Err(_) => true,
            };
            if old_stopped && let Some(old_binding) = guard.remove(&old_key) {
                let _ = old_binding.shutdown.send(());
                let _ = old_binding.task.await;
                reclaimed_any = true;
            }
        }
        let bind_addr = SocketAddr::new(spec.bind_ip, spec.host_port);
        let listener = bind_tcp_listener_with_reclaim_retry(bind_addr, reclaimed_any)
            .await
            .map_err(|err| {
                format!(
                    "failed to bind local ingress port {bind_addr} for sandbox {sandbox_id}:{}: {err}",
                    spec.guest_port
                )
            })?;
        let bound_addr = listener
            .local_addr()
            .map_err(|err| format!("failed to read bound address: {err}"))?;

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let task = spawn_tcp_ingress_forwarder(
            listener,
            shutdown_rx,
            Arc::clone(&self.control_server),
            Arc::clone(&self.shards),
            tenant.to_owned(),
            sandbox_id.to_owned(),
            spec.guest_port,
        );

        guard.insert(
            key,
            ActiveBinding {
                bound_addr,
                shutdown: shutdown_tx,
                task,
            },
        );
        Ok(bound_addr)
    }

    /// Unbinds all TCP listeners belonging to `sandbox_id` and waits for the
    /// listener tasks to drop their sockets so immediate rebinds (e.g. `docker restart`)
    /// never race with `EADDRINUSE`.
    pub(crate) async fn unbind_sandbox(&self, sandbox_id: &str) {
        let removed: Vec<ActiveBinding> = {
            let mut guard = self.bindings.lock().await;
            let to_remove: Vec<BindingKey> = guard
                .keys()
                .filter(|k| k.sandbox_id == sandbox_id)
                .cloned()
                .collect();
            to_remove
                .into_iter()
                .filter_map(|key| guard.remove(&key))
                .collect()
        };
        for binding in removed {
            let _ = binding.shutdown.send(());
            let _ = binding.task.await;
        }
    }

    /// Stops all active port listeners on server shutdown and awaits socket drop.
    pub(crate) async fn shutdown_all(&self) {
        let removed: Vec<ActiveBinding> = {
            let mut guard = self.bindings.lock().await;
            guard.drain().map(|(_, binding)| binding).collect()
        };
        for binding in removed {
            let _ = binding.shutdown.send(());
            let _ = binding.task.await;
        }
    }

    /// Reconciles `mabox.publish_ports` labels from all active/paused sandboxes
    /// in `ControlServer`, binding newly declared ports and unbinding ports for
    /// stopped/destroyed sandboxes.
    pub(crate) async fn reconcile_once(&self) {
        let (status, body) = self
            .control_server
            .dispatch_json("GET", "/v1/sandboxes?limit=500", None, &[])
            .await;
        if status != 200 {
            return;
        }
        let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(&body) else {
            return;
        };
        let Some(items) = parsed.get("sandboxes").and_then(|v| v.as_array()) else {
            return;
        };

        let mut desired_sandboxes = HashSet::new();
        for item in items {
            let observed = item
                .get("observed")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            if matches!(observed, "Stopped" | "Failed") {
                continue;
            }
            let Some(sandbox_id) = item.get("sandbox").and_then(|v| v.as_str()) else {
                continue;
            };
            let tenant = item
                .get("tenant")
                .and_then(|v| v.as_str())
                .unwrap_or("default");
            desired_sandboxes.insert(sandbox_id.to_owned());

            let labels = item.pointer("/policy/labels").and_then(|v| v.as_object());
            for spec in extract_sandbox_publish_specs(labels) {
                if spec.host_port > 0 {
                    let _ = self.bind_port(tenant, sandbox_id, spec).await;
                }
            }
        }

        // Unbind any listeners whose sandbox has terminated or been deleted.
        let stale_sandboxes: Vec<String> = {
            let guard = self.bindings.lock().await;
            guard
                .keys()
                .filter(|k| !desired_sandboxes.contains(&k.sandbox_id))
                .map(|k| k.sandbox_id.clone())
                .collect::<HashSet<_>>()
                .into_iter()
                .collect()
        };
        for sandbox_id in stale_sandboxes {
            self.unbind_sandbox(&sandbox_id).await;
        }
    }
}

/// Parsed local domain host target for `http://<name>.mabox.localhost:<port>`
/// or `http://<guest_port>-<name>.mabox.localhost:<port>`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct LocalDomainTarget {
    pub name: String,
    pub explicit_port: Option<u16>,
}

/// Parses an HTTP `Host` header for RFC 6761 zero-config `*.mabox.localhost`
/// routing (zero `/etc/hosts`, zero `sudo`).
///
/// Accepts `<name>.mabox.localhost[:port]` and `<guest_port>-<name>.mabox.localhost[:port]`.
#[must_use]
pub(crate) fn parse_mabox_localhost_host(host_header: &str) -> Option<LocalDomainTarget> {
    let trimmed = host_header.trim();
    if trimmed.is_empty() {
        return None;
    }
    let host_only = trimmed
        .split_once(':')
        .map_or(trimmed, |(h, _)| h)
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let sub = host_only.strip_suffix(".mabox.localhost")?;
    if sub.is_empty() || sub.contains('.') {
        return None;
    }
    if let Some((prefix, rest)) = sub.split_once('-')
        && !rest.is_empty()
        && prefix.chars().all(|c| c.is_ascii_digit())
        && let Ok(port) = prefix.parse::<u16>()
        && port > 0
    {
        return Some(LocalDomainTarget {
            name: rest.to_owned(),
            explicit_port: Some(port),
        });
    }
    Some(LocalDomainTarget {
        name: sub.to_owned(),
        explicit_port: None,
    })
}

/// Resolves a `<name>.mabox.localhost` subdomain to `(tenant, sandbox_id, guest_port)`
/// across active/paused sandboxes by matching sandbox ID, Docker container name,
/// Compose service name, or `PrivateMesh` DNS name.
async fn resolve_local_domain_target(
    server: &ControlServer,
    target: &LocalDomainTarget,
) -> Option<(String, String, u16)> {
    let (status, body) = server
        .dispatch_json("GET", "/v1/sandboxes?limit=500", None, &[])
        .await;
    if status != 200 {
        return None;
    }
    let parsed: serde_json::Value = serde_json::from_slice(&body).ok()?;
    let items = parsed.get("sandboxes")?.as_array()?;
    select_domain_sandbox(items, target)
}

/// Parsed upstream HTTP/1.1 response `(status_code, headers, decoded_body)`.
#[cfg_attr(not(any(unix, test)), allow(dead_code))]
pub(crate) type ParsedHttpResponse = (u16, Vec<(String, String)>, Vec<u8>);

/// Parses an HTTP/1.1 response from an upstream guest container into
/// `(status_code, headers, decoded_body)`, decoding `Transfer-Encoding: chunked`
/// and stripping hop-by-hop headers.
#[cfg_attr(not(any(unix, test)), allow(dead_code))]
pub(crate) fn parse_upstream_http_response(raw: &[u8]) -> Result<ParsedHttpResponse, String> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "upstream returned incomplete HTTP response headers".to_owned())?;
    let head = std::str::from_utf8(&raw[..header_end])
        .map_err(|e| format!("invalid UTF-8 in upstream HTTP headers: {e}"))?;
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "missing HTTP status line from upstream".to_owned())?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("invalid HTTP status line from upstream: {status_line:?}"))?;

    let mut headers = Vec::new();
    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            let lower = key.to_ascii_lowercase();
            if lower == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
                continue;
            }
            if lower == "content-length" {
                content_length = val.parse::<usize>().ok();
                continue;
            }
            if matches!(
                lower.as_str(),
                "connection"
                    | "keep-alive"
                    | "proxy-authenticate"
                    | "proxy-authorization"
                    | "te"
                    | "trailer"
                    | "upgrade"
            ) {
                continue;
            }
            headers.push((key.to_owned(), val.to_owned()));
        }
    }

    let body_slice = &raw[header_end + 4..];
    let body = if is_chunked {
        decode_chunked_body(body_slice)?
    } else if let Some(len) = content_length {
        body_slice[..body_slice.len().min(len)].to_vec()
    } else {
        body_slice.to_vec()
    };
    Ok((status, headers, body))
}

#[cfg_attr(not(any(unix, test)), allow(dead_code))]
fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0_usize;
    while let Some(rel_crlf) = raw
        .get(pos..)
        .and_then(|s| s.windows(2).position(|w| w == b"\r\n"))
    {
        let line = std::str::from_utf8(&raw[pos..pos + rel_crlf])
            .map_err(|e| format!("invalid chunk size line: {e}"))?;
        let hex = line.trim().split(';').next().unwrap_or("0");
        let chunk_len = usize::from_str_radix(hex, 16)
            .map_err(|e| format!("invalid chunk length {hex:?}: {e}"))?;
        pos = pos.saturating_add(rel_crlf).saturating_add(2);
        if chunk_len == 0 {
            break;
        }
        let end = pos.saturating_add(chunk_len).min(raw.len());
        out.extend_from_slice(&raw[pos..end]);
        pos = end;
        if raw[pos..].starts_with(b"\r\n") {
            pos = pos.saturating_add(2);
        }
    }
    Ok(out)
}

/// Zero-config `*.mabox.localhost` HTTP/WebSocket reverse proxy mounted on
/// `mabox dev`'s existing listener (`http://<name>.mabox.localhost:<port>/`).
///
/// Transparently wakes `Paused`/`Dormant` sandboxes and proxies traffic over
/// `GUEST_INGRESS_VSOCK_PORT` (`1026`), requiring zero extra ports, zero
/// `/etc/hosts` edits, and zero `sudo`.
#[allow(clippy::too_many_lines)]
pub(crate) async fn intercept_local_domain_ingress(
    req: InterceptedRequest,
    server: Arc<ControlServer>,
    shards: Arc<Vec<NodeShard>>,
) -> InterceptDecision {
    let host_header = req
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map_or_default(|(_, v)| v.as_str());
    let Some(target) = parse_mabox_localhost_host(host_header) else {
        return InterceptDecision::PassThrough;
    };
    let Some((tenant, sandbox_id, guest_port)) =
        resolve_local_domain_target(&server, &target).await
    else {
        return InterceptDecision::Respond {
            status: 404,
            content_type: "application/json",
            body: serde_json::json!({
                "error": format!(
                    "no active or paused mabox sandbox matched local domain {}.mabox.localhost",
                    target.name
                )
            })
            .to_string()
            .into_bytes(),
        };
    };

    let req_target = format_request_target(&req.path, &req.query);
    let original_host = host_header.to_owned();
    let is_ws_upgrade = is_websocket_upgrade(&req.headers);

    #[cfg(unix)]
    if is_ws_upgrade {
        return handle_local_domain_ws_upgrade(
            &req,
            &req_target,
            &server,
            &shards,
            &tenant,
            &sandbox_id,
            guest_port,
        )
        .await;
    }

    #[cfg(not(unix))]
    let _ = is_ws_upgrade;

    let method = req.method;
    let headers = req.headers;
    InterceptDecision::ConsumeBodyWithHeaders {
        max_body_bytes: MAX_LOCAL_DOMAIN_BODY_BYTES,
        handler: Box::new(move |body| {
            Box::pin(async move {
                let _ = server
                    .wake_sandbox_typed(&tenant, &sandbox_id, 15_000)
                    .await;
                #[cfg(unix)]
                {
                    forward_local_domain_http_via_vsock(
                        &shards,
                        &sandbox_id,
                        &target.name,
                        guest_port,
                        &method,
                        &req_target,
                        &headers,
                        &original_host,
                        &body,
                    )
                    .await
                }
                #[cfg(not(unix))]
                {
                    let _ = (
                        shards,
                        method,
                        headers,
                        body,
                        req_target,
                        original_host,
                        guest_port,
                    );
                    (
                        501,
                        vec![("content-type".to_owned(), "application/json".to_owned())],
                        b"{\"error\":\"local domain vsock ingress requires Unix\"}".to_vec(),
                    )
                }
            })
        }),
    }
}

#[cfg(unix)]
// Live guest-vsock WebSocket upgrade I/O shell; pure upgrade header parsing is
// verified in `parse_ws_upgrade_response` and `is_websocket_upgrade`.
#[cfg_attr(mutants, mutants::skip)]
async fn handle_local_domain_ws_upgrade(
    req: &InterceptedRequest,
    req_target: &str,
    server: &Arc<ControlServer>,
    shards: &Arc<Vec<NodeShard>>,
    tenant: &str,
    sandbox_id: &str,
    guest_port: u16,
) -> InterceptDecision {
    let _ = server.wake_sandbox_typed(tenant, sandbox_id, 15_000).await;
    let Ok(sb_id) = SandboxId::new(sandbox_id.to_owned()) else {
        return InterceptDecision::Respond {
            status: 502,
            content_type: "application/json",
            body: b"{\"error\":\"invalid sandbox id\"}".to_vec(),
        };
    };
    let vsock_path = {
        let shard = &shards[worker_shard_index(sandbox_id, shards.len())];
        let mut guard = shard.lock().await;
        let _ = guard.agent_mut().runtime_mut().ensure_slot_resident(&sb_id);
        guard.agent().runtime().sandbox_vsock_path(&sb_id)
    };
    let Some(vsock_path) = vsock_path else {
        return InterceptDecision::Respond {
            status: 502,
            content_type: "application/json",
            body: b"{\"error\":\"sandbox vsock ingress unavailable\"}".to_vec(),
        };
    };
    let Ok(mut guest_stream) =
        crate::local_attach::connect_vsock_ingress_async(&vsock_path, guest_port).await
    else {
        return InterceptDecision::Respond {
            status: 502,
            content_type: "application/json",
            body: serde_json::json!({
                "error": format!("failed dialing {sandbox_id}:{guest_port} for WebSocket upgrade")
            })
            .to_string()
            .into_bytes(),
        };
    };
    let mut wire = format!("{} {} HTTP/1.1\r\n", req.method, req_target);
    for (k, v) in &req.headers {
        let _ = write!(wire, "{k}: {v}\r\n");
    }
    wire.push_str("\r\n");
    if guest_stream.write_all(wire.as_bytes()).await.is_err() {
        return InterceptDecision::Respond {
            status: 502,
            content_type: "application/json",
            body: b"{\"error\":\"failed sending WebSocket upgrade to guest\"}".to_vec(),
        };
    }
    let mut head_buf = Vec::with_capacity(1024);
    let mut byte = [0_u8; 1];
    while !head_buf.ends_with(b"\r\n\r\n") && head_buf.len() < MAX_WS_UPGRADE_HEAD_BYTES {
        if guest_stream.read_exact(&mut byte).await.is_err() {
            return InterceptDecision::Respond {
                status: 502,
                content_type: "application/json",
                body: b"{\"error\":\"upstream closed during WebSocket handshake\"}".to_vec(),
            };
        }
        head_buf.push(byte[0]);
    }
    let Some(resp_headers) = parse_ws_upgrade_response(&head_buf) else {
        return InterceptDecision::Respond {
            status: 502,
            content_type: "application/json",
            body: b"{\"error\":\"upstream rejected WebSocket upgrade\"}".to_vec(),
        };
    };
    InterceptDecision::Upgrade {
        response_headers: resp_headers,
        on_upgraded: Box::new(move |mut client_stream| {
            Box::pin(async move {
                let _ = tokio::io::copy_bidirectional(&mut client_stream, &mut guest_stream).await;
            })
        }),
    }
}

#[cfg(unix)]
// Live guest-vsock HTTP proxy retry I/O shell; pure wire encoding & HTTP/chunked
// response decoding are verified in `build_upstream_http_wire` and `parse_upstream_http_response`.
#[cfg_attr(mutants, mutants::skip)]
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn forward_local_domain_http_via_vsock(
    shards: &Arc<Vec<NodeShard>>,
    sandbox_id: &str,
    domain_name: &str,
    guest_port: u16,
    method: &str,
    req_target: &str,
    headers: &[(String, String)],
    original_host: &str,
    body: &[u8],
) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let Ok(sb_id) = SandboxId::new(sandbox_id.to_owned()) else {
        return (
            502,
            vec![("content-type".to_owned(), "application/json".to_owned())],
            b"{\"error\":\"invalid sandbox id\"}".to_vec(),
        );
    };
    let vsock_path = {
        let shard = &shards[worker_shard_index(sandbox_id, shards.len())];
        let mut guard = shard.lock().await;
        let _ = guard.agent_mut().runtime_mut().ensure_slot_resident(&sb_id);
        guard.agent().runtime().sandbox_vsock_path(&sb_id)
    };
    let Some(vsock_path) = vsock_path else {
        return (
            502,
            vec![("content-type".to_owned(), "application/json".to_owned())],
            serde_json::json!({
                "error": format!("sandbox {sandbox_id} has no vsock ingress path")
            })
            .to_string()
            .into_bytes(),
        );
    };

    let wire = build_upstream_http_wire(method, req_target, headers, original_host, body.len());

    let mut last_err: Option<(u16, String)> = None;
    for attempt in 0..VSOCK_INGRESS_RETRY_ATTEMPTS {
        let Ok(mut guest_stream) =
            crate::local_attach::connect_vsock_ingress_async(&vsock_path, guest_port).await
        else {
            last_err = Some((
                502,
                format!(
                    "failed connecting to {sandbox_id}:{guest_port} via {domain_name}.mabox.localhost"
                ),
            ));
            if attempt.saturating_add(1) < VSOCK_INGRESS_RETRY_ATTEMPTS {
                tokio::time::sleep(VSOCK_INGRESS_RETRY_BACKOFF).await;
            }
            continue;
        };

        if guest_stream.write_all(wire.as_bytes()).await.is_err()
            || (!body.is_empty() && guest_stream.write_all(body).await.is_err())
            || guest_stream.flush().await.is_err()
        {
            last_err = Some((502, "failed forwarding request to sandbox".to_owned()));
            if attempt.saturating_add(1) < VSOCK_INGRESS_RETRY_ATTEMPTS {
                tokio::time::sleep(VSOCK_INGRESS_RETRY_BACKOFF).await;
            }
            continue;
        }

        let mut raw_resp = Vec::new();
        match tokio::time::timeout(
            Duration::from_secs(30),
            guest_stream.read_to_end(&mut raw_resp),
        )
        .await
        {
            Ok(Ok(_)) if !raw_resp.is_empty() => {
                return match parse_upstream_http_response(&raw_resp) {
                    Ok(parsed) => parsed,
                    Err(err) => (
                        502,
                        vec![("content-type".to_owned(), "application/json".to_owned())],
                        serde_json::json!({ "error": err }).to_string().into_bytes(),
                    ),
                };
            }
            Ok(_) => {
                last_err = Some((
                    502,
                    format!(
                        "upstream {sandbox_id}:{guest_port} closed connection without response"
                    ),
                ));
                if attempt.saturating_add(1) < VSOCK_INGRESS_RETRY_ATTEMPTS {
                    tokio::time::sleep(VSOCK_INGRESS_RETRY_BACKOFF).await;
                }
            }
            Err(_) => {
                return (
                    504,
                    vec![("content-type".to_owned(), "application/json".to_owned())],
                    b"{\"error\":\"timed out waiting for sandbox HTTP response\"}".to_vec(),
                );
            }
        }
    }

    let (code, msg) = last_err.unwrap_or_else(|| {
        (
            502,
            format!(
                "failed connecting to {sandbox_id}:{guest_port} via {domain_name}.mabox.localhost"
            ),
        )
    });
    (
        code,
        vec![("content-type".to_owned(), "application/json".to_owned())],
        serde_json::json!({ "error": msg }).to_string().into_bytes(),
    )
}

/// Spawns the background reconciler loop for [`LocalIngressManager`].
pub(crate) fn spawn_local_ingress_reconciler(
    manager: Arc<LocalIngressManager>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_millis(350));
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    manager.reconcile_once().await;
                }
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }
        manager.shutdown_all().await;
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_publish_ports_handles_all_formats() {
        let specs = parse_publish_ports("5432:5432, 0.0.0.0:8080:80/tcp, 6379, 53:53/udp");
        assert_eq!(specs.len(), 3);
        assert_eq!(specs[0].host_port, 5432);
        assert_eq!(specs[0].guest_port, 5432);
        assert_eq!(specs[0].bind_ip, IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(specs[1].bind_ip, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        assert_eq!(specs[1].host_port, 8080);
        assert_eq!(specs[1].guest_port, 80);
        assert_eq!(specs[2].host_port, 6379);
        assert_eq!(specs[2].guest_port, 6379);
    }

    #[test]
    fn parse_mabox_localhost_host_handles_default_and_explicit_ports() {
        assert_eq!(
            parse_mabox_localhost_host("pg.mabox.localhost:8080"),
            Some(LocalDomainTarget {
                name: "pg".to_owned(),
                explicit_port: None,
            })
        );
        assert_eq!(
            parse_mabox_localhost_host("3000-web-app.mabox.localhost:8080"),
            Some(LocalDomainTarget {
                name: "web-app".to_owned(),
                explicit_port: Some(3000),
            })
        );
        assert_eq!(
            parse_mabox_localhost_host("API.MABOX.LOCALHOST"),
            Some(LocalDomainTarget {
                name: "api".to_owned(),
                explicit_port: None,
            })
        );
        assert_eq!(parse_mabox_localhost_host("127.0.0.1:8080"), None);
        assert_eq!(parse_mabox_localhost_host("localhost:8080"), None);
        assert_eq!(parse_mabox_localhost_host("a.b.mabox.localhost"), None);
        assert_eq!(parse_mabox_localhost_host(".mabox.localhost"), None);
    }

    #[test]
    fn parse_upstream_http_response_handles_content_length_chunked_and_headers() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: sid=123\r\nConnection: close\r\nContent-Length: 5\r\n\r\nhello";
        let (status, headers, body) = parse_upstream_http_response(raw).expect("parse plain");
        assert_eq!(status, 200);
        assert_eq!(body, b"hello");
        assert!(
            headers
                .iter()
                .any(|(k, v)| k == "Set-Cookie" && v == "sid=123")
        );
        assert!(
            !headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("connection"))
        );

        let chunked = b"HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\nX-Custom: yes\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let (st2, hdrs2, body2) = parse_upstream_http_response(chunked).expect("parse chunked");
        assert_eq!(st2, 201);
        assert_eq!(body2, b"hello world");
        assert!(hdrs2.iter().any(|(k, v)| k == "X-Custom" && v == "yes"));
        assert!(
            !hdrs2
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding"))
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn dev_ingress_pure_parsers_and_selectors_cover_all_edges() {
        // parse_publish_ports edges: empty entries, guest port 0 rejected, empty IP -> 0.0.0.0,
        // explicit IPv4, invalid IP -> localhost fallback, >3 segments ignored.
        let specs = parse_publish_ports(
            " , 8080:0, 127.0.0.1:8080:0, :9090:90, 127.0.0.2:7000:70, badip:6000:60, a:b:c:d",
        );
        assert_eq!(
            specs,
            vec![
                PublishedPortSpec {
                    bind_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    host_port: 9090,
                    guest_port: 90,
                },
                PublishedPortSpec {
                    bind_ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
                    host_port: 7000,
                    guest_port: 70,
                },
                PublishedPortSpec {
                    bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    host_port: 6000,
                    guest_port: 60,
                },
            ]
        );

        // extract_sandbox_publish_specs
        assert_eq!(extract_sandbox_publish_specs(None), Vec::new());
        let lbl_val = serde_json::json!({
            "mabox.publish_ports": "5432:5432",
            "mabox.service_host_port": "8081",
            "mabox.service_port": "80"
        });
        assert_eq!(extract_sandbox_publish_specs(lbl_val.as_object()).len(), 2);
        let lbl_zero = serde_json::json!({
            "mabox.service_host_port": "8081",
            "mabox.service_port": "0"
        });
        assert_eq!(
            extract_sandbox_publish_specs(lbl_zero.as_object()),
            Vec::new()
        );

        // parse_mabox_localhost_host edges: empty, 0-port prefix, trailing dot, non-digit prefix
        assert_eq!(parse_mabox_localhost_host("   "), None);
        assert_eq!(
            parse_mabox_localhost_host("0-web.mabox.localhost."),
            Some(LocalDomainTarget {
                name: "0-web".to_owned(),
                explicit_port: None,
            })
        );
        assert_eq!(
            parse_mabox_localhost_host("-web.mabox.localhost"),
            Some(LocalDomainTarget {
                name: "-web".to_owned(),
                explicit_port: None,
            })
        );
        assert_eq!(
            parse_mabox_localhost_host("8080-.mabox.localhost"),
            Some(LocalDomainTarget {
                name: "8080-".to_owned(),
                explicit_port: None,
            })
        );
        assert_eq!(
            parse_mabox_localhost_host("+80-web.mabox.localhost"),
            Some(LocalDomainTarget {
                name: "+80-web".to_owned(),
                explicit_port: None,
            })
        );
        assert_eq!(format_request_target("/v1", ""), "/v1");
        assert_eq!(format_request_target("/v1", "a=1"), "/v1?a=1");

        // select_domain_sandbox: skips Stopped/Failed, matches id/docker/compose/dns, port precedence
        let items = vec![
            serde_json::json!({
                "sandbox": "dead",
                "tenant": "acme",
                "observed": "Stopped",
                "policy": { "labels": { "mabox.docker.container_name": "/web" } }
            }),
            serde_json::json!({
                "sandbox": "crashed",
                "tenant": "acme",
                "observed": "Failed",
                "policy": { "labels": { "mabox.docker.container_name": "/web" } }
            }),
            serde_json::json!({
                "sandbox": "sb-docker",
                "tenant": "acme",
                "observed": "Running",
                "policy": { "labels": { "mabox.docker.container_name": "/web", "mabox.service_port": "3000" } }
            }),
            serde_json::json!({
                "sandbox": "sb-compose",
                "tenant": "acme",
                "observed": "Paused",
                "policy": { "labels": { "mabox.compose.service": "api", "mabox.service_port": "0", "mabox.publish_ports": "9000:8080" } }
            }),
            serde_json::json!({
                "sandbox": "sb-dns",
                "tenant": "acme",
                "observed": "Running",
                "policy": { "network": { "private_dns_name": "cache" } }
            }),
        ];
        assert_eq!(
            select_domain_sandbox(
                &items,
                &LocalDomainTarget {
                    name: "web".to_owned(),
                    explicit_port: None,
                }
            ),
            Some(("acme".to_owned(), "sb-docker".to_owned(), 3000))
        );
        assert_eq!(
            select_domain_sandbox(
                &items,
                &LocalDomainTarget {
                    name: "web".to_owned(),
                    explicit_port: Some(4000),
                }
            ),
            Some(("acme".to_owned(), "sb-docker".to_owned(), 4000))
        );
        assert_eq!(
            select_domain_sandbox(
                &items,
                &LocalDomainTarget {
                    name: "api".to_owned(),
                    explicit_port: None,
                }
            ),
            Some(("acme".to_owned(), "sb-compose".to_owned(), 8080))
        );
        assert_eq!(
            select_domain_sandbox(
                &items,
                &LocalDomainTarget {
                    name: "cache".to_owned(),
                    explicit_port: None,
                }
            ),
            Some(("acme".to_owned(), "sb-dns".to_owned(), 80))
        );
        assert_eq!(
            select_domain_sandbox(
                &items,
                &LocalDomainTarget {
                    name: "sb-dns".to_owned(),
                    explicit_port: None,
                }
            ),
            Some(("acme".to_owned(), "sb-dns".to_owned(), 80))
        );
        assert_eq!(
            select_domain_sandbox(
                &items,
                &LocalDomainTarget {
                    name: "missing".to_owned(),
                    explicit_port: None,
                }
            ),
            None
        );

        // is_websocket_upgrade, build_upstream_http_wire, parse_ws_upgrade_response
        assert!(is_websocket_upgrade(&[(
            "Upgrade".to_owned(),
            "WebSocket".to_owned()
        )]));
        assert!(!is_websocket_upgrade(&[(
            "Upgrade".to_owned(),
            "h2c".to_owned()
        )]));
        let wire = build_upstream_http_wire(
            "POST",
            "/v1?x=1",
            &[
                ("Host".to_owned(), "web.mabox.localhost".to_owned()),
                ("Connection".to_owned(), "keep-alive".to_owned()),
                ("Transfer-Encoding".to_owned(), "chunked".to_owned()),
                ("Content-Length".to_owned(), "99".to_owned()),
                ("X-Trace".to_owned(), "abc".to_owned()),
            ],
            "web.mabox.localhost:8080",
            5,
        );
        assert!(wire.starts_with("POST /v1?x=1 HTTP/1.1\r\n"));
        assert!(wire.contains("X-Trace: abc\r\n"));
        assert!(!wire.contains("keep-alive") && !wire.contains("chunked"));
        assert!(wire.contains("Content-Length: 5\r\nConnection: close\r\n\r\n"));

        let ws_hdrs = parse_ws_upgrade_response(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: abc\r\n\r\n",
        )
        .expect("101 upgrade");
        assert_eq!(ws_hdrs.len(), 2);
        assert_eq!(
            parse_ws_upgrade_response(b"HTTP/1.1 400 Bad Request\r\n\r\n"),
            None
        );

        // parse_upstream_http_response & decode_chunked_body edge cases
        let (_, hdrs_te, full_body) = parse_upstream_http_response(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\nabcdef",
        )
        .expect("non-chunked transfer-encoding");
        assert_eq!(full_body, b"abcdef");
        assert!(
            hdrs_te
                .iter()
                .any(|(k, v)| k == "Transfer-Encoding" && v == "gzip")
        );
        let (_, _, trunc_body) =
            parse_upstream_http_response(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabcdef")
                .expect("cl trunc");
        assert_eq!(trunc_body, b"abc");
        assert!(parse_upstream_http_response(b"HTTP/1.1 200 OK").is_err());
        assert!(parse_upstream_http_response(b"BAD\r\n\r\n").is_err());
        assert_eq!(
            decode_chunked_body(b"3;ext=1\r\nabc\r\n0\r\n\r\n").expect("chunk ext"),
            b"abc"
        );
        assert_eq!(decode_chunked_body(b"incomplete").expect("no crlf"), b"");
        assert!(decode_chunked_body(b"ZZ\r\nabc\r\n").is_err());
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn local_ingress_manager_and_domain_interceptor_lifecycle() {
        use mabox_node::{
            InMemoryRuntime, InMemoryRuntimeConfig, LoopbackNode, ManagedRuntime, NodeAgent,
        };

        let dir =
            std::env::temp_dir().join(format!("mabox-dev-ingress-mgr-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let server = Arc::new(ControlServer::open_local_lsm(&dir).expect("open lsm"));
        let runtime =
            ManagedRuntime::InMemory(Box::new(InMemoryRuntime::new(InMemoryRuntimeConfig {
                capacity_vcpus: 2,
                capacity_memory_mib: 512,
                fail_every: None,
            })));
        let shards: Arc<Vec<NodeShard>> = Arc::new(vec![Arc::new(AsyncMutex::new(
            LoopbackNode::new(NodeAgent::new(runtime)),
        ))]);
        let mgr = Arc::new(LocalIngressManager::new(
            Arc::clone(&server),
            Arc::clone(&shards),
        ));

        // Ephemeral bind + idempotent repeat returns exact same SocketAddr.
        let spec_ephem = PublishedPortSpec {
            bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            host_port: 0,
            guest_port: 8080,
        };
        let bound1 = mgr
            .bind_port("default", "sb-a", spec_ephem.clone())
            .await
            .expect("bind ephem");
        assert!(bound1.port() > 0);
        let bound1_again = mgr
            .bind_port("default", "sb-a", spec_ephem)
            .await
            .expect("idempotent bind");
        assert_eq!(bound1, bound1_again);

        // Find a free explicit port outside the OS ephemeral range (32768..60999)
        // seeded by PID bucket so concurrent test processes never collide on the
        // same starting port, bind it to sb-old (not in ControlServer => stopped),
        // then reclaim it repeatedly for sb-new without any abort/drop EADDRINUSE race.
        let pick_non_ephemeral_port = |start: u16| -> u16 {
            for offset in 0..500u16 {
                let port = 20_000 + ((start.saturating_sub(20_000) + offset) % 9_000);
                if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
                    return port;
                }
            }
            panic!("failed to find free non-ephemeral port near {start}");
        };
        let pid_port_base = 20_000 + u16::try_from((std::process::id() % 900) * 10).unwrap_or(0);
        let explicit_port = pick_non_ephemeral_port(pid_port_base);
        let spec_explicit = PublishedPortSpec {
            bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            host_port: explicit_port,
            guest_port: 80,
        };
        for round in 0..10u8 {
            let old_sb = format!("sb-old-{round}");
            let b_old = mgr
                .bind_port("default", &old_sb, spec_explicit.clone())
                .await
                .expect("bind old");
            assert_eq!(b_old.port(), explicit_port);
            let b_new = mgr
                .bind_port("default", "sb-new", spec_explicit.clone())
                .await
                .expect("reclaim explicit port");
            assert_eq!(b_new.port(), explicit_port);
        }

        // Verify bind_tcp_listener_with_reclaim_retry fails fast when retry=false and
        // succeeds after transient holder release when retry=true (Linux fork/CLOEXEC window).
        let holder_no_retry = TcpListener::bind("127.0.0.1:0").await.expect("hold1");
        let hold_addr1 = holder_no_retry.local_addr().expect("hold_addr1");
        let release1 = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(25)).await;
            drop(holder_no_retry);
        });
        assert!(
            bind_tcp_listener_with_reclaim_retry(hold_addr1, false)
                .await
                .is_err(),
            "retry=false must fail fast on AddrInUse"
        );
        let _ = release1.await;

        let holder_retry = TcpListener::bind("127.0.0.1:0").await.expect("hold2");
        let hold_addr2 = holder_retry.local_addr().expect("hold_addr2");
        let release2 = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(25)).await;
            drop(holder_retry);
        });
        let rebound = bind_tcp_listener_with_reclaim_retry(hold_addr2, true)
            .await
            .expect("retry=true must succeed after transient holder drops");
        drop(rebound);
        let _ = release2.await;

        // unbind_sandbox releases only sb-new, leaving sb-a bound until shutdown_all.
        mgr.unbind_sandbox("sb-new").await;
        assert_eq!(mgr.bindings.lock().await.len(), 1);
        bind_tcp_listener_with_reclaim_retry(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), explicit_port),
            true,
        )
        .await
        .expect("unbind_sandbox must release explicit_port");

        // Create a real sandbox in ControlServer with mabox.publish_ports and reconcile_once.
        let rec_port = pick_non_ephemeral_port(explicit_port.saturating_add(1));
        let (st_create, create_body) = server
            .dispatch_json(
                "POST",
                "/v1/command",
                None,
                &serde_json::json!({
                    "op": "create",
                    "tenant": "default",
                    "sandbox": "sb-web",
                    "idempotency_key": "k-web-1",
                    "now_unix_ms": 1_000,
                    "spec": {
                        "image_ref": "oci://example/alpine:3.20",
                        "vcpu_count": 1,
                        "memory_mib": 128,
                        "renewal_window_ms": 30_000
                    },
                    "policy": {
                        "labels": {
                            "mabox.publish_ports": format!("{rec_port}:80,0:8081"),
                            "mabox.compose.service": "web"
                        }
                    }
                })
                .to_string()
                .into_bytes(),
            )
            .await;
        assert_eq!(
            st_create,
            200,
            "create failed: {}",
            String::from_utf8_lossy(&create_body)
        );

        mgr.reconcile_once().await;
        {
            let guard = mgr.bindings.lock().await;
            assert_eq!(
                guard.len(),
                1,
                "reconcile_once must bind only explicit host ports and skip host_port=0"
            );
            assert!(
                guard
                    .keys()
                    .any(|k| k.sandbox_id == "sb-web" && k.guest_port == 80),
                "reconcile_once must bind sb-web"
            );
            assert!(
                !guard.keys().any(|k| k.sandbox_id == "sb-a"),
                "reconcile_once must unbind stale sb-a"
            );
        }

        // Live Running sandbox (`sb-web`) must NOT have its explicit host port stolen.
        assert!(
            mgr.bind_port(
                "default",
                "sb-thief",
                PublishedPortSpec {
                    bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    host_port: rec_port,
                    guest_port: 80,
                },
            )
            .await
            .is_err(),
            "live sandbox port must not be reclaimed"
        );

        // intercept_local_domain_ingress: PassThrough, 404, WS upgrade, and HTTP ConsumeBodyWithHeaders.
        let pass = intercept_local_domain_ingress(
            InterceptedRequest {
                method: "GET".to_owned(),
                path: "/healthz".to_owned(),
                query: String::new(),
                headers: vec![("host".to_owned(), "127.0.0.1:8080".to_owned())],
            },
            Arc::clone(&server),
            Arc::clone(&shards),
        )
        .await;
        assert!(matches!(pass, InterceptDecision::PassThrough));

        let not_found = intercept_local_domain_ingress(
            InterceptedRequest {
                method: "GET".to_owned(),
                path: "/".to_owned(),
                query: String::new(),
                headers: vec![("host".to_owned(), "missing.mabox.localhost:8080".to_owned())],
            },
            Arc::clone(&server),
            Arc::clone(&shards),
        )
        .await;
        assert!(matches!(
            not_found,
            InterceptDecision::Respond { status: 404, .. }
        ));

        let matched = intercept_local_domain_ingress(
            InterceptedRequest {
                method: "GET".to_owned(),
                path: "/hello".to_owned(),
                query: "a=1".to_owned(),
                headers: vec![("host".to_owned(), "web.mabox.localhost:8080".to_owned())],
            },
            Arc::clone(&server),
            Arc::clone(&shards),
        )
        .await;
        match matched {
            InterceptDecision::ConsumeBodyWithHeaders {
                max_body_bytes,
                handler,
            } => {
                assert_eq!(max_body_bytes, MAX_LOCAL_DOMAIN_BODY_BYTES);
                let (code, _, _) = handler(Vec::new()).await;
                assert!(code == 502 || code == 501, "unexpected code {code}");
            }
            _ => panic!("expected ConsumeBodyWithHeaders for matched sandbox"),
        }

        #[cfg(unix)]
        {
            let ws_matched = intercept_local_domain_ingress(
                InterceptedRequest {
                    method: "GET".to_owned(),
                    path: "/ws".to_owned(),
                    query: String::new(),
                    headers: vec![
                        ("host".to_owned(), "web.mabox.localhost:8080".to_owned()),
                        ("upgrade".to_owned(), "websocket".to_owned()),
                    ],
                },
                Arc::clone(&server),
                Arc::clone(&shards),
            )
            .await;
            assert!(matches!(
                ws_matched,
                InterceptDecision::Respond { status: 502, .. }
            ));
        }

        // spawn_local_ingress_reconciler shuts down cleanly on `true` and on sender drop.
        let (tx, rx) = watch::channel(false);
        let task = spawn_local_ingress_reconciler(Arc::clone(&mgr), rx);
        let _ = tx.send(false);
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!task.is_finished(), "false signal must not stop reconciler");
        let _ = tx.send(true);
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("reconciler timeout on true")
            .expect("reconciler exit");
        assert!(mgr.bindings.lock().await.is_empty());
        bind_tcp_listener_with_reclaim_retry(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), rec_port),
            true,
        )
        .await
        .expect("shutdown_all must release bound port before returning");

        let (tx2, rx2) = watch::channel(false);
        let task2 = spawn_local_ingress_reconciler(Arc::clone(&mgr), rx2);
        drop(tx2);
        tokio::time::timeout(Duration::from_secs(2), task2)
            .await
            .expect("reconciler timeout on drop")
            .expect("reconciler exit 2");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
