//! Local `mabox dev` TCP port-publishing & auto-wake ingress manager.
//!
//! Automatically binds host loopback TCP listeners for sandboxes carrying
//! `mabox.publish_ports` (e.g. `"5432:5432,127.0.0.1:8080:80"`) or explicitly
//! registered by `mabox compose` / the Docker Engine API shim. Every incoming
//! TCP connection transparently wakes `Paused`/`Dormant` sandboxes via
//! [`ControlServer::wake_sandbox_typed`] (resetting the autopause idle timer)
//! and splices traffic over `GUEST_INGRESS_VSOCK_PORT` (`1026`).

use std::collections::{HashMap, HashSet};
#[cfg(unix)]
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use mabox_control::http_server::{ControlServer, InterceptDecision, InterceptedRequest};
use mabox_core::SandboxId;
use mabox_node::NodeShard;
#[cfg(unix)]
use mabox_node::worker_shard_index;
#[cfg(unix)]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Mutex as AsyncMutex, watch};
use tokio::task::JoinHandle;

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
    task: JoinHandle<()>,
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
        if spec.host_port > 0 {
            let conflicting: Vec<(BindingKey, String)> = guard
                .iter()
                .filter(|(k, b)| {
                    k.sandbox_id != sandbox_id
                        && b.bound_addr.ip() == spec.bind_ip
                        && b.bound_addr.port() == spec.host_port
                })
                .map(|(k, _)| (k.clone(), k.sandbox_id.clone()))
                .collect();
            for (old_key, old_sb) in conflicting {
                let old_stopped = match self.control_server.get_sandbox_typed(tenant, &old_sb).await
                {
                    Ok(sb) => matches!(
                        sb.observed,
                        mabox_core::SandboxState::Stopped | mabox_core::SandboxState::Failed
                    ),
                    Err(_) => true,
                };
                if old_stopped && let Some(old_binding) = guard.remove(&old_key) {
                    old_binding.task.abort();
                    let _ = old_binding.task.await;
                }
            }
        }
        let bind_addr = SocketAddr::new(spec.bind_ip, spec.host_port);
        let listener = TcpListener::bind(bind_addr).await.map_err(|err| {
            format!(
                "failed to bind local ingress port {bind_addr} for sandbox {sandbox_id}:{}: {err}",
                spec.guest_port
            )
        })?;
        let bound_addr = listener
            .local_addr()
            .map_err(|err| format!("failed to read bound address: {err}"))?;

        let srv = Arc::clone(&self.control_server);
        let shards = Arc::clone(&self.shards);
        let tenant_owned = tenant.to_owned();
        let sb_owned = sandbox_id.to_owned();
        let guest_port = spec.guest_port;

        let task = tokio::spawn(async move {
            loop {
                let Ok((mut client, _peer)) = listener.accept().await else {
                    break;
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
                        let mut upstream = None;
                        for attempt in 0..12 {
                            match crate::local_attach::connect_vsock_ingress_async(
                                &vsock_path,
                                guest_port,
                            )
                            .await
                            {
                                Ok(stream) => {
                                    upstream = Some(stream);
                                    break;
                                }
                                Err(_) if attempt < 11 => {
                                    tokio::time::sleep(Duration::from_millis(150)).await;
                                }
                                Err(_) => break,
                            }
                        }
                        if let Some(mut guest_stream) = upstream {
                            let _ =
                                tokio::io::copy_bidirectional(&mut client, &mut guest_stream).await;
                        }
                    }
                    #[cfg(not(unix))]
                    {
                        let _ = (&mut client, shards, guest_port);
                    }
                });
            }
        });

        guard.insert(key, ActiveBinding { bound_addr, task });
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
            binding.task.abort();
            let _ = binding.task.await;
        }
    }

    /// Aborts all active port listeners on server shutdown and awaits socket drop.
    pub(crate) async fn shutdown_all(&self) {
        let removed: Vec<ActiveBinding> = {
            let mut guard = self.bindings.lock().await;
            guard.drain().map(|(_, binding)| binding).collect()
        };
        for binding in removed {
            binding.task.abort();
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
            for spec in specs {
                if spec.host_port > 0 {
                    let _ = self.bind_port(tenant, sandbox_id, spec).await;
                }
            }
        }

        // Unbind any listeners whose sandbox has terminated or been deleted.
        let stale: Vec<BindingKey> = {
            let guard = self.bindings.lock().await;
            guard
                .keys()
                .filter(|k| !desired_sandboxes.contains(&k.sandbox_id))
                .cloned()
                .collect()
        };
        if !stale.is_empty() {
            let mut guard = self.bindings.lock().await;
            for key in stale {
                if let Some(binding) = guard.remove(&key) {
                    binding.task.abort();
                }
            }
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
        && !prefix.is_empty()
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
    while pos < raw.len() {
        let Some(rel_crlf) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let line = std::str::from_utf8(&raw[pos..pos + rel_crlf])
            .map_err(|e| format!("invalid chunk size line: {e}"))?;
        let hex = line.trim().split(';').next().unwrap_or("0");
        let chunk_len = usize::from_str_radix(hex, 16)
            .map_err(|e| format!("invalid chunk length {hex:?}: {e}"))?;
        pos += rel_crlf + 2;
        if chunk_len == 0 {
            break;
        }
        let end = pos.saturating_add(chunk_len).min(raw.len());
        out.extend_from_slice(&raw[pos..end]);
        pos = end;
        if raw[pos..].starts_with(b"\r\n") {
            pos += 2;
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

    let req_target = if req.query.is_empty() {
        req.path.clone()
    } else {
        format!("{}?{}", req.path, req.query)
    };
    let original_host = host_header.to_owned();
    let is_ws_upgrade = req
        .headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("upgrade") && v.eq_ignore_ascii_case("websocket"));

    #[cfg(unix)]
    if is_ws_upgrade {
        let _ = server
            .wake_sandbox_typed(&tenant, &sandbox_id, 15_000)
            .await;
        let Ok(sb_id) = SandboxId::new(sandbox_id.clone()) else {
            return InterceptDecision::Respond {
                status: 502,
                content_type: "application/json",
                body: b"{\"error\":\"invalid sandbox id\"}".to_vec(),
            };
        };
        let vsock_path = {
            let shard = &shards[worker_shard_index(&sandbox_id, shards.len())];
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
        while !head_buf.ends_with(b"\r\n\r\n") && head_buf.len() < 16 * 1024 {
            if guest_stream.read_exact(&mut byte).await.is_err() {
                return InterceptDecision::Respond {
                    status: 502,
                    content_type: "application/json",
                    body: b"{\"error\":\"upstream closed during WebSocket handshake\"}".to_vec(),
                };
            }
            head_buf.push(byte[0]);
        }
        let head_str = String::from_utf8_lossy(&head_buf);
        let mut lines = head_str.split("\r\n");
        let status_ok = lines
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .is_some_and(|s| s == "101");
        if !status_ok {
            return InterceptDecision::Respond {
                status: 502,
                content_type: "application/json",
                body: b"{\"error\":\"upstream rejected WebSocket upgrade\"}".to_vec(),
            };
        }
        let mut resp_headers = Vec::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                resp_headers.push((k.trim().to_owned(), v.trim().to_owned()));
            }
        }
        return InterceptDecision::Upgrade {
            response_headers: resp_headers,
            on_upgraded: Box::new(move |mut client_stream| {
                Box::pin(async move {
                    let _ =
                        tokio::io::copy_bidirectional(&mut client_stream, &mut guest_stream).await;
                })
            }),
        };
    }

    #[cfg(not(unix))]
    let _ = is_ws_upgrade;

    let method = req.method;
    let headers = req.headers;
    InterceptDecision::ConsumeBodyWithHeaders {
        max_body_bytes: 32 * 1024 * 1024,
        handler: Box::new(move |body| {
            Box::pin(async move {
                let _ = server
                    .wake_sandbox_typed(&tenant, &sandbox_id, 15_000)
                    .await;
                #[cfg(unix)]
                {
                    let Ok(sb_id) = SandboxId::new(sandbox_id.clone()) else {
                        return (
                            502,
                            vec![("content-type".to_owned(), "application/json".to_owned())],
                            b"{\"error\":\"invalid sandbox id\"}".to_vec(),
                        );
                    };
                    let vsock_path = {
                        let shard = &shards[worker_shard_index(&sandbox_id, shards.len())];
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

                    let mut wire = format!("{method} {req_target} HTTP/1.1\r\n");
                    for (k, v) in &headers {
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
                        "X-Forwarded-Host: {original_host}\r\nX-Forwarded-Proto: http\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );

                    let mut last_err: Option<(u16, String)> = None;
                    for attempt in 0..12 {
                        let Ok(mut guest_stream) =
                            crate::local_attach::connect_vsock_ingress_async(
                                &vsock_path,
                                guest_port,
                            )
                            .await
                        else {
                            last_err = Some((
                                502,
                                format!(
                                    "failed connecting to {sandbox_id}:{guest_port} via {}.mabox.localhost",
                                    target.name
                                ),
                            ));
                            if attempt < 11 {
                                tokio::time::sleep(Duration::from_millis(150)).await;
                            }
                            continue;
                        };

                        if guest_stream.write_all(wire.as_bytes()).await.is_err()
                            || (!body.is_empty() && guest_stream.write_all(&body).await.is_err())
                            || guest_stream.flush().await.is_err()
                        {
                            last_err =
                                Some((502, "failed forwarding request to sandbox".to_owned()));
                            if attempt < 11 {
                                tokio::time::sleep(Duration::from_millis(150)).await;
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
                                        vec![(
                                            "content-type".to_owned(),
                                            "application/json".to_owned(),
                                        )],
                                        serde_json::json!({ "error": err })
                                            .to_string()
                                            .into_bytes(),
                                    ),
                                };
                            }
                            Ok(_) => {
                                // Empty EOF right after VM auto-wake: guest listener may still be
                                // settling after snapshot resume; retry briefly.
                                last_err = Some((
                                    502,
                                    format!(
                                        "upstream {sandbox_id}:{guest_port} closed connection without response"
                                    ),
                                ));
                                if attempt < 11 {
                                    tokio::time::sleep(Duration::from_millis(150)).await;
                                }
                            }
                            Err(_) => {
                                return (
                                    504,
                                    vec![(
                                        "content-type".to_owned(),
                                        "application/json".to_owned(),
                                    )],
                                    b"{\"error\":\"timed out waiting for sandbox HTTP response\"}"
                                        .to_vec(),
                                );
                            }
                        }
                    }

                    let (code, msg) = last_err.unwrap_or_else(|| {
                        (
                            502,
                            format!(
                                "failed connecting to {sandbox_id}:{guest_port} via {}.mabox.localhost",
                                target.name
                            ),
                        )
                    });
                    (
                        code,
                        vec![("content-type".to_owned(), "application/json".to_owned())],
                        serde_json::json!({ "error": msg }).to_string().into_bytes(),
                    )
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
}
