//! Local `mabox dev` TCP port-publishing & auto-wake ingress manager.
//!
//! Automatically binds host loopback TCP listeners for sandboxes carrying
//! `mabox.publish_ports` (e.g. `"5432:5432,127.0.0.1:8080:80"`) or explicitly
//! registered by `mabox compose` / the Docker Engine API shim. Every incoming
//! TCP connection transparently wakes `Paused`/`Dormant` sandboxes via
//! [`ControlServer::wake_sandbox_typed`] (resetting the autopause idle timer)
//! and splices traffic over `GUEST_INGRESS_VSOCK_PORT` (`1026`).

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use mabox_control::http_server::ControlServer;
use mabox_core::SandboxId;
use mabox_node::NodeShard;
#[cfg(unix)]
use mabox_node::worker_shard_index;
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
        {
            let guard = self.bindings.lock().await;
            if let Some(existing) = guard.get(&key) {
                return Ok(existing.bound_addr);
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

        let mut guard = self.bindings.lock().await;
        guard.insert(key, ActiveBinding { bound_addr, task });
        Ok(bound_addr)
    }

    /// Unbinds all TCP listeners belonging to `sandbox_id`.
    pub(crate) async fn unbind_sandbox(&self, sandbox_id: &str) {
        let mut guard = self.bindings.lock().await;
        let to_remove: Vec<BindingKey> = guard
            .keys()
            .filter(|k| k.sandbox_id == sandbox_id)
            .cloned()
            .collect();
        for key in to_remove {
            if let Some(binding) = guard.remove(&key) {
                binding.task.abort();
            }
        }
    }

    /// Aborts all active port listeners on server shutdown.
    pub(crate) async fn shutdown_all(&self) {
        let mut guard = self.bindings.lock().await;
        for (_, binding) in guard.drain() {
            binding.task.abort();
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
}
