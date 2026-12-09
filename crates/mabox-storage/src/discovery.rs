//! Layer-1 pluggable `ClusterRingDiscovery` for Tier-2 `CacheOnly` `NVMe` rings (Issue #148,
//! ADR-023).
//!
//! Decouples Tier-2 Rendezvous Hashing (HRW) ring membership from `mabox-control` PostgreSQL
//! and `mabox-dcs` so a standalone Tier-2 `NVMe` cluster can discover peers via:
//! - [`ControlPlanePollDiscovery`]: Default zero-config control-plane heartbeat/poll source.
//! - [`StaticClusterDiscovery`]: Static peer list for bare-metal, local dev, and standalone clusters.
//! - [`DnsClusterDiscovery`]: Kubernetes headless Service / SRV-free A/AAAA DNS discovery.

use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::{Arc, RwLock};

use crate::StorageError;
use crate::peer::{CacheNodeEndpoint, normalize_peer_url};

/// Pluggable Layer-1 membership discovery source for Tier-2 `CacheOnly` `NVMe` rings.
///
/// Implementations must be safe to poll periodically from background sync tasks and
/// return a deterministically ordered list of healthy same-AZ Tier-2 cache endpoints.
pub trait ClusterRingDiscovery: Send + Sync {
    /// Human-readable name of the discovery provider (for metrics/logs).
    fn discovery_name(&self) -> &'static str;

    /// Returns the currently discovered healthy Tier-2 `CacheOnly` nodes.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if the underlying discovery transport or DNS lookup fails.
    fn discover_cache_nodes(&self) -> Result<Vec<CacheNodeEndpoint>, StorageError>;
}

/// Normalizes, validates, deduplicates (by `node_id`), and sorts Tier-2 cache endpoints.
#[must_use]
pub fn normalize_cache_endpoints(nodes: &[CacheNodeEndpoint]) -> Vec<CacheNodeEndpoint> {
    let mut by_id: BTreeMap<String, CacheNodeEndpoint> = BTreeMap::new();
    for entry in nodes {
        let node_id = entry.node_id.trim();
        if node_id.is_empty() {
            continue;
        }
        let Some(peer_url) = normalize_peer_url(&entry.peer_url) else {
            continue;
        };
        by_id
            .entry(node_id.to_owned())
            .or_insert_with(|| CacheNodeEndpoint {
                node_id: node_id.to_owned(),
                peer_url,
            });
    }
    by_id.into_values().collect()
}

type PollFn = dyn Fn() -> Result<Vec<CacheNodeEndpoint>, StorageError> + Send + Sync;

/// Default zero-config discovery backed by control-plane polling or an in-process snapshot
/// updated by node heartbeats.
#[derive(Clone)]
pub struct ControlPlanePollDiscovery {
    poll: Arc<PollFn>,
}

impl fmt::Debug for ControlPlanePollDiscovery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControlPlanePollDiscovery")
            .finish_non_exhaustive()
    }
}

impl ControlPlanePollDiscovery {
    /// Creates a discovery source driven by an explicit poll callback (for example,
    /// calling `control_client.list_cache_nodes()`).
    #[must_use]
    pub fn from_poll_fn<F>(poll: F) -> Self
    where
        F: Fn() -> Result<Vec<CacheNodeEndpoint>, StorageError> + Send + Sync + 'static,
    {
        Self {
            poll: Arc::new(poll),
        }
    }

    /// Creates a discovery source backed by a shared snapshot updated on heartbeat responses.
    #[must_use]
    pub fn from_shared_snapshot(snapshot: Arc<RwLock<Vec<CacheNodeEndpoint>>>) -> Self {
        Self::from_poll_fn(move || {
            let guard = snapshot
                .read()
                .map_err(|_| StorageError::Backend("discovery snapshot lock poisoned".into()))?;
            Ok(guard.clone())
        })
    }
}

impl ClusterRingDiscovery for ControlPlanePollDiscovery {
    fn discovery_name(&self) -> &'static str {
        "control_plane_poll"
    }

    fn discover_cache_nodes(&self) -> Result<Vec<CacheNodeEndpoint>, StorageError> {
        let raw = (self.poll)()?;
        Ok(normalize_cache_endpoints(&raw))
    }
}

/// Static configuration discovery (`StaticConfig`) for standalone Tier-2 `NVMe` clusters with
/// zero `mabox-control` PostgreSQL and zero `mabox-dcs` dependency.
#[derive(Clone, Debug, Default)]
pub struct StaticClusterDiscovery {
    nodes: Vec<CacheNodeEndpoint>,
}

impl StaticClusterDiscovery {
    /// Builds a static ring from explicit [`CacheNodeEndpoint`] descriptors.
    #[must_use]
    pub fn new(nodes: &[CacheNodeEndpoint]) -> Self {
        Self {
            nodes: normalize_cache_endpoints(nodes),
        }
    }

    /// Builds a static ring from raw peer base URLs (`http://host:port` / `https://host:port`),
    /// deriving deterministic `node_id`s from each normalized endpoint.
    #[must_use]
    pub fn from_peer_urls<I, S>(urls: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut endpoints = Vec::new();
        for raw in urls {
            if let Some(peer_url) = normalize_peer_url(raw.as_ref()) {
                let host_port = peer_url
                    .strip_prefix("http://")
                    .or_else(|| peer_url.strip_prefix("https://"))
                    .unwrap_or(&peer_url);
                endpoints.push(CacheNodeEndpoint {
                    node_id: format!("static-{host_port}"),
                    peer_url,
                });
            }
        }
        Self::new(&endpoints)
    }

    /// Returns the normalized static node list.
    #[must_use]
    pub fn nodes(&self) -> &[CacheNodeEndpoint] {
        &self.nodes
    }
}

impl ClusterRingDiscovery for StaticClusterDiscovery {
    fn discovery_name(&self) -> &'static str {
        "static_config"
    }

    fn discover_cache_nodes(&self) -> Result<Vec<CacheNodeEndpoint>, StorageError> {
        Ok(self.nodes.clone())
    }
}

/// URL scheme used by [`DnsClusterDiscovery`] when constructing Tier-2 peer base URLs.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum PeerUrlScheme {
    #[default]
    Http,
    Https,
}

impl PeerUrlScheme {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }
}

type DnsResolveFn = dyn Fn(&str, u16) -> Result<Vec<SocketAddr>, StorageError> + Send + Sync;

/// Kubernetes headless Service / DNS A+AAAA discovery (`KubernetesDns`) for standalone or
/// cloud-native Tier-2 `NVMe` pools without requiring a control-plane database.
#[derive(Clone)]
pub struct DnsClusterDiscovery {
    service_host: String,
    port: u16,
    scheme: PeerUrlScheme,
    resolver: Arc<DnsResolveFn>,
}

impl fmt::Debug for DnsClusterDiscovery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DnsClusterDiscovery")
            .field("service_host", &self.service_host)
            .field("port", &self.port)
            .field("scheme", &self.scheme)
            .finish_non_exhaustive()
    }
}

impl DnsClusterDiscovery {
    /// Creates a DNS discovery provider using the OS resolver (`ToSocketAddrs`).
    #[must_use]
    pub fn new(service_host: impl Into<String>, port: u16, scheme: PeerUrlScheme) -> Self {
        Self::with_resolver(service_host, port, scheme, |host, port| {
            let addrs = (host, port).to_socket_addrs().map_err(|err| {
                StorageError::Io(std::io::Error::new(
                    err.kind(),
                    format!("DNS discovery failed for {host}:{port}: {err}"),
                ))
            })?;
            Ok(addrs.collect())
        })
    }

    /// Creates a DNS discovery provider with an injectable resolver (useful for custom
    /// resolvers and deterministic unit/chaos tests).
    #[must_use]
    pub fn with_resolver<F>(
        service_host: impl Into<String>,
        port: u16,
        scheme: PeerUrlScheme,
        resolver: F,
    ) -> Self
    where
        F: Fn(&str, u16) -> Result<Vec<SocketAddr>, StorageError> + Send + Sync + 'static,
    {
        Self {
            service_host: service_host.into().trim().to_owned(),
            port,
            scheme,
            resolver: Arc::new(resolver),
        }
    }

    fn endpoint_from_addr(&self, addr: SocketAddr) -> CacheNodeEndpoint {
        let host = match addr.ip() {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => format!("[{v6}]"),
        };
        let peer_url = format!("{}://{}:{}", self.scheme.as_str(), host, addr.port());
        CacheNodeEndpoint {
            node_id: format!("dns-{host}:{}", addr.port()),
            peer_url,
        }
    }
}

impl ClusterRingDiscovery for DnsClusterDiscovery {
    fn discovery_name(&self) -> &'static str {
        "kubernetes_dns"
    }

    fn discover_cache_nodes(&self) -> Result<Vec<CacheNodeEndpoint>, StorageError> {
        if self.service_host.is_empty() || self.port == 0 {
            return Err(StorageError::Backend(
                "DNS discovery requires non-empty host and port > 0".into(),
            ));
        }
        let addrs = (self.resolver)(&self.service_host, self.port)?;
        let endpoints: Vec<CacheNodeEndpoint> = addrs
            .into_iter()
            .map(|addr| self.endpoint_from_addr(addr))
            .collect();
        Ok(normalize_cache_endpoints(&endpoints))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PeerHintDirectory;

    #[test]
    fn static_discovery_normalizes_dedups_and_syncs_peer_ring() {
        let discovery = StaticClusterDiscovery::new(&[
            CacheNodeEndpoint {
                node_id: "t2-b".into(),
                peer_url: "http://10.0.0.2:9443/".into(),
            },
            CacheNodeEndpoint {
                node_id: "t2-a".into(),
                peer_url: "http://10.0.0.1:9443".into(),
            },
            CacheNodeEndpoint {
                node_id: "t2-a".into(),
                peer_url: "http://10.0.0.99:9443".into(),
            },
            CacheNodeEndpoint {
                node_id: "bad-url".into(),
                peer_url: "http://user:pass@10.0.0.3:9443".into(),
            },
        ]);
        let dir = PeerHintDirectory::default();
        let count = dir.sync_from_discovery(&discovery).unwrap();
        assert_eq!(count, 2);
        let nodes = dir.cache_nodes();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].node_id, "t2-a");
        assert_eq!(nodes[0].peer_url, "http://10.0.0.1:9443");
        assert_eq!(nodes[1].node_id, "t2-b");
        assert_eq!(nodes[1].peer_url, "http://10.0.0.2:9443");
    }

    #[test]
    fn dns_discovery_handles_ipv4_ipv6_and_preserves_ring_on_error() {
        let dns = DnsClusterDiscovery::with_resolver(
            "mabox-tier2.default.svc.cluster.local",
            9443,
            PeerUrlScheme::Http,
            |_host, port| {
                Ok(vec![
                    SocketAddr::from(([10, 0, 1, 12], port)),
                    SocketAddr::from(([10, 0, 1, 11], port)),
                    SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], port)),
                ])
            },
        );
        let dir = PeerHintDirectory::default();
        assert_eq!(dir.sync_from_discovery(&dns).unwrap(), 3);
        let nodes = dir.cache_nodes();
        assert_eq!(nodes.len(), 3);
        assert!(nodes.iter().any(|n| n.peer_url == "http://[::1]:9443"));
        assert!(nodes.iter().any(|n| n.peer_url == "http://10.0.1.11:9443"));

        // Failing discovery must fail closed without clearing the last known healthy ring.
        let failing = ControlPlanePollDiscovery::from_poll_fn(|| {
            Err(StorageError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "control plane unreachable",
            )))
        });
        assert!(dir.sync_from_discovery(&failing).is_err());
        assert_eq!(dir.cache_nodes().len(), 3);
    }

    #[test]
    fn control_plane_poll_shared_snapshot_updates_ring() {
        let snapshot = Arc::new(RwLock::new(vec![CacheNodeEndpoint {
            node_id: "t2-1".into(),
            peer_url: "https://10.2.0.1:9443".into(),
        }]));
        let discovery = ControlPlanePollDiscovery::from_shared_snapshot(Arc::clone(&snapshot));
        let dir = PeerHintDirectory::default();
        assert_eq!(dir.sync_from_discovery(&discovery).unwrap(), 1);
        snapshot.write().unwrap().push(CacheNodeEndpoint {
            node_id: "t2-2".into(),
            peer_url: "https://10.2.0.2:9443".into(),
        });
        assert_eq!(dir.sync_from_discovery(&discovery).unwrap(), 2);
    }
}
