//! Zero-coordinator `ClusterRingDiscovery` for Layer-1 acyclic `mabox-wal`
//! clusters (Issue #121 / #148).
//!
//! Strictly avoids depending on `mabox-dcs` or `mabox-control` PostgreSQL:
//! discovers the 3 `NVMe` WAL peers via static config, DNS SRV/A lookup, or
//! an injected control-plane poll closure.

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::net::ToSocketAddrs;
use std::sync::Arc;

use openraft::BasicNode;
use serde::{Deserialize, Serialize};

use crate::raft_types::WalNodeId;

/// Peer descriptor for one node in a 3-node `mabox-wal` `NVMe` cluster.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct WalPeer {
    /// Stable numeric Raft node ID (`1`, `2`, `3`).
    pub node_id: WalNodeId,
    /// `host:port` TCP address serving `mabox-wal` RPCs.
    pub addr: String,
    /// Optional availability-zone / rack label for placement visibility.
    #[serde(default)]
    pub zone: Option<String>,
}

/// Type-erased polling discovery callback (e.g. injected by a control-plane adapter).
pub type PeerPollFn = Arc<dyn Fn() -> io::Result<Vec<WalPeer>> + Send + Sync>;

/// Acyclic peer discovery mechanism for `mabox-wal`.
#[derive(Clone)]
pub enum ClusterRingDiscovery {
    /// Explicit static peer list (default for 3-node bare-metal / hyperconverged / tests).
    StaticConfig(Vec<WalPeer>),
    /// Headless Kubernetes Service / DNS hostname resolving to `host:port` peer endpoints.
    Dns { host: String, port: u16 },
    /// Custom polling closure (e.g. reading cached node directory without cyclic DB coupling).
    Poll(PeerPollFn),
}

impl fmt::Debug for ClusterRingDiscovery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StaticConfig(peers) => f.debug_tuple("StaticConfig").field(peers).finish(),
            Self::Dns { host, port } => f
                .debug_struct("Dns")
                .field("host", host)
                .field("port", port)
                .finish(),
            Self::Poll(_) => f.write_str("Poll(<callback>)"),
        }
    }
}

impl ClusterRingDiscovery {
    /// Resolves the current ordered peer list.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if DNS resolution or the poll callback fails.
    pub fn discover(&self) -> io::Result<Vec<WalPeer>> {
        match self {
            Self::StaticConfig(peers) => Ok(peers.clone()),
            Self::Dns { host, port } => {
                let mut addrs: Vec<String> = (host.as_str(), *port)
                    .to_socket_addrs()?
                    .map(|sa| sa.to_string())
                    .collect();
                addrs.sort();
                addrs.dedup();
                Ok(addrs
                    .into_iter()
                    .enumerate()
                    .map(|(i, addr)| WalPeer {
                        node_id: (i as u64).saturating_add(1),
                        addr,
                        zone: None,
                    })
                    .collect())
            }
            Self::Poll(func) => func(),
        }
    }

    /// Converts discovered peers into an `openraft` initial membership map.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if discovery fails or returns zero peers.
    pub fn discover_membership(&self) -> io::Result<BTreeMap<WalNodeId, BasicNode>> {
        let peers = self.discover()?;
        if peers.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "ClusterRingDiscovery returned zero WAL peers",
            ));
        }
        let mut members = BTreeMap::new();
        for peer in peers {
            members.insert(peer.node_id, BasicNode::new(peer.addr));
        }
        Ok(members)
    }
}
