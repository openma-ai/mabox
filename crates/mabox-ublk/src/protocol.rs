//! Newline-delimited JSON v1 wire protocol shared with
//! `mabox_node::UnixLazyMemoryProvider` (`MABOX_LAZY_MEMORY_SOCKET`).

use std::path::PathBuf;

use mabox_storage::CheckpointManifest;
use serde::{Deserialize, Serialize};

/// Protocol version spoken with `mabox_node::UnixLazyMemoryProvider`.
pub const LAZY_MEMORY_PROTOCOL_VERSION: u64 = 1;

/// Maximum request payload bytes (16 MiB, matching `mabox-node`).
pub const MAX_REQUEST_BYTES: usize = 16 * 1024 * 1024;

/// Maximum response payload bytes (64 KiB, matching `mabox-node`).
pub const MAX_RESPONSE_BYTES: usize = 64 * 1024;

/// Incoming newline-delimited JSON request from a worker or operator tool.
#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
pub enum ProviderRequest {
    Acquire {
        version: u64,
        sandbox_id: String,
        checkpoint_id: String,
        manifest: Box<CheckpointManifest>,
    },
    Release {
        version: u64,
        lease_id: String,
    },
    Status {
        version: u64,
    },
    ListLeases {
        version: u64,
    },
}

impl ProviderRequest {
    /// Returns the protocol version carried in the request.
    #[must_use]
    pub const fn version(&self) -> u64 {
        match self {
            Self::Acquire { version, .. }
            | Self::Release { version, .. }
            | Self::Status { version }
            | Self::ListLeases { version } => *version,
        }
    }
}

/// Summary of one active sandbox graph lease returned by `list_leases`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LeaseSummary {
    pub lease_id: String,
    pub sandbox_id: String,
    pub checkpoint_id: String,
    pub graph_digest: String,
    pub backend_path: PathBuf,
    pub acquired_unix_ms: u64,
}

/// Summary of one active shared memory graph backend.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GraphSummary {
    pub graph_digest: String,
    pub backend_kind: String,
    pub backend_path: PathBuf,
    pub device_id: i32,
    pub logical_bytes: u64,
    pub refcount: usize,
    pub created_unix_ms: u64,
}

/// Snapshot of daemon health, active leases, and shared page-cache efficiency.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProviderStatusReport {
    pub backend_mode: String,
    pub ublk_supported: bool,
    pub active_graphs: usize,
    pub active_leases: usize,
    pub acquire_total: u64,
    pub acquire_reused_total: u64,
    pub release_total: u64,
    pub read_ops_total: u64,
    pub read_bytes_total: u64,
    pub zero_reads_total: u64,
    pub cache_hits_total: u64,
    pub cache_misses_total: u64,
    pub remote_misses_total: u64,
    pub total_logical_bytes_mapped: u64,
    pub deduplicated_graph_bytes: u64,
    pub graphs: Vec<GraphSummary>,
}

/// Response returned for `acquire`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AcquireResponse {
    pub version: u64,
    pub ok: bool,
    pub lease_id: String,
    pub backend_path: PathBuf,
    pub graph_digest: String,
    pub backend_kind: String,
    pub refcount: usize,
    pub reused: bool,
}

/// Response returned for `release`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReleaseResponse {
    pub version: u64,
    pub ok: bool,
    pub released: bool,
    pub remaining_refcount: usize,
}

/// Error response returned for any rejected or invalid request.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ErrorResponse {
    pub version: u64,
    pub ok: bool,
    pub error: String,
}

impl ErrorResponse {
    #[must_use]
    pub fn new(error: impl Into<String>) -> Self {
        Self {
            version: LAZY_MEMORY_PROTOCOL_VERSION,
            ok: false,
            error: error.into(),
        }
    }
}
