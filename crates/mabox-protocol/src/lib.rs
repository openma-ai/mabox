//! Versioned, length-delimited messages exchanged with the guest agent.

pub mod acp;
pub mod attestation;
pub mod events;
pub mod exchange;
pub mod gang_job;
pub mod mesh;
pub mod parking;
pub mod peer;
pub mod postgres_ha;

pub use attestation::{
    ATTESTATION_ALGORITHM_ED25519, ATTESTATION_SCHEMA_VERSION, AttestationKeySet, AttestationKind,
    AttestationPublicKey, AttestationVerificationError, ExecutionAttestationPayload,
    SignedExecutionAttestation, canonical_json_value_bytes, decode_base64_standard,
    encode_base64_standard, normalize_egress_hosts, sanitize_egress_hostname,
};
pub use events::{
    MAX_LIFECYCLE_EVENT_LINE_BYTES, MemoryPressureLevel, NodeLifecycleEvent,
    NodeLifecycleEventEnvelope, decode_lifecycle_event_ndjson, encode_lifecycle_event_ndjson,
};

pub use exchange::{
    CommitBarrierRequest, CreateExchangeRequest, DEFAULT_EXCHANGE_POOL, ExchangeDurabilityMode,
    ExchangePackItem, ExchangePackPartition, ExchangePackRecord, ExchangePartitionRangeEntry,
    ExchangePartitionScheme, ExchangeRangeEntry, ExchangeRangeQuery, ExchangeRangesResponse,
    ExchangeRecord, SealPackRequest,
};
pub use gang_job::{
    BatchJobRecordWire, BatchJobSpecWire, DEFAULT_GANG_HEARTBEAT_GRACE_MS,
    DEFAULT_GANG_MASTER_PORT, DEFAULT_GANG_MIN_IDLE_FLIP_RATIO, DEFAULT_JOB_DRAIN_BUDGET_MS,
    DEFAULT_JOB_MAX_RETRIES, DEFAULT_JOB_PRIORITY, GangCheckpointManifestWire,
    GangCheckpointShardWire, GangMemberStateWire, GangMemberWire, GangSpecWire,
    GangTopologyModeWire, MAX_GANG_MANIFEST_BYTES, decode_gang_manifest_json,
    encode_gang_manifest_json, gang_manifest_filename, validate_batch_job_id,
};
pub use mesh::{
    ClonePrivateNetworkRequest, CreatePrivateNetworkRequest, NodePrivateNetworkSync,
    PRIVATE_MESH_DNS_SUFFIX, PrivateMeshProtocol, PrivateNetworkEndpoint,
    PrivateNetworkEndpointKind, PrivateNetworkEndpointState, PrivateNetworkL4Rule,
    PrivateNetworkPolicyMode, PrivateNetworkRecord, PrivateNetworkRuleAction,
};
pub use parking::{
    DEFAULT_IDLE_PARK_TIMEOUT_MS, DEFAULT_MAX_WAKE_BUFFER_BYTES, DEFAULT_RESUME_SESSION_HEADER,
    WsResumeSessionClaims,
};
pub use peer::{
    CacheNodeInfo, NodeRole, availability_zones_compatible_for_peer_cache,
    normalize_availability_zone,
};
pub use postgres_ha::{
    DEFAULT_COW_FORK_AUTOPAUSE_IDLE_MS, DEFAULT_DURABLE_PG_REPLICAS,
    DEFAULT_PATRONI_LOOP_WAIT_SECS, DEFAULT_PATRONI_TTL_SECS, DEFAULT_PROMOTION_MAX_REPLAY_POLLS,
    PgBaselineRef, PgCompactorSpec, PgCowForkSpec, PgDurableClusterSpec, PgPitrTarget,
    PgPromotionPlan, PgPromotionReceipt, PgWalArchiveConfig, validate_cas_sha256,
};

use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, Read, Write};

use serde::{Deserialize, Serialize};

/// The minimum guest-agent wire version supported for backward-compatible
/// restore of historical snapshots across releases (ADR-012).
pub const MIN_SUPPORTED_VERSION: u16 = 1;

/// The default wire version emitted by clients and agents when no higher
/// version has been negotiated yet.
pub const CURRENT_VERSION: u16 = 1;

/// The highest guest-agent wire version accepted during N / N+1 rolling
/// upgrades (ADR-012).
pub const MAX_SUPPORTED_VERSION: u16 = 2;

/// Inclusive `[min, max]` protocol version range used for N / N+1 handshake
/// negotiation across control, node, shim, and guest boundaries.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ProtocolRange {
    pub min: u16,
    pub max: u16,
}

impl ProtocolRange {
    /// Creates a new inclusive protocol range (`min <= max`).
    #[must_use]
    pub const fn new(min: u16, max: u16) -> Self {
        Self { min, max }
    }

    /// Returns whether `version` falls inside `[self.min, self.max]`.
    #[must_use]
    pub const fn contains(self, version: u16) -> bool {
        version >= self.min && version <= self.max
    }

    /// Negotiates the highest version supported by both `self` and `peer`.
    #[must_use]
    pub const fn negotiate(self, peer: Self) -> Option<u16> {
        let low = if self.min > peer.min {
            self.min
        } else {
            peer.min
        };
        let high = if self.max < peer.max {
            self.max
        } else {
            peer.max
        };
        if low <= high { Some(high) } else { None }
    }
}

/// Returns the inclusive guest-agent wire protocol range supported by this
/// binary (`[MIN_SUPPORTED_VERSION, MAX_SUPPORTED_VERSION]`).
#[must_use]
pub const fn supported_version_range() -> ProtocolRange {
    ProtocolRange::new(MIN_SUPPORTED_VERSION, MAX_SUPPORTED_VERSION)
}

/// Returns whether a received frame wire version is accepted by this binary.
#[must_use]
pub const fn is_supported_version(version: u16) -> bool {
    supported_version_range().contains(version)
}

/// Host-level Linux `zram` compressed-RAM swap pool telemetry reported by
/// worker heartbeats and exposed in `HostMemoryInfo` / Prometheus metrics.
///
/// `zram` compresses cold anonymous pages strictly per-page and per-cgroup
/// with zero cross-tenant page deduplication, preserving `INV-SEC1`
/// (`MultiTenantIsolation.tla`) unlike cross-tenant KSM (`MADV_MERGEABLE`).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct HostZramStatus {
    /// Number of active `/dev/zram*` swap devices observed in `/proc/swaps`.
    #[serde(default)]
    pub active_devices: u32,
    /// Active compression algorithm on the primary `zram` device (e.g. `"zstd"`, `"lz4"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comp_algorithm: Option<String>,
    /// Total configured `zram` swap capacity across active devices (bytes).
    #[serde(default)]
    pub total_disksize_bytes: u64,
    /// Uncompressed size of data currently stored in `zram` (`mm_stat` field 0, bytes).
    #[serde(default)]
    pub orig_data_bytes: u64,
    /// Compressed size of data currently stored in `zram` (`mm_stat` field 1, bytes).
    #[serde(default)]
    pub compr_data_bytes: u64,
    /// Total physical RAM consumed by the `zram` allocator including metadata
    /// (`mm_stat` field 2, bytes).
    #[serde(default)]
    pub mem_used_total_bytes: u64,
    /// Remaining uncompressed headroom available in the `zram` pool (bytes).
    #[serde(default)]
    pub headroom_bytes: u64,
    /// Compression ratio scaled by 1000 (e.g. `3000` == `3.000x`; `0` when no
    /// pages have been compressed yet).
    #[serde(default)]
    pub compression_ratio_milli: u32,
    /// Cumulative `zram` swap-in fault counter across active `zram` devices
    /// (sum of block `read_ios` or `/proc/vmstat` `pswpin` fallback).
    #[serde(default)]
    pub swap_faults_total: u64,
}

impl HostZramStatus {
    /// Conservative default compression ratio assumed when `zram` is active and
    /// empty (zero compressed pages yet) for estimating effective density headroom.
    pub const DEFAULT_EMPTY_COMPRESSION_RATIO: f64 = 2.5;

    /// Returns `true` when at least one active `/dev/zram*` swap device with
    /// non-zero capacity is configured.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.active_devices > 0 && self.total_disksize_bytes > 0
    }

    /// Computes exact integer milli-ratio (`orig * 1000 / compr`), returning
    /// `0` when no compressed data is present.
    #[must_use]
    pub fn compute_compression_ratio_milli(orig_data_bytes: u64, compr_data_bytes: u64) -> u32 {
        if orig_data_bytes == 0 || compr_data_bytes == 0 {
            return 0;
        }
        let scaled =
            u128::from(orig_data_bytes).saturating_mul(1000) / u128::from(compr_data_bytes);
        u32::try_from(scaled.min(u128::from(u32::MAX))).unwrap_or(u32::MAX)
    }

    /// Returns the observed compression ratio (`orig / compr`, `0.0` when idle/empty).
    #[must_use]
    pub fn compression_ratio(&self) -> f64 {
        if self.compression_ratio_milli > 0 {
            f64::from(self.compression_ratio_milli) / 1000.0
        } else if self.orig_data_bytes > 0 && self.compr_data_bytes > 0 {
            f64::from(Self::compute_compression_ratio_milli(
                self.orig_data_bytes,
                self.compr_data_bytes,
            )) / 1000.0
        } else {
            0.0
        }
    }

    /// Remaining uncompressed `zram` pool headroom in MiB.
    #[must_use]
    pub const fn headroom_mib(&self) -> u64 {
        self.headroom_bytes / (1024 * 1024)
    }

    /// Total configured `zram` disksize across active devices in MiB.
    #[must_use]
    pub const fn total_disksize_mib(&self) -> u64 {
        self.total_disksize_bytes / (1024 * 1024)
    }

    /// Computes effective uncompressed memory headroom (bytes) combining
    /// currently available physical RAM with bounded `zram` compressed swap
    /// expansion. Degrades identically to `available_ram_bytes` when `zram` is
    /// inactive.
    #[must_use]
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )]
    pub fn effective_headroom_bytes(&self, available_ram_bytes: u64) -> u64 {
        if !self.is_active() {
            return available_ram_bytes;
        }
        let ratio = if self.orig_data_bytes > 0 && self.mem_used_total_bytes > 0 {
            (self.orig_data_bytes as f64 / self.mem_used_total_bytes as f64).clamp(1.0, 8.0)
        } else {
            let observed = self.compression_ratio();
            if observed >= 1.0 {
                observed.clamp(1.0, 8.0)
            } else {
                Self::DEFAULT_EMPTY_COMPRESSION_RATIO
            }
        };
        if ratio <= 1.0 {
            return available_ram_bytes;
        }
        let max_logical_from_ram = (available_ram_bytes as f64 * ratio).floor() as u64;
        let usable_logical = self.headroom_bytes.min(max_logical_from_ram);
        let net_expansion = (usable_logical as f64 * (1.0 - (1.0 / ratio))).floor() as u64;
        available_ram_bytes.saturating_add(net_expansion)
    }

    /// Computes the effective density multiplier relative to physical RAM
    /// (`>= 1.0`; exactly `1.0` when `zram` is inactive).
    #[must_use]
    #[allow(clippy::cast_precision_loss)]
    pub fn effective_density_multiplier(
        &self,
        total_ram_bytes: u64,
        available_ram_bytes: u64,
    ) -> f64 {
        if total_ram_bytes == 0 || !self.is_active() {
            return 1.0;
        }
        let saved_now = self
            .orig_data_bytes
            .saturating_sub(self.mem_used_total_bytes);
        let future_expansion = self
            .effective_headroom_bytes(available_ram_bytes)
            .saturating_sub(available_ram_bytes);
        let effective_logical = total_ram_bytes
            .saturating_add(saved_now)
            .saturating_add(future_expansion);
        effective_logical as f64 / total_ram_bytes as f64
    }
}

/// Maximum encoded frame size accepted by either side of the channel.
///
/// Sized at 4 MiB so up to 512 KiB of raw binary bytes encoded as JSON integer
/// arrays (`FileData` / `WriteFile`) or multi-hundred-KiB binary `ArchiveChunk`
/// frames fit comfortably inside one frame.
pub const MAX_FRAME_BYTES: u32 = 4 * 1024 * 1024;

/// Leading wire-tag byte for compact binary [`Payload::ArchiveChunk`] frames.
///
/// Standard JSON frames always begin with `{` (`0x7B`), so tag `0x01` is
/// unambiguous and keeps decoding 100% backwards-compatible with legacy
/// JSON-encoded `ArchiveChunk` frames:
///
/// `[len: u32 BE][0x01][version: u16 BE][request_id: u64 BE][raw bytes...]`
pub const BINARY_ARCHIVE_CHUNK_TAG: u8 = 0x01;
const BINARY_ARCHIVE_CHUNK_HEADER_LEN: usize = 1 + 2 + 8;

/// Standard guest-agent Virtio-VSOCK control/exec/fs port.
pub const GUEST_AGENT_VSOCK_PORT: u32 = 1024;
/// Standard host egress proxy (`mabox-proxy`) Virtio-VSOCK port.
pub const HOST_PROXY_VSOCK_PORT: u32 = 1025;
/// Standard guest TCP ingress tunnel Virtio-VSOCK port (`mabox port-forward`).
pub const GUEST_INGRESS_VSOCK_PORT: u32 = 1026;
/// Standard interactive guest PTY Virtio-VSOCK port (`mabox shell`).
pub const GUEST_PTY_VSOCK_PORT: u32 = 1027;
/// Standard host-managed VFS `FUSE-over-vsock` bridge port (ADR-015 Phase 2).
pub const GUEST_VFS_VSOCK_PORT: u32 = 1028;
/// Standard 3-pipe stdio Virtio-VSOCK port (`mabox pipe` / `mabox wt pipe`) for JSON-RPC / ACP agents.
pub const GUEST_PIPE_VSOCK_PORT: u32 = 1029;
/// Standard host `PrivateMesh` East-West TCP/DNS relay Virtio-VSOCK port (zero-NIC / zero-sudo mesh).
pub const HOST_MESH_VSOCK_PORT: u32 = 1030;

/// Maximum payload size for a single `FUSE-over-vsock` multiplexed frame (`2 MiB`,
/// supporting `1 MiB` FUSE reads/writes plus headers).
pub const MAX_VFS_VSOCK_FRAME_BYTES: u32 = 2 * 1024 * 1024;
/// Maximum concurrent in-flight FUSE requests per `FUSE-over-vsock` bridge.
pub const VFS_VSOCK_MAX_IN_FLIGHT: usize = 64;
/// Hard disconnect timeout (seconds) after which the guest bridge aborts `/dev/fuse`
/// to prevent indefinite D-state hangs if the host disappears permanently.
pub const VFS_VSOCK_DISCONNECT_ABORT_SECS: u64 = 30;

/// Maximum payload size for a single interactive PTY stream frame (256 KiB).
pub const MAX_PTY_FRAME_BYTES: u32 = 256 * 1024;
/// Maximum payload size for a single 3-pipe stdio stream frame (1 MiB).
pub const MAX_PIPE_FRAME_BYTES: u32 = 1024 * 1024;

/// Handshake request sent on a new [`GUEST_PTY_VSOCK_PORT`] stream before
/// entering binary PTY framing.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PtyOpenRequest {
    pub program: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    pub cols: u16,
    pub rows: u16,
}

/// One framed message on an interactive [`GUEST_PTY_VSOCK_PORT`] PTY stream.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PtyFrame {
    /// Raw terminal bytes (stdin host->guest, stdout/stderr guest->host).
    Data(Vec<u8>),
    /// Terminal window resize notification (`cols`, `rows`).
    Resize { cols: u16, rows: u16 },
    /// End-of-input notification from the client.
    Eof,
    /// Process exit status sent by the guest once the PTY child terminates.
    Exit(i32),
    /// Fatal error message emitted by the guest before closing the stream.
    Error(String),
}

const PTY_TAG_DATA: u8 = 1;
const PTY_TAG_RESIZE: u8 = 2;
const PTY_TAG_EOF: u8 = 3;
const PTY_TAG_EXIT: u8 = 4;
const PTY_TAG_ERROR: u8 = 5;

/// Writes one length-prefixed [`PtyFrame`] (`[tag: u8][len: u32 BE][payload]`).
///
/// # Errors
///
/// Returns an I/O error if the payload exceeds [`MAX_PTY_FRAME_BYTES`] or the
/// underlying writer fails.
pub fn write_pty_frame<W: Write>(writer: &mut W, frame: &PtyFrame) -> io::Result<()> {
    let (tag, payload): (u8, Vec<u8>) = match frame {
        PtyFrame::Data(bytes) => (PTY_TAG_DATA, bytes.clone()),
        PtyFrame::Resize { cols, rows } => {
            let mut buf = Vec::with_capacity(4);
            buf.extend_from_slice(&cols.to_be_bytes());
            buf.extend_from_slice(&rows.to_be_bytes());
            (PTY_TAG_RESIZE, buf)
        }
        PtyFrame::Eof => (PTY_TAG_EOF, Vec::new()),
        PtyFrame::Exit(code) => (PTY_TAG_EXIT, code.to_be_bytes().to_vec()),
        PtyFrame::Error(msg) => (PTY_TAG_ERROR, msg.as_bytes().to_vec()),
    };
    let len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "PTY frame exceeds u32::MAX"))?;
    if len > MAX_PTY_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("PTY frame size {len} exceeds {MAX_PTY_FRAME_BYTES} bytes"),
        ));
    }
    let mut wire = Vec::with_capacity(5 + payload.len());
    wire.push(tag);
    wire.extend_from_slice(&len.to_be_bytes());
    wire.extend_from_slice(&payload);
    writer.write_all(&wire)?;
    writer.flush()
}

fn read_first_byte_opt<R: Read>(reader: &mut R) -> io::Result<Option<u8>> {
    let mut first = [0_u8; 1];
    loop {
        match reader.read(&mut first) {
            Ok(0) => return Ok(None),
            Ok(1) => return Ok(Some(first[0])),
            Ok(_) => unreachable!("single-byte buffer cannot return more than 1 byte"),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

/// Reads the next [`PtyFrame`], returning `Ok(None)` on clean EOF at a frame boundary.
///
/// # Errors
///
/// Returns an I/O error when the stream is truncated, malformed, or oversized.
pub fn read_pty_frame_opt<R: Read>(reader: &mut R) -> io::Result<Option<PtyFrame>> {
    let Some(first) = read_first_byte_opt(reader)? else {
        return Ok(None);
    };
    let mut header = [first, 0, 0, 0, 0];
    reader.read_exact(&mut header[1..])?;
    let tag = header[0];
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
    if len > MAX_PTY_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("PTY frame size {len} exceeds {MAX_PTY_FRAME_BYTES} bytes"),
        ));
    }
    let mut payload = vec![0_u8; len as usize];
    if !payload.is_empty() {
        reader.read_exact(&mut payload)?;
    }
    let frame = match tag {
        PTY_TAG_DATA => PtyFrame::Data(payload),
        PTY_TAG_RESIZE => {
            if payload.len() != 4 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid PTY resize payload length",
                ));
            }
            PtyFrame::Resize {
                cols: u16::from_be_bytes([payload[0], payload[1]]),
                rows: u16::from_be_bytes([payload[2], payload[3]]),
            }
        }
        PTY_TAG_EOF => PtyFrame::Eof,
        PTY_TAG_EXIT => {
            if payload.len() != 4 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid PTY exit payload length",
                ));
            }
            PtyFrame::Exit(i32::from_be_bytes([
                payload[0], payload[1], payload[2], payload[3],
            ]))
        }
        PTY_TAG_ERROR => PtyFrame::Error(String::from_utf8_lossy(&payload).into_owned()),
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown PTY frame tag {other}"),
            ));
        }
    };
    Ok(Some(frame))
}

/// Pure-binary multiplexed frame exchanged between the host `mabox-vfs` bridge
/// and `mabox-guest-agent` over [`GUEST_VFS_VSOCK_PORT`] (`1028`, ADR-015 §5.1).
///
/// Wire encoding: `[tag: u8][mount_id: u32 BE][len: u32 BE][payload: len bytes]`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VfsVsockFrame {
    /// Raw Linux FUSE kernel request read from guest `/dev/fuse` (guest -> host).
    FuseRequest { mount_id: u32, raw_fuse: Vec<u8> },
    /// Raw Linux FUSE kernel reply to write back to guest `/dev/fuse` (host -> guest).
    FuseResponse { mount_id: u32, raw_fuse: Vec<u8> },
    /// Requests the guest bridge to mount a new `/dev/fuse` target (host -> guest).
    MountAttach {
        mount_id: u32,
        mount_path: String,
        read_only: bool,
    },
    /// Guest acknowledgment for [`Self::MountAttach`] (guest -> host).
    MountAttachAck {
        mount_id: u32,
        ok: bool,
        error: Option<String>,
    },
    /// Requests the guest bridge to detach and unmount `mount_id` (host -> guest).
    MountDetach { mount_id: u32 },
    /// Guest acknowledgment for [`Self::MountDetach`] (guest -> host).
    MountDetachAck {
        mount_id: u32,
        ok: bool,
        error: Option<String>,
    },
    /// Sent by host before Firecracker Pause/Snapshot so the guest drains in-flight
    /// FUSE requests while keeping `/dev/fuse` file descriptors open (host -> guest).
    QuiesceReq { fence_token: u64 },
    /// Guest confirmation that in-flight requests are drained and mounts are quiescent.
    QuiesceAck {
        drained_in_flight: u32,
        active_mounts: Vec<u32>,
    },
    /// Sent by host immediately after Resume/Fork/Cross-Node Restore to rebind
    /// surviving guest `/dev/fuse` descriptors without dropping open FDs (host -> guest).
    PostRestoreHandshake {
        generation: u64,
        fence_token: u64,
        expected_mounts: Vec<u32>,
    },
    /// Guest confirmation listing surviving vs missing mount IDs after reconnect.
    PostRestoreAck {
        restored_mounts: Vec<u32>,
        missing_mounts: Vec<u32>,
    },
    /// Host -> Guest negotiation enabling the per-TrustDomain read-only
    /// `virtio-pmem` Chunk Slab zero-copy read path (Route B, `INV-S21`/`INV-SEC9`).
    PmemSlabEnable {
        slab_device: String,
        slot_size_bytes: u32,
        slot_count: u32,
        slab_epoch: u64,
    },
    /// Guest -> Host acknowledgment after opening & bounds-checking `slab_device`.
    PmemSlabEnableAck {
        ok: bool,
        mapped_bytes: u64,
        error: Option<String>,
    },
    /// Host -> Guest 32-byte zero-copy `FUSE_READ` reply pointing into the read-only
    /// `virtio-pmem` Chunk Slab instead of copying up to 256 KiB inline over vsock.
    FuseReadSlabResponse {
        mount_id: u32,
        fuse_unique: u64,
        slot_id: u32,
        slot_gen: u64,
        slab_epoch: u64,
        data_len: u32,
    },
    /// Guest -> Host 20-byte release returning a leased `pmem` slab slot after
    /// writing the zero-copy read bytes to guest `/dev/fuse`.
    PmemSlabRelease {
        slot_id: u32,
        slot_gen: u64,
        slab_epoch: u64,
    },
}

const VFS_TAG_FUSE_REQ: u8 = 1;
const VFS_TAG_FUSE_RESP: u8 = 2;
const VFS_TAG_MOUNT_ATTACH: u8 = 3;
const VFS_TAG_MOUNT_ATTACH_ACK: u8 = 4;
const VFS_TAG_MOUNT_DETACH: u8 = 5;
const VFS_TAG_MOUNT_DETACH_ACK: u8 = 6;
const VFS_TAG_QUIESCE_REQ: u8 = 7;
const VFS_TAG_QUIESCE_ACK: u8 = 8;
const VFS_TAG_POST_RESTORE_REQ: u8 = 9;
const VFS_TAG_POST_RESTORE_ACK: u8 = 10;
const VFS_TAG_PMEM_SLAB_ENABLE: u8 = 11;
const VFS_TAG_PMEM_SLAB_ENABLE_ACK: u8 = 12;
const VFS_TAG_FUSE_READ_SLAB_RESP: u8 = 13;
const VFS_TAG_PMEM_SLAB_RELEASE: u8 = 14;

#[derive(Serialize, Deserialize)]
struct VfsAttachWire {
    mount_path: String,
    read_only: bool,
}

#[derive(Serialize, Deserialize)]
struct VfsAckWire {
    ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct VfsQuiesceAckWire {
    drained_in_flight: u32,
    active_mounts: Vec<u32>,
}

#[derive(Serialize, Deserialize)]
struct VfsPostRestoreReqWire {
    generation: u64,
    fence_token: u64,
    expected_mounts: Vec<u32>,
}

#[derive(Serialize, Deserialize)]
struct VfsPostRestoreAckWire {
    restored_mounts: Vec<u32>,
    missing_mounts: Vec<u32>,
}

#[derive(Serialize, Deserialize)]
struct VfsPmemSlabEnableWire {
    slab_device: String,
    slot_size_bytes: u32,
    slot_count: u32,
    slab_epoch: u64,
}

#[derive(Serialize, Deserialize)]
struct VfsPmemSlabEnableAckWire {
    ok: bool,
    mapped_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

/// Writes one multiplexed [`VfsVsockFrame`] onto `writer` (`[tag:1][mount_id:4][len:4][payload]`).
///
/// # Errors
///
/// Returns [`io::Error`] if encoding exceeds [`MAX_VFS_VSOCK_FRAME_BYTES`] or writing fails.
#[allow(clippy::too_many_lines)]
pub fn write_vfs_vsock_frame<W: Write>(writer: &mut W, frame: &VfsVsockFrame) -> io::Result<()> {
    let (tag, mount_id, payload): (u8, u32, Vec<u8>) = match frame {
        VfsVsockFrame::FuseRequest { mount_id, raw_fuse } => {
            (VFS_TAG_FUSE_REQ, *mount_id, raw_fuse.clone())
        }
        VfsVsockFrame::FuseResponse { mount_id, raw_fuse } => {
            (VFS_TAG_FUSE_RESP, *mount_id, raw_fuse.clone())
        }
        VfsVsockFrame::MountAttach {
            mount_id,
            mount_path,
            read_only,
        } => {
            let bytes = serde_json::to_vec(&VfsAttachWire {
                mount_path: mount_path.clone(),
                read_only: *read_only,
            })
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            (VFS_TAG_MOUNT_ATTACH, *mount_id, bytes)
        }
        VfsVsockFrame::MountAttachAck {
            mount_id,
            ok,
            error,
        } => {
            let bytes = serde_json::to_vec(&VfsAckWire {
                ok: *ok,
                error: error.clone(),
            })
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            (VFS_TAG_MOUNT_ATTACH_ACK, *mount_id, bytes)
        }
        VfsVsockFrame::MountDetach { mount_id } => (VFS_TAG_MOUNT_DETACH, *mount_id, Vec::new()),
        VfsVsockFrame::MountDetachAck {
            mount_id,
            ok,
            error,
        } => {
            let bytes = serde_json::to_vec(&VfsAckWire {
                ok: *ok,
                error: error.clone(),
            })
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            (VFS_TAG_MOUNT_DETACH_ACK, *mount_id, bytes)
        }
        VfsVsockFrame::QuiesceReq { fence_token } => {
            (VFS_TAG_QUIESCE_REQ, 0, fence_token.to_be_bytes().to_vec())
        }
        VfsVsockFrame::QuiesceAck {
            drained_in_flight,
            active_mounts,
        } => {
            let bytes = serde_json::to_vec(&VfsQuiesceAckWire {
                drained_in_flight: *drained_in_flight,
                active_mounts: active_mounts.clone(),
            })
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            (VFS_TAG_QUIESCE_ACK, 0, bytes)
        }
        VfsVsockFrame::PostRestoreHandshake {
            generation,
            fence_token,
            expected_mounts,
        } => {
            let bytes = serde_json::to_vec(&VfsPostRestoreReqWire {
                generation: *generation,
                fence_token: *fence_token,
                expected_mounts: expected_mounts.clone(),
            })
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            (VFS_TAG_POST_RESTORE_REQ, 0, bytes)
        }
        VfsVsockFrame::PostRestoreAck {
            restored_mounts,
            missing_mounts,
        } => {
            let bytes = serde_json::to_vec(&VfsPostRestoreAckWire {
                restored_mounts: restored_mounts.clone(),
                missing_mounts: missing_mounts.clone(),
            })
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            (VFS_TAG_POST_RESTORE_ACK, 0, bytes)
        }
        VfsVsockFrame::PmemSlabEnable {
            slab_device,
            slot_size_bytes,
            slot_count,
            slab_epoch,
        } => {
            let bytes = serde_json::to_vec(&VfsPmemSlabEnableWire {
                slab_device: slab_device.clone(),
                slot_size_bytes: *slot_size_bytes,
                slot_count: *slot_count,
                slab_epoch: *slab_epoch,
            })
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            (VFS_TAG_PMEM_SLAB_ENABLE, 0, bytes)
        }
        VfsVsockFrame::PmemSlabEnableAck {
            ok,
            mapped_bytes,
            error,
        } => {
            let bytes = serde_json::to_vec(&VfsPmemSlabEnableAckWire {
                ok: *ok,
                mapped_bytes: *mapped_bytes,
                error: error.clone(),
            })
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            (VFS_TAG_PMEM_SLAB_ENABLE_ACK, 0, bytes)
        }
        VfsVsockFrame::FuseReadSlabResponse {
            mount_id,
            fuse_unique,
            slot_id,
            slot_gen,
            slab_epoch,
            data_len,
        } => {
            let mut bytes = Vec::with_capacity(32);
            bytes.extend_from_slice(&fuse_unique.to_be_bytes());
            bytes.extend_from_slice(&slot_id.to_be_bytes());
            bytes.extend_from_slice(&data_len.to_be_bytes());
            bytes.extend_from_slice(&slot_gen.to_be_bytes());
            bytes.extend_from_slice(&slab_epoch.to_be_bytes());
            (VFS_TAG_FUSE_READ_SLAB_RESP, *mount_id, bytes)
        }
        VfsVsockFrame::PmemSlabRelease {
            slot_id,
            slot_gen,
            slab_epoch,
        } => {
            let mut bytes = Vec::with_capacity(20);
            bytes.extend_from_slice(&slot_id.to_be_bytes());
            bytes.extend_from_slice(&slot_gen.to_be_bytes());
            bytes.extend_from_slice(&slab_epoch.to_be_bytes());
            (VFS_TAG_PMEM_SLAB_RELEASE, 0, bytes)
        }
    };

    let len = u32::try_from(payload.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "VFS vsock frame exceeds u32::MAX",
        )
    })?;
    if len > MAX_VFS_VSOCK_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("VFS vsock frame size {len} exceeds {MAX_VFS_VSOCK_FRAME_BYTES} bytes"),
        ));
    }
    let mut header = [0_u8; 9];
    header[0] = tag;
    header[1..5].copy_from_slice(&mount_id.to_be_bytes());
    header[5..9].copy_from_slice(&len.to_be_bytes());
    writer.write_all(&header)?;
    if !payload.is_empty() {
        writer.write_all(&payload)?;
    }
    writer.flush()
}

/// Reads the next multiplexed [`VfsVsockFrame`], returning `Ok(None)` on clean EOF.
///
/// # Errors
///
/// Returns [`io::Error`] if the stream is truncated, malformed, or exceeds [`MAX_VFS_VSOCK_FRAME_BYTES`].
#[allow(clippy::too_many_lines)]
pub fn read_vfs_vsock_frame_opt<R: Read>(reader: &mut R) -> io::Result<Option<VfsVsockFrame>> {
    let Some(first) = read_first_byte_opt(reader)? else {
        return Ok(None);
    };
    let mut header = [first, 0, 0, 0, 0, 0, 0, 0, 0];
    reader.read_exact(&mut header[1..])?;
    let tag = header[0];
    let mount_id = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
    let len = u32::from_be_bytes([header[5], header[6], header[7], header[8]]);
    if len > MAX_VFS_VSOCK_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("VFS vsock frame size {len} exceeds {MAX_VFS_VSOCK_FRAME_BYTES} bytes"),
        ));
    }
    let mut payload = vec![0_u8; len as usize];
    if !payload.is_empty() {
        reader.read_exact(&mut payload)?;
    }
    let frame = match tag {
        VFS_TAG_FUSE_REQ => VfsVsockFrame::FuseRequest {
            mount_id,
            raw_fuse: payload,
        },
        VFS_TAG_FUSE_RESP => VfsVsockFrame::FuseResponse {
            mount_id,
            raw_fuse: payload,
        },
        VFS_TAG_MOUNT_ATTACH => {
            let parsed: VfsAttachWire = serde_json::from_slice(&payload)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            VfsVsockFrame::MountAttach {
                mount_id,
                mount_path: parsed.mount_path,
                read_only: parsed.read_only,
            }
        }
        VFS_TAG_MOUNT_ATTACH_ACK => {
            let parsed: VfsAckWire = serde_json::from_slice(&payload)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            VfsVsockFrame::MountAttachAck {
                mount_id,
                ok: parsed.ok,
                error: parsed.error,
            }
        }
        VFS_TAG_MOUNT_DETACH => VfsVsockFrame::MountDetach { mount_id },
        VFS_TAG_MOUNT_DETACH_ACK => {
            let parsed: VfsAckWire = serde_json::from_slice(&payload)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            VfsVsockFrame::MountDetachAck {
                mount_id,
                ok: parsed.ok,
                error: parsed.error,
            }
        }
        VFS_TAG_QUIESCE_REQ => {
            if payload.len() != 8 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid QuiesceReq payload length",
                ));
            }
            let fence_token = u64::from_be_bytes(payload[..8].try_into().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid QuiesceReq bytes")
            })?);
            VfsVsockFrame::QuiesceReq { fence_token }
        }
        VFS_TAG_QUIESCE_ACK => {
            let parsed: VfsQuiesceAckWire = serde_json::from_slice(&payload)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            VfsVsockFrame::QuiesceAck {
                drained_in_flight: parsed.drained_in_flight,
                active_mounts: parsed.active_mounts,
            }
        }
        VFS_TAG_POST_RESTORE_REQ => {
            let parsed: VfsPostRestoreReqWire = serde_json::from_slice(&payload)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            VfsVsockFrame::PostRestoreHandshake {
                generation: parsed.generation,
                fence_token: parsed.fence_token,
                expected_mounts: parsed.expected_mounts,
            }
        }
        VFS_TAG_POST_RESTORE_ACK => {
            let parsed: VfsPostRestoreAckWire = serde_json::from_slice(&payload)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            VfsVsockFrame::PostRestoreAck {
                restored_mounts: parsed.restored_mounts,
                missing_mounts: parsed.missing_mounts,
            }
        }
        VFS_TAG_PMEM_SLAB_ENABLE => {
            let parsed: VfsPmemSlabEnableWire = serde_json::from_slice(&payload)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            VfsVsockFrame::PmemSlabEnable {
                slab_device: parsed.slab_device,
                slot_size_bytes: parsed.slot_size_bytes,
                slot_count: parsed.slot_count,
                slab_epoch: parsed.slab_epoch,
            }
        }
        VFS_TAG_PMEM_SLAB_ENABLE_ACK => {
            let parsed: VfsPmemSlabEnableAckWire = serde_json::from_slice(&payload)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            VfsVsockFrame::PmemSlabEnableAck {
                ok: parsed.ok,
                mapped_bytes: parsed.mapped_bytes,
                error: parsed.error,
            }
        }
        VFS_TAG_FUSE_READ_SLAB_RESP => {
            if payload.len() != 32 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid FuseReadSlabResponse payload length",
                ));
            }
            let fuse_unique = u64::from_be_bytes(payload[0..8].try_into().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid fuse_unique bytes")
            })?);
            let slot_id = u32::from_be_bytes(payload[8..12].try_into().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid slot_id bytes")
            })?);
            let data_len = u32::from_be_bytes(payload[12..16].try_into().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid data_len bytes")
            })?);
            let slot_gen = u64::from_be_bytes(payload[16..24].try_into().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid slot_gen bytes")
            })?);
            let slab_epoch = u64::from_be_bytes(payload[24..32].try_into().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid slab_epoch bytes")
            })?);
            VfsVsockFrame::FuseReadSlabResponse {
                mount_id,
                fuse_unique,
                slot_id,
                slot_gen,
                slab_epoch,
                data_len,
            }
        }
        VFS_TAG_PMEM_SLAB_RELEASE => {
            if payload.len() != 20 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid PmemSlabRelease payload length",
                ));
            }
            let slot_id = u32::from_be_bytes(payload[0..4].try_into().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid slot_id bytes")
            })?);
            let slot_gen = u64::from_be_bytes(payload[4..12].try_into().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid slot_gen bytes")
            })?);
            let slab_epoch = u64::from_be_bytes(payload[12..20].try_into().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid slab_epoch bytes")
            })?);
            VfsVsockFrame::PmemSlabRelease {
                slot_id,
                slot_gen,
                slab_epoch,
            }
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown VFS vsock frame tag {other}"),
            ));
        }
    };
    Ok(Some(frame))
}

/// Handshake request sent on a new [`GUEST_PIPE_VSOCK_PORT`] stream before
/// entering binary 3-pipe stdio framing.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PipeOpenRequest {
    pub program: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
}

/// One framed message on a [`GUEST_PIPE_VSOCK_PORT`] 3-pipe stdio stream.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PipeFrame {
    /// Raw stdin bytes (host -> guest).
    Stdin(Vec<u8>),
    /// Raw stdout bytes (guest -> host).
    Stdout(Vec<u8>),
    /// Raw stderr bytes (guest -> host).
    Stderr(Vec<u8>),
    /// End-of-stdin notification (host -> guest; closes child stdin without killing child).
    Eof,
    /// POSIX signal number to deliver to the guest child's process group (host -> guest).
    Signal(i32),
    /// Process exit status sent by the guest once the child terminates and pipes drain.
    Exit(i32),
    /// Fatal error emitted by the guest before closing the stream.
    Error(String),
}

const PIPE_TAG_STDIN: u8 = 1;
const PIPE_TAG_STDOUT: u8 = 2;
const PIPE_TAG_STDERR: u8 = 3;
const PIPE_TAG_EOF: u8 = 4;
const PIPE_TAG_SIGNAL: u8 = 5;
const PIPE_TAG_EXIT: u8 = 6;
const PIPE_TAG_ERROR: u8 = 7;

/// Writes one length-prefixed [`PipeFrame`] (`[tag: u8][len: u32 BE][payload]`).
///
/// # Errors
///
/// Returns an I/O error if the payload exceeds [`MAX_PIPE_FRAME_BYTES`] or writing fails.
pub fn write_pipe_frame<W: Write>(writer: &mut W, frame: &PipeFrame) -> io::Result<()> {
    let (tag, payload): (u8, Vec<u8>) = match frame {
        PipeFrame::Stdin(bytes) => (PIPE_TAG_STDIN, bytes.clone()),
        PipeFrame::Stdout(bytes) => (PIPE_TAG_STDOUT, bytes.clone()),
        PipeFrame::Stderr(bytes) => (PIPE_TAG_STDERR, bytes.clone()),
        PipeFrame::Eof => (PIPE_TAG_EOF, Vec::new()),
        PipeFrame::Signal(sig) => (PIPE_TAG_SIGNAL, sig.to_be_bytes().to_vec()),
        PipeFrame::Exit(code) => (PIPE_TAG_EXIT, code.to_be_bytes().to_vec()),
        PipeFrame::Error(msg) => (PIPE_TAG_ERROR, msg.as_bytes().to_vec()),
    };
    let len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "pipe frame exceeds u32::MAX"))?;
    if len > MAX_PIPE_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("pipe frame size {len} exceeds {MAX_PIPE_FRAME_BYTES} bytes"),
        ));
    }
    let mut wire = Vec::with_capacity(5 + payload.len());
    wire.push(tag);
    wire.extend_from_slice(&len.to_be_bytes());
    wire.extend_from_slice(&payload);
    writer.write_all(&wire)?;
    writer.flush()
}

/// Reads the next [`PipeFrame`], returning `Ok(None)` on clean EOF at a frame boundary.
///
/// # Errors
///
/// Returns an I/O error when the stream is truncated, malformed, or oversized.
pub fn read_pipe_frame_opt<R: Read>(reader: &mut R) -> io::Result<Option<PipeFrame>> {
    let Some(first) = read_first_byte_opt(reader)? else {
        return Ok(None);
    };
    let mut header = [first, 0, 0, 0, 0];
    reader.read_exact(&mut header[1..])?;
    let tag = header[0];
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
    if len > MAX_PIPE_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("pipe frame size {len} exceeds {MAX_PIPE_FRAME_BYTES} bytes"),
        ));
    }
    let mut payload = vec![0_u8; len as usize];
    if !payload.is_empty() {
        reader.read_exact(&mut payload)?;
    }
    let frame = match tag {
        PIPE_TAG_STDIN => PipeFrame::Stdin(payload),
        PIPE_TAG_STDOUT => PipeFrame::Stdout(payload),
        PIPE_TAG_STDERR => PipeFrame::Stderr(payload),
        PIPE_TAG_EOF => PipeFrame::Eof,
        PIPE_TAG_SIGNAL => {
            if payload.len() != 4 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid pipe signal payload length",
                ));
            }
            PipeFrame::Signal(i32::from_be_bytes([
                payload[0], payload[1], payload[2], payload[3],
            ]))
        }
        PIPE_TAG_EXIT => {
            if payload.len() != 4 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid pipe exit payload length",
                ));
            }
            PipeFrame::Exit(i32::from_be_bytes([
                payload[0], payload[1], payload[2], payload[3],
            ]))
        }
        PIPE_TAG_ERROR => PipeFrame::Error(String::from_utf8_lossy(&payload).into_owned()),
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown pipe frame tag {other}"),
            ));
        }
    };
    Ok(Some(frame))
}

/// One request or response exchanged over vsock.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Frame {
    pub version: u16,
    pub request_id: u64,
    pub payload: Payload,
}

impl Frame {
    /// Creates a frame using the current default wire version.
    #[must_use]
    pub fn new(request_id: u64, payload: Payload) -> Self {
        Self {
            version: CURRENT_VERSION,
            request_id,
            payload,
        }
    }

    /// Creates a frame tagged with an explicit negotiated wire version.
    #[must_use]
    pub fn with_version(version: u16, request_id: u64, payload: Payload) -> Self {
        Self {
            version,
            request_id,
            payload,
        }
    }
}

/// Directory entry metadata returned by [`Payload::DirEntries`].
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DirEntry {
    pub name: String,
    pub is_dir: bool,
    pub is_file: bool,
    pub size_bytes: u64,
    pub mode: u32,
}

/// Recursive walk entry returned by [`Payload::WalkEntries`].
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct WalkEntry {
    pub path: String,
    pub is_dir: bool,
    pub is_file: bool,
    pub size_bytes: u64,
    pub mode: u32,
}

/// Matched line returned by [`Payload::GrepMatches`].
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct GrepMatch {
    pub path: String,
    pub line_number: u64,
    pub line: String,
}

/// Supported POSIX signals deliverable to a running guest exec process group.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ExecSignal {
    /// `SIGINT` (2) — polite interrupt.
    #[serde(alias = "SIGINT", alias = "int", alias = "INT")]
    Interrupt,
    /// `SIGTERM` (15) — graceful termination (default).
    #[default]
    #[serde(alias = "SIGTERM", alias = "term", alias = "TERM")]
    Terminate,
    /// `SIGKILL` (9) — immediate uncatchable termination.
    #[serde(alias = "SIGKILL", alias = "kill", alias = "KILL")]
    Kill,
    /// `SIGHUP` (1) — hangup / reload.
    #[serde(alias = "SIGHUP", alias = "hup", alias = "HUP")]
    Hangup,
    /// `SIGQUIT` (3) — quit.
    #[serde(alias = "SIGQUIT", alias = "quit", alias = "QUIT")]
    Quit,
    /// `SIGUSR1` (10) — user-defined signal 1.
    #[serde(alias = "SIGUSR1", alias = "usr1", alias = "USR1")]
    Usr1,
    /// `SIGUSR2` (12) — user-defined signal 2.
    #[serde(alias = "SIGUSR2", alias = "usr2", alias = "USR2")]
    Usr2,
}

impl ExecSignal {
    /// Parses a POSIX signal name or numeric identifier (e.g. `"SIGTERM"`, `"TERM"`, `"15"`, `"kill"`).
    ///
    /// # Errors
    ///
    /// Returns a descriptive error for unknown or unsupported signals.
    pub fn parse_name(raw: &str) -> Result<Self, String> {
        let normalized = raw.trim().to_ascii_uppercase();
        let trimmed = normalized.strip_prefix("SIG").unwrap_or(&normalized);
        match trimmed {
            "INT" | "INTERRUPT" | "2" => Ok(Self::Interrupt),
            "TERM" | "TERMINATE" | "15" | "" => Ok(Self::Terminate),
            "KILL" | "9" => Ok(Self::Kill),
            "HUP" | "HANGUP" | "1" => Ok(Self::Hangup),
            "QUIT" | "3" => Ok(Self::Quit),
            "USR1" | "10" => Ok(Self::Usr1),
            "USR2" | "12" => Ok(Self::Usr2),
            other => Err(format!(
                "unsupported signal {other:?}; expected SIGINT, SIGTERM, SIGKILL, SIGHUP, SIGQUIT, SIGUSR1, or SIGUSR2"
            )),
        }
    }

    /// Canonical POSIX signal name (`SIGINT`, `SIGTERM`, `SIGKILL`, ...).
    #[must_use]
    pub const fn posix_name(self) -> &'static str {
        match self {
            Self::Interrupt => "SIGINT",
            Self::Terminate => "SIGTERM",
            Self::Kill => "SIGKILL",
            Self::Hangup => "SIGHUP",
            Self::Quit => "SIGQUIT",
            Self::Usr1 => "SIGUSR1",
            Self::Usr2 => "SIGUSR2",
        }
    }

    /// Standard POSIX signal number.
    #[must_use]
    pub const fn signal_number(self) -> i32 {
        match self {
            Self::Hangup => 1,
            Self::Interrupt => 2,
            Self::Quit => 3,
            Self::Kill => 9,
            Self::Usr1 => 10,
            Self::Usr2 => 12,
            Self::Terminate => 15,
        }
    }
}

impl fmt::Display for ExecSignal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.posix_name())
    }
}

/// Active running command tracked inside the guest agent.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ActiveExecProcess {
    pub request_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exec_id: Option<String>,
    pub pid: u32,
    pub program: String,
    pub started_unix_ms: u64,
}

/// Lifecycle state of the guest-supervised Serverless main service process
/// (ADR-014 §3.4).
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceProcessState {
    #[default]
    Idle,
    Running,
    Exited,
}

/// Health, exit, and bounded ring-log status reported for the guest-supervised
/// Serverless main service process (ADR-014 §3.4).
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct ServiceProcessStatus {
    pub state: ServiceProcessState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub oom_killed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exited_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recent_logs: Vec<u8>,
}

/// Guest-agent messages exchanged over vsock.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Payload {
    Exec {
        program: String,
        args: Vec<String>,
        cwd: Option<String>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        env: BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u64>,
        /// Optional external operation identifier so [`Payload::SignalExec`] can
        /// address a running process group by control-plane operation id.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exec_id: Option<String>,
    },
    /// Delivers a POSIX signal to an active guest `Exec` process group.
    SignalExec {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_request_id: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exec_id: Option<String>,
        signal: ExecSignal,
    },
    /// Response to [`Payload::SignalExec`].
    ExecSignaled {
        delivered: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pid: Option<u32>,
    },
    /// Lists active running `Exec` processes tracked by the guest agent.
    ListProcesses,
    /// Response to [`Payload::ListProcesses`].
    ProcessList {
        processes: Vec<ActiveExecProcess>,
    },
    /// Requests a streaming tar archive of a guest file or directory.
    ArchiveDownload {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_bytes: Option<u64>,
    },
    /// Begins a streaming tar archive upload extracted safely into `dest_dir`.
    ArchiveUploadStart {
        dest_dir: String,
        #[serde(default)]
        create_parents: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_bytes: Option<u64>,
        /// When `true`, applies full OCI Image Spec v1 layer semantics inside
        /// the guest (`.wh.<name>` entry whiteouts, `.wh..wh..opq` opaque
        /// directories, in-guest symlinks/hardlinks, permission/ownership
        /// preservation, while protecting `/sbin/mabox-init` and pseudo-FS
        /// mountpoints from deletion) (#97).
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        oci_layer: bool,
    },
    /// One raw chunk of a streaming tar archive (download or upload).
    ArchiveChunk {
        data: Vec<u8>,
    },
    /// Marks end of [`Payload::ArchiveChunk`] upload stream.
    ArchiveUploadEnd,
    /// Confirms completion of an archive upload or download transfer.
    ArchiveFinished {
        total_bytes: u64,
        entries: u64,
    },
    /// Requests a raw unframed binary file download (no tar, no per-chunk framing).
    /// After [`Payload::RawFileReady`] is written, exact `bytes` raw file bytes
    /// immediately follow on the stream.
    RawFileDownload {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_bytes: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        offset: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        length: Option<u64>,
    },
    /// Confirms that exact `bytes` raw file bytes immediately follow this frame.
    RawFileReady {
        bytes: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        total_bytes: Option<u64>,
    },
    /// Begins a raw unframed binary file upload (no tar, no per-chunk framing).
    /// Exact `bytes` raw payload bytes immediately follow this frame; the guest
    /// replies with [`Payload::FileWritten`] or [`Payload::Error`].
    RawFileUpload {
        path: String,
        bytes: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mode: Option<u32>,
        #[serde(default)]
        create_parents: bool,
    },
    /// Removes a file, symlink, or directory inside the sandbox.
    RemovePath {
        path: String,
        #[serde(default)]
        recursive: bool,
    },
    /// Response to [`Payload::RemovePath`].
    PathRemoved {
        removed: bool,
    },
    Status,
    Renew {
        requested_until_unix_ms: u64,
    },
    PreparePause,
    Accepted,
    ExecOutput {
        stream: OutputStream,
        data: Vec<u8>,
    },
    ExecFinished {
        exit_code: i32,
        #[serde(default)]
        oom_killed: bool,
    },
    StatusReport {
        state: String,
    },
    Renewed {
        effective_until_unix_ms: u64,
    },
    Error {
        code: String,
        message: String,
    },
    ReadFile {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_bytes: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        offset: Option<u64>,
    },
    FileData {
        data: Vec<u8>,
        truncated: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        total_size_bytes: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sha256: Option<String>,
    },
    WriteFile {
        path: String,
        data: Vec<u8>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mode: Option<u32>,
        #[serde(default)]
        create_parents: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_sha256: Option<String>,
    },
    FileWritten {
        bytes: u64,
    },
    StatPath {
        path: String,
    },
    PathStat {
        exists: bool,
        is_dir: bool,
        is_file: bool,
        size_bytes: u64,
        mode: u32,
    },
    ListDir {
        path: String,
    },
    DirEntries {
        entries: Vec<DirEntry>,
    },
    /// Bounded recursive walk / glob search over a sandbox directory tree.
    WalkGlob {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        glob: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_entries: Option<usize>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_depth: Option<usize>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_duration_ms: Option<u64>,
    },
    /// Response to [`Payload::WalkGlob`].
    WalkEntries {
        entries: Vec<WalkEntry>,
        truncated: bool,
    },
    /// Bounded text search (`grep`) over a sandbox file or directory tree.
    Grep {
        path: String,
        pattern: String,
        #[serde(default)]
        case_insensitive: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        glob: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_matches: Option<usize>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_output_bytes: Option<usize>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_file_bytes: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_depth: Option<usize>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_duration_ms: Option<u64>,
    },
    /// Response to [`Payload::Grep`].
    GrepMatches {
        matches: Vec<GrepMatch>,
        files_searched: u64,
        truncated: bool,
    },
    /// Starts a live bidirectional interactive command/shell session whose
    /// `stdin` is fed by subsequent [`Payload::InteractiveInput`] frames until
    /// [`Payload::InteractiveEof`] or transport closure.
    InteractiveStart {
        program: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<String>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        env: BTreeMap<String, String>,
    },
    /// Writes raw bytes to an active interactive session's `stdin`.
    InteractiveInput {
        data: Vec<u8>,
    },
    /// Closes `stdin` cleanly on an active interactive session.
    InteractiveEof,
    /// Resynchronizes guest `CLOCK_REALTIME` after snapshot restore or pause
    /// so TLS/JWT/OAuth timestamps remain accurate.
    SyncClock {
        unix_ms: u64,
    },
    /// Confirms that guest `CLOCK_REALTIME` was updated.
    ClockSynced,
    /// Initiates protocol version & capability negotiation with the guest agent (ADR-012).
    Hello {
        min_version: u16,
        max_version: u16,
        #[serde(default)]
        agent_version: String,
    },
    /// Negotiated response returned by the guest agent for [`Payload::Hello`].
    HelloAck {
        negotiated_version: u16,
        #[serde(default)]
        agent_version: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        capabilities: Vec<String>,
    },
    /// Advisory notification emitted before a planned release drain checkpoints
    /// or migrates the microVM, giving guest workloads a grace window to flush state.
    DrainWarning {
        reason: String,
        grace_ms: u64,
    },
    /// Launches or supervises the primary Serverless service process inside the
    /// guest (ADR-014 §3.4). When `program` is empty, resolves `entrypoint` +
    /// `cmd` from `/etc/mabox/image-config.json`.
    StartServiceProcess {
        #[serde(default)]
        program: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        args: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<String>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        env: BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        port: Option<u16>,
    },
    /// Confirms the managed Serverless service process started with `pid`.
    ServiceProcessStarted {
        pid: u32,
    },
    /// Queries status and optional recent ring-buffer stdout/stderr bytes of
    /// the supervised service process.
    GetServiceProcessStatus {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tail_log_bytes: Option<usize>,
    },
    /// Response to [`Payload::GetServiceProcessStatus`].
    ServiceProcessStatusReport(ServiceProcessStatus),
    /// Gracefully stops the supervised service process (`signal` + `grace_ms`
    /// before `SIGKILL`).
    StopServiceProcess {
        #[serde(default)]
        signal: ExecSignal,
        #[serde(default)]
        grace_ms: u64,
    },
    /// Reports exit status of the supervised service process.
    ServiceProcessExited {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_code: Option<i32>,
        #[serde(default)]
        oom_killed: bool,
    },
    /// Post-restore isolation handshake sent after cloning a replica from a
    /// shared Golden Snapshot (ADR-014 §3.4): injects instance identity env,
    /// syncs wall clock, mixes fresh host entropy, and optionally runs a
    /// `post_restore_cmd` hook before admitting traffic.
    PostRestoreHandshake {
        replica_id: String,
        revision_id: String,
        instance_epoch: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        clock_unix_ms: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        entropy_seed_hex: Option<String>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        env: BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        post_restore_cmd: Option<Vec<String>>,
    },
    /// Confirms completion of [`Payload::PostRestoreHandshake`].
    PostRestoreAck {
        clock_synced: bool,
        entropy_mixed: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hook_exit_code: Option<i32>,
        replica_id: String,
    },
    /// Flushes a `dormant_upper/` OCI-whiteout `tar` delta into `target_root`
    /// (default `"/"`) inside the live guest kernel upon waking from `Dormant`
    /// (ADR-014 §4.2).
    ApplyDormantUpperTar {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_root: Option<String>,
        tar_bytes: Vec<u8>,
    },
    /// Confirms completion of [`Payload::ApplyDormantUpperTar`].
    DormantUpperApplied {
        files_written: u64,
        dirs_created: u64,
        entries_deleted: u64,
    },
    /// Configures per-sandbox default execution environment (`template_env`,
    /// harness `PATH`, egress `proxy_env`, secret placeholders) and default
    /// working directory inside the guest agent so direct data-plane streams
    /// (`/exec`, `/pty`, `/stdio`, and raw `vsock` clients) inherit the same
    /// sandbox defaults as control-plane execution calls.
    ConfigureDefaults {
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        env: BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<String>,
    },
}

/// Identifies the stream for an execution output message.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputStream {
    Stdout,
    Stderr,
}

/// Writes one raw binary [`Payload::ArchiveChunk`] frame directly from a
/// caller-owned byte slice without allocating or copying into a `Vec<u8>`.
///
/// Wire format: `[len: u32 BE][0x01][version: u16 BE][request_id: u64 BE][raw bytes]`.
///
/// # Errors
///
/// Returns an I/O error when the chunk exceeds [`MAX_FRAME_BYTES`] or the
/// writer rejects the bytes.
pub fn write_binary_archive_chunk<W: Write>(
    writer: &mut W,
    version: u16,
    request_id: u64,
    data: &[u8],
) -> io::Result<()> {
    let payload_len = BINARY_ARCHIVE_CHUNK_HEADER_LEN
        .checked_add(data.len())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "frame exceeds u32 length limit",
            )
        })?;
    let length = u32::try_from(payload_len).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "frame exceeds u32 length limit",
        )
    })?;
    if length > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "frame exceeds configured maximum",
        ));
    }
    let mut header = [0_u8; 4 + BINARY_ARCHIVE_CHUNK_HEADER_LEN];
    header[..4].copy_from_slice(&length.to_be_bytes());
    header[4] = BINARY_ARCHIVE_CHUNK_TAG;
    header[5..7].copy_from_slice(&version.to_be_bytes());
    header[7..15].copy_from_slice(&request_id.to_be_bytes());
    writer.write_all(&header)?;
    writer.write_all(data)
}

/// Writes one frame with a four-byte big-endian length prefix.
///
/// [`Payload::ArchiveChunk`] uses the compact raw binary wire format
/// (`[len: u32 BE][0x01][version: u16 BE][request_id: u64 BE][raw bytes]`) to
/// avoid ~3.6x JSON integer-array expansion and CPU overhead on large archive
/// transfers; all other payloads serialize as JSON.
///
/// # Errors
///
/// Returns an I/O error when the frame cannot be serialized, exceeds the
/// configured maximum, or the writer rejects the bytes.
pub fn write_frame<W: Write>(writer: &mut W, frame: &Frame) -> io::Result<()> {
    if let Payload::ArchiveChunk { data } = &frame.payload {
        return write_binary_archive_chunk(writer, frame.version, frame.request_id, data);
    }

    let mut buffer = Vec::with_capacity(256);
    buffer.extend_from_slice(&[0_u8; 4]);
    serde_json::to_writer(&mut buffer, frame).map_err(invalid_data)?;
    let payload_len = buffer.len() - 4;
    let length = u32::try_from(payload_len).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "frame exceeds u32 length limit",
        )
    })?;
    if length > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "frame exceeds configured maximum",
        ));
    }
    buffer[..4].copy_from_slice(&length.to_be_bytes());
    writer.write_all(&buffer)
}

/// Reads one frame and validates its size and wire version, returning
/// `Ok(None)` when the peer closes the stream cleanly before the next frame
/// header.
///
/// Accepts both compact binary [`BINARY_ARCHIVE_CHUNK_TAG`] frames and legacy
/// JSON-encoded frames.
///
/// # Errors
///
/// Returns an I/O error when the input is truncated mid-frame, malformed, too
/// large, or uses an unsupported wire version.
pub fn read_frame_opt<R: Read>(reader: &mut R) -> io::Result<Option<Frame>> {
    let Some(first) = read_first_byte_opt(reader)? else {
        return Ok(None);
    };
    let mut length_bytes = [first, 0, 0, 0];
    reader.read_exact(&mut length_bytes[1..])?;
    let length = u32::from_be_bytes(length_bytes);
    if length > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame exceeds configured maximum",
        ));
    }

    let mut encoded = vec![0; length as usize];
    reader.read_exact(&mut encoded)?;
    let frame = if encoded.first() == Some(&BINARY_ARCHIVE_CHUNK_TAG) {
        if encoded.len() < BINARY_ARCHIVE_CHUNK_HEADER_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated binary archive chunk header",
            ));
        }
        let version = u16::from_be_bytes([encoded[1], encoded[2]]);
        let request_id = u64::from_be_bytes([
            encoded[3],
            encoded[4],
            encoded[5],
            encoded[6],
            encoded[7],
            encoded[8],
            encoded[9],
            encoded[10],
        ]);
        let data_len = encoded.len() - BINARY_ARCHIVE_CHUNK_HEADER_LEN;
        encoded.copy_within(BINARY_ARCHIVE_CHUNK_HEADER_LEN.., 0);
        encoded.truncate(data_len);
        Frame {
            version,
            request_id,
            payload: Payload::ArchiveChunk { data: encoded },
        }
    } else {
        serde_json::from_slice(&encoded).map_err(invalid_data)?
    };
    if !is_supported_version(frame.version) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "unsupported guest-agent protocol version {} (supported: {}..={})",
                frame.version, MIN_SUPPORTED_VERSION, MAX_SUPPORTED_VERSION
            ),
        ));
    }
    Ok(Some(frame))
}

/// Reads one frame and validates its size and wire version.
///
/// # Errors
///
/// Returns an I/O error when the input is truncated, malformed, too large, or
/// uses an unsupported wire version.
pub fn read_frame<R: Read>(reader: &mut R) -> io::Result<Frame> {
    read_frame_opt(reader)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "unexpected EOF while reading frame header",
        )
    })
}

fn invalid_data(error: impl std::error::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

/// Tier-2 storage durability mode (`ADR-023` + Issue #231).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DurabilityMode {
    /// Durable immutable write-back (`R=1` or chained `R=2/3`, WAL + SHA-256 + OSS archival).
    #[default]
    WriteBack,
    /// Ephemeral bounded LRU cache (`R=1`, zero WAL fsync, skip LAN hot-path SHA-256,
    /// default no OSS archival, `Pin` + `EvictByTag`, optional non-blocking cold spillover).
    VolatileCache,
}

/// Explicit priority class for `BulkMemory` peer transfers (Issue #231).
///
/// Strictly decoupled from physical transport selection (`BulkTransportPreference`).
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum BulkPriorityClass {
    /// Latency-critical PD KV handoff or real-time memory RPC.
    Realtime = 0,
    /// Sandbox live Fork, GPU snapshot hydrate, or RL prefetch.
    #[default]
    Interactive = 1,
    /// Checkpoint write-back, Tier-3 cold spillover, or compaction traffic.
    Background = 2,
}

impl BulkPriorityClass {
    /// Encodes this priority class as a single wire byte for `BulkMemory` framing.
    #[must_use]
    pub const fn wire_byte(self) -> u8 {
        match self {
            Self::Realtime => 0,
            Self::Interactive => 1,
            Self::Background => 2,
        }
    }

    /// Decodes a wire byte into a [`BulkPriorityClass`], failing closed on unknown values.
    #[must_use]
    pub const fn from_wire_byte(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Realtime),
            1 => Some(Self::Interactive),
            2 => Some(Self::Background),
            _ => None,
        }
    }

    /// Optional IP DSCP codepoint recommendation (`EF`, `AF41`, `CS1`).
    #[must_use]
    pub const fn recommended_dscp(self) -> u8 {
        match self {
            Self::Realtime => 46,
            Self::Interactive => 34,
            Self::Background => 8,
        }
    }
}

/// Explicit, omitted-by-default `QoS` policy for `BulkMemory` peer transfers (Issue #231).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct BulkTransferQos {
    /// Scheduling priority class (`Interactive` by default).
    #[serde(default)]
    pub priority_class: BulkPriorityClass,
    /// Optional guaranteed bandwidth floor in Mbit/s reserved against lower classes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bandwidth_min_mbps: Option<u64>,
    /// Optional hard bandwidth ceiling in Mbit/s enforced via token-bucket pacing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bandwidth_max_mbps: Option<u64>,
}

impl BulkTransferQos {
    /// Converts `bandwidth_max_mbps` into bytes/sec (returning `None` when uncapped or zero).
    #[must_use]
    pub const fn max_bytes_per_sec(&self) -> Option<u64> {
        match self.bandwidth_max_mbps {
            Some(mbps) if mbps > 0 => Some(mbps.saturating_mul(125_000)),
            _ => None,
        }
    }

    /// Converts `bandwidth_min_mbps` into bytes/sec (returning `None` when unset or zero).
    #[must_use]
    pub const fn min_bytes_per_sec(&self) -> Option<u64> {
        match self.bandwidth_min_mbps {
            Some(mbps) if mbps > 0 => Some(mbps.saturating_mul(125_000)),
            _ => None,
        }
    }
}

/// Optional physical transport override for `BulkMemory` peer connections (Issue #231).
///
/// Defaults to [`Self::Auto`], which auto-promotes to the strictly superior transport
/// available on the host pair (`ShmMemfd` same-host, `IoUringSendZcTcp` cross-host Ethernet,
/// `Rdma` when IB/RoCE hardware is attached).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BulkTransportPreference {
    #[default]
    Auto,
    ShmMemfd,
    IoUringSendZcTcp,
    Tcp,
    Rdma,
}

/// Concrete physical transport negotiated for a `BulkMemory` session.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BulkTransportKind {
    ShmMemfd,
    IoUringSendZcTcp,
    Tcp,
    Rdma,
}

/// Ordered target state storage tier for unified `Evacuate <-> Hydrate` (Issue #232).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvacuationTier {
    /// Host RAM (`Tier-1` Pinned DMA slab or Unpinned elastic pool).
    #[default]
    Tier1Ram,
    /// Local / AZ `NVMe` (`Tier-2` `VolatileCache` or `WriteBack` ring).
    Tier2Nvme,
    /// Object storage (`Tier-3` OSS / R2 / S3 / GCS).
    Tier3Oss,
}

/// Optional cooperative quiesce/resume hook for `L1 crun` or batch workloads (Issue #232).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct EvacuationHook {
    /// Cooperative HTTP endpoint invoked during `Quiesce` (e.g. `"http://127.0.0.1:8000/sleep?level=1"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quiesce_http: Option<String>,
    /// Cooperative HTTP endpoint invoked during `Hydrate` (e.g. `"http://127.0.0.1:8000/wake_up"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume_http: Option<String>,
    /// Optional POSIX signal sent during graceful drain (e.g. `"SIGTERM"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub graceful_signal: Option<String>,
}

const fn default_drain_budget_ms() -> u64 {
    5_000
}

fn default_supported_evacuation_tiers() -> Vec<EvacuationTier> {
    vec![
        EvacuationTier::Tier1Ram,
        EvacuationTier::Tier2Nvme,
        EvacuationTier::Tier3Oss,
    ]
}

const fn default_cross_node_hydrate() -> bool {
    true
}

/// Domain-agnostic, omitted-by-default workload evacuation & hydration contract (Issue #232).
///
/// Contains zero LLM, RL, or `PyTorch` concepts (`AGENTS.md` §2).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EvacuationProfile {
    /// Maximum wall-clock budget for `Quiesce + DrainState` in milliseconds
    /// (e.g., Spot 30s = `25_000`, interactive scale-to-zero = `5_000`).
    #[serde(default = "default_drain_budget_ms")]
    pub drain_budget_ms: u64,
    /// Ordered allowed target tiers for `DrainState`.
    #[serde(default = "default_supported_evacuation_tiers")]
    pub supported_tiers: Vec<EvacuationTier>,
    /// Whether a `Suspended(manifest_ref)` workload may hydrate onto a different host.
    #[serde(default = "default_cross_node_hydrate")]
    pub cross_node_hydrate: bool,
    /// Numeric priority class used by the scheduler when reclaiming GPU/CPU capacity
    /// (lower values are preempted first).
    #[serde(default)]
    pub preemption_priority: i32,
    /// Optional cooperative HTTP or signal hook.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hook: Option<EvacuationHook>,
}

impl Default for EvacuationProfile {
    fn default() -> Self {
        Self {
            drain_budget_ms: default_drain_budget_ms(),
            supported_tiers: default_supported_evacuation_tiers(),
            cross_node_hydrate: default_cross_node_hydrate(),
            preemption_priority: 0,
            hook: None,
        }
    }
}

impl EvacuationProfile {
    /// Returns `true` when `tier` is allowed by this profile.
    #[must_use]
    pub fn supports_tier(&self, tier: EvacuationTier) -> bool {
        self.supported_tiers.contains(&tier)
    }

    /// Validates profile bounds fail-closed.
    ///
    /// # Errors
    ///
    /// Returns an error if `drain_budget_ms == 0`, `supported_tiers` is empty, or an HTTP hook
    /// does not start with `http://` or `https://`.
    pub fn validate(&self) -> Result<(), String> {
        if self.drain_budget_ms == 0 {
            return Err("evacuation drain_budget_ms must be > 0".to_owned());
        }
        if self.supported_tiers.is_empty() {
            return Err("evacuation supported_tiers must not be empty".to_owned());
        }
        if let Some(hook) = &self.hook {
            for (name, url) in [
                ("quiesce_http", hook.quiesce_http.as_deref()),
                ("resume_http", hook.resume_http.as_deref()),
            ] {
                if let Some(raw) = url
                    && !raw.starts_with("http://")
                    && !raw.starts_with("https://")
                {
                    return Err(format!("{name} must use http:// or https:// scheme"));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{
        DirEntry, Frame, OutputStream, Payload, VfsVsockFrame, read_frame,
        read_vfs_vsock_frame_opt, write_frame, write_vfs_vsock_frame,
    };

    #[test]
    fn round_trips_a_binary_output_frame() {
        let frame = Frame::new(
            7,
            Payload::ExecOutput {
                stream: OutputStream::Stdout,
                data: vec![0, 1, 2, 3],
            },
        );
        let mut encoded = Vec::new();
        write_frame(&mut encoded, &frame).expect("frame should encode");
        let decoded = read_frame(&mut encoded.as_slice()).expect("frame should decode");
        assert_eq!(decoded, frame);
    }

    #[test]
    fn rejects_an_unsupported_version() {
        let mut encoded = Vec::new();
        let frame = Frame {
            version: 99,
            request_id: 1,
            payload: Payload::Status,
        };
        write_frame(&mut encoded, &frame).expect("encoding itself is valid");
        let error = read_frame(&mut encoded.as_slice()).expect_err("version must be rejected");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn write_frame_issues_a_single_write_call() {
        struct CountingWriter {
            bytes: Vec<u8>,
            writes: usize,
        }

        impl std::io::Write for CountingWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.writes += 1;
                self.bytes.extend_from_slice(buf);
                Ok(buf.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let frame = Frame::new(42, Payload::Status);
        let mut writer = CountingWriter {
            bytes: Vec::new(),
            writes: 0,
        };
        write_frame(&mut writer, &frame).expect("frame should encode");
        assert_eq!(writer.writes, 1);
        let decoded = read_frame(&mut writer.bytes.as_slice()).expect("frame should decode");
        assert_eq!(decoded, frame);
    }

    #[test]
    fn legacy_exec_json_decodes_cleanly_and_omits_defaults_on_encode() {
        let legacy_json = br#"{"version":1,"request_id":5,"payload":{"kind":"exec","program":"/bin/echo","args":["hi"],"cwd":null}}"#;
        let decoded: Frame =
            serde_json::from_slice(legacy_json).expect("legacy exec JSON must decode");
        assert_eq!(
            decoded,
            Frame::new(
                5,
                Payload::Exec {
                    program: "/bin/echo".to_owned(),
                    args: vec!["hi".to_owned()],
                    cwd: None,
                    env: BTreeMap::new(),
                    timeout_ms: None,
                    exec_id: None,
                },
            )
        );
        let reencoded = serde_json::to_string(&decoded).expect("re-encode");
        assert!(!reencoded.contains("\"env\""));
        assert!(!reencoded.contains("\"timeout_ms\""));
        assert!(!reencoded.contains("\"exec_id\""));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn round_trips_extended_exec_and_all_fs_variants() {
        let mut env = BTreeMap::new();
        env.insert("FOO".to_owned(), "bar".to_owned());
        env.insert("TOKEN".to_owned(), "mabox_secret_abc".to_owned());

        let payloads = vec![
            Payload::Exec {
                program: "/bin/sh".to_owned(),
                args: vec!["-c".to_owned(), "echo $FOO".to_owned()],
                cwd: Some("/workspace".to_owned()),
                env,
                timeout_ms: Some(5_000),
                exec_id: Some("op-exec-123".to_owned()),
            },
            Payload::SignalExec {
                target_request_id: Some(7),
                exec_id: Some("op-exec-123".to_owned()),
                signal: super::ExecSignal::Terminate,
            },
            Payload::ExecSignaled {
                delivered: true,
                pid: Some(4242),
            },
            Payload::ListProcesses,
            Payload::ProcessList {
                processes: vec![super::ActiveExecProcess {
                    request_id: 7,
                    exec_id: Some("op-exec-123".to_owned()),
                    pid: 4242,
                    program: "/bin/sleep".to_owned(),
                    started_unix_ms: 1_700_000_000_000,
                }],
            },
            Payload::ArchiveDownload {
                path: "/workspace".to_owned(),
                max_bytes: Some(10 * 1024 * 1024),
            },
            Payload::ArchiveUploadStart {
                dest_dir: "/workspace/out".to_owned(),
                create_parents: true,
                max_bytes: Some(10 * 1024 * 1024),
                oci_layer: false,
            },
            Payload::ArchiveUploadStart {
                dest_dir: "/".to_owned(),
                create_parents: false,
                max_bytes: Some(4 * 1024 * 1024 * 1024),
                oci_layer: true,
            },
            Payload::ArchiveChunk {
                data: vec![0x1f, 0x8b, 0x08, 0x00],
            },
            Payload::ArchiveUploadEnd,
            Payload::ArchiveFinished {
                total_bytes: 2048,
                entries: 3,
            },
            Payload::ReadFile {
                path: "/workspace/main.rs".to_owned(),
                max_bytes: Some(4096),
                offset: Some(128),
            },
            Payload::ReadFile {
                path: "/workspace/default.txt".to_owned(),
                max_bytes: None,
                offset: None,
            },
            Payload::FileData {
                data: vec![0, 255, b'a', b'b'],
                truncated: true,
                total_size_bytes: Some(4096),
                sha256: Some("a".repeat(64)),
            },
            Payload::WriteFile {
                path: "/workspace/sub/file.bin".to_owned(),
                data: vec![1, 2, 3, 4],
                mode: Some(0o640),
                create_parents: true,
                expected_sha256: Some("b".repeat(64)),
            },
            Payload::WalkGlob {
                path: "/workspace".to_owned(),
                glob: Some("**/*.rs".to_owned()),
                max_entries: Some(100),
                max_depth: Some(8),
                max_duration_ms: Some(1_000),
            },
            Payload::WalkEntries {
                entries: vec![super::WalkEntry {
                    path: "/workspace/main.rs".to_owned(),
                    is_dir: false,
                    is_file: true,
                    size_bytes: 42,
                    mode: 0o100_644,
                }],
                truncated: false,
            },
            Payload::Grep {
                path: "/workspace".to_owned(),
                pattern: "fn main".to_owned(),
                case_insensitive: true,
                glob: Some("*.rs".to_owned()),
                max_matches: Some(50),
                max_output_bytes: Some(65_536),
                max_file_bytes: Some(1024 * 1024),
                max_depth: Some(16),
                max_duration_ms: Some(2_000),
            },
            Payload::GrepMatches {
                matches: vec![super::GrepMatch {
                    path: "/workspace/main.rs".to_owned(),
                    line_number: 1,
                    line: "fn main() {}".to_owned(),
                }],
                files_searched: 1,
                truncated: false,
            },
            Payload::ExecFinished {
                exit_code: 137,
                oom_killed: true,
            },
            Payload::FileWritten { bytes: 4 },
            Payload::StatPath {
                path: "/workspace/sub/file.bin".to_owned(),
            },
            Payload::PathStat {
                exists: true,
                is_dir: false,
                is_file: true,
                size_bytes: 4,
                mode: 0o100_640,
            },
            Payload::ListDir {
                path: "/workspace".to_owned(),
            },
            Payload::DirEntries {
                entries: vec![
                    DirEntry {
                        name: "a.txt".to_owned(),
                        is_dir: false,
                        is_file: true,
                        size_bytes: 12,
                        mode: 0o100_644,
                    },
                    DirEntry {
                        name: "sub".to_owned(),
                        is_dir: true,
                        is_file: false,
                        size_bytes: 4096,
                        mode: 0o040_755,
                    },
                ],
            },
            Payload::InteractiveStart {
                program: "/bin/sh".to_owned(),
                args: vec!["-i".to_owned()],
                cwd: Some("/workspace".to_owned()),
                env: BTreeMap::from([("TERM".to_owned(), "xterm-256color".to_owned())]),
            },
            Payload::InteractiveInput {
                data: b"echo hi\n".to_vec(),
            },
            Payload::InteractiveEof,
        ];

        for (idx, payload) in payloads.into_iter().enumerate() {
            let frame = Frame::new(idx as u64 + 1, payload);
            let mut encoded = Vec::new();
            write_frame(&mut encoded, &frame).expect("frame should encode");
            let decoded = read_frame(&mut encoded.as_slice()).expect("frame should decode");
            assert_eq!(decoded, frame);
        }

        // Verify optional fields default cleanly when omitted in WriteFile / ReadFile JSON.
        let minimal_read: Frame = serde_json::from_str(
            r#"{"version":1,"request_id":99,"payload":{"kind":"read_file","path":"/etc/hosts"}}"#,
        )
        .expect("minimal read_file");
        assert_eq!(
            minimal_read.payload,
            Payload::ReadFile {
                path: "/etc/hosts".to_owned(),
                max_bytes: None,
                offset: None,
            }
        );

        let minimal_write: Frame = serde_json::from_str(
            r#"{"version":1,"request_id":100,"payload":{"kind":"write_file","path":"/tmp/a","data":[65]}}"#,
        )
        .expect("minimal write_file");
        assert_eq!(
            minimal_write.payload,
            Payload::WriteFile {
                path: "/tmp/a".to_owned(),
                data: vec![65],
                mode: None,
                create_parents: false,
                expected_sha256: None,
            }
        );

        let legacy_finished: Frame = serde_json::from_str(
            r#"{"version":1,"request_id":101,"payload":{"kind":"exec_finished","exit_code":0}}"#,
        )
        .expect("legacy exec_finished without oom_killed");
        assert_eq!(
            legacy_finished.payload,
            Payload::ExecFinished {
                exit_code: 0,
                oom_killed: false,
            }
        );

        let legacy_file_data: Frame = serde_json::from_str(
            r#"{"version":1,"request_id":102,"payload":{"kind":"file_data","data":[65,66],"truncated":false}}"#,
        )
        .expect("legacy file_data");
        assert_eq!(
            legacy_file_data.payload,
            Payload::FileData {
                data: vec![65, 66],
                truncated: false,
                total_size_bytes: None,
                sha256: None,
            }
        );
    }

    #[test]
    fn round_trips_pty_open_request_and_binary_frames() {
        use super::{PtyFrame, PtyOpenRequest, read_pty_frame_opt, write_pty_frame};

        let open = PtyOpenRequest {
            program: "/bin/sh".to_owned(),
            args: vec!["-l".to_owned()],
            cwd: Some("/workspace".to_owned()),
            env: BTreeMap::from([("TERM".to_owned(), "xterm-256color".to_owned())]),
            cols: 120,
            rows: 40,
        };
        let open_json = serde_json::to_string(&open).expect("encode open");
        let open_decoded: PtyOpenRequest = serde_json::from_str(&open_json).expect("decode open");
        assert_eq!(open_decoded, open);

        let frames = vec![
            PtyFrame::Data(b"hello\r\n".to_vec()),
            PtyFrame::Resize {
                cols: 132,
                rows: 43,
            },
            PtyFrame::Eof,
            PtyFrame::Exit(42),
            PtyFrame::Error("spawn failed".to_owned()),
        ];
        let mut wire = Vec::new();
        for frame in &frames {
            write_pty_frame(&mut wire, frame).expect("write pty frame");
        }
        let mut cursor = wire.as_slice();
        for expected in &frames {
            let actual = read_pty_frame_opt(&mut cursor)
                .expect("read pty frame")
                .expect("non-eof");
            assert_eq!(&actual, expected);
        }
        assert!(read_pty_frame_opt(&mut cursor).expect("eof").is_none());
    }

    #[test]
    fn round_trips_pipe_open_request_and_binary_frames() {
        use super::{PipeFrame, PipeOpenRequest, read_pipe_frame_opt, write_pipe_frame};

        let open = PipeOpenRequest {
            program: "/opt/t3-agents/antigravity/antigravity".to_owned(),
            args: vec!["acp".to_owned()],
            cwd: Some("/repo".to_owned()),
            env: BTreeMap::from([("HOME".to_owned(), "/root".to_owned())]),
        };
        let open_json = serde_json::to_string(&open).expect("encode pipe open");
        let open_decoded: PipeOpenRequest =
            serde_json::from_str(&open_json).expect("decode pipe open");
        assert_eq!(open_decoded, open);

        let frames = vec![
            PipeFrame::Stdin(b"{\"jsonrpc\":\"2.0\"}\n".to_vec()),
            PipeFrame::Stdout(b"{\"id\":1}\n".to_vec()),
            PipeFrame::Stderr(b"debug log\n".to_vec()),
            PipeFrame::Eof,
            PipeFrame::Signal(15),
            PipeFrame::Exit(0),
            PipeFrame::Error("spawn failed".to_owned()),
        ];
        let mut wire = Vec::new();
        for frame in &frames {
            write_pipe_frame(&mut wire, frame).expect("write pipe frame");
        }
        let mut cursor = wire.as_slice();
        for expected in &frames {
            let actual = read_pipe_frame_opt(&mut cursor)
                .expect("read pipe frame")
                .expect("non-eof");
            assert_eq!(&actual, expected);
        }
        assert!(read_pipe_frame_opt(&mut cursor).expect("eof").is_none());
    }

    #[test]
    fn read_frame_opt_distinguishes_clean_eof_from_truncated_header() {
        use super::read_frame_opt;

        let empty: &[u8] = &[];
        assert_eq!(
            read_frame_opt(&mut &empty[..]).expect("clean EOF returns None"),
            None
        );

        let truncated: &[u8] = &[0x00, 0x00];
        let err = read_frame_opt(&mut &truncated[..]).expect_err("truncated header must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);

        let mut buf = Vec::new();
        let f1 = Frame::new(1, Payload::Status);
        let f2 = Frame::new(2, Payload::PreparePause);
        write_frame(&mut buf, &f1).expect("encode f1");
        write_frame(&mut buf, &f2).expect("encode f2");
        let mut slice = buf.as_slice();
        assert_eq!(read_frame_opt(&mut slice).expect("read f1"), Some(f1));
        assert_eq!(read_frame_opt(&mut slice).expect("read f2"), Some(f2));
        assert_eq!(
            read_frame_opt(&mut slice).expect("clean EOF after f2"),
            None
        );
    }

    #[test]
    fn negotiates_overlapping_protocol_versions_and_accepts_v1_and_v2_frames() {
        use super::{ProtocolRange, is_supported_version, supported_version_range};

        let local = supported_version_range();
        assert_eq!(local.negotiate(ProtocolRange::new(1, 1)), Some(1));
        assert_eq!(local.negotiate(ProtocolRange::new(1, 2)), Some(2));
        assert_eq!(local.negotiate(ProtocolRange::new(2, 3)), Some(2));
        assert_eq!(local.negotiate(ProtocolRange::new(3, 5)), None);
        assert!(is_supported_version(1));
        assert!(is_supported_version(2));
        assert!(!is_supported_version(0));
        assert!(!is_supported_version(99));

        let mut buf = Vec::new();
        let hello = Frame::with_version(
            2,
            42,
            Payload::Hello {
                min_version: 1,
                max_version: 2,
                agent_version: "0.2.0".to_owned(),
            },
        );
        let warn = Frame::new(
            43,
            Payload::DrainWarning {
                reason: "release rollout".to_owned(),
                grace_ms: 5_000,
            },
        );
        write_frame(&mut buf, &hello).expect("encode hello");
        write_frame(&mut buf, &warn).expect("encode drain warning");
        let mut slice = buf.as_slice();
        assert_eq!(read_frame(&mut slice).expect("decode hello"), hello);
        assert_eq!(read_frame(&mut slice).expect("decode drain warning"), warn);
    }

    #[test]
    fn parses_exec_signal_names_and_numbers() {
        use super::ExecSignal;

        assert_eq!(ExecSignal::parse_name("SIGINT"), Ok(ExecSignal::Interrupt));
        assert_eq!(ExecSignal::parse_name("int"), Ok(ExecSignal::Interrupt));
        assert_eq!(ExecSignal::parse_name("2"), Ok(ExecSignal::Interrupt));
        assert_eq!(ExecSignal::parse_name("SIGTERM"), Ok(ExecSignal::Terminate));
        assert_eq!(ExecSignal::parse_name("15"), Ok(ExecSignal::Terminate));
        assert_eq!(ExecSignal::parse_name("SIGKILL"), Ok(ExecSignal::Kill));
        assert_eq!(ExecSignal::parse_name("kill"), Ok(ExecSignal::Kill));
        assert_eq!(ExecSignal::parse_name("9"), Ok(ExecSignal::Kill));
        assert_eq!(ExecSignal::parse_name("SIGHUP"), Ok(ExecSignal::Hangup));
        assert_eq!(ExecSignal::parse_name("SIGQUIT"), Ok(ExecSignal::Quit));
        assert_eq!(ExecSignal::parse_name("SIGUSR1"), Ok(ExecSignal::Usr1));
        assert_eq!(ExecSignal::parse_name("SIGUSR2"), Ok(ExecSignal::Usr2));
        assert!(ExecSignal::parse_name("SIGNOPE").is_err());
        assert_eq!(ExecSignal::Kill.signal_number(), 9);
        assert_eq!(ExecSignal::Terminate.posix_name(), "SIGTERM");
    }

    #[test]
    fn round_trips_adr014_service_supervisor_post_restore_and_dormant_flush_frames() {
        use super::{ServiceProcessState, ServiceProcessStatus};

        let frames = vec![
            Frame::new(
                101,
                Payload::StartServiceProcess {
                    program: "/usr/bin/node".to_owned(),
                    args: vec!["server.js".to_owned()],
                    cwd: Some("/app".to_owned()),
                    env: BTreeMap::from([("PORT".to_owned(), "8080".to_owned())]),
                    port: Some(8080),
                },
            ),
            Frame::new(102, Payload::ServiceProcessStarted { pid: 42 }),
            Frame::new(
                103,
                Payload::ServiceProcessStatusReport(ServiceProcessStatus {
                    state: ServiceProcessState::Running,
                    pid: Some(42),
                    exit_code: None,
                    oom_killed: false,
                    started_unix_ms: Some(1_700_000_000_000),
                    exited_unix_ms: None,
                    recent_logs: b"listening on :8080\n".to_vec(),
                }),
            ),
            Frame::new(
                104,
                Payload::PostRestoreHandshake {
                    replica_id: "rep-01".to_owned(),
                    revision_id: "rev-02".to_owned(),
                    instance_epoch: 7,
                    clock_unix_ms: Some(1_700_000_000_500),
                    entropy_seed_hex: Some("deadbeef".to_owned()),
                    env: BTreeMap::from([("REGION".to_owned(), "us-east-1".to_owned())]),
                    post_restore_cmd: Some(vec!["/bin/true".to_owned()]),
                },
            ),
            Frame::new(
                105,
                Payload::PostRestoreAck {
                    clock_synced: true,
                    entropy_mixed: true,
                    hook_exit_code: Some(0),
                    replica_id: "rep-01".to_owned(),
                },
            ),
            Frame::new(
                106,
                Payload::ApplyDormantUpperTar {
                    target_root: Some("/".to_owned()),
                    tar_bytes: vec![1, 2, 3, 4],
                },
            ),
            Frame::new(
                107,
                Payload::DormantUpperApplied {
                    files_written: 3,
                    dirs_created: 1,
                    entries_deleted: 2,
                },
            ),
        ];

        let mut wire = Vec::new();
        for frame in &frames {
            write_frame(&mut wire, frame).expect("encode");
        }
        let mut cursor = wire.as_slice();
        for expected in &frames {
            assert_eq!(&read_frame(&mut cursor).expect("decode"), expected);
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn vfs_vsock_frames_round_trip_all_variants() {
        let frames = vec![
            VfsVsockFrame::FuseRequest {
                mount_id: 1,
                raw_fuse: vec![0x28, 0x00, 0x00, 0x00, 0xde, 0xad, 0xbe, 0xef],
            },
            VfsVsockFrame::FuseResponse {
                mount_id: 1,
                raw_fuse: vec![0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
            },
            VfsVsockFrame::MountAttach {
                mount_id: 2,
                mount_path: "/mnt/data".to_owned(),
                read_only: true,
            },
            VfsVsockFrame::MountAttachAck {
                mount_id: 2,
                ok: true,
                error: None,
            },
            VfsVsockFrame::MountDetach { mount_id: 2 },
            VfsVsockFrame::MountDetachAck {
                mount_id: 2,
                ok: false,
                error: Some("EBUSY".to_owned()),
            },
            VfsVsockFrame::QuiesceReq { fence_token: 42 },
            VfsVsockFrame::QuiesceAck {
                drained_in_flight: 3,
                active_mounts: vec![1, 2],
            },
            VfsVsockFrame::PostRestoreHandshake {
                generation: 9,
                fence_token: 43,
                expected_mounts: vec![1, 2],
            },
            VfsVsockFrame::PostRestoreAck {
                restored_mounts: vec![1],
                missing_mounts: vec![2],
            },
            VfsVsockFrame::PmemSlabEnable {
                slab_device: "/dev/pmem0".to_owned(),
                slot_size_bytes: 262_144,
                slot_count: 64,
                slab_epoch: 1,
            },
            VfsVsockFrame::PmemSlabEnableAck {
                ok: true,
                mapped_bytes: 16 * 1024 * 1024,
                error: None,
            },
            VfsVsockFrame::PmemSlabEnableAck {
                ok: false,
                mapped_bytes: 0,
                error: Some("device missing".to_owned()),
            },
            VfsVsockFrame::FuseReadSlabResponse {
                mount_id: 3,
                fuse_unique: 0x0102_0304_0506_0708,
                slot_id: 7,
                slot_gen: 11,
                slab_epoch: 2,
                data_len: 131_072,
            },
            VfsVsockFrame::PmemSlabRelease {
                slot_id: 7,
                slot_gen: 11,
                slab_epoch: 2,
            },
        ];

        let mut wire = Vec::new();
        for frame in &frames {
            write_vfs_vsock_frame(&mut wire, frame).expect("encode vfs vsock frame");
        }
        let mut cursor = wire.as_slice();
        for expected in &frames {
            let decoded = read_vfs_vsock_frame_opt(&mut cursor)
                .expect("decode vfs vsock frame")
                .expect("frame present");
            assert_eq!(&decoded, expected);
        }
        assert_eq!(
            read_vfs_vsock_frame_opt(&mut cursor).expect("clean eof"),
            None
        );

        // Verify compact fixed binary wire sizes for hot-path zero-copy frames:
        // 9B header ([tag:1][mount_id:4][len:4]) + 32B payload = 41B for FuseReadSlabResponse,
        // 9B header + 20B payload = 29B for PmemSlabRelease.
        let mut slab_resp_wire = Vec::new();
        write_vfs_vsock_frame(
            &mut slab_resp_wire,
            &VfsVsockFrame::FuseReadSlabResponse {
                mount_id: 1,
                fuse_unique: 9,
                slot_id: 0,
                slot_gen: 1,
                slab_epoch: 1,
                data_len: 4096,
            },
        )
        .expect("encode slab resp");
        assert_eq!(slab_resp_wire.len(), 9 + 32);

        let mut slab_rel_wire = Vec::new();
        write_vfs_vsock_frame(
            &mut slab_rel_wire,
            &VfsVsockFrame::PmemSlabRelease {
                slot_id: 0,
                slot_gen: 1,
                slab_epoch: 1,
            },
        )
        .expect("encode slab rel");
        assert_eq!(slab_rel_wire.len(), 9 + 20);

        // Truncated/malformed binary payloads fail closed with InvalidData.
        let mut bad_resp = Vec::new();
        bad_resp.push(13_u8);
        bad_resp.extend_from_slice(&1_u32.to_be_bytes());
        bad_resp.extend_from_slice(&12_u32.to_be_bytes());
        bad_resp.extend_from_slice(&[0_u8; 12]);
        let err = read_vfs_vsock_frame_opt(&mut bad_resp.as_slice())
            .expect_err("truncated FuseReadSlabResponse must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

        let mut bad_rel = Vec::new();
        bad_rel.push(14_u8);
        bad_rel.extend_from_slice(&0_u32.to_be_bytes());
        bad_rel.extend_from_slice(&8_u32.to_be_bytes());
        bad_rel.extend_from_slice(&[0_u8; 8]);
        let err = read_vfs_vsock_frame_opt(&mut bad_rel.as_slice())
            .expect_err("truncated PmemSlabRelease must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn pty_and_vfs_readers_retry_eintr_on_first_header_byte() {
        use super::{PtyFrame, read_pty_frame_opt, write_pty_frame};

        struct EintrOnceReader<'a> {
            inner: &'a [u8],
            interrupted: bool,
        }

        impl std::io::Read for EintrOnceReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if !self.interrupted {
                    self.interrupted = true;
                    return Err(std::io::Error::from(std::io::ErrorKind::Interrupted));
                }
                self.inner.read(buf)
            }
        }

        let mut pty_wire = Vec::new();
        let pty_frame = PtyFrame::Data(b"hi".to_vec());
        write_pty_frame(&mut pty_wire, &pty_frame).expect("encode pty");
        let mut pty_reader = EintrOnceReader {
            inner: &pty_wire,
            interrupted: false,
        };
        assert_eq!(
            read_pty_frame_opt(&mut pty_reader).expect("retry eintr pty"),
            Some(pty_frame)
        );

        let mut vfs_wire = Vec::new();
        let vfs_frame = VfsVsockFrame::QuiesceReq { fence_token: 9 };
        write_vfs_vsock_frame(&mut vfs_wire, &vfs_frame).expect("encode vfs");
        let mut vfs_reader = EintrOnceReader {
            inner: &vfs_wire,
            interrupted: false,
        };
        assert_eq!(
            read_vfs_vsock_frame_opt(&mut vfs_reader).expect("retry eintr vfs"),
            Some(vfs_frame)
        );
    }

    #[test]
    fn configure_defaults_payload_round_trips() {
        let mut env = BTreeMap::new();
        env.insert(
            "PATH".to_owned(),
            "/.mabox/harness/bin:/usr/local/bin:/usr/bin:/bin".to_owned(),
        );
        env.insert("HTTP_PROXY".to_owned(), "http://127.0.0.1:18080".to_owned());
        env.insert(
            "OPENAI_API_KEY".to_owned(),
            "mabox_secret_placeholder".to_owned(),
        );
        let frame = Frame::new(
            77,
            Payload::ConfigureDefaults {
                env,
                cwd: Some("/workspace".to_owned()),
            },
        );
        let mut wire = Vec::new();
        write_frame(&mut wire, &frame).expect("encode configure_defaults");
        let decoded = read_frame(&mut wire.as_slice()).expect("decode configure_defaults");
        assert_eq!(decoded, frame);

        let empty = Frame::new(
            78,
            Payload::ConfigureDefaults {
                env: BTreeMap::new(),
                cwd: None,
            },
        );
        let mut empty_wire = Vec::new();
        write_frame(&mut empty_wire, &empty).expect("encode empty configure_defaults");
        let decoded_empty =
            read_frame(&mut empty_wire.as_slice()).expect("decode empty configure_defaults");
        assert_eq!(decoded_empty, empty);
    }

    #[test]
    fn host_zram_status_serde_defaults_and_density_headroom_math() {
        use super::HostZramStatus;

        // Backward compatibility: empty JSON object deserializes to inactive default.
        let empty: HostZramStatus = serde_json::from_str("{}").expect("empty zram json");
        assert!(!empty.is_active());
        assert_eq!(empty.compression_ratio(), 0.0);
        let gib = 1024_u64 * 1024 * 1024;
        assert_eq!(empty.effective_headroom_bytes(8 * gib), 8 * gib);
        assert!((empty.effective_density_multiplier(16 * gib, 8 * gib) - 1.0).abs() < 1e-9);

        let active = HostZramStatus {
            active_devices: 1,
            comp_algorithm: Some("zstd".to_owned()),
            total_disksize_bytes: 16 * gib,
            orig_data_bytes: 6 * gib,
            compr_data_bytes: 2 * gib,
            mem_used_total_bytes: 2 * gib,
            headroom_bytes: 10 * gib,
            compression_ratio_milli: HostZramStatus::compute_compression_ratio_milli(
                6 * gib,
                2 * gib,
            ),
            swap_faults_total: 42,
        };
        assert!(active.is_active());
        assert_eq!(active.compression_ratio_milli, 3000);
        assert!((active.compression_ratio() - 3.0).abs() < 1e-6);
        assert_eq!(active.headroom_mib(), 10 * 1024);
        assert_eq!(active.total_disksize_mib(), 16 * 1024);
        let eff_headroom = active.effective_headroom_bytes(8 * gib);
        assert!(eff_headroom > 14 * gib);
        let density = active.effective_density_multiplier(16 * gib, 8 * gib);
        assert!(density > 1.6);

        let wire = serde_json::to_string(&active).expect("encode zram");
        let decoded: HostZramStatus = serde_json::from_str(&wire).expect("decode zram");
        assert_eq!(decoded, active);
    }

    #[test]
    fn archive_chunk_uses_compact_binary_wire_format_and_accepts_legacy_json() {
        use super::BINARY_ARCHIVE_CHUNK_TAG;

        let raw: Vec<u8> = (0_usize..1024)
            .map(|i| u8::try_from(i % 251).expect("mod 251 fits in u8"))
            .collect();
        let frame = Frame::new(4242, Payload::ArchiveChunk { data: raw.clone() });
        let mut wire = Vec::new();
        write_frame(&mut wire, &frame).expect("encode binary archive chunk");
        // Exact wire length: 4B length prefix + 1B tag + 2B version + 8B req_id + raw data.
        assert_eq!(wire.len(), 4 + 1 + 2 + 8 + raw.len());
        assert_eq!(wire[4], BINARY_ARCHIVE_CHUNK_TAG);
        let decoded = read_frame(&mut wire.as_slice()).expect("decode binary archive chunk");
        assert_eq!(decoded, frame);

        // Legacy JSON-encoded ArchiveChunk frames still decode transparently.
        let legacy_json = serde_json::to_vec(&frame).expect("legacy json encode");
        let mut legacy_wire = Vec::with_capacity(4 + legacy_json.len());
        let legacy_len = u32::try_from(legacy_json.len()).expect("legacy len fits in u32");
        legacy_wire.extend_from_slice(&legacy_len.to_be_bytes());
        legacy_wire.extend_from_slice(&legacy_json);
        let decoded_legacy =
            read_frame(&mut legacy_wire.as_slice()).expect("decode legacy json archive chunk");
        assert_eq!(decoded_legacy, frame);

        // Truncated binary header (< 11 bytes) fails closed.
        let mut bad_trunc = Vec::new();
        bad_trunc.extend_from_slice(&5_u32.to_be_bytes());
        bad_trunc.extend_from_slice(&[BINARY_ARCHIVE_CHUNK_TAG, 0, 1, 0, 0]);
        assert!(read_frame(&mut bad_trunc.as_slice()).is_err());

        // Unsupported version in binary frame fails closed.
        let mut bad_ver = Vec::new();
        bad_ver.extend_from_slice(&11_u32.to_be_bytes());
        bad_ver.push(BINARY_ARCHIVE_CHUNK_TAG);
        bad_ver.extend_from_slice(&99_u16.to_be_bytes());
        bad_ver.extend_from_slice(&1_u64.to_be_bytes());
        assert!(read_frame(&mut bad_ver.as_slice()).is_err());

        // Direct slice-based write_binary_archive_chunk enforces MAX_FRAME_BYTES boundary.
        let mut exact_wire = Vec::new();
        super::write_binary_archive_chunk(&mut exact_wire, super::CURRENT_VERSION, 7, &raw)
            .expect("direct binary chunk write");
        let decoded_direct = read_frame(&mut exact_wire.as_slice()).expect("decode direct chunk");
        assert_eq!(
            decoded_direct,
            Frame::new(7, Payload::ArchiveChunk { data: raw })
        );
        let exact_max =
            vec![0_u8; (super::MAX_FRAME_BYTES as usize) - super::BINARY_ARCHIVE_CHUNK_HEADER_LEN];
        let mut exact_max_wire = Vec::new();
        super::write_binary_archive_chunk(
            &mut exact_max_wire,
            super::CURRENT_VERSION,
            7,
            &exact_max,
        )
        .expect("binary chunk at exact MAX_FRAME_BYTES must succeed");
        assert_eq!(exact_max_wire.len(), 4 + (super::MAX_FRAME_BYTES as usize));
        let oversize = vec![0_u8; (super::MAX_FRAME_BYTES as usize) - 10];
        let mut oversize_wire = Vec::new();
        assert!(
            super::write_binary_archive_chunk(
                &mut oversize_wire,
                super::CURRENT_VERSION,
                7,
                &oversize
            )
            .is_err(),
            "binary chunk exceeding MAX_FRAME_BYTES must fail closed"
        );
    }

    #[test]
    fn raw_file_and_remove_path_payloads_round_trip() {
        let frames = [
            Frame::new(
                101,
                Payload::RawFileDownload {
                    path: "/tmp/blob.bin".to_owned(),
                    max_bytes: Some(67_108_864),
                    offset: None,
                    length: None,
                },
            ),
            Frame::new(
                106,
                Payload::RawFileDownload {
                    path: "/tmp/blob.bin".to_owned(),
                    max_bytes: Some(67_108_864),
                    offset: Some(4_194_304),
                    length: Some(4_194_304),
                },
            ),
            Frame::new(
                102,
                Payload::RawFileReady {
                    bytes: 67_108_864,
                    total_bytes: Some(67_108_864),
                },
            ),
            Frame::new(
                107,
                Payload::RawFileReady {
                    bytes: 4_194_304,
                    total_bytes: Some(67_108_864),
                },
            ),
            Frame::new(
                103,
                Payload::RawFileUpload {
                    path: "/tmp/out.bin".to_owned(),
                    bytes: 1_048_576,
                    mode: Some(0o644),
                    create_parents: true,
                },
            ),
            Frame::new(
                104,
                Payload::RemovePath {
                    path: "/tmp/out.bin".to_owned(),
                    recursive: true,
                },
            ),
            Frame::new(105, Payload::PathRemoved { removed: true }),
        ];
        for frame in &frames {
            let mut wire = Vec::new();
            write_frame(&mut wire, frame).expect("encode payload");
            let decoded = read_frame(&mut wire.as_slice()).expect("decode payload");
            assert_eq!(&decoded, frame);
        }

        // Backwards compatibility: legacy JSON frames without offset/length/total_bytes decode cleanly.
        let legacy_req: Frame = serde_json::from_str(
            r#"{"version":1,"request_id":108,"payload":{"kind":"raw_file_download","path":"/a"}}"#,
        )
        .expect("decode legacy RawFileDownload");
        assert_eq!(
            legacy_req.payload,
            Payload::RawFileDownload {
                path: "/a".to_owned(),
                max_bytes: None,
                offset: None,
                length: None,
            }
        );
        let legacy_ready: Frame = serde_json::from_str(
            r#"{"version":1,"request_id":109,"payload":{"kind":"raw_file_ready","bytes":128}}"#,
        )
        .expect("decode legacy RawFileReady");
        assert_eq!(
            legacy_ready.payload,
            Payload::RawFileReady {
                bytes: 128,
                total_bytes: None,
            }
        );
    }
}
