//! Fixed-shard `openraft` 2-of-3 `NVMe` Quorum WAL (`mabox-wal`, Issue #121, ADR-022).
//!
//! Runs as a self-contained Layer-1 Regional Primitive with strictly zero
//! dependency on `mabox-dcs` or `mabox-control` PostgreSQL:
//! - Deterministic `FNV-1a` routing of volumes onto `num_shards` fixed `openraft`
//!   2-of-3 Raft groups across 3 `NVMe` nodes (hyperconverged or dedicated Tier-2).
//! - Authoritative in-Raft `vol_id -> (current_epoch, last_vol_lsn)` fencing
//!   delegated to the ILVM-verified pure Sans-I/O [`mabox_core::fsm::persistence::QuorumWalShardFsm`].
//! - Preallocated sequential `NVMe` WAL segments (`fallocate` + zero-init + parent-dir
//!   `fsync` + `fdatasync()` per Raft append batch + CRC32C torn-tail recovery).
//! - Block XOR + LZ4 delta framing for 4 KiB `mabox-ublk` dirty pages & discards.
//! - Shard-level sequential OSS/R2 archival + manifest commit strictly BEFORE
//!   `openraft::trigger().purge_log(end_index)` (`RPO = 0`).

pub mod archiver;
pub mod client;
pub mod cluster;
pub mod delta;
pub mod discovery;
pub mod raft_types;
pub mod segment_log;
pub mod state_machine;
pub mod trace;
pub mod transport;

pub use archiver::{
    ArchivedSegmentMeta, ShardArchiveManifest, ShardArchiveReport, ShardOssArchiver,
};
pub use client::{SyncWalClient, VolumeRecoveryTail, WalClient, WalClientError};
pub use cluster::{WalNodeConfig, WalNodeServer};
pub use delta::{
    BlockDeltaOp, WAL_BLOCK_BYTES, WalBatchPayload, apply_block_delta, encode_block_delta,
};
pub use discovery::{ClusterRingDiscovery, PeerPollFn, WalPeer};
pub use mabox_core::fsm::persistence::{
    BlockDurabilityMode, DEFAULT_WAL_SHARDS, QuorumWalFsmError, QuorumWalShardFsm,
    QuorumWalShardState, QuorumWalWriterFsm, QuorumWalWriterState, VolumeEpochState,
    WalAppendOutcome, WalPlacementMode, WalWriterPhase, route_volume_to_shard,
};
pub use raft_types::{CommittedWalEntry, WalCommand, WalNodeId, WalResponse, WalTypeConfig};
pub use segment_log::{
    DEFAULT_WAL_SEGMENT_BYTES, SegmentWalConfig, SegmentWalLogStore, SegmentWalStats,
};
pub use state_machine::WalStateMachine;
pub use trace::{JepsenHistoryRecorder, TraceOutcome, WalTraceEvent, WalTraceRecorder};
pub use transport::DEFAULT_RPC_TIMEOUT;
