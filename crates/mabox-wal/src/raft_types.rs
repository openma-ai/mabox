//! `openraft` 0.10 type configuration, commands, and responses for `mabox-wal`.

use std::fmt;

use mabox_core::fsm::persistence::{QuorumWalFsmError, WalAppendOutcome};
use serde::{Deserialize, Serialize};

use crate::delta::WalBatchPayload;

/// Numeric Raft node identifier (`1`, `2`, `3`, ...).
pub type WalNodeId = u64;

/// Replicated command committed inside a fixed `openraft` WAL shard.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum WalCommand {
    /// Atomically fences `vol_id` to `new_epoch` inside `openraft::apply()`,
    /// rejecting any subsequent stale-epoch `AppendBatch` from an old host.
    FenceVolume { vol_id: String, new_epoch: u64 },
    /// Atomically validates `(epoch == current_epoch && vol_lsn == last_vol_lsn + 1)`
    /// (or idempotent duplicate `vol_lsn <= last_vol_lsn`) inside `openraft::apply()`
    /// and commits the XOR+LZ4 block delta batch.
    AppendBatch {
        vol_id: String,
        epoch: u64,
        vol_lsn: u64,
        payload: WalBatchPayload,
    },
}

impl fmt::Display for WalCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FenceVolume { vol_id, new_epoch } => {
                write!(f, "FenceVolume(vol={vol_id}, epoch={new_epoch})")
            }
            Self::AppendBatch {
                vol_id,
                epoch,
                vol_lsn,
                payload,
            } => write!(
                f,
                "AppendBatch(vol={vol_id}, epoch={epoch}, lsn={vol_lsn}, ops={})",
                payload.op_count()
            ),
        }
    }
}

/// Authoritative response returned by `openraft::apply()` for a [`WalCommand`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum WalResponse {
    /// `FenceVolume` succeeded; returns authoritative `(new_epoch, last_vol_lsn)`.
    Fenced {
        vol_id: String,
        new_epoch: u64,
        last_vol_lsn: u64,
        raft_index: u64,
    },
    /// `AppendBatch` succeeded (or was idempotently already applied).
    Appended {
        vol_id: String,
        outcome: WalAppendOutcome,
        raft_index: u64,
    },
    /// Command was deterministically rejected by [`mabox_core::fsm::persistence::QuorumWalShardFsm`]
    /// (e.g. `StaleEpoch`, `LsnGap`, `NonMonotonicFenceEpoch`).
    Rejected(QuorumWalFsmError),
}

openraft::declare_raft_types!(
    /// `openraft` type configuration for fixed-shard `mabox-wal` Raft groups.
    pub WalTypeConfig:
        D = WalCommand,
        R = WalResponse,
        NodeId = WalNodeId,
        Node = openraft::BasicNode,
);

/// Committed volume WAL batch returned during fast tail-replay recovery.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CommittedWalEntry {
    pub raft_index: u64,
    pub vol_id: String,
    pub epoch: u64,
    pub vol_lsn: u64,
    pub payload: WalBatchPayload,
}
