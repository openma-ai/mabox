//! Async (`WalClient`) and blocking sync (`SyncWalClient`) clients for routing
//! volume commits, epoch fencing, and fast tail-replay recovery across a
//! fixed-shard `mabox-wal` 3-node cluster.

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use mabox_core::fsm::persistence::{
    QuorumWalFsmError, QuorumWalShardState, VolumeEpochState, WalAppendOutcome,
    route_volume_to_shard,
};
use tokio::sync::Mutex;

use crate::archiver::ShardArchiveReport;
use crate::delta::WalBatchPayload;
use crate::discovery::{ClusterRingDiscovery, WalPeer};
use crate::raft_types::{CommittedWalEntry, WalResponse};
use crate::transport::{DEFAULT_RPC_TIMEOUT, TcpRpcChannel, WalWireRequest, WalWireResponse};

/// Errors returned by [`WalClient`] and [`SyncWalClient`].
#[derive(Debug)]
pub enum WalClientError {
    /// Rejected deterministically by the in-Raft [`mabox_core::fsm::persistence::QuorumWalShardFsm`]
    /// (e.g. `StaleEpoch` after takeover, `LsnGap`).
    FsmRejected(QuorumWalFsmError),
    /// Cluster unreachable, no quorum/leader elected within deadline, or I/O failure.
    Transport(io::Error),
}

impl fmt::Display for WalClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FsmRejected(err) => write!(f, "WAL FSM rejected command: {err}"),
            Self::Transport(err) => write!(f, "WAL transport error: {err}"),
        }
    }
}

impl std::error::Error for WalClientError {}

impl From<io::Error> for WalClientError {
    fn from(err: io::Error) -> Self {
        Self::Transport(err)
    }
}

/// Result of a failover `fence_and_read_tail` operation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VolumeRecoveryTail {
    pub vol_id: String,
    pub new_epoch: u64,
    pub last_vol_lsn: u64,
    pub entries: Vec<CommittedWalEntry>,
}

struct ClientState {
    /// Per-`(shard_id, peer_addr)` pooled TCP connections so independent fixed
    /// Raft shards commit concurrently without cross-shard head-of-line blocking.
    channels: BTreeMap<(u16, String), TcpRpcChannel>,
    shard_leader_addr: BTreeMap<u16, String>,
}

/// Async multi-shard client for `mabox-wal` with deterministic FNV-1a routing,
/// cached shard-leader hints, and automatic `ForwardToLeader` / failover retries.
#[derive(Clone)]
pub struct WalClient {
    discovery: ClusterRingDiscovery,
    num_shards: u16,
    rpc_timeout: Duration,
    max_retry_duration: Duration,
    state: Arc<Mutex<ClientState>>,
}

impl WalClient {
    /// Creates a new `WalClient` using `discovery` and `num_shards`.
    #[must_use]
    pub fn new(discovery: ClusterRingDiscovery, num_shards: u16) -> Self {
        Self {
            discovery,
            num_shards: num_shards.max(1),
            rpc_timeout: DEFAULT_RPC_TIMEOUT,
            max_retry_duration: Duration::from_secs(6),
            state: Arc::new(Mutex::new(ClientState {
                channels: BTreeMap::new(),
                shard_leader_addr: BTreeMap::new(),
            })),
        }
    }

    /// Configures per-RPC timeout and total failover retry budget.
    #[must_use]
    pub fn with_timeouts(
        mut self,
        rpc_timeout: Duration,
        max_retry_duration: Duration,
    ) -> Self {
        self.rpc_timeout = rpc_timeout;
        self.max_retry_duration = max_retry_duration;
        self
    }

    /// Fixed shard count configured on this client.
    #[must_use]
    pub const fn num_shards(&self) -> u16 {
        self.num_shards
    }

    /// Deterministically maps `vol_id` to its fixed shard index `0..num_shards`.
    #[must_use]
    pub fn shard_for_volume(&self, vol_id: &str) -> u16 {
        route_volume_to_shard(vol_id, self.num_shards)
    }

    /// Submits a synchronous 2-of-3 Raft quorum `AppendBatch` for `(vol_id, epoch, vol_lsn)`.
    ///
    /// # Errors
    ///
    /// Returns [`WalClientError::FsmRejected`] if the volume was fenced (`StaleEpoch`)
    /// or `vol_lsn` has a gap, or [`WalClientError::Transport`] if no quorum is reachable.
    pub async fn append_batch(
        &self,
        vol_id: &str,
        epoch: u64,
        vol_lsn: u64,
        payload: WalBatchPayload,
    ) -> Result<(WalAppendOutcome, u64), WalClientError> {
        let shard_id = self.shard_for_volume(vol_id);
        let req = WalWireRequest::ClientAppendBatch {
            shard_id,
            vol_id: vol_id.to_owned(),
            epoch,
            vol_lsn,
            payload,
        };
        match self.send_to_shard_leader(shard_id, &req).await? {
            WalWireResponse::ClientWrite(WalResponse::Appended {
                outcome,
                raft_index,
                ..
            }) => Ok((outcome, raft_index)),
            WalWireResponse::ClientWrite(WalResponse::Rejected(err))
            | WalWireResponse::FsmRejected(err) => Err(WalClientError::FsmRejected(err)),
            other => Err(WalClientError::Transport(io::Error::other(format!(
                "unexpected append_batch response: {other:?}"
            )))),
        }
    }

    /// Submits an atomic in-Raft `FenceVolume(vol_id, new_epoch)` takeover entry.
    ///
    /// When `target_epoch` is `None`, the shard leader advances `current_epoch + 1`.
    /// Returns `(new_epoch, last_vol_lsn)`.
    ///
    /// # Errors
    ///
    /// Returns [`WalClientError::FsmRejected`] on non-monotonic explicit epoch or
    /// [`WalClientError::Transport`] on quorum failure.
    pub async fn fence_volume(
        &self,
        vol_id: &str,
        target_epoch: Option<u64>,
    ) -> Result<(u64, u64), WalClientError> {
        let shard_id = self.shard_for_volume(vol_id);
        let req = WalWireRequest::ClientFenceVolume {
            shard_id,
            vol_id: vol_id.to_owned(),
            target_epoch,
        };
        match self.send_to_shard_leader(shard_id, &req).await? {
            WalWireResponse::ClientWrite(WalResponse::Fenced {
                new_epoch,
                last_vol_lsn,
                ..
            }) => Ok((new_epoch, last_vol_lsn)),
            WalWireResponse::ClientWrite(WalResponse::Rejected(err))
            | WalWireResponse::FsmRejected(err) => Err(WalClientError::FsmRejected(err)),
            other => Err(WalClientError::Transport(io::Error::other(format!(
                "unexpected fence_volume response: {other:?}"
            )))),
        }
    }

    /// Performs a linearizable read of the authoritative `(current_epoch, last_vol_lsn)`
    /// for `vol_id` from its shard leader (used during writer reconciliation).
    ///
    /// # Errors
    ///
    /// Returns [`WalClientError::Transport`] if no shard leader is reachable.
    pub async fn get_volume_state(&self, vol_id: &str) -> Result<VolumeEpochState, WalClientError> {
        let shard_id = self.shard_for_volume(vol_id);
        let req = WalWireRequest::ClientGetVolumeState {
            shard_id,
            vol_id: vol_id.to_owned(),
        };
        match self.send_to_shard_leader(shard_id, &req).await? {
            WalWireResponse::ClientVolumeState { state, .. } => Ok(state),
            other => Err(WalClientError::Transport(io::Error::other(format!(
                "unexpected get_volume_state response: {other:?}"
            )))),
        }
    }

    /// Reads all committed WAL batches for `vol_id` strictly after `after_lsn`,
    /// optionally stitching archived OSS segments ahead of the unarchived Raft tail.
    ///
    /// # Errors
    ///
    /// Returns [`WalClientError::Transport`] if the shard leader or OSS store fails.
    pub async fn read_volume_tail(
        &self,
        vol_id: &str,
        after_lsn: u64,
        include_archived: bool,
    ) -> Result<(VolumeEpochState, Vec<CommittedWalEntry>), WalClientError> {
        let shard_id = self.shard_for_volume(vol_id);
        let req = WalWireRequest::ClientReadVolumeTail {
            shard_id,
            vol_id: vol_id.to_owned(),
            after_lsn,
            include_archived,
        };
        match self.send_to_shard_leader(shard_id, &req).await? {
            WalWireResponse::ClientVolumeTail { state, entries, .. } => Ok((state, entries)),
            other => Err(WalClientError::Transport(io::Error::other(format!(
                "unexpected read_volume_tail response: {other:?}"
            )))),
        }
    }

    /// Performs a complete atomic failover takeover:
    /// 1. Submits `FenceVolume(vol_id, E + 1)` inside Raft (permanently fencing
    ///    any zombie writer on the old host).
    /// 2. Reads all committed batches strictly after `baseline_lsn` (stitching
    ///    OSS archived segments + unarchived Raft tail) in contiguous `vol_lsn` order.
    ///
    /// # Errors
    ///
    /// Returns [`WalClientError`] if fencing or tail retrieval fails, or if any
    /// gap exists between `baseline_lsn + 1` and `last_vol_lsn`.
    pub async fn fence_and_read_tail(
        &self,
        vol_id: &str,
        baseline_lsn: u64,
        include_archived: bool,
    ) -> Result<VolumeRecoveryTail, WalClientError> {
        let (new_epoch, last_vol_lsn) = self.fence_volume(vol_id, None).await?;
        let (_st, entries) = self
            .read_volume_tail(vol_id, baseline_lsn, include_archived)
            .await?;

        // Verify strict prefix write-order contiguity (zero missing LSNs!).
        let expected_count = last_vol_lsn.saturating_sub(baseline_lsn);
        if entries.len() as u64 != expected_count {
            return Err(WalClientError::Transport(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "incomplete WAL tail for {vol_id}: expected {expected_count} batches ({}..={last_vol_lsn}), got {}",
                    baseline_lsn + 1,
                    entries.len()
                ),
            )));
        }
        for (i, entry) in entries.iter().enumerate() {
            let expected_lsn = baseline_lsn.saturating_add(i as u64).saturating_add(1);
            if entry.vol_lsn != expected_lsn {
                return Err(WalClientError::Transport(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "non-contiguous WAL tail for {vol_id}: expected LSN {expected_lsn}, got {}",
                        entry.vol_lsn
                    ),
                )));
            }
        }

        Ok(VolumeRecoveryTail {
            vol_id: vol_id.to_owned(),
            new_epoch,
            last_vol_lsn,
            entries,
        })
    }

    /// Triggers one shard-sequential OSS archival + safe `purge_log` cycle on
    /// `shard_id`'s current Raft leader.
    ///
    /// # Errors
    ///
    /// Returns [`WalClientError::Transport`] if archival fails.
    pub async fn archive_and_purge_shard(
        &self,
        shard_id: u16,
    ) -> Result<ShardArchiveReport, WalClientError> {
        let req = WalWireRequest::ClientArchiveAndPurgeShard { shard_id };
        match self.send_to_shard_leader(shard_id, &req).await? {
            WalWireResponse::ClientArchiveReport(report) => Ok(report),
            other => Err(WalClientError::Transport(io::Error::other(format!(
                "unexpected archive_and_purge_shard response: {other:?}"
            )))),
        }
    }

    /// Reads the current [`QuorumWalShardState`] from `shard_id`'s leader.
    ///
    /// # Errors
    ///
    /// Returns [`WalClientError::Transport`] if the shard is unreachable.
    pub async fn get_shard_state(
        &self,
        shard_id: u16,
    ) -> Result<QuorumWalShardState, WalClientError> {
        let req = WalWireRequest::ClientGetShardState { shard_id };
        match self.send_to_shard_leader(shard_id, &req).await? {
            WalWireResponse::ClientShardState { state, .. } => Ok(state),
            other => Err(WalClientError::Transport(io::Error::other(format!(
                "unexpected get_shard_state response: {other:?}"
            )))),
        }
    }

    async fn get_channel(&self, shard_id: u16, addr: &str) -> TcpRpcChannel {
        let key = (shard_id, addr.to_owned());
        let mut guard = self.state.lock().await;
        if let Some(ch) = guard.channels.get(&key) {
            return ch.clone();
        }
        let ch = TcpRpcChannel::new(addr.to_owned(), self.rpc_timeout);
        guard.channels.insert(key, ch.clone());
        ch
    }

    async fn send_to_shard_leader(
        &self,
        shard_id: u16,
        req: &WalWireRequest,
    ) -> Result<WalWireResponse, WalClientError> {
        let deadline = tokio::time::Instant::now() + self.max_retry_duration;
        let mut last_err = io::Error::new(io::ErrorKind::NotConnected, "no WAL peers available");

        loop {
            let peers: Vec<WalPeer> = self.discovery.discover()?;
            if peers.is_empty() {
                return Err(WalClientError::Transport(io::Error::new(
                    io::ErrorKind::NotFound,
                    "zero WAL peers discovered",
                )));
            }

            // Build candidate order: cached shard leader first, then all remaining peers.
            let cached_leader = {
                let guard = self.state.lock().await;
                guard.shard_leader_addr.get(&shard_id).cloned()
            };
            let mut candidates: Vec<String> = Vec::with_capacity(peers.len() + 1);
            if let Some(leader) = cached_leader {
                candidates.push(leader);
            }
            for peer in &peers {
                if !candidates.contains(&peer.addr) {
                    candidates.push(peer.addr.clone());
                }
            }

            let mut idx = 0_usize;
            while idx < candidates.len() {
                let addr = candidates[idx].clone();
                idx += 1;
                let ch = self.get_channel(shard_id, &addr).await;
                match ch.call(req).await {
                    Ok(WalWireResponse::ForwardToLeader {
                        leader_addr: Some(new_addr),
                        ..
                    }) => {
                        {
                            let mut guard = self.state.lock().await;
                            guard.shard_leader_addr.insert(shard_id, new_addr.clone());
                        }
                        if !candidates[idx..].contains(&new_addr) {
                            candidates.insert(idx, new_addr);
                        }
                    }
                    Ok(WalWireResponse::ForwardToLeader {
                        leader_addr: None, ..
                    }) => {
                        let mut guard = self.state.lock().await;
                        guard.shard_leader_addr.remove(&shard_id);
                        last_err = io::Error::new(
                            io::ErrorKind::WouldBlock,
                            format!("shard {shard_id} leader election in progress"),
                        );
                    }
                    Ok(WalWireResponse::Error(msg)) => {
                        last_err = io::Error::other(msg);
                    }
                    Ok(resp) => {
                        let mut guard = self.state.lock().await;
                        guard.shard_leader_addr.insert(shard_id, addr);
                        return Ok(resp);
                    }
                    Err(err) => {
                        let mut guard = self.state.lock().await;
                        if guard.shard_leader_addr.get(&shard_id).map(String::as_str)
                            == Some(addr.as_str())
                        {
                            guard.shard_leader_addr.remove(&shard_id);
                        }
                        last_err = err;
                    }
                }
            }

            if tokio::time::Instant::now() >= deadline {
                return Err(WalClientError::Transport(last_err));
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
}

/// Blocking synchronous wrapper over [`WalClient`] designed for synchronous
/// block-device callbacks (`mabox-ublk::CowBlockDevice::flush`).
///
/// Owns a dedicated lightweight Tokio runtime so `SyncWalClient` works identically
/// whether invoked from a Linux `ublk` `io_uring` worker thread, a plain OS
/// thread, or inside an existing Tokio runtime.
#[derive(Clone)]
pub struct SyncWalClient {
    inner: WalClient,
    runtime: Arc<tokio::runtime::Runtime>,
}

impl SyncWalClient {
    /// Creates a new synchronous WAL client backed by a dedicated 2-thread Tokio runtime.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the internal Tokio runtime fails to initialize.
    pub fn new(discovery: ClusterRingDiscovery, num_shards: u16) -> io::Result<Self> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("mabox-wal-client")
            .enable_all()
            .build()?;
        Ok(Self {
            inner: WalClient::new(discovery, num_shards),
            runtime: Arc::new(rt),
        })
    }

    /// Configures per-RPC timeout and total failover retry budget.
    #[must_use]
    pub fn with_timeouts(
        mut self,
        rpc_timeout: Duration,
        max_retry_duration: Duration,
    ) -> Self {
        self.inner = self.inner.with_timeouts(rpc_timeout, max_retry_duration);
        self
    }

    /// Synchronous 2-of-3 Raft quorum `AppendBatch`.
    ///
    /// # Errors
    ///
    /// Returns [`WalClientError`] on fencing rejection or quorum failure.
    pub fn append_batch(
        &self,
        vol_id: &str,
        epoch: u64,
        vol_lsn: u64,
        payload: WalBatchPayload,
    ) -> Result<(WalAppendOutcome, u64), WalClientError> {
        self.runtime
            .block_on(self.inner.append_batch(vol_id, epoch, vol_lsn, payload))
    }

    /// Synchronous in-Raft `FenceVolume(vol_id, target_epoch)`.
    ///
    /// # Errors
    ///
    /// Returns [`WalClientError`] on rejection or quorum failure.
    pub fn fence_volume(
        &self,
        vol_id: &str,
        target_epoch: Option<u64>,
    ) -> Result<(u64, u64), WalClientError> {
        self.runtime
            .block_on(self.inner.fence_volume(vol_id, target_epoch))
    }

    /// Synchronous linearizable read of authoritative `(current_epoch, last_vol_lsn)`.
    ///
    /// # Errors
    ///
    /// Returns [`WalClientError`] if no shard leader is reachable.
    pub fn get_volume_state(&self, vol_id: &str) -> Result<VolumeEpochState, WalClientError> {
        self.runtime.block_on(self.inner.get_volume_state(vol_id))
    }

    /// Synchronous atomic failover: fences `vol_id` to `E+1` and retrieves all
    /// committed batches strictly after `baseline_lsn`.
    ///
    /// # Errors
    ///
    /// Returns [`WalClientError`] if fencing or tail retrieval fails.
    pub fn fence_and_read_tail(
        &self,
        vol_id: &str,
        baseline_lsn: u64,
        include_archived: bool,
    ) -> Result<VolumeRecoveryTail, WalClientError> {
        self.runtime.block_on(
            self.inner
                .fence_and_read_tail(vol_id, baseline_lsn, include_archived),
        )
    }
}
