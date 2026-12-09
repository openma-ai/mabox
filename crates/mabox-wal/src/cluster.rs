//! Fixed-shard `openraft` 2-of-3 `NVMe` Quorum WAL node server (`WalNodeServer`).
//!
//! Runs `num_shards` independent `openraft` Raft groups inside a single node
//! process (3-node hyperconverged OR 10+ node dedicated `CacheOnly` Tier-2
//! `NVMe` topology), multiplexing all shards over one TCP listener socket with
//! zero `mabox-dcs` and zero PostgreSQL dependencies.

use std::collections::BTreeMap;
use std::io::{self, Cursor};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use mabox_core::fsm::persistence::{DEFAULT_WAL_SHARDS, WalPlacementMode};
use openraft::BasicNode;
use openraft::async_runtime::watch::WatchReceiver;
use openraft::errors::{ClientWriteError, RaftError};
use openraft::raft::linearizable_read::LinearizerOption;
use openraft::type_config::alias::SnapshotOf;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::archiver::{ShardArchiveReport, ShardOssArchiver};
use crate::discovery::ClusterRingDiscovery;
use crate::raft_types::{WalCommand, WalNodeId, WalResponse, WalTypeConfig};
use crate::segment_log::{SegmentWalConfig, SegmentWalLogStore, SegmentWalStats};
use crate::state_machine::WalStateMachine;
use crate::trace::{TraceOutcome, WalTraceEvent, WalTraceRecorder};
use crate::transport::{
    DEFAULT_RPC_TIMEOUT, TcpRaftNetworkFactory, WalWireRequest, WalWireResponse, read_frame,
    write_frame,
};

/// Configuration for one `mabox-wal` node hosting `num_shards` fixed Raft groups.
#[derive(Clone)]
pub struct WalNodeConfig {
    /// Stable numeric Raft node ID (`1`, `2`, `3`).
    pub node_id: WalNodeId,
    /// Local TCP address to bind (`127.0.0.1:0` for ephemeral test ports).
    pub listen_addr: String,
    /// Root `NVMe` directory where `shard-{id:04}/` WAL segments are persisted.
    pub data_dir: PathBuf,
    /// Fixed shard count across the 3-node WAL cluster (default: 32).
    pub num_shards: u16,
    /// Pareto placement label (`SameAzSpread` default or `CrossAzQuorum`).
    pub placement: WalPlacementMode,
    /// Preallocated `NVMe` WAL segment configuration (`fdatasync` enabled by default).
    pub segment_config: SegmentWalConfig,
    /// Raft leader heartbeat interval (ms).
    pub heartbeat_interval_ms: u64,
    /// Raft minimum election timeout (ms).
    pub election_timeout_min_ms: u64,
    /// Raft maximum election timeout (ms).
    pub election_timeout_max_ms: u64,
    /// Peer-to-peer RPC timeout.
    pub rpc_timeout: Duration,
    /// Optional OSS/R2 archiver for shard-sequential archival + `purge_log`.
    pub archiver: Option<ShardOssArchiver>,
    /// Optional background archival interval (when `archiver` is configured).
    pub archive_interval: Option<Duration>,
    /// Optional runtime ILVM JSONL trace recorder.
    pub trace_recorder: Option<WalTraceRecorder>,
}

impl WalNodeConfig {
    /// Creates a zero-config default node configuration for `node_id` at `listen_addr`.
    #[must_use]
    pub fn new(node_id: WalNodeId, listen_addr: impl Into<String>, data_dir: PathBuf) -> Self {
        Self {
            node_id,
            listen_addr: listen_addr.into(),
            data_dir,
            num_shards: DEFAULT_WAL_SHARDS,
            placement: WalPlacementMode::SameAzSpread,
            segment_config: SegmentWalConfig::default(),
            heartbeat_interval_ms: 50,
            election_timeout_min_ms: 150,
            election_timeout_max_ms: 300,
            rpc_timeout: DEFAULT_RPC_TIMEOUT,
            archiver: None,
            archive_interval: None,
            trace_recorder: None,
        }
    }
}

struct ShardHandle {
    raft: openraft::Raft<WalTypeConfig, WalStateMachine>,
    log_store: SegmentWalLogStore,
    state_machine: WalStateMachine,
}

struct NodeRuntime {
    node_id: WalNodeId,
    num_shards: u16,
    shards: Vec<ShardHandle>,
    archiver: Option<ShardOssArchiver>,
    trace_recorder: Option<WalTraceRecorder>,
}

/// Running `mabox-wal` node server handle.
pub struct WalNodeServer {
    local_addr: SocketAddr,
    runtime: Arc<NodeRuntime>,
    shutdown_tx: watch::Sender<bool>,
    accept_task: JoinHandle<()>,
    archiver_task: Option<JoinHandle<()>>,
}

impl WalNodeServer {
    /// Starts a `mabox-wal` node hosting `config.num_shards` fixed `openraft`
    /// groups and listening for peer + client TCP RPCs.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if WAL segment stores fail to open, `openraft`
    /// fails to initialize, or TCP bind fails.
    #[allow(clippy::too_many_lines)]
    pub async fn start(config: WalNodeConfig) -> io::Result<Self> {
        let num_shards = config.num_shards.max(1);
        let listener = TcpListener::bind(&config.listen_addr).await?;
        let local_addr = listener.local_addr()?;

        let mut shards = Vec::with_capacity(usize::from(num_shards));
        for shard_id in 0..num_shards {
            let shard_dir = config.data_dir.join(format!("shard-{shard_id:04}"));
            let log_store = SegmentWalLogStore::open(&shard_dir, config.segment_config)?;
            let state_machine = WalStateMachine::new(shard_id);

            let raft_cfg = openraft::Config {
                cluster_name: format!("mabox-wal-shard-{shard_id:04}"),
                heartbeat_interval: config.heartbeat_interval_ms,
                election_timeout_min: config.election_timeout_min_ms,
                election_timeout_max: config.election_timeout_max_ms,
                // Keep snapshot threshold high in WAL mode; truncation is driven explicitly
                // by shard-sequential OSS archival (`purge_log`)!
                snapshot_policy: openraft::SnapshotPolicy::Never,
                max_in_snapshot_log_to_keep: 0,
                purge_batch_size: 1,
                ..Default::default()
            };
            let validated_cfg = Arc::new(
                raft_cfg
                    .validate()
                    .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?,
            );

            let network = TcpRaftNetworkFactory::new(shard_id, config.rpc_timeout);
            let raft = openraft::Raft::new(
                config.node_id,
                validated_cfg,
                network,
                log_store.clone(),
                state_machine.clone(),
            )
            .await
            .map_err(|err| io::Error::other(format!("openraft init shard {shard_id}: {err}")))?;

            shards.push(ShardHandle {
                raft,
                log_store,
                state_machine,
            });
        }

        let runtime = Arc::new(NodeRuntime {
            node_id: config.node_id,
            num_shards,
            shards,
            archiver: config.archiver,
            trace_recorder: config.trace_recorder,
        });

        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let accept_runtime = Arc::clone(&runtime);
        let mut accept_shutdown = shutdown_rx.clone();
        let accept_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    changed = accept_shutdown.changed() => {
                        if changed.is_err() || *accept_shutdown.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _peer)) => {
                                let _ = stream.set_nodelay(true);
                                let rt = Arc::clone(&accept_runtime);
                                let mut conn_shutdown = accept_shutdown.clone();
                                tokio::spawn(async move {
                                    handle_connection(stream, rt, &mut conn_shutdown).await;
                                });
                            }
                            Err(err) => {
                                warn!("mabox-wal accept error: {err}");
                                tokio::time::sleep(Duration::from_millis(10)).await;
                            }
                        }
                    }
                }
            }
        });

        let archiver_task = if let (Some(_), Some(interval)) =
            (&runtime.archiver, config.archive_interval)
        {
            let arch_rt = Arc::clone(&runtime);
            let mut arch_shutdown = shutdown_rx;
            Some(tokio::spawn(async move {
                let mut ticker = tokio::time::interval(interval);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    tokio::select! {
                        biased;
                        changed = arch_shutdown.changed() => {
                            if changed.is_err() || *arch_shutdown.borrow() {
                                break;
                            }
                        }
                        _ = ticker.tick() => {
                            for shard_id in 0..arch_rt.num_shards {
                                if let Some(shard) = arch_rt.shards.get(usize::from(shard_id))
                                    && shard.raft.current_leader().await == Some(arch_rt.node_id)
                                    && let Some(archiver) = &arch_rt.archiver
                                    && let Err(err) = archive_shard_with_trace(
                                        archiver,
                                        &shard.raft,
                                        &shard.state_machine,
                                        arch_rt.trace_recorder.as_ref(),
                                    ).await
                                {
                                    debug!("background WAL archival shard {shard_id}: {err}");
                                }
                            }
                        }
                    }
                }
            }))
        } else {
            None
        };

        Ok(Self {
            local_addr,
            runtime,
            shutdown_tx,
            accept_task,
            archiver_task,
        })
    }

    /// Bound TCP socket address of this WAL node.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Numeric Raft node ID of this node.
    #[must_use]
    pub fn node_id(&self) -> WalNodeId {
        self.runtime.node_id
    }

    /// Fixed shard count hosted by this node.
    #[must_use]
    pub fn num_shards(&self) -> u16 {
        self.runtime.num_shards
    }

    /// Bootstraps initial 3-node Raft membership across all fixed shards using
    /// `discovery` (idempotent if already initialized).
    ///
    /// # Errors
    ///
    /// Returns an I/O error if peer discovery or Raft initialization fails.
    pub async fn initialize_cluster(&self, discovery: &ClusterRingDiscovery) -> io::Result<()> {
        let members = discovery.discover_membership()?;
        self.initialize_with_members(members).await
    }

    /// Bootstraps initial Raft membership across all fixed shards from an explicit
    /// `BTreeMap<WalNodeId, BasicNode>`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if `openraft::Raft::initialize` fails unexpectedly.
    pub async fn initialize_with_members(
        &self,
        members: BTreeMap<WalNodeId, BasicNode>,
    ) -> io::Result<()> {
        for (idx, shard) in self.runtime.shards.iter().enumerate() {
            if let Err(err) = shard.raft.initialize(members.clone()).await {
                let msg = err.to_string();
                if !msg.contains("NotAllowed") && !msg.contains("already") {
                    return Err(io::Error::other(format!(
                        "initialize shard {idx} failed: {err}"
                    )));
                }
            }
        }
        Ok(())
    }

    /// Waits until every shard has elected a Raft leader (or returns `TimedOut`).
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::TimedOut`] if any shard lacks a leader before `timeout`.
    pub async fn wait_all_shards_ready(&self, timeout: Duration) -> io::Result<()> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let mut all_ready = true;
            for shard in &self.runtime.shards {
                if shard.raft.current_leader().await.is_none() {
                    all_ready = false;
                    break;
                }
            }
            if all_ready {
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out waiting for all mabox-wal Raft shards to elect leaders",
                ));
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Returns the current Raft leader ID observed on `shard_id`.
    pub async fn shard_leader(&self, shard_id: u16) -> Option<WalNodeId> {
        self.runtime
            .shards
            .get(usize::from(shard_id))?
            .raft
            .current_leader()
            .await
    }

    /// Returns `NVMe` WAL segment store statistics for `shard_id`.
    #[must_use]
    pub fn shard_log_stats(&self, shard_id: u16) -> Option<SegmentWalStats> {
        self.runtime
            .shards
            .get(usize::from(shard_id))
            .map(|s| s.log_store.stats())
    }

    /// Explicitly triggers one shard-sequential OSS archival + `purge_log` cycle
    /// on `shard_id` (useful for deterministic testing and graceful drain).
    ///
    /// # Errors
    ///
    /// Returns an I/O error if no archiver is configured or archival fails.
    pub async fn archive_and_purge_shard(&self, shard_id: u16) -> io::Result<ShardArchiveReport> {
        let Some(archiver) = &self.runtime.archiver else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "no ShardOssArchiver configured on this WAL node",
            ));
        };
        let Some(shard) = self.runtime.shards.get(usize::from(shard_id)) else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("unknown shard_id {shard_id}"),
            ));
        };
        archive_shard_with_trace(
            archiver,
            &shard.raft,
            &shard.state_machine,
            self.runtime.trace_recorder.as_ref(),
        )
        .await
    }

    /// Triggers an `openraft` snapshot on `shard_id` (useful when rebuilding a
    /// wiped 3rd node in chaos tests).
    ///
    /// # Errors
    ///
    /// Returns an I/O error if snapshot triggering fails.
    pub async fn trigger_shard_snapshot(&self, shard_id: u16) -> io::Result<()> {
        let Some(shard) = self.runtime.shards.get(usize::from(shard_id)) else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("unknown shard_id {shard_id}"),
            ));
        };
        shard
            .raft
            .trigger()
            .snapshot()
            .await
            .map_err(|e| io::Error::other(format!("trigger snapshot shard {shard_id}: {e}")))
    }

    /// Gracefully shuts down the TCP server, background archiver, and all Raft shards.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        self.accept_task.abort();
        if let Some(arch) = self.archiver_task {
            arch.abort();
        }
        for shard in &self.runtime.shards {
            let _ = shard.raft.shutdown().await;
        }
    }
}

async fn handle_connection(
    mut stream: TcpStream,
    runtime: Arc<NodeRuntime>,
    shutdown: &mut watch::Receiver<bool>,
) {
    loop {
        let req = tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
                continue;
            }
            frame = read_frame::<_, WalWireRequest>(&mut stream) => {
                match frame {
                    Ok(Some(req)) => req,
                    Ok(None) => break,
                    Err(err) => {
                        debug!("mabox-wal connection read closed: {err}");
                        break;
                    }
                }
            }
        };

        let resp = dispatch_request(&runtime, req).await;
        if write_frame(&mut stream, &resp).await.is_err() {
            break;
        }
    }
}

#[allow(clippy::too_many_lines)]
async fn dispatch_request(runtime: &NodeRuntime, req: WalWireRequest) -> WalWireResponse {
    match req {
        WalWireRequest::ClientHealth => WalWireResponse::HealthOk {
            node_id: runtime.node_id,
            num_shards: runtime.num_shards,
        },
        WalWireRequest::RaftAppendEntries { shard_id, rpc } => {
            let Some(shard) = runtime.shards.get(usize::from(shard_id)) else {
                return WalWireResponse::Error(format!("unknown shard_id {shard_id}"));
            };
            match shard.raft.append_entries(rpc).await {
                Ok(res) => WalWireResponse::RaftAppendEntries(res.into()),
                Err(err) => WalWireResponse::Error(err.to_string()),
            }
        }
        WalWireRequest::RaftVote { shard_id, rpc } => {
            let Some(shard) = runtime.shards.get(usize::from(shard_id)) else {
                return WalWireResponse::Error(format!("unknown shard_id {shard_id}"));
            };
            match shard.raft.vote(rpc).await {
                Ok(res) => WalWireResponse::RaftVote(res),
                Err(err) => WalWireResponse::Error(err.to_string()),
            }
        }
        WalWireRequest::RaftPreVote { shard_id, rpc } => {
            let Some(shard) = runtime.shards.get(usize::from(shard_id)) else {
                return WalWireResponse::Error(format!("unknown shard_id {shard_id}"));
            };
            match shard.raft.pre_vote(rpc).await {
                Ok(res) => WalWireResponse::RaftVote(res),
                Err(err) => WalWireResponse::Error(err.to_string()),
            }
        }
        WalWireRequest::RaftInstallFullSnapshot {
            shard_id,
            vote,
            meta,
            data,
        } => {
            let Some(shard) = runtime.shards.get(usize::from(shard_id)) else {
                return WalWireResponse::Error(format!("unknown shard_id {shard_id}"));
            };
            let snapshot = SnapshotOf::<WalTypeConfig, Cursor<Vec<u8>>> {
                meta,
                snapshot: Cursor::new(data),
            };
            match shard.raft.install_full_snapshot(vote, snapshot).await {
                Ok(res) => WalWireResponse::RaftInstallFullSnapshot(res),
                Err(err) => WalWireResponse::Error(err.to_string()),
            }
        }
        WalWireRequest::ClientAppendBatch {
            shard_id,
            vol_id,
            epoch,
            vol_lsn,
            payload,
        } => {
            let Some(shard) = runtime.shards.get(usize::from(shard_id)) else {
                return WalWireResponse::Error(format!("unknown shard_id {shard_id}"));
            };
            let cmd = WalCommand::AppendBatch {
                vol_id: vol_id.clone(),
                epoch,
                vol_lsn,
                payload,
            };
            match shard.raft.client_write(cmd).await {
                Ok(write_resp) => {
                    if let Some(rec) = &runtime.trace_recorder {
                        let outcome = match &write_resp.data {
                            WalResponse::Rejected(_) => TraceOutcome::Rejected,
                            _ => TraceOutcome::Ok,
                        };
                        rec.record(WalTraceEvent {
                            flow: "primary_flush_batch",
                            checkpoint: "raft_append",
                            effect: "raft_append_quorum",
                            outcome,
                            shard_id: Some(shard_id),
                            vol_id: Some(vol_id),
                            epoch: Some(epoch),
                            vol_lsn: Some(vol_lsn),
                            raft_index: Some(write_resp.log_id.index),
                        });
                    }
                    WalWireResponse::ClientWrite(write_resp.data)
                }
                Err(RaftError::APIError(ClientWriteError::ForwardToLeader(fwd))) => {
                    WalWireResponse::ForwardToLeader {
                        leader_id: fwd.leader_id,
                        leader_addr: fwd.leader_node.map(|n| n.addr),
                    }
                }
                Err(err) => WalWireResponse::Error(err.to_string()),
            }
        }
        WalWireRequest::ClientFenceVolume {
            shard_id,
            vol_id,
            target_epoch,
        } => {
            let Some(shard) = runtime.shards.get(usize::from(shard_id)) else {
                return WalWireResponse::Error(format!("unknown shard_id {shard_id}"));
            };
            // Ensure this node is the active leader before computing `next_fence_epoch`
            // (a follower forwards immediately so the leader computes the authoritative epoch).
            if shard.raft.current_leader().await != Some(runtime.node_id) {
                return forward_hint_for_shard(shard).await;
            }
            let new_epoch =
                target_epoch.unwrap_or_else(|| shard.state_machine.next_fence_epoch(&vol_id));
            let cmd = WalCommand::FenceVolume {
                vol_id: vol_id.clone(),
                new_epoch,
            };
            match shard.raft.client_write(cmd).await {
                Ok(write_resp) => {
                    if let Some(rec) = &runtime.trace_recorder {
                        let outcome = match &write_resp.data {
                            WalResponse::Rejected(_) => TraceOutcome::Rejected,
                            _ => TraceOutcome::Ok,
                        };
                        rec.record(WalTraceEvent {
                            flow: "failover_fence_and_replay",
                            checkpoint: "raft_fence",
                            effect: "raft_fence_volume",
                            outcome,
                            shard_id: Some(shard_id),
                            vol_id: Some(vol_id),
                            epoch: Some(new_epoch),
                            vol_lsn: None,
                            raft_index: Some(write_resp.log_id.index),
                        });
                    }
                    WalWireResponse::ClientWrite(write_resp.data)
                }
                Err(RaftError::APIError(ClientWriteError::ForwardToLeader(fwd))) => {
                    WalWireResponse::ForwardToLeader {
                        leader_id: fwd.leader_id,
                        leader_addr: fwd.leader_node.map(|n| n.addr),
                    }
                }
                Err(err) => WalWireResponse::Error(err.to_string()),
            }
        }
        WalWireRequest::ClientGetVolumeState { shard_id, vol_id } => {
            let Some(shard) = runtime.shards.get(usize::from(shard_id)) else {
                return WalWireResponse::Error(format!("unknown shard_id {shard_id}"));
            };
            // Linearizable leader check: forward if not leader so reconcile sees fresh state!
            if shard.raft.current_leader().await != Some(runtime.node_id) {
                return forward_hint_for_shard(shard).await;
            }
            if shard
                .raft
                .ensure_linearizable(LinearizerOption::new(None, true))
                .await
                .is_err()
            {
                return forward_hint_for_shard(shard).await;
            }
            let state = shard.state_machine.volume_state(&vol_id);
            if let Some(rec) = &runtime.trace_recorder {
                rec.record(WalTraceEvent {
                    flow: "reconcile_writer_state",
                    checkpoint: "reconcile_read",
                    effect: "raft_read_authoritative_state",
                    outcome: TraceOutcome::Ok,
                    shard_id: Some(shard_id),
                    vol_id: Some(vol_id.clone()),
                    epoch: Some(state.current_epoch),
                    vol_lsn: Some(state.last_vol_lsn),
                    raft_index: None,
                });
            }
            WalWireResponse::ClientVolumeState {
                shard_id,
                vol_id,
                state,
                leader_id: Some(runtime.node_id),
            }
        }
        WalWireRequest::ClientReadVolumeTail {
            shard_id,
            vol_id,
            after_lsn,
            include_archived,
        } => {
            let Some(shard) = runtime.shards.get(usize::from(shard_id)) else {
                return WalWireResponse::Error(format!("unknown shard_id {shard_id}"));
            };
            if shard.raft.current_leader().await != Some(runtime.node_id) {
                return forward_hint_for_shard(shard).await;
            }
            if shard
                .raft
                .ensure_linearizable(LinearizerOption::new(None, true))
                .await
                .is_err()
            {
                return forward_hint_for_shard(shard).await;
            }
            let state = shard.state_machine.volume_state(&vol_id);
            let mut merged: BTreeMap<u64, crate::raft_types::CommittedWalEntry> = BTreeMap::new();
            if include_archived && let Some(archiver) = &runtime.archiver {
                match archiver
                    .read_archived_volume_entries(shard_id, &vol_id, after_lsn)
                    .await
                {
                    Ok(archived) => {
                        for entry in archived {
                            merged.insert(entry.vol_lsn, entry);
                        }
                    }
                    Err(err) => {
                        return WalWireResponse::Error(format!(
                            "read archived volume tail failed: {err}"
                        ));
                    }
                }
            }
            for entry in shard
                .state_machine
                .unarchived_volume_tail(&vol_id, after_lsn)
            {
                merged.insert(entry.vol_lsn, entry);
            }
            WalWireResponse::ClientVolumeTail {
                shard_id,
                vol_id,
                state,
                entries: merged.into_values().collect(),
            }
        }
        WalWireRequest::ClientArchiveAndPurgeShard { shard_id } => {
            let Some(shard) = runtime.shards.get(usize::from(shard_id)) else {
                return WalWireResponse::Error(format!("unknown shard_id {shard_id}"));
            };
            if shard.raft.current_leader().await != Some(runtime.node_id) {
                return forward_hint_for_shard(shard).await;
            }
            let Some(archiver) = &runtime.archiver else {
                return WalWireResponse::Error(
                    "no ShardOssArchiver configured on this WAL node".to_owned(),
                );
            };
            match archive_shard_with_trace(
                archiver,
                &shard.raft,
                &shard.state_machine,
                runtime.trace_recorder.as_ref(),
            )
            .await
            {
                Ok(report) => WalWireResponse::ClientArchiveReport(report),
                Err(err) => WalWireResponse::Error(err.to_string()),
            }
        }
        WalWireRequest::ClientGetShardState { shard_id } => {
            let Some(shard) = runtime.shards.get(usize::from(shard_id)) else {
                return WalWireResponse::Error(format!("unknown shard_id {shard_id}"));
            };
            let leader_id = shard.raft.current_leader().await;
            WalWireResponse::ClientShardState {
                shard_id,
                state: shard.state_machine.shard_fsm_state(),
                leader_id,
            }
        }
    }
}

async fn forward_hint_for_shard(shard: &ShardHandle) -> WalWireResponse {
    let leader_id = shard.raft.current_leader().await;
    let metrics = shard.raft.metrics().borrow_watched().clone();
    let leader_addr = leader_id.and_then(|lid| {
        metrics
            .membership_config
            .membership()
            .get_node(&lid)
            .map(|n| n.addr.clone())
    });
    WalWireResponse::ForwardToLeader {
        leader_id,
        leader_addr,
    }
}

async fn archive_shard_with_trace(
    archiver: &ShardOssArchiver,
    raft: &openraft::Raft<WalTypeConfig, WalStateMachine>,
    state_machine: &WalStateMachine,
    trace_recorder: Option<&WalTraceRecorder>,
) -> io::Result<ShardArchiveReport> {
    let shard_id = state_machine.shard_id();
    let report = archiver
        .archive_and_purge_shard(raft, state_machine)
        .await?;
    if let Some(rec) = trace_recorder
        && let Some((_start, end)) = report.archived_range
    {
        rec.record(WalTraceEvent {
            flow: "archive_upload_segment",
            checkpoint: "oss_put_segment",
            effect: "oss_upload_shard_segment",
            outcome: TraceOutcome::Ok,
            shard_id: Some(shard_id),
            vol_id: None,
            epoch: None,
            vol_lsn: None,
            raft_index: Some(end),
        });
        rec.record(WalTraceEvent {
            flow: "archive_commit_manifest",
            checkpoint: "oss_put_manifest",
            effect: "oss_commit_shard_manifest",
            outcome: TraceOutcome::Ok,
            shard_id: Some(shard_id),
            vol_id: None,
            epoch: None,
            vol_lsn: None,
            raft_index: Some(end),
        });
        rec.record(WalTraceEvent {
            flow: "archive_purge_raft_log",
            checkpoint: "raft_purge",
            effect: "raft_purge_log",
            outcome: TraceOutcome::Ok,
            shard_id: Some(shard_id),
            vol_id: None,
            epoch: None,
            vol_lsn: None,
            raft_index: Some(report.purged_up_to),
        });
    }
    Ok(report)
}
