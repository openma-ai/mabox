//! Low-latency length-prefixed TCP RPC transport for `openraft` peer replication
//! and `mabox-wal` client operations (zero HTTP overhead).

use std::future::Future;
use std::io::{self, Cursor};
use std::sync::Arc;
use std::time::Duration;

use mabox_core::fsm::persistence::{QuorumWalFsmError, QuorumWalShardState, VolumeEpochState};
use openraft::BasicNode;
use openraft::errors::{RPCError, ReplicationClosed, StreamingError, Unreachable};
use openraft::network::{RPCOption, RaftNetworkFactory, RaftNetworkV2};
use openraft::raft::{
    AppendEntriesRequest, AppendError, AppendResult, ConflictHint, SnapshotResponse, VoteRequest,
    VoteResponse,
};
use openraft::type_config::alias::{LogIdOf, SnapshotMetaOf, SnapshotOf, VoteOf};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Mutex;

use crate::archiver::ShardArchiveReport;
use crate::delta::WalBatchPayload;
use crate::raft_types::{CommittedWalEntry, WalNodeId, WalResponse, WalTypeConfig};

/// Maximum single RPC frame size (64 MiB fail-closed guard against malformed frames).
const MAX_RPC_FRAME_BYTES: usize = 64 * 1024 * 1024;

/// Default RPC round-trip timeout for WAL network calls.
pub const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(5);

/// Wire RPC request multiplexed across all fixed shards on a `mabox-wal` node.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum WalWireRequest {
    // --- Raft internal peer RPCs ---
    RaftAppendEntries {
        shard_id: u16,
        rpc: AppendEntriesRequest<WalTypeConfig>,
    },
    RaftVote {
        shard_id: u16,
        rpc: VoteRequest<WalTypeConfig>,
    },
    RaftPreVote {
        shard_id: u16,
        rpc: VoteRequest<WalTypeConfig>,
    },
    RaftInstallFullSnapshot {
        shard_id: u16,
        vote: VoteOf<WalTypeConfig>,
        meta: SnapshotMetaOf<WalTypeConfig>,
        data: Vec<u8>,
    },

    // --- Client WAL RPCs ---
    ClientAppendBatch {
        shard_id: u16,
        vol_id: String,
        epoch: u64,
        vol_lsn: u64,
        payload: WalBatchPayload,
    },
    ClientFenceVolume {
        shard_id: u16,
        vol_id: String,
        /// Optional explicit target epoch; when `None`, leader computes `current_epoch + 1`.
        target_epoch: Option<u64>,
    },
    ClientGetVolumeState {
        shard_id: u16,
        vol_id: String,
    },
    ClientReadVolumeTail {
        shard_id: u16,
        vol_id: String,
        after_lsn: u64,
        /// When `true`, stitches archived OSS segments before the unarchived Raft tail.
        include_archived: bool,
    },
    ClientArchiveAndPurgeShard {
        shard_id: u16,
    },
    ClientGetShardState {
        shard_id: u16,
    },
    ClientHealth,
}

/// Serializable wire mirror of `openraft::raft::AppendResult<WalTypeConfig>`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum WireAppendResult {
    Success(Option<LogIdOf<WalTypeConfig>>),
    Conflict {
        log_id: LogIdOf<WalTypeConfig>,
        hint: Option<Vec<LogIdOf<WalTypeConfig>>>,
    },
    HigherVote(VoteOf<WalTypeConfig>),
}

impl From<AppendResult<WalTypeConfig>> for WireAppendResult {
    fn from(res: AppendResult<WalTypeConfig>) -> Self {
        match res {
            Ok(last) => Self::Success(last),
            Err(AppendError::Conflict { log_id, hint }) => Self::Conflict {
                log_id,
                hint: hint.map(|h| h.log_ids),
            },
            Err(AppendError::HigherVote(vote)) => Self::HigherVote(vote),
        }
    }
}

impl From<WireAppendResult> for AppendResult<WalTypeConfig> {
    fn from(wire: WireAppendResult) -> Self {
        match wire {
            WireAppendResult::Success(last) => Ok(last),
            WireAppendResult::Conflict { log_id, hint } => Err(AppendError::Conflict {
                log_id,
                hint: hint.map(ConflictHint::new),
            }),
            WireAppendResult::HigherVote(vote) => Err(AppendError::HigherVote(vote)),
        }
    }
}

/// Wire RPC response returned by a `mabox-wal` node.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum WalWireResponse {
    RaftAppendEntries(WireAppendResult),
    RaftVote(VoteResponse<WalTypeConfig>),
    RaftInstallFullSnapshot(SnapshotResponse<WalTypeConfig>),
    ClientWrite(WalResponse),
    ClientVolumeState {
        shard_id: u16,
        vol_id: String,
        state: VolumeEpochState,
        leader_id: Option<WalNodeId>,
    },
    ClientVolumeTail {
        shard_id: u16,
        vol_id: String,
        state: VolumeEpochState,
        entries: Vec<CommittedWalEntry>,
    },
    ClientArchiveReport(ShardArchiveReport),
    ClientShardState {
        shard_id: u16,
        state: QuorumWalShardState,
        leader_id: Option<WalNodeId>,
    },
    ForwardToLeader {
        leader_id: Option<WalNodeId>,
        leader_addr: Option<String>,
    },
    FsmRejected(QuorumWalFsmError),
    HealthOk {
        node_id: WalNodeId,
        num_shards: u16,
    },
    Error(String),
}

/// Writes one length-prefixed JSON frame over `stream` in a single contiguous `write_all`
/// syscall (preventing split 2-packet sends on `TCP_NODELAY` sockets).
///
/// # Errors
///
/// Returns an I/O error if serialization or socket write fails.
pub async fn write_frame<W, T>(writer: &mut W, msg: &T) -> io::Result<()>
where
    W: AsyncWriteExt + Unpin,
    T: Serialize,
{
    let mut frame = Vec::with_capacity(256);
    frame.extend_from_slice(&[0_u8; 4]);
    serde_json::to_writer(&mut frame, msg)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    let payload_len = frame.len().saturating_sub(4);
    if payload_len > MAX_RPC_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("RPC frame {payload_len} exceeds max {MAX_RPC_FRAME_BYTES}"),
        ));
    }
    let len = u32::try_from(payload_len)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame length overflow"))?;
    frame[..4].copy_from_slice(&len.to_le_bytes());
    writer.write_all(&frame).await?;
    Ok(())
}

/// Reads one length-prefixed JSON frame from `stream`.
///
/// Returns `Ok(None)` on clean EOF at frame boundary.
///
/// # Errors
///
/// Returns an I/O error on truncated read, oversized frame, or corrupt JSON.
pub async fn read_frame<R, T>(reader: &mut R) -> io::Result<Option<T>>
where
    R: AsyncReadExt + Unpin,
    T: for<'de> Deserialize<'de>,
{
    let mut len_buf = [0_u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_RPC_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid RPC frame length {len}"),
        ));
    }
    let mut buf = vec![0_u8; len];
    reader.read_exact(&mut buf).await?;
    let msg = serde_json::from_slice(&buf)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    Ok(Some(msg))
}

/// Maximum idle keep-alive sockets retained per `(shard, peer)` RPC channel.
///
/// Allows `N == 1` low-concurrency callers to reuse a single warm `TCP_NODELAY` socket with
/// zero wait while permitting `N > 1` concurrent callers on the same shard to pipeline in
/// parallel so `openraft` performs zero-wait Adaptive Group Commit.
const MAX_IDLE_CONNS_PER_CHANNEL: usize = 32;

/// Pooled persistent TCP RPC channel with automatic reconnect on broken pipe and zero
/// head-of-line serialization across concurrent callers on the same shard.
#[derive(Clone)]
pub struct TcpRpcChannel {
    addr: String,
    timeout: Duration,
    idle: Arc<Mutex<Vec<TcpStream>>>,
}

impl TcpRpcChannel {
    /// Creates a new pooled TCP channel to `addr`.
    #[must_use]
    pub fn new(addr: impl Into<String>, timeout: Duration) -> Self {
        Self {
            addr: addr.into(),
            timeout,
            idle: Arc::new(Mutex::new(Vec::new())),
        }
    }

    async fn connect_fresh(&self) -> io::Result<TcpStream> {
        let stream = tokio::time::timeout(self.timeout, TcpStream::connect(&self.addr))
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("connect to {} timed out", self.addr),
                )
            })??;
        let _ = stream.set_nodelay(true);
        Ok(stream)
    }

    /// Sends one RPC request and awaits the framed response, retrying once on a
    /// stale pooled socket.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the peer is unreachable or the RPC times out.
    pub async fn call(&self, req: &WalWireRequest) -> io::Result<WalWireResponse> {
        for attempt in 0..2 {
            let (mut stream, was_pooled) = if attempt == 0 {
                let pooled = {
                    let mut guard = self.idle.lock().await;
                    guard.pop()
                };
                match pooled {
                    Some(s) => (s, true),
                    None => (self.connect_fresh().await?, false),
                }
            } else {
                (self.connect_fresh().await?, false)
            };

            let exchange = async {
                write_frame(&mut stream, req).await?;
                read_frame::<_, WalWireResponse>(&mut stream)
                    .await?
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::UnexpectedEof, "peer closed socket")
                    })
            };
            match tokio::time::timeout(self.timeout, exchange).await {
                Ok(Ok(resp)) => {
                    let mut guard = self.idle.lock().await;
                    if guard.len() < MAX_IDLE_CONNS_PER_CHANNEL {
                        guard.push(stream);
                    }
                    return Ok(resp);
                }
                Ok(Err(err)) => {
                    if !was_pooled || attempt == 1 {
                        return Err(err);
                    }
                }
                Err(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("RPC to {} timed out", self.addr),
                    ));
                }
            }
        }
        Err(io::Error::new(
            io::ErrorKind::ConnectionReset,
            format!("RPC to {} failed after reconnect", self.addr),
        ))
    }
}

/// `openraft::RaftNetworkFactory` creating pooled TCP clients for one shard.
#[derive(Clone)]
pub struct TcpRaftNetworkFactory {
    shard_id: u16,
    rpc_timeout: Duration,
}

impl TcpRaftNetworkFactory {
    /// Creates a network factory bound to `shard_id`.
    #[must_use]
    pub const fn new(shard_id: u16, rpc_timeout: Duration) -> Self {
        Self {
            shard_id,
            rpc_timeout,
        }
    }
}

#[allow(clippy::unused_async_trait_impl)]
impl RaftNetworkFactory<WalTypeConfig> for TcpRaftNetworkFactory {
    type Network = TcpRaftNetworkClient;

    async fn new_client(&mut self, _target: WalNodeId, node: &BasicNode) -> Self::Network {
        TcpRaftNetworkClient {
            shard_id: self.shard_id,
            channel: TcpRpcChannel::new(node.addr.clone(), self.rpc_timeout),
        }
    }
}

/// `openraft::RaftNetworkV2` client for one `(shard_id, peer)` link.
pub struct TcpRaftNetworkClient {
    shard_id: u16,
    channel: TcpRpcChannel,
}

impl RaftNetworkV2<WalTypeConfig> for TcpRaftNetworkClient {
    type SnapshotData = Cursor<Vec<u8>>;

    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<WalTypeConfig>,
        _option: RPCOption,
    ) -> Result<AppendResult<WalTypeConfig>, RPCError<WalTypeConfig>> {
        let req = WalWireRequest::RaftAppendEntries {
            shard_id: self.shard_id,
            rpc,
        };
        let resp = self
            .channel
            .call(&req)
            .await
            .map_err(|err| RPCError::Unreachable(Unreachable::new(&err)))?;
        match resp {
            WalWireResponse::RaftAppendEntries(r) => Ok(r.into()),
            other => Err(RPCError::Unreachable(Unreachable::new(&io::Error::other(
                format!("unexpected append_entries response: {other:?}"),
            )))),
        }
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<WalTypeConfig>,
        _option: RPCOption,
    ) -> Result<VoteResponse<WalTypeConfig>, RPCError<WalTypeConfig>> {
        let req = WalWireRequest::RaftVote {
            shard_id: self.shard_id,
            rpc,
        };
        let resp = self
            .channel
            .call(&req)
            .await
            .map_err(|err| RPCError::Unreachable(Unreachable::new(&err)))?;
        match resp {
            WalWireResponse::RaftVote(r) => Ok(r),
            other => Err(RPCError::Unreachable(Unreachable::new(&io::Error::other(
                format!("unexpected vote response: {other:?}"),
            )))),
        }
    }

    async fn pre_vote(
        &mut self,
        rpc: VoteRequest<WalTypeConfig>,
        _option: RPCOption,
    ) -> Result<VoteResponse<WalTypeConfig>, RPCError<WalTypeConfig>> {
        let req = WalWireRequest::RaftPreVote {
            shard_id: self.shard_id,
            rpc,
        };
        let resp = self
            .channel
            .call(&req)
            .await
            .map_err(|err| RPCError::Unreachable(Unreachable::new(&err)))?;
        match resp {
            WalWireResponse::RaftVote(r) => Ok(r),
            other => Err(RPCError::Unreachable(Unreachable::new(&io::Error::other(
                format!("unexpected pre_vote response: {other:?}"),
            )))),
        }
    }

    async fn full_snapshot(
        &mut self,
        vote: VoteOf<WalTypeConfig>,
        snapshot: SnapshotOf<WalTypeConfig, Self::SnapshotData>,
        _cancel: impl Future<Output = ReplicationClosed> + Send + 'static,
        _option: RPCOption,
    ) -> Result<SnapshotResponse<WalTypeConfig>, StreamingError<WalTypeConfig>> {
        let req = WalWireRequest::RaftInstallFullSnapshot {
            shard_id: self.shard_id,
            vote,
            meta: snapshot.meta,
            data: snapshot.snapshot.into_inner(),
        };
        let resp = self
            .channel
            .call(&req)
            .await
            .map_err(|err| StreamingError::Unreachable(Unreachable::new(&err)))?;
        match resp {
            WalWireResponse::RaftInstallFullSnapshot(r) => Ok(r),
            other => Err(StreamingError::Unreachable(Unreachable::new(
                &io::Error::other(format!("unexpected snapshot response: {other:?}")),
            ))),
        }
    }
}
